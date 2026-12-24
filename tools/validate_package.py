#!/usr/bin/env python3
"""Validate package structure, references, IOC policy, and checksums.

This is a content-integrity check. It does not prove WAF runtime detection or
appliance compatibility; those require product-specific validation in lab.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
import sys
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
ERRORS: list[str] = []


def fail(message: str) -> None:
    ERRORS.append(message)


def read_csv(path: Path) -> list[dict[str, str]]:
    try:
        with path.open(encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            if not reader.fieldnames:
                fail(f"{path.relative_to(ROOT)}: missing CSV header")
                return []
            rows = list(reader)
            for number, row in enumerate(rows, start=2):
                if None in row:
                    fail(f"{path.relative_to(ROOT)}:{number}: too many CSV fields")
            return rows
    except (OSError, csv.Error) as exc:
        fail(f"{path.relative_to(ROOT)}: cannot read CSV: {exc}")
        return []


def unique_ids(rows: list[dict[str, str]], key: str, label: str) -> set[str]:
    values = [row.get(key, "").strip() for row in rows]
    if any(not value for value in values):
        fail(f"{label}: blank {key} value")
    duplicates = sorted({value for value in values if value and values.count(value) > 1})
    if duplicates:
        fail(f"{label}: duplicate {key}: {', '.join(duplicates)}")
    return {value for value in values if value}


def validate_manifest() -> None:
    path = ROOT / "MANIFEST.sha256"
    seen: set[str] = set()
    for number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            expected, name = line.split(maxsplit=1)
        except ValueError:
            fail(f"MANIFEST.sha256:{number}: malformed line")
            continue
        name = name.strip()
        if name in seen:
            fail(f"MANIFEST.sha256:{number}: duplicate path {name}")
            continue
        seen.add(name)
        target = (ROOT / name).resolve()
        if ROOT.resolve() not in target.parents or not target.is_file():
            fail(f"MANIFEST.sha256:{number}: missing or unsafe path {name}")
            continue
        actual = hashlib.sha256(target.read_bytes()).hexdigest()
        if actual.lower() != expected.lower():
            fail(f"MANIFEST.sha256:{number}: checksum mismatch for {name}")


def validate() -> None:
    validate_manifest()

    ioc_rows = read_csv(ROOT / "data/ioc_master.csv")
    unique_ids(ioc_rows, "id", "data/ioc_master.csv")
    ioc_json = json.loads((ROOT / "data/ioc_master.json").read_text(encoding="utf-8-sig"))
    json_by_id = {row.get("id"): row for row in ioc_json.get("indicators", [])}
    csv_by_id = {row.get("id"): row for row in ioc_rows}
    if set(csv_by_id) != set(json_by_id):
        fail("IOC CSV/JSON identifiers differ")
    for key, row in csv_by_id.items():
        if key in json_by_id and row != {name: str(json_by_id[key].get(name, "")) for name in row}:
            fail(f"IOC CSV/JSON field mismatch for {key}")
        if row.get("type", "").lower() in {"ipv4", "ipv6", "cidr", "domain", "dns_domain_or_tls_sni"}:
            usage = row.get("recommended_use", "").lower()
            if not any(token in usage for token in ("enrichment", "hunt", "contextual")):
                fail(f"Network IOC {key} is not marked enrichment/hunt only")
            if "permanent" not in usage or "never" not in usage:
                fail(f"Network IOC {key} must explicitly prohibit permanent blocking")

    historical = read_csv(ROOT / "data/historical_network_iocs.csv")
    for row in historical:
        action = row.get("recommended_action", "").upper()
        if "ENRICH_ONLY" not in action:
            fail(f"Historical network IOC {row.get('indicator', '<missing>')} must be ENRICH_ONLY")
        if "PERMANENT BLOCK" in action:
            fail(f"Historical network IOC {row.get('indicator', '<missing>')} must not recommend permanent block")

    waf = yaml.safe_load((ROOT / "rules/waf_signatures.yaml").read_text(encoding="utf-8-sig"))
    waf_rules = waf.get("rules", [])
    known_rules = unique_ids(waf_rules, "id", "rules/waf_signatures.yaml")
    for rule in waf_rules:
        for required in ("name", "category", "match_location", "regex", "action", "source_ids"):
            if not rule.get(required):
                fail(f"{rule.get('id', '<missing id>')}: missing {required}")
        try:
            re.compile(rule["regex"])
        except (re.error, TypeError) as exc:
            fail(f"{rule.get('id', '<missing id>')}: invalid Python-compatible regex: {exc}")

    behavior = yaml.safe_load((ROOT / "rules/behavioral_rules.yaml").read_text(encoding="utf-8-sig"))
    behavior_ids = unique_ids(behavior.get("rules", []), "id", "rules/behavioral_rules.yaml")
    known_rules |= behavior_ids
    patterns = read_csv(ROOT / "data/attack_patterns.csv")
    known_rules |= unique_ids(patterns, "pattern_id", "data/attack_patterns.csv")
    vectors = read_csv(ROOT / "tests/waf_test_vectors.csv")
    unique_ids(vectors, "test_id", "tests/waf_test_vectors.csv")
    external_targets = {
        "OWASP-CRS-XSS", "OWASP CRS XSS", "OWASP CRS SQLi", "OWASP CRS SQLI",
        "native-command-injection", "native-nosql-validation", "native-ldap-validation",
        "native-protocol-validation", "native command-injection engine",
        "native NoSQL/API validation", "application LDAP validation",
    }
    for vector in vectors:
        rule_id = vector.get("rule_id", "")
        if rule_id not in known_rules and rule_id not in external_targets:
            fail(f"{vector.get('test_id')}: unresolved rule reference {rule_id}")
        if vector.get("expected", "") not in {"positive", "negative", "context_only"}:
            fail(f"{vector.get('test_id')}: unsupported expected value")

    vendor_refs = {
        "rules/vendor/f5_bigip_awaf_signatures.csv": "mapped_rule_id",
        "rules/vendor/fortiweb_custom_signatures.csv": "mapped_rule_id",
        "rules/vendor/paloalto_pan_os_signatures.csv": "mapped_rule_id",
    }
    for relative, field in vendor_refs.items():
        for row in read_csv(ROOT / relative):
            rule_id = row.get(field, "")
            if rule_id and rule_id not in known_rules:
                fail(f"{relative}: unresolved mapped rule {rule_id}")


if __name__ == "__main__":
    try:
        validate()
    except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError) as exc:
        fail(f"validation could not complete: {exc}")
    if ERRORS:
        print("Package validation failed:")
        for error in ERRORS:
            print(f"- {error}")
        sys.exit(1)
    print("Package structure and integrity checks passed.")
    print("This does not validate WAF runtime behavior or appliance compatibility.")
