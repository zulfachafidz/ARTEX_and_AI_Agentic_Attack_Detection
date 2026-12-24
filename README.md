# ARTEX and Agentic Attack Detection Kit

Curated threat-hunting and WAF/NGFW starter content for ARTEX, related offensive frameworks, and automated or agentic web scanning.

**Version:** 1.7.0 

**Curated:** 2026-12-24

**Readiness:** Detection content and validation tooling are ready for review and controlled lab/staging use. Vendor policies are manual adaptation worksheets, not plug-in imports.

**Deployment scope:** This package is for lab/staging evaluation; do not install it in production applications, WAFs, or firewalls. Appliance syntax and false-positive behavior depend on the exact product build and application routes.

**Network IOC policy:** IPs and domains are for enrichment and hunting only. Never put them in a permanent blocklist.

## What is ready to use

| Ready now | What it gives you |
|---|---|
| Detection catalog | 30 vendor-neutral request signatures and 16 behavioral correlation rules for ARTEX fingerprints, exploit families, and automated scanning patterns. |
| Test material | 98 non-destructive payload-family fixtures and 126 positive, negative, and context test vectors for isolated validation. |
| Vendor starting points | F5 Advanced WAF, FortiWeb, and Palo Alto PAN-OS worksheets with mapped IDs, candidate actions, and platform notes. |
| Integrity checks | `python tools/validate_package.py` checks checksums, data consistency, rule references, and IOC handling; GitHub Actions runs it on pushes and pull requests. |

Use the content to build a repeatable lab evaluation and tune detections against your application. The validator checks package integrity; the appliance still needs its own syntax, behavior, and false-positive validation.

## What this kit detects

The kit combines public indicators, request patterns, and behavioral signals. Indicators are labeled by scope:

- **ARTEX-specific:** directly reported ARTEX markers and behaviors.
- **Cross-framework:** reported markers for related frameworks or forks.
- **Scanner/tool context:** User-Agent or tool-name clues such as Nuclei, ffuf, curl, and Python HTTP clients. These can be used legitimately and must not trigger a block on their own.
- **Generic attack patterns:** SQL injection, SSRF, XXE, SSTI, path traversal, sensitive-file discovery, and related techniques. These are not unique to ARTEX.
- **Agentic-like behavior:** staged route enumeration, payload attempts, and retries. This can indicate automation; it does not prove that AI was used.

## Package contents

| Path | Purpose |
|---|---|
| `data/ioc_master.csv` | IOC catalog with confidence, direction, source IDs, recommended use, and caveats. |
| `data/ioc_master.json` | JSON representation of the IOC catalog. |
| `data/attack_patterns.csv` | Reconnaissance and exploit behavior examples. |
| `data/waf_payload_catalog.csv` | 98 synthetic payload-family fixtures with expected detection and safety notes; this is separate from the IOC list. |
| `data/historical_network_iocs.csv` | Historical IP enrichment from advisories. Do not use as a permanent blocklist. |
| `data/egress_watchlist.csv` | LLM, webhook, and OAST destinations for egress monitoring. |
| `data/framework_matrix.json` | Framework status, observed fingerprints, and telemetry relevance. |
| `data/sources.csv` and `docs/SOURCES.md` | Source index and provenance. |
| `rules/waf_signatures.yaml` | Vendor-neutral request signatures and recommended actions. |
| `rules/behavioral_rules.yaml` | Behavioral heuristics for path diversity, retries, attack-family bursts, upload/fetch sequences, and multi-source probing. |
| `rules/modsecurity_logonly.conf` | ModSecurity contextual rules in `pass,log` mode. |
| `rules/modsecurity_enforce.conf` | Lab-only direct-deny examples for high-confidence MySQL log poisoning, structural SQLi, external XML entities, traversal, and sensitive-file requests. |
| `rules/vendor/` | F5, FortiWeb, and PAN-OS configuration worksheets and platform notes. |
| `tests/waf_test_vectors.csv` | Synthetic matching fixtures; payload-like strings are for isolated WAF validation only and must not be sent to production targets. |
| `docs/telemetry_coverage.csv` | Maps detections to WAF, SIEM, EDR/FIM, database, DNS, and egress telemetry. |
| `docs/DEPLOYMENT_READINESS.md` | Lab/staging checklist, validation scope, and hard deployment limits. |
| `tools/validate_package.py` | Offline structural, reference, IOC-policy, and checksum validator. |
| `MANIFEST.sha256` | SHA-256 checksums for package files. |

## Validate the package

With Python 3.12 and PyYAML 6.0.2 installed, run `python tools/validate_package.py` from the repository root. This check catches broken checksums, CSV/JSON IOC drift, missing or duplicate IDs, invalid regex syntax, and unresolved rule references. **A pass does not mean the signatures work on a vendor appliance or are safe for production.** See `docs/DEPLOYMENT_READINESS.md` for the lab/staging checklist.

## IOC and payload data

`data/ioc_master.csv` is an indicator catalog, so its row count is not a payload-coverage measure. `data/waf_payload_catalog.csv` contains 98 non-destructive canary fixtures across SQLi, XSS, SSTI, traversal, XXE, SSRF, command-injection markers, NoSQL/LDAP, JWT, and header validation. Payload-like strings are for isolated WAF matching only; never submit them to production applications.

## Vendor baselines

The versions below are syntax baselines recorded in the vendor worksheets. Confirm the exact appliance build and licensing before configuring them.

| Platform | Baseline | Manifest | Format |
|---|---|---|---|
| F5 BIG-IP Advanced WAF / ASM | 17.1.x | `rules/vendor/f5_bigip_awaf_signatures.csv` | F5 custom-signature DSL entries for manual configuration. This CSV is not an import XML. |
| FortiWeb | 7.4.x; baseline 7.4.10 | `rules/vendor/fortiweb_custom_signatures.csv` | GUI configuration worksheet for custom signatures and groups. |
| Palo Alto Networks NGFW | PAN-OS 11.1.x; baseline 11.1.3+ | `rules/vendor/paloalto_pan_os_signatures.csv` | Custom vulnerability threat-signature worksheet. PAN-OS is represented as NGFW threat inspection, not as a reverse-proxy WAF. |

Six high-confidence patterns have scoped block/drop candidates for isolated lab validation: MySQL log-file poisoning (`AOF-WAF-006`), canonicalized traversal (`AOF-WAF-011`), sensitive deployment/repository file requests (`AOF-WAF-012`), structural SQLi (`AOF-WAF-022`), external XML entities (`AOF-WAF-023`), and cloud metadata SSRF on URL-fetch routes (`AOF-WAF-024`). Framework/header labels, keyword-mutation markers, and source-map probes remain alert/context signals. Private-key response detection (`AOF-WAF-020`) needs separate response-inspection validation. Vendor CSVs are manual worksheets; see `rules/vendor/README.md` for platform details.

## Controlled lab/staging workflow

1. Review the indicator and its `source_id` in `data/ioc_master.csv` before adding a rule.
2. In an isolated lab/staging environment, test candidate block/drop mappings for `AOF-WAF-006`, `AOF-WAF-011`, `AOF-WAF-012`, `AOF-WAF-022`, `AOF-WAF-023`, and route-scoped `AOF-WAF-024` where their documented conditions hold. Keep User-Agent, `isCliRequest`, SQL keyword-mutation, and source-map indicators in alert/context mode. Production deployment is outside this package's scope.
3. Confirm the WAF inspects the required URI, query, headers, request body, and multipart fields. Set body-inspection limits to fit the application.
4. Normalize and decode requests consistently. Review encoded paths, duplicate parameters, JSON/XML bodies, and multipart uploads in a test environment.
5. Send WAF, CDN, and reverse-proxy events to the SIEM. Trust client IP only when it comes through the configured proxy chain.
6. In lab/staging, validate response secret detection only on appliances/routes with response inspection; use a synthetic canary and prevent secret logging. Tune contextual detections before any separately approved rollout process.
7. Use external network indicators for enrichment/hunting. Never create permanent network blocks from this data. Any exceptional incident-response block needs current verification, explicit approval, a narrow scope, an expiry, and a removal review.

`tests/waf_test_vectors.csv` supports repeatable regression checks in an isolated environment. Appliance-specific syntax, runtime behavior, and application false positives still need validation on the exact product build and routes.

## Package hardening in v1.7.0

- Added an offline validator and GitHub Actions workflow for checksums, data parity, references, and network IOC policy.
- Added an appliance-specific lab/staging checklist and made action-label limits explicit.
- Updated network domain IOCs to enrichment/hunting only; permanent network blocks are prohibited.

## Detection expansion in v1.6.0

- Added the optional `ARTEX-Assessment/1.0` User-Agent as an enrichment clue, not proof of attribution.
- Added One API `isCliRequest` route-scoped alerting, the reported `selhavingect` SQL keyword-splitting marker, source-map/debug discovery, and response private-key marker coverage.
- Added multi-source same-payload correlation, LLM gateway discovery sequencing, and credential spray followed by sensitive access.
- Expanded the payload catalog to 98 fixtures; added XSS, command injection, NoSQL, LDAP, CRLF, GraphQL, method, and parameter-differential coverage. Payload-like strings remain lab-only canaries.
- The six block/drop labels identify scoped lab candidates. A WAF cannot establish AI attribution from these signals.

## Behavioral detection for agentic-like scanning

Static signatures can miss scanners that rotate User-Agents or change payloads. `AOF-BEH-011` is a framework-agnostic correlation starter:

- 5-minute window, grouped by trusted client IP and host;
- at least 20 distinct reconnaissance paths;
- at least 2 attack families;
- at least 5 attack attempts after reconnaissance; and
- at least 2 failed responses.

These conditions need to be mapped to the fields and event classifications available in your SIEM. The YAML is a vendor-neutral rule specification, not a ready-to-import SIEM query. Treat the resulting alert as agentic-like or automated behavior, not as proof of AI use.

## Tuning notes and limitations

- User-Agents, headers, IPs, and marker strings can be changed or spoofed. Use them as supporting evidence.
- AI page-reader or coding-tool User-Agents such as Claude Code, Qwen Code, or Kimi CLI can be legitimate. Correlate them with scan bursts or exploit-family matches.
- Network IP/domain indicators can age out or be reassigned. Use them for enrichment and historical searches only; never block them permanently. Any exceptional temporary incident control requires current verification, approval, an expiry, and a removal review.
- A WAF cannot confirm that an upload created a file on the server. Correlate with EDR/FIM and application logs.
- A WAF cannot observe an outbound OAST callback from the server. Use DNS, proxy, egress firewall, or NDR telemetry.
- IDOR and business-logic authorization need application/API authorization checks.
- JWT `alg:none` detection requires JWT parsing and an algorithm allowlist. Raw string matching cannot reliably decode a Base64 JWT header.
- Webserver shell spawning, database activity, cloud-credential abuse, and role changes need EDR, database, identity/cloud audit, and SIEM telemetry.
- These starter signatures supplement OWASP CRS and native vendor protections; they do not replace them.

## Initial behavioral thresholds

Thresholds are starting points from the cited reporting, not universal blocking values:

- Microsoft reports investigating bursts of 100 or more distinct paths and 50 or more client 4xx responses in one minute from one IP. It also documents ARTEX User-Agent markers including `artex-enrich` and `norma`.
- MyCERT describes multiple User-Agent families from one source within a minute as a signal to correlate with scan bursts and other evidence.
- Baseline for shared NAT, CDNs, uptime monitors, crawlers, CI/CD, and approved penetration tests before taking enforcement action.

## References

- Microsoft Threat Intelligence, [What defenders need to know about ARTEX](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
- FBI/IC3, [Threat Overview of ARTEX Autonomous Penetration Testing Framework](https://www.ic3.gov/CSA/2026/261113.pdf)
- Proofpoint, [Emerging Threats ARTEX Network Signatures](https://www.proofpoint.com/us/blog/threat-insight/security-brief-emerging-threats-artex-signatures-available-community)
- Emerging Threats, [Coverage for ARTEX and Agentic Offensive Frameworks](https://community.emergingthreats.net/t/coverage-for-artex-and-agentic-offensive-frameworks-aofs/3623)
- OWASP, [Core Rule Set](https://coreruleset.org/)
- BaaRai, [ARTEX repository](https://github.com/BaaRai/ARTEX) and [Scanner User-Agent documentation](https://github.com/BaaRai/ARTEX/blob/main/docs/scanner-user-agent.md)
- AWS, [How to detect and defend against ARTEX AI agent activity](https://aws.amazon.com/blogs/security/how-to-detect-and-defend-against-artex-ai-agent-activity-in-your-aws-environment/)
- Palo Alto Networks Unit 42, [ARTEX Agent Prompts and Attacks](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-21-ARTEX-agent-prompts-and-attacks.txt) (reported outcomes are agent claims; not all were independently verified)
- Community project, [ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections)

For the complete source inventory and indicator provenance, see `data/sources.csv` and `docs/SOURCES.md`.









