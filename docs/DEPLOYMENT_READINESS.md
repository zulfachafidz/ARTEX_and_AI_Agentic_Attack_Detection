# Deployment readiness and lab validation

## Scope

This repository is a detection-content package. **It is not approved for production deployment.** Use the files only for review and controlled lab/staging validation. CSV worksheets are not vendor import packages. `BLOCK`, `DENY`, `DROP`, and `ENFORCE` values are candidate actions for isolated tests only.

The package does not establish that a request came from an AI agent. It detects known strings, attack-family indicators, and scanning behavior that can also come from authorized tools or ordinary application traffic.

## Local package checks

From the repository root, with Python 3.12 and PyYAML 6.0.2 available:

```powershell
python -m pip install PyYAML==6.0.2
python tools/validate_package.py
```

The validator checks the SHA-256 manifest, CSV/JSON IOC parity, required identifiers, regex compilation, rule references, and the network IOC policy. Passing it confirms package structure and integrity only. It does not execute vendor signatures, measure false positives, or prove appliance compatibility.

GitHub Actions runs the same structural validation on pushes and pull requests.

## Lab/staging checklist

1. Record the exact appliance model, firmware/build, license, WAF engine/version, enabled request/response inspection features, and relevant policy/profile.
2. Export and retain a recoverable configuration backup. Use an isolated test application or staging clone with synthetic data.
3. Map each worksheet field manually to the vendor's supported configuration UI/API. Do not upload the CSV as an import file. Check custom-signature limits, reserved IDs, regex dialect, transformations, request-body limits, and inspection exclusions.
4. Begin in log/alert mode. Keep User-Agent, generic scanner, framework, single-keyword, and agentic-behavior indicators as context. Never block solely on a User-Agent or network IOC.
5. Replay only the synthetic fixtures against the isolated WAF test target. Check positive and negative cases, encoded and normalized forms, route/content-type restrictions, duplicate parameters, multipart parsing, body-size limits, and logging redaction.
6. Review every alert against application logs and an approved-traffic baseline. Record false positives, missed cases, performance, and any differences between the worksheet and appliance behavior.
7. Test candidate request blocking only in the isolated environment and only for the documented route/context. Confirm the response code, audit event, application health, and rollback procedure.
8. Remove the test policy after the exercise unless a separate internal approval explicitly authorizes continued staging use. This package does not provide a production change path.

## Network indicators

IP and domain IOCs are for enrichment and historical hunting. **Never make them permanent blocks.** This package does not supply an automatic network block feed. Any exceptional incident-response control must be independently verified against current telemetry, explicitly approved, narrowly scoped, time-limited with an expiry, and reviewed for removal.

## What must be verified on each appliance

- Signature syntax and regex dialect on the exact vendor build.
- Whether each field is inspected, decoded, normalized, truncated, or excluded by the active profile.
- Whether the match is request-side or response-side and whether the product supports that inspection path.
- Route and content-type restrictions, safe exceptions, false-positive rate, latency, and event logging.
- Candidate action behavior and rollback in staging.

Do not describe the package as production-ready based only on the automated structural check or a successful lab replay.
