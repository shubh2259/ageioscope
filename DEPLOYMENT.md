# Deployment Guide

## Local Controlled Pilot

```powershell
cd "C:\Users\hp\Desktop\nic_firewall_ranker"
.\run_local.ps1 -Install
```

The launcher starts at port `8515` and chooses another free port when needed. This mode is for local evaluation, not public company traffic.

## Production Architecture

Deploy the non-root Docker image on a private company platform behind an SSO/MFA reverse proxy. Mount private persistent storage for `outputs/`, `projects/`, `product_databases/`, and `audit_logs/`; terminate HTTPS at the proxy; send logs to the company monitoring service; and use a managed malware scanner.

The proxy must strip incoming authentication headers and inject the header contract documented in `SECURITY.md`. Network policy must prevent direct access to the Streamlit container.

## Configuration

Start from `.env.production.example`. Store real values in the company secret manager, never Git. The shared `APP_PASSWORD` path is acceptable for a private pilot; production should use proxy SSO.

Important production values:

- `APP_ENV=production`
- `TRUST_PROXY_AUTH=1`
- `PROXY_AUTH_SECRET=<32+ random characters>`
- `REQUIRE_APPROVAL_FOR_EXPORT=1`
- `REQUIRE_DUAL_APPROVAL=1`
- `REQUIRE_MALWARE_SCAN=1`
- `ARTIFACT_RETENTION_DAYS=<approved period>`
- `MIN_TRUSTED_PRODUCTS_PER_CATEGORY=25`

Infrastructure attestation variables must remain `0` until HTTPS/security headers, encrypted storage, backup restore, and monitoring are verified.

## Build And Run

```powershell
docker build -t aegisscope:release .
docker run --rm -p 8501:8501 --env-file .env.production aegisscope:release
```

Health endpoint: `/_stcore/health`.

The base image includes Tesseract and Poppler. Provide ClamAV through the host or approved scanning service and set `CLAMSCAN_PATH` to its command-line client.

## Release Gate

```powershell
.\release_check.ps1
.\release_check.ps1 -Strict
```

Standard mode validates a controlled pilot. Strict mode must exit successfully for company deployment. It verifies tests, compilation, dependencies, application health, catalog integrity, official evidence, OCR/layout capability, audit integrity, approval controls, SSO configuration, malware scanning, retention, and infrastructure attestations.

The MNC audit now includes production-platform failures in its verdict. A 15,000-row research catalog does not satisfy the gate: only independently reviewed rows with official evidence count as trusted procurement records.

## Operations

- Run `python retention_cleanup.py` on the approved schedule.
- Run catalog refresh into the review queue; do not auto-promote research rows.
- Require a different authorized reviewer for final exports and catalog promotions.
- Back up persistent volumes and test restore procedures against documented RPO/RTO.
- Rotate proxy, API, database, and scanning credentials.
- Run dependency and image scans on every release.
- Re-run official-source and MNC audits before each catalog release.

```powershell
python catalog_refresh.py --workers 8
python official_source_audit.py --workers 8 --timeout 30 --strict
python mnc_readiness_audit.py --strict
```

## Current Release Truth

The code supports a controlled pilot and now contains production governance controls. It is not MNC production-ready until the strict gate passes with real company infrastructure and every required catalog category reaches the trusted-depth threshold. Research rows remain visible for discovery but cannot be represented as verified procurement evidence.
