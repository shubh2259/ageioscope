# Security And Privacy

AegisScope processes tender documents, vendor responses, commercial BOQs, and product evidence. Treat every upload and output as confidential company data.

## Implemented Application Controls

- File extension and content-signature validation before parsing.
- ZIP traversal, encrypted-entry, archive-size, entry-count, and compression-ratio controls.
- Optional fail-closed ClamAV scanning with `REQUIRE_MALWARE_SCAN=1`.
- SHA-256 binding for uploaded files and reviewed exports.
- Trusted reverse-proxy identity headers protected by `PROXY_AUTH_SECRET`.
- Roles for administrators, analysts, catalog reviewers, procurement reviewers, auditors, and read-only users.
- Draft, In Review, Approved, Rejected, and Superseded artifact states.
- Two-person approval for production SCM, recommendation, summary, and catalog-promotion workflows.
- Cross-session governance queue with persisted, integrity-checked review copies.
- Tamper-evident hash-chained audit events with UTC timestamps and actor identity.
- Spreadsheet formula-injection neutralization for extracted text.
- HTML and Markdown escaping for catalog-controlled report content.
- Non-root Docker runtime.
- Explicit retention cleanup command for generated outputs.

## Required Company Infrastructure

The repository cannot create these controls by itself. They must be configured and attested by the deployment owner:

- Company SSO/MFA at a trusted reverse proxy.
- HTTPS, HSTS, CSP, `X-Content-Type-Options`, frame restrictions, and secure cookies.
- Network isolation, WAF/rate limiting, encrypted volumes, managed secrets, and private backups.
- Central logs, error monitoring, alerting, vulnerability management, and incident response.
- Data classification, retention, deletion, privacy, legal, and external-LLM processing policies.
- Independent penetration testing and backup-restore testing.

Do not set an infrastructure attestation variable to `1` merely to pass the release gate. Set it only after the corresponding control is operating and has evidence.

## Identity Gateway Contract

The reverse proxy must remove client-supplied copies and inject these headers after successful SSO/MFA:

- `X-Authenticated-User`: stable employee identity.
- `X-Authenticated-Roles`: comma-separated AegisScope roles.
- `X-Aegis-Proxy-Secret`: secret shared only by the proxy and app.

Never expose Streamlit directly when `TRUST_PROXY_AUTH=1`; otherwise a client could bypass the gateway network path.

## Upload And Retention Operations

Install ClamAV or connect `CLAMSCAN_PATH` to the approved scanner. Schedule this command daily:

```powershell
python retention_cleanup.py
```

The cleanup job only removes expired files from `outputs/` and `extracted_text/`. Catalogs, projects, and audit records require company-approved lifecycle procedures.

## External LLM

Deterministic extraction and local RAG work without an API key. In production, external LLM extraction is disabled unless `LLM_DATA_PROCESSING_APPROVED=1`. Approval must cover tender-data classification, provider terms, region, retention, and redaction requirements.

## Decision Boundary

AegisScope is decision support, not autonomous procurement authority. A trusted source, compliant score, and high extraction confidence do not replace OEM sizing confirmation, architecture review, commercial validation, and authorized procurement approval.
