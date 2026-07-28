# MNC Production Runbook

## Release Owners

Assign named owners for application engineering, security, infrastructure, product-data governance, procurement review, privacy/legal, and incident response. The creator of a final artifact must not be its production approver.

## Pre-Release

1. Review dependency and container vulnerability scan results.
2. Run the complete test suite and strict release gate.
3. Verify source-evidence age, trusted catalog depth, and product sizing coverage.
4. Verify SSO/MFA roles using analyst, catalog reviewer, procurement reviewer, auditor, and read-only test accounts.
5. Upload benign, malformed, oversized, encrypted, traversal, and malware test files in a non-production environment.
6. Verify Draft exports are blocked and modified bytes invalidate an approval.
7. Validate SCM duplicate review, serial-gap review, quality report, formulas, print layout, and summary PDF.
8. Verify encrypted storage, backup restore, retention deletion, monitoring alerts, and audit export.
9. Obtain security, data-governance, and business-owner sign-off.

## Deployment

1. Deploy an immutable versioned image as a non-root user.
2. Mount private persistent volumes and inject secrets from the company secret manager.
3. Permit traffic only through the SSO/MFA reverse proxy.
4. Run health and smoke tests without customer documents.
5. Confirm audit events show the authenticated release operator.
6. Enable traffic gradually and monitor errors, latency, extraction failures, and approval events.

## Daily Operations

- Monitor application health, parser failures, malware rejections, audit-chain status, storage, and queue age.
- Review source-refresh candidates; never promote automatically.
- Investigate repeated low-confidence extractions instead of overriding them as final.
- Run retention cleanup and retain its audit event.

## Incident Response

For suspected document leakage, malicious upload, compromised catalog evidence, or audit tampering: disable external access, preserve logs and relevant hashes, rotate secrets, isolate affected storage, notify security/privacy owners, and invalidate affected recommendations and approvals. Do not delete evidence outside the approved incident procedure.

## Rollback

Roll back to the last signed image and compatible catalog snapshot. Restore persistent data only from a tested backup. Re-run strict checks and require fresh approval for artifacts whose bytes or evidence changed.
