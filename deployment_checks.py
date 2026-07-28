from __future__ import annotations

import argparse
import importlib.util
import os
import shutil
from pathlib import Path
from typing import Any

from audit_log import verify_audit_chain
from catalog_sqlite import catalog_counts, ensure_catalog_index
from security_controls import malware_scanner_path


APP_DIR = Path(__file__).resolve().parent


def find_tesseract_executable() -> str:
    configured = os.environ.get("TESSERACT_CMD", "").strip()
    candidates = [
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Tesseract-OCR" / "tesseract.exe",
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Tesseract-OCR" / "tesseract.exe",
        Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Tesseract-OCR" / "tesseract.exe",
    ]
    return configured or shutil.which("tesseract") or next((str(path) for path in candidates if path.exists()), "")


def _writable(path: Path) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / ".write_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return True
    except Exception:
        return False


def _status(ok: bool, warn: bool = False) -> str:
    if ok:
        return "PASS"
    return "WARN" if warn else "FAIL"


def _enabled(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes"}


def deployment_check_rows(*, strict: bool = False) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []

    proxy_secret = os.environ.get("PROXY_AUTH_SECRET", "").strip()
    company_identity_ok = _enabled("TRUST_PROXY_AUTH") and len(proxy_secret) >= 32
    password = os.environ.get("APP_PASSWORD", "").strip()
    weak_passwords = {"demo-password", "password", "changeme", "temporary-local-check"}
    password_ok = bool(password) and len(password) >= (16 if strict else 12) and password.lower() not in weak_passwords
    authentication_ok = company_identity_ok or password_ok
    rows.append(
        {
            "Area": "Authentication",
            "Status": _status(authentication_ok),
            "Current": (
                "Company SSO identity configured"
                if company_identity_ok
                else "Strong APP_PASSWORD configured"
                if password_ok
                else "Neither company identity nor a strong pilot password is configured"
            ),
            "Action": "Use at least 16 random characters, or put the app behind company SSO.",
        }
    )

    rows.append(
        {
            "Area": "Company identity and RBAC",
            "Status": _status(company_identity_ok, warn=not strict),
            "Current": "Trusted reverse-proxy identity enabled" if company_identity_ok else "Company SSO proxy headers are not securely configured",
            "Action": "Put Streamlit behind the company identity gateway; set TRUST_PROXY_AUTH=1 and a 32+ character PROXY_AUTH_SECRET.",
        }
    )

    approval_gate = _enabled("REQUIRE_APPROVAL_FOR_EXPORT")
    dual_approval = _enabled("REQUIRE_DUAL_APPROVAL")
    rows.append(
        {
            "Area": "Procurement approval gate",
            "Status": _status(approval_gate and dual_approval, warn=not strict),
            "Current": "Export approval and separation of duties enabled" if approval_gate and dual_approval else "Final exports are not protected by two-person approval",
            "Action": "Set REQUIRE_APPROVAL_FOR_EXPORT=1 and REQUIRE_DUAL_APPROVAL=1 for production.",
        }
    )

    scanner = malware_scanner_path()
    malware_ok = _enabled("REQUIRE_MALWARE_SCAN") and bool(scanner)
    rows.append(
        {
            "Area": "Upload malware scanning",
            "Status": _status(malware_ok, warn=not strict),
            "Current": f"Required scanner available: {scanner}" if malware_ok else "Fail-closed malware scanning is not fully configured",
            "Action": "Install ClamAV, set CLAMSCAN_PATH when needed, and set REQUIRE_MALWARE_SCAN=1.",
        }
    )

    chain = verify_audit_chain()
    audit_ok = bool(chain.get("valid")) and (not strict or int(chain.get("legacy_events", 0)) == 0)
    rows.append(
        {
            "Area": "Tamper-evident audit chain",
            "Status": _status(audit_ok, warn=bool(chain.get("valid")) and not strict),
            "Current": f"{chain.get('chained_events', 0)} chained and {chain.get('legacy_events', 0)} legacy events; valid={audit_ok}",
            "Action": "Investigate any hash-chain mismatch before deployment; archive legacy logs under company retention controls.",
        }
    )

    try:
        retention_days = int(os.environ.get("ARTIFACT_RETENTION_DAYS", "0"))
    except ValueError:
        retention_days = 0
    retention_ok = 1 <= retention_days <= 3650
    rows.append(
        {
            "Area": "Data retention policy",
            "Status": _status(retention_ok, warn=not strict),
            "Current": f"{retention_days} day artifact retention" if retention_ok else "No valid artifact retention period configured",
            "Action": "Set ARTIFACT_RETENTION_DAYS to the approved company retention period and schedule cleanup_retained_files.",
        }
    )

    infrastructure_controls = [
        ("HTTPS and secure headers", "HTTPS_TERMINATION_CONFIGURED", "Terminate TLS at the approved reverse proxy and configure HSTS, CSP, X-Content-Type-Options, and frame restrictions."),
        ("Encrypted persistent storage", "STORAGE_ENCRYPTION_CONFIGURED", "Use encrypted private volumes and company-managed keys for projects, outputs, catalogs, and audit data."),
        ("Backup and restore", "BACKUP_RESTORE_TESTED", "Configure backups and document a successful restore test with RPO/RTO."),
        ("Error monitoring", "ERROR_MONITORING_CONFIGURED", "Send application errors, health signals, and alerts to the company monitoring platform."),
    ]
    for area, variable, action in infrastructure_controls:
        configured = _enabled(variable)
        rows.append(
            {
                "Area": area,
                "Status": _status(configured, warn=not strict),
                "Current": "Company control attested" if configured else "Company infrastructure control not attested",
                "Action": f"{action} Set {variable}=1 only after verification.",
            }
        )

    for directory in ["outputs", "projects", "product_databases", "audit_logs"]:
        path = APP_DIR / directory
        writable = _writable(path)
        rows.append(
            {
                "Area": f"Writable storage: {directory}",
                "Status": _status(writable),
                "Current": "Writable" if writable else "Not writable",
                "Action": "Mount persistent private storage for this directory.",
            }
        )

    sqlite_path = APP_DIR / "product_databases" / "catalog_index.sqlite3"
    rows.append(
        {
            "Area": "SQLite catalog",
            "Status": _status(sqlite_path.exists(), warn=True),
            "Current": "Available" if sqlite_path.exists() else "Missing, JSON fallback will be used",
            "Action": "Run catalog rebuild before production if using large catalogs.",
        }
    )

    data_files = [
        APP_DIR / "data" / "products_seed.json",
        APP_DIR / "data" / "official_open_products.json",
        APP_DIR / "data" / "security_hardware_catalog.json",
    ]
    data_ok = all(path.exists() and path.stat().st_size > 100 for path in data_files)
    rows.append(
        {
            "Area": "Product catalog files",
            "Status": _status(data_ok),
            "Current": "Present" if data_ok else "One or more catalog files missing",
            "Action": "Ship verified catalog files or configure SQLite catalog.",
        }
    )

    try:
        ensure_catalog_index()
        count_rows = catalog_counts().get("rows", [])
        trusted_by_type = {
            str(row.get("hardware_type") or "unknown"): int(row.get("count") or 0)
            for row in count_rows
            if int(row.get("trusted") or 0) == 1
        }
        all_types = sorted({str(row.get("hardware_type") or "unknown") for row in count_rows})
        minimum_trusted = max(1, int(os.environ.get("MIN_TRUSTED_PRODUCTS_PER_CATEGORY", "25")))
        shallow_types = [name for name in all_types if trusted_by_type.get(name, 0) < minimum_trusted]
        depth_ok = not shallow_types
        shallow_summary = ", ".join(f"{name}={trusted_by_type.get(name, 0)}" for name in shallow_types[:8])
        if len(shallow_types) > 8:
            shallow_summary += f", +{len(shallow_types) - 8} more"
        rows.append(
            {
                "Area": "Trusted catalog depth",
                "Status": _status(depth_ok, warn=not strict),
                "Current": (
                    f"All {len(all_types)} categories have at least {minimum_trusted} trusted products"
                    if depth_ok
                    else f"{len(shallow_types)}/{len(all_types)} categories below {minimum_trusted}: {shallow_summary}"
                ),
                "Action": "Verify exact model specifications and official evidence; research rows do not count as procurement-ready products.",
            }
        )

        trusted_total = sum(int(row.get("count") or 0) for row in count_rows if int(row.get("trusted") or 0) == 1)
        research_total = sum(int(row.get("count") or 0) for row in count_rows if int(row.get("trusted") or 0) == 0)
        separation_ok = trusted_total > 0 and research_total > 0
        rows.append(
            {
                "Area": "Catalog trust separation",
                "Status": _status(separation_ok),
                "Current": f"{trusted_total} trusted and {research_total} research/review rows",
                "Action": "Keep research rows out of final procurement rankings until they pass evidence review.",
            }
        )
    except Exception as exc:
        rows.append(
            {
                "Area": "Catalog integrity",
                "Status": "FAIL",
                "Current": f"Catalog count check failed: {exc}",
                "Action": "Rebuild the SQLite catalog and rerun deployment checks.",
            }
        )

    tesseract_python = importlib.util.find_spec("pytesseract") is not None
    rows.append(
        {
            "Area": "OCR Python package",
            "Status": _status(tesseract_python, warn=True),
            "Current": "pytesseract import available" if tesseract_python else "pytesseract unavailable",
            "Action": "Install pytesseract for scanned PDF OCR.",
        }
    )

    tesseract_exe = find_tesseract_executable()
    rows.append(
        {
            "Area": "OCR engine executable",
            "Status": _status(bool(tesseract_exe), warn=not strict),
            "Current": tesseract_exe or "Tesseract executable not found on PATH",
            "Action": "Install the Tesseract OCR binary and add it to PATH for scanned PDFs.",
        }
    )

    layout_extractor = importlib.util.find_spec("pymupdf4llm") is not None
    rows.append(
        {
            "Area": "Advanced PDF layout engine",
            "Status": _status(layout_extractor, warn=not strict),
            "Current": "PyMuPDF4LLM layout extraction available" if layout_extractor else "PyMuPDF4LLM unavailable",
            "Action": "Install requirements.txt to enable layout-aware table and RAG fallback extraction.",
        }
    )

    openai_key = bool(os.environ.get("OPENAI_API_KEY", "").strip())
    llm_policy_ok = not openai_key or _enabled("LLM_DATA_PROCESSING_APPROVED")
    rows.append(
        {
            "Area": "Optional LLM extraction",
            "Status": _status(llm_policy_ok, warn=not strict),
            "Current": (
                "LLM disabled; local deterministic/RAG extraction remains available"
                if not openai_key
                else "LLM configured with approved data-processing policy"
                if llm_policy_ok
                else "OPENAI_API_KEY is configured without company data-processing approval"
            ),
            "Action": "Set LLM_DATA_PROCESSING_APPROVED=1 only after legal/security approval, or remove OPENAI_API_KEY.",
        }
    )

    return rows


def deployment_summary(rows: list[dict[str, Any]] | None = None, *, strict: bool = False) -> dict[str, Any]:
    rows = rows or deployment_check_rows()
    fail_count = sum(1 for row in rows if row.get("Status") == "FAIL")
    warn_count = sum(1 for row in rows if row.get("Status") == "WARN")
    return {
        "ready_for_controlled_pilot": fail_count == 0,
        "ready_for_company_deployment": strict and fail_count == 0,
        "fail_count": fail_count,
        "warn_count": warn_count,
        "status": ("MNC_READY" if strict else "PILOT_READY") if fail_count == 0 else "BLOCKED",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate AegisScope deployment prerequisites.")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Block company deployment when OCR or trusted catalog coverage is incomplete.",
    )
    args = parser.parse_args()
    rows = deployment_check_rows(strict=args.strict)
    summary = deployment_summary(rows, strict=args.strict)
    for row in rows:
        print(f"{row['Status']:4} | {row['Area']}: {row['Current']} | {row['Action']}")
    print(f"SUMMARY | mode={'STRICT' if args.strict else 'STANDARD'} | {summary}")
    if summary["fail_count"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
