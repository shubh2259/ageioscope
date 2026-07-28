from __future__ import annotations

import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from catalog_sqlite import firewall_products, hardware_products, trusted_record
from catalog_trust import evidence_grade, is_approved_official_url

APP_DIR = Path(__file__).resolve().parent
PRODUCTS_PATH = APP_DIR / "data" / "products_seed.json"
OFFICIAL_PRODUCTS_PATH = APP_DIR / "data" / "official_open_products.json"
HARDWARE_PATH = APP_DIR / "data" / "security_hardware_catalog.json"
OUTPUT_DIR = APP_DIR / "outputs"

HARDWARE_METRICS = [
    "primary_throughput_gbps",
    "min_throughput_gbps",
    "clean_traffic_gbps",
    "max_mitigation_throughput_gbps",
    "ssl_bulk_throughput_gbps",
    "ssl_inspection_throughput_gbps",
    "concurrent_sessions",
    "new_connections_per_second",
    "events_per_second",
    "flows_per_minute",
    "protected_endpoints",
    "licensed_users",
    "mailboxes",
    "data_sources",
]
FIREWALL_METRICS = [
    "firewall_throughput_gbps",
    "threat_prevention_throughput_gbps",
    "ips_throughput_gbps",
    "vpn_throughput_gbps",
    "concurrent_sessions",
    "new_sessions_per_second",
]
RESEARCH_WORDS = ["research", "draft", "vendor confirmation required", "seed", "demo"]
def load_json(path: Path, default: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not path.exists():
        return default
    with path.open("r", encoding="utf-8") as file:
        data = json.load(file)
    return data if isinstance(data, list) else default


def as_number(value: Any) -> float:
    try:
        if value in (None, ""):
            return 0.0
        return float(str(value).replace(",", ""))
    except Exception:
        return 0.0


def row_identity(row: dict[str, Any]) -> tuple[str, str, str]:
    return (
        str(row.get("manufacturer", "")).strip().lower(),
        str(row.get("model", "")).strip().lower(),
        str(row.get("hardware_type") or row.get("category") or "firewall").strip().lower(),
    )


def trusted_flag(row: dict[str, Any]) -> bool:
    return trusted_record(row)


def source_quality(row: dict[str, Any]) -> tuple[str, list[str]]:
    issues: list[str] = []
    source_url = str(row.get("source_url", "")).strip()
    source_file = str(row.get("source_file", "")).strip()
    evidence = str(row.get("evidence", "")).strip()
    if not source_url and not source_file:
        issues.append("missing_source")
    if not evidence:
        issues.append("missing_evidence")
    official_hint = bool(source_url and is_approved_official_url(source_url))
    if source_url and not official_hint:
        issues.append("source_domain_not_in_official_hint_list")
    if official_hint and evidence:
        return "official_source_ready", issues
    if source_url or source_file:
        return "source_present_needs_review", issues
    return "no_source", issues


def metric_quality(row: dict[str, Any], kind: str) -> tuple[int, list[str]]:
    fields = FIREWALL_METRICS if kind == "firewall" else HARDWARE_METRICS
    active = [field for field in fields if as_number(row.get(field)) > 0]
    issues: list[str] = []
    if not active:
        issues.append("no_numeric_specs")
    if kind == "hardware" and not row.get("hardware_type"):
        issues.append("missing_hardware_type")
    return len(active), issues


def verify_row(row: dict[str, Any], kind: str, duplicate_count: int) -> dict[str, Any]:
    issues: list[str] = []
    manufacturer = str(row.get("manufacturer", "")).strip()
    model = str(row.get("model", "")).strip()
    hardware_type = str(row.get("hardware_type") or ("firewall" if kind == "firewall" else "")).strip()
    if not manufacturer:
        issues.append("missing_manufacturer")
    if not model:
        issues.append("missing_model")
    if duplicate_count > 1:
        issues.append("duplicate_identity")
    active_metric_count, metric_issues = metric_quality(row, kind)
    issues.extend(metric_issues)
    source_status, source_issues = source_quality(row)
    issues.extend(source_issues)
    trusted = trusted_flag(row)
    if trusted and source_status == "no_source":
        issues.append("trusted_without_source")
    if not trusted:
        issues.append("not_trusted_for_final_procurement")

    if not manufacturer or not model or active_metric_count == 0:
        status = "Invalid"
    elif trusted and source_status == "official_source_ready" and not any(issue in issues for issue in ["duplicate_identity", "trusted_without_source"]):
        status = "Verified-ready"
    elif source_status != "no_source" and active_metric_count > 0:
        status = "Review-needed"
    else:
        status = "Research-only"

    return {
        "Kind": kind,
        "Hardware Type": hardware_type,
        "Manufacturer": manufacturer,
        "Model": model,
        "Status": status,
        "Trusted Flag": "Yes" if trusted else "No",
        "Source Status": source_status,
        "Active Metric Count": active_metric_count,
        "Duplicate Count": duplicate_count,
        "Issues": "; ".join(sorted(set(issues))),
        "Source URL": row.get("source_url", ""),
        "Source File": row.get("source_file", ""),
        "Review Status": row.get("review_status", ""),
        "Verification Status": row.get("verification_status", ""),
        "Extraction Confidence": row.get("extraction_confidence", ""),
        "Evidence Grade": evidence_grade(row),
    }


def load_all_catalog_rows() -> list[tuple[str, dict[str, Any]]]:
    return (
        [("firewall", row) for row in firewall_products()]
        + [("hardware", row) for row in hardware_products()]
    )


def verify_catalog() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rows = load_all_catalog_rows()
    identities = Counter((kind, row_identity(row)) for kind, row in rows)
    verified = [verify_row(row, kind, identities[(kind, row_identity(row))]) for kind, row in rows]
    status_counts = Counter(row["Status"] for row in verified)
    hardware_counts = Counter(row["Hardware Type"] for row in verified if row["Kind"] == "hardware")
    hardware_status: dict[str, Counter] = defaultdict(Counter)
    for row in verified:
        if row["Kind"] == "hardware":
            hardware_status[row["Hardware Type"]][row["Status"]] += 1
    issue_counts = Counter()
    for row in verified:
        for issue in str(row["Issues"]).split("; "):
            if issue:
                issue_counts[issue] += 1
    summary = {
        "total_rows": len(verified),
        "firewall_rows": sum(1 for row in verified if row["Kind"] == "firewall"),
        "hardware_rows": sum(1 for row in verified if row["Kind"] == "hardware"),
        "status_counts": dict(status_counts),
        "hardware_counts": dict(hardware_counts),
        "hardware_status": {key: dict(value) for key, value in sorted(hardware_status.items())},
        "top_issues": dict(issue_counts.most_common(25)),
    }
    return verified, summary


def write_reports() -> dict[str, Any]:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    rows, summary = verify_catalog()
    csv_path = OUTPUT_DIR / "catalog_row_verification.csv"
    json_path = OUTPUT_DIR / "catalog_row_verification_summary.json"
    detail_path = OUTPUT_DIR / "catalog_row_verification.json"
    if rows:
        with csv_path.open("w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)
    detail_path.write_text(json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8")
    json_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    return {"csv": str(csv_path), "json": str(detail_path), "summary": str(json_path), **summary}


if __name__ == "__main__":
    result = write_reports()
    print(json.dumps(result, indent=2, ensure_ascii=False))
