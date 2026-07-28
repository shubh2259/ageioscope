from __future__ import annotations

import argparse
import json
import time
from collections import Counter
from datetime import datetime
from pathlib import Path
from statistics import median
from typing import Any

import fitz
from openpyxl import load_workbook

from catalog_sqlite import firewall_products, hardware_products, load_catalog_rows
from catalog_trust import evidence_grade
from deployment_checks import deployment_check_rows, deployment_summary
from ranker import PERFORMANCE_FIELDS, build_recommendation
from security_hardware_ranker import (
    HARDWARE_TYPES,
    PLATFORM_CAPACITY_FIELD,
    PLATFORM_HARDWARE_TYPES,
    build_hardware_recommendation,
)


APP_DIR = Path(__file__).resolve().parent
OUTPUT_DIR = APP_DIR / "outputs"
DEFAULT_WORKBOOK = OUTPUT_DIR / "release_hardening" / "nic_log_management_release_final.xlsx"
DEFAULT_SUMMARY_PDF = OUTPUT_DIR / "release_hardening" / "nic_log_management_summary_final.pdf"
SOURCE_REFRESH_STATUS = OUTPUT_DIR / "catalog_refresh_status.json"
SOURCE_EVIDENCE_SUMMARY = OUTPUT_DIR / "official_source_evidence_summary.json"
PHYSICAL_HARDWARE_TYPES = {"anti_ddos", "waf", "ndr", "nips", "anti_apt", "ssl_offloader"}


def numeric(value: Any) -> float:
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def catalog_rows() -> list[tuple[str, dict[str, Any]]]:
    return [("firewall", row) for row in firewall_products()] + [("hardware", row) for row in hardware_products()]


def catalog_audit(minimum_trusted: int) -> dict[str, Any]:
    all_rows = catalog_rows()
    rows_by_type: dict[str, list[dict[str, Any]]] = {name: [] for name in HARDWARE_TYPES}
    for kind, row in all_rows:
        hardware_type = "firewall" if kind == "firewall" else str(row.get("hardware_type") or "unknown")
        rows_by_type.setdefault(hardware_type, []).append(row)

    categories = []
    for hardware_type in HARDWARE_TYPES:
        rows = rows_by_type.get(hardware_type, [])
        grades = Counter(evidence_grade(row) for row in rows)
        trusted = grades["A"] + grades["B"]
        categories.append(
            {
                "hardware_type": hardware_type,
                "label": HARDWARE_TYPES[hardware_type],
                "total": len(rows),
                "trusted": trusted,
                "grade_a": grades["A"],
                "grade_b": grades["B"],
                "research_or_blocked": len(rows) - trusted,
                "vendors": len({str(row.get("manufacturer") or "").strip().lower() for row in rows if row.get("manufacturer")}),
                "meets_minimum": trusted >= minimum_trusted,
            }
        )
    return {
        "total_rows": len(all_rows),
        "trusted_rows": sum(row["trusted"] for row in categories),
        "grade_a_rows": sum(row["grade_a"] for row in categories),
        "minimum_trusted_per_category": minimum_trusted,
        "categories_below_minimum": sum(not row["meets_minimum"] for row in categories),
        "categories": categories,
    }


def firewall_requirement(factor: float) -> dict[str, Any]:
    products = load_catalog_rows(kind="firewall", trust_view="Trusted only")
    minimums = {}
    for field in PERFORMANCE_FIELDS:
        values = sorted(numeric(row.get(field)) for row in products if numeric(row.get(field)) > 0)
        minimums[field] = median(values) * factor if values else 0
    return {
        "name": f"Audit firewall factor {factor}",
        "category": "any",
        "mandatory_minimums": minimums,
        "mandatory_booleans": {"ha_supported": True, "support_in_india": True},
        "required_interfaces": [],
        "required_certifications": [],
        "preferred": {"price_band": "any", "centralized_management": True, "logging": True, "reporting": True},
        "trusted_only": True,
    }


def recommendation_audit() -> dict[str, Any]:
    rows = []
    firewall_catalog = load_catalog_rows(kind="firewall", trust_view="Trusted only")
    firewall_runs = []
    for factor in (0.5, 1.0, 2.0):
        recommendation = build_recommendation(firewall_requirement(factor), firewall_catalog)
        top = recommendation.get("product_rankings", [{}])[0] if recommendation.get("product_rankings") else {}
        firewall_runs.append(
            {
                "factor": factor,
                "winner": f"{recommendation.get('recommended_manufacturer')} {recommendation.get('recommended_model')}",
                "score": numeric(top.get("score")),
                "ready": bool(recommendation.get("recommendation_ready")),
            }
        )
    rows.append({"hardware_type": "firewall", "trusted_products": len(firewall_catalog), "runs": firewall_runs})

    for hardware_type in HARDWARE_TYPES:
        if hardware_type == "firewall":
            continue
        products = load_catalog_rows(kind="hardware", hardware_type=hardware_type, trust_view="Trusted only")
        capacity_field = PLATFORM_CAPACITY_FIELD.get(hardware_type, "primary_throughput_gbps")
        values = sorted(numeric(row.get(capacity_field)) for row in products if numeric(row.get(capacity_field)) > 0)
        baseline = median(values) if values else 0
        runs = []
        for factor in (0.5, 1.0, 2.0):
            functional = hardware_type in PLATFORM_HARDWARE_TYPES and not values
            requirement = {
                "hardware_type": hardware_type,
                "min_throughput_gbps": max(0.01, baseline * factor) if hardware_type in PHYSICAL_HARDWARE_TYPES else 0,
                "functional_requirement_only": functional,
                "trusted_only": True,
                "support_in_india": True,
                "ha_required": True,
            }
            if hardware_type in PLATFORM_HARDWARE_TYPES:
                requirement[capacity_field] = max(1.0, baseline * factor)
            recommendation = build_hardware_recommendation(requirement, products)
            top = recommendation.get("product_rankings", [{}])[0] if recommendation.get("product_rankings") else {}
            runs.append(
                {
                    "factor": factor,
                    "winner": f"{recommendation.get('recommended_manufacturer')} {recommendation.get('recommended_model')}",
                    "score": numeric(top.get("score")),
                    "ready": bool(recommendation.get("recommendation_ready")),
                }
            )
        rows.append(
            {
                "hardware_type": hardware_type,
                "trusted_products": len(products),
                "capacity_field": capacity_field,
                "trusted_products_with_capacity": len(values),
                "runs": runs,
            }
        )

    scores = [run["score"] for row in rows for run in row["runs"] if run["score"]]
    physical_rows = [row for row in rows if row["hardware_type"] in PHYSICAL_HARDWARE_TYPES | {"firewall"}]
    sensitive = []
    for row in physical_rows:
        winners = {run["winner"] for run in row["runs"]}
        score_values = {round(run["score"], 2) for run in row["runs"]}
        if len(winners) > 1 or len(score_values) > 1:
            sensitive.append(row["hardware_type"])
    platform_capacity_gaps = [
        row["hardware_type"]
        for row in rows
        if row["hardware_type"] in PLATFORM_HARDWARE_TYPES and row.get("trusted_products_with_capacity", 0) < 2
    ]
    return {
        "score_bounds_pass": all(0 <= score <= 100 for score in scores),
        "physical_categories_with_input_sensitivity": sensitive,
        "physical_category_count": len(physical_rows),
        "platform_categories_below_two_sized_products": platform_capacity_gaps,
        "rows": rows,
    }


def workbook_audit(path: Path) -> dict[str, Any]:
    required_sheets = {"SCM Cost sheet", "SCM BOQ", "SCM Review Queue", "Quality Report", "Extraction Diagnostics"}
    if not path.exists():
        return {"exists": False, "path": str(path), "pass": False, "issues": ["Workbook not found"]}
    workbook = load_workbook(path, data_only=False, read_only=False)
    missing_sheets = sorted(required_sheets - set(workbook.sheetnames))
    formula_errors = []
    for sheet in workbook.worksheets:
        for row in sheet.iter_rows():
            for cell in row:
                if isinstance(cell.value, str) and cell.value.startswith(("#REF!", "#DIV/0!", "#VALUE!", "#NAME?", "#N/A")):
                    formula_errors.append(f"{sheet.title}!{cell.coordinate}={cell.value}")
    serials = []
    if "SCM Cost sheet" in workbook.sheetnames:
        sheet = workbook["SCM Cost sheet"]
        for row_index in range(8, sheet.max_row + 1):
            value = sheet.cell(row=row_index, column=2).value
            if isinstance(value, (int, float)):
                serials.append(int(value))
    serials_sequential = serials == list(range(1, len(serials) + 1))
    issues = []
    if missing_sheets:
        issues.append("Missing sheets: " + ", ".join(missing_sheets))
    if formula_errors:
        issues.append(f"Formula errors: {len(formula_errors)}")
    if serials and not serials_sequential:
        issues.append("SCM Cost sheet display serials are not sequential")
    return {
        "exists": True,
        "path": str(path),
        "sheet_count": len(workbook.sheetnames),
        "missing_sheets": missing_sheets,
        "formula_error_count": len(formula_errors),
        "scm_display_rows": len(serials),
        "serials_sequential": serials_sequential,
        "pass": not issues,
        "issues": issues,
    }


def pdf_audit(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"exists": False, "path": str(path), "pass": False, "issues": ["Summary PDF not found"]}
    document = fitz.open(path)
    text_chars = sum(len(page.get_text()) for page in document)
    result = {
        "exists": True,
        "path": str(path),
        "pages": document.page_count,
        "text_chars": text_chars,
        "pass": document.page_count > 0 and text_chars >= 500,
        "issues": [],
    }
    document.close()
    if not result["pass"]:
        result["issues"].append("Summary PDF is empty or has too little readable text")
    return result


def source_refresh_audit() -> dict[str, Any]:
    if not SOURCE_REFRESH_STATUS.exists():
        return {"pass": False, "issues": ["Official-source refresh has not been run"]}
    payload = json.loads(SOURCE_REFRESH_STATUS.read_text(encoding="utf-8"))
    tested = int(payload.get("sources_tested") or 0)
    ok = int(payload.get("sources_ok") or 0)
    age_days = max(0.0, (time.time() - float(payload.get("generated_at_epoch") or 0)) / 86400)
    ratio = ok / tested if tested else 0.0
    passed = tested >= 20 and ratio >= 0.8 and age_days <= 30
    issues = []
    if tested < 20:
        issues.append("Fewer than 20 official sources were tested")
    if ratio < 0.8:
        issues.append("Official-source fetch success is below 80%")
    if age_days > 30:
        issues.append("Official-source refresh is older than 30 days")
    return {"pass": passed, "sources_tested": tested, "sources_ok": ok, "success_ratio": round(ratio, 3), "age_days": round(age_days, 2), "issues": issues}


def source_evidence_audit() -> dict[str, Any]:
    if not SOURCE_EVIDENCE_SUMMARY.exists():
        return {"pass": False, "issues": ["Trusted-source evidence ledger has not been generated"]}
    payload = json.loads(SOURCE_EVIDENCE_SUMMARY.read_text(encoding="utf-8"))
    try:
        generated = datetime.fromisoformat(str(payload.get("generated_at") or "").replace("Z", "+00:00")).timestamp()
    except ValueError:
        generated = 0
    age_days = max(0.0, (time.time() - generated) / 86400)
    source_ratio = float(payload.get("source_success_ratio") or 0)
    product_ratio = float(payload.get("product_live_source_ratio") or 0)
    passed = source_ratio >= 0.8 and product_ratio >= 0.8 and age_days <= 30 and bool(payload.get("strict_tls"))
    issues = []
    if source_ratio < 0.8:
        issues.append("Fewer than 80% of trusted source URLs are currently retrievable")
    if product_ratio < 0.8:
        issues.append("Fewer than 80% of trusted products have a currently retrievable source")
    if age_days > 30:
        issues.append("Trusted-source evidence ledger is older than 30 days")
    if not payload.get("strict_tls"):
        issues.append("Trusted-source evidence was not collected with strict TLS")
    return {**payload, "pass": passed, "age_days": round(age_days, 2), "issues": issues}


def markdown_report(report: dict[str, Any]) -> str:
    lines = ["# MNC Deployment Readiness Audit", "", f"**Verdict:** {report['verdict']}", ""]
    lines.extend([
        "## Gate Summary",
        "",
        f"- Catalog rows: {report['catalog']['total_rows']}",
        f"- Trusted A/B rows: {report['catalog']['trusted_rows']}",
        f"- Grade-A evidence rows: {report['catalog']['grade_a_rows']}",
        f"- Categories below trusted minimum: {report['catalog']['categories_below_minimum']}",
        f"- Recommendation scores bounded 0-100: {report['recommendations']['score_bounds_pass']}",
        f"- Platform categories below two sized trusted products: {len(report['recommendations']['platform_categories_below_two_sized_products'])}",
        f"- BOQ workbook validation: {report['workbook']['pass']}",
        f"- Summary PDF validation: {report['summary_pdf']['pass']}",
        f"- Official-source refresh validation: {report['source_refresh']['pass']}",
        f"- Trusted-source evidence ledger: {report['source_evidence']['pass']}",
        f"- Production platform controls: {report['deployment']['summary']['status']}",
        "",
        "## Catalog Evidence By Category",
        "",
        "| Category | Total | Trusted | Grade A | Grade B | Research/Blocked | Vendors | Minimum met |",
        "|---|---:|---:|---:|---:|---:|---:|---|",
    ])
    for row in report["catalog"]["categories"]:
        lines.append(
            f"| {row['label']} | {row['total']} | {row['trusted']} | {row['grade_a']} | {row['grade_b']} | "
            f"{row['research_or_blocked']} | {row['vendors']} | {'Yes' if row['meets_minimum'] else 'No'} |"
        )
    lines.extend(["", "## Blocking Reasons", ""])
    lines.extend(f"- {reason}" for reason in report["blocking_reasons"])
    return "\n".join(lines) + "\n"


def run_audit(workbook: Path, summary_pdf: Path, minimum_trusted: int) -> dict[str, Any]:
    catalog = catalog_audit(minimum_trusted)
    recommendations = recommendation_audit()
    workbook_result = workbook_audit(workbook)
    pdf_result = pdf_audit(summary_pdf)
    refresh = source_refresh_audit()
    source_evidence = source_evidence_audit()
    deployment_rows = deployment_check_rows(strict=True)
    deployment = {"summary": deployment_summary(deployment_rows, strict=True), "rows": deployment_rows}
    blocking = []
    if catalog["categories_below_minimum"]:
        blocking.append(f"{catalog['categories_below_minimum']} catalog categories are below {minimum_trusted} trusted products.")
    if not recommendations["score_bounds_pass"]:
        blocking.append("One or more recommendation scores are outside 0-100.")
    if recommendations["platform_categories_below_two_sized_products"]:
        blocking.append(
            "Platform sizing evidence is below two trusted products for: "
            + ", ".join(recommendations["platform_categories_below_two_sized_products"])
            + "."
        )
    if not workbook_result["pass"]:
        blocking.extend(workbook_result["issues"])
    if not pdf_result["pass"]:
        blocking.extend(pdf_result["issues"])
    if not refresh["pass"]:
        blocking.extend(refresh["issues"])
    if not source_evidence["pass"]:
        blocking.extend(source_evidence["issues"])
    failed_deployment_controls = [row for row in deployment_rows if row.get("Status") == "FAIL"]
    if failed_deployment_controls:
        blocking.extend(f"Production control failed: {row['Area']} - {row['Current']}" for row in failed_deployment_controls)
    report = {
        "verdict": "MNC PRODUCTION READY" if not blocking else "CONTROLLED PILOT ONLY",
        "catalog": catalog,
        "recommendations": recommendations,
        "workbook": workbook_result,
        "summary_pdf": pdf_result,
        "source_refresh": refresh,
        "source_evidence": source_evidence,
        "deployment": deployment,
        "blocking_reasons": blocking,
    }
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUTPUT_DIR / "mnc_readiness_audit.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (OUTPUT_DIR / "MNC_READINESS_AUDIT.md").write_text(markdown_report(report), encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit recommender, catalog evidence, BOQ workbook, summary PDF, and source refresh for MNC deployment.")
    parser.add_argument("--workbook", type=Path, default=DEFAULT_WORKBOOK)
    parser.add_argument("--summary-pdf", type=Path, default=DEFAULT_SUMMARY_PDF)
    parser.add_argument("--minimum-trusted", type=int, default=25)
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args()
    report = run_audit(args.workbook, args.summary_pdf, max(1, args.minimum_trusted))
    print(json.dumps(report, indent=2))
    if args.strict and report["blocking_reasons"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
