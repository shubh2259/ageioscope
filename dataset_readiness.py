from __future__ import annotations

from typing import Any

from catalog_io import REQUIRED_COLUMNS
from ranker import PERFORMANCE_FIELDS, number


TARGET_PRODUCT_COUNT = 25
TARGET_MANUFACTURER_COUNT = 6
TARGET_CATEGORIES = {"branch", "midrange", "datacenter"}


def is_verified(product: dict[str, Any]) -> bool:
    verification = str(product.get("verification_status", "")).lower()
    evidence = str(product.get("evidence", "")).lower()
    has_source = bool(product.get("source_file") or product.get("source_url"))
    weak_evidence = any(term in evidence for term in ["seed/demo", "review before official use", "unverified"])
    strong_status = any(term in verification for term in ["verified", "official", "validated"])
    return has_source and not weak_evidence and (strong_status or "page" in evidence or "table" in evidence)


def product_issue_rows(products: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for product in products:
        label = f"{product.get('manufacturer', 'Unknown')} {product.get('model', 'Unknown')}"
        missing = [field for field in REQUIRED_COLUMNS if field not in product or product.get(field) in (None, "", [])]
        zero_metrics = [
            label_name
            for field, label_name in PERFORMANCE_FIELDS.items()
            if field in product and number(product.get(field)) <= 0
        ]
        issues = []
        if missing:
            issues.append("Missing: " + ", ".join(missing[:5]))
        if zero_metrics:
            issues.append("Zero metrics: " + ", ".join(zero_metrics[:4]))
        if not product.get("source_file") and not product.get("source_url"):
            issues.append("No official source attached")
        if "seed/demo" in str(product.get("evidence", "")).lower():
            issues.append("Seed/demo evidence")

        if issues:
            rows.append(
                {
                    "Manufacturer": product.get("manufacturer", "Unknown"),
                    "Model": product.get("model", "Unknown"),
                    "Readiness issue": "; ".join(issues),
                    "Verification": product.get("verification_status", "Unverified"),
                    "Source": product.get("source_url") or product.get("source_file") or "",
                }
            )
    return rows


def dataset_readiness(products: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(products)
    manufacturers = {str(product.get("manufacturer", "Unknown")) for product in products}
    categories = {str(product.get("category", "")).lower() for product in products if product.get("category")}
    verified_count = sum(1 for product in products if is_verified(product))
    sourced_count = sum(1 for product in products if product.get("source_file") or product.get("source_url"))
    metric_cells = total * len(PERFORMANCE_FIELDS)
    complete_metric_cells = sum(
        1
        for product in products
        for field in PERFORMANCE_FIELDS
        if number(product.get(field)) > 0
    )
    issue_rows = product_issue_rows(products)

    product_depth_score = min(100.0, (total / TARGET_PRODUCT_COUNT) * 100.0) if total else 0.0
    manufacturer_score = min(100.0, (len(manufacturers) / TARGET_MANUFACTURER_COUNT) * 100.0) if total else 0.0
    category_score = (len(categories & TARGET_CATEGORIES) / len(TARGET_CATEGORIES)) * 100.0 if total else 0.0
    source_score = (sourced_count / total) * 100.0 if total else 0.0
    verified_score = (verified_count / total) * 100.0 if total else 0.0
    metric_score = (complete_metric_cells / metric_cells) * 100.0 if metric_cells else 0.0

    score = round(
        product_depth_score * 0.18
        + manufacturer_score * 0.14
        + category_score * 0.08
        + source_score * 0.18
        + verified_score * 0.22
        + metric_score * 0.20,
        2,
    )

    if score >= 85:
        status = "Production ready"
    elif score >= 70:
        status = "Pilot ready"
    elif score >= 50:
        status = "Demo ready"
    else:
        status = "Prototype only"

    recommendations = []
    if total < TARGET_PRODUCT_COUNT:
        recommendations.append(f"Add more products: {total}/{TARGET_PRODUCT_COUNT} loaded.")
    if len(manufacturers) < TARGET_MANUFACTURER_COUNT:
        recommendations.append(f"Add more vendor coverage: {len(manufacturers)}/{TARGET_MANUFACTURER_COUNT} manufacturers loaded.")
    if verified_count < total:
        recommendations.append(f"Verify product records: {verified_count}/{total} marked source-backed.")
    if metric_score < 95:
        recommendations.append("Fill missing or zero technical metric values before customer use.")
    if len(categories & TARGET_CATEGORIES) < len(TARGET_CATEGORIES):
        recommendations.append("Cover branch, midrange, and datacenter firewall categories.")

    return {
        "score": score,
        "status": status,
        "total_products": total,
        "manufacturer_count": len(manufacturers),
        "category_count": len(categories & TARGET_CATEGORIES),
        "verified_count": verified_count,
        "sourced_count": sourced_count,
        "metric_completeness_percent": round(metric_score, 2),
        "issue_count": len(issue_rows),
        "issue_rows": issue_rows,
        "recommendations": recommendations or ["Dataset is in good shape for the selected readiness target."],
    }


def readiness_summary_rows(readiness: dict[str, Any]) -> list[dict[str, Any]]:
    rows = [
        {"Metric": "Readiness score", "Value": readiness["score"]},
        {"Metric": "Status", "Value": readiness["status"]},
        {"Metric": "Products loaded", "Value": readiness["total_products"]},
        {"Metric": "Manufacturers loaded", "Value": readiness["manufacturer_count"]},
        {"Metric": "Categories covered", "Value": readiness["category_count"]},
        {"Metric": "Source-backed products", "Value": readiness["sourced_count"]},
        {"Metric": "Verified products", "Value": readiness["verified_count"]},
        {"Metric": "Metric completeness %", "Value": readiness["metric_completeness_percent"]},
        {"Metric": "Products with issues", "Value": readiness["issue_count"]},
    ]
    return [{**row, "Value": str(row["Value"])} for row in rows]
