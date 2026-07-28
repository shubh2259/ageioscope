from __future__ import annotations

from collections import defaultdict
import html
from math import log10
from typing import Any

from catalog_trust import catalog_trust_issues


HARDWARE_TYPES = {
    "firewall": "Firewall",
    "anti_ddos": "Anti-DDoS",
    "waf": "Web Application Firewall",
    "ndr": "Network Detection and Response",
    "nips": "Network IPS / NIPS",
    "anti_apt": "Anti-APT / Sandbox",
    "ssl_offloader": "SSL Offloader / SSL Visibility",
    "siem": "SIEM / Log Analytics",
    "soar": "SOAR / Automation",
    "dam": "Database Activity Monitoring",
    "pam": "Privileged Access Management",
    "ztna": "ZTNA / Secure Access",
    "edr": "Endpoint Detection and Response",
    "swg": "Secure Web Gateway",
    "email_security": "Email Security Gateway",
}

RFP_DEFAULTS = {
    "firewall": 10.0,
    "anti_ddos": 150.0,
    "waf": 90.0,
    "ndr": 25.0,
    "nips": 40.0,
    "anti_apt": 20.0,
    "ssl_offloader": 90.0,
    "siem": 0.0,
    "soar": 0.0,
    "dam": 0.0,
    "pam": 0.0,
    "ztna": 0.0,
    "edr": 0.0,
    "swg": 0.0,
    "email_security": 0.0,
}

RFP_PRESETS = {
    "firewall": [
        ("Type-1 Branch Firewall - 2 Gbps", 2.0),
        ("Type-2 Distribution Firewall - 10 Gbps", 10.0),
        ("Type-3 Data Centre Firewall - 40 Gbps", 40.0),
        ("Type-4 High-End DC Firewall - 100 Gbps", 100.0),
    ],
    "anti_ddos": [("Anti-DDoS - 150 Gbps clean traffic", 150.0)],
    "waf": [("WAF - 90 Gbps", 90.0)],
    "ndr": [("NDR - 25 Gbps", 25.0)],
    "nips": [
        ("Type-1 POD NIPS - 20 Gbps", 20.0),
        ("Type-2 POD NIPS - 40 Gbps", 40.0),
        ("Type-3 Perimeter NIPS - 100 Gbps", 100.0),
    ],
    "anti_apt": [("Anti-APT - 20 Gbps", 20.0)],
    "ssl_offloader": [
        ("Type-1 SSL Offloader - 40 Gbps", 40.0),
        ("Type-2 SSL Offloader - 90 Gbps", 90.0),
    ],
    "siem": [("SIEM - capacity defined by EPS/FPM", 0.0)],
    "soar": [("SOAR - capacity defined by integrations/data sources", 0.0)],
    "dam": [("DAM - capacity defined by monitored data sources", 0.0)],
    "pam": [("PAM - capacity defined by licensed users", 0.0)],
    "ztna": [("ZTNA - capacity defined by licensed users", 0.0)],
    "edr": [("EDR - capacity defined by protected endpoints", 0.0)],
    "swg": [("Secure Web Gateway - capacity defined by users", 0.0)],
    "email_security": [("Email Security - capacity defined by mailboxes", 0.0)],
}

TRUSTED_REVIEW_STATUSES = {"reviewed", "verified"}
TRUSTED_CONFIDENCE = {"medium", "high"}

HARDWARE_SCORE_WEIGHTS = {
    "performance": 0.31,
    "sizing_efficiency": 0.20,
    "headroom": 0.07,
    "data_quality": 0.10,
    "features": 0.11,
    "source_quality": 0.08,
    "india_support": 0.06,
    "trust": 0.07,
}

SECONDARY_METRICS = {
    "clean_traffic_gbps": ("Clean traffic throughput", 0.18),
    "max_mitigation_throughput_gbps": ("Max mitigation throughput", 0.10),
    "ssl_bulk_throughput_gbps": ("SSL bulk throughput", 0.16),
    "ssl_inspection_throughput_gbps": ("SSL inspection throughput", 0.16),
    "concurrent_sessions": ("Concurrent sessions", 0.12),
    "new_connections_per_second": ("New connections per second", 0.10),
}

PLATFORM_CAPACITY_METRICS = {
    "events_per_second": ("Events per second", 0.18),
    "flows_per_minute": ("Flows per minute", 0.12),
    "protected_endpoints": ("Protected endpoints", 0.18),
    "licensed_users": ("Licensed users", 0.16),
    "mailboxes": ("Protected mailboxes", 0.16),
    "data_sources": ("Integrated data sources", 0.10),
}

PLATFORM_CAPACITY_FIELD = {
    "siem": "events_per_second",
    "soar": "data_sources",
    "dam": "data_sources",
    "pam": "licensed_users",
    "ztna": "licensed_users",
    "edr": "protected_endpoints",
    "swg": "licensed_users",
    "email_security": "mailboxes",
}
PLATFORM_HARDWARE_TYPES = frozenset(PLATFORM_CAPACITY_FIELD)


def requirement_metrics(requirement: dict[str, Any]) -> dict[str, tuple[str, float]]:
    metrics = dict(SECONDARY_METRICS)
    metrics.update(PLATFORM_CAPACITY_METRICS)
    return metrics


def number(value: Any, default: float = 0.0) -> float:
    if value is None:
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def normalize_list(values: list[str] | str | None) -> list[str]:
    if not values:
        return []
    if isinstance(values, str):
        values = [item.strip() for item in values.split(",")]
    return [str(value).strip().lower() for value in values if str(value).strip()]


def hardware_trust_issues(product: dict[str, Any]) -> list[str]:
    return catalog_trust_issues(product)


def is_hardware_trusted(product: dict[str, Any]) -> bool:
    return not hardware_trust_issues(product)


def ratio_score(product_value: float, required_value: float) -> float:
    if required_value <= 0:
        return 50.0
    if product_value <= 0:
        return 0.0
    if product_value < required_value:
        return max(0.0, 80.0 * product_value / required_value)

    ratio = product_value / required_value
    if ratio <= 1.2:
        return 84.0 + 8.0 * ((ratio - 1.0) / 0.2)
    if ratio <= 2.0:
        return 92.0 + 6.0 * ((ratio - 1.2) / 0.8)
    if ratio <= 5.0:
        return 98.0 + 2.0 * (log10(ratio / 2.0) / log10(2.5))
    return 98.5


def efficiency_score(product_value: float, required_value: float) -> float:
    if required_value <= 0 or product_value <= 0:
        return 50.0
    ratio = product_value / required_value
    if ratio < 1:
        return 35.0 * ratio
    if ratio <= 1.25:
        return 92.0 + 8.0 * ((ratio - 1.0) / 0.25)
    if ratio <= 2.0:
        return 100.0 - 4.0 * ((ratio - 1.25) / 0.75)
    if ratio <= 4.0:
        return 96.0 - 24.0 * ((ratio - 2.0) / 2.0)
    if ratio <= 8.0:
        return 72.0 - 24.0 * ((ratio - 4.0) / 4.0)
    if ratio <= 15.0:
        return 48.0 - 18.0 * ((ratio - 8.0) / 7.0)
    return 24.0


def product_failures(requirement: dict[str, Any], product: dict[str, Any]) -> list[str]:
    failures = []
    if product.get("hardware_type") != requirement.get("hardware_type"):
        failures.append(
            f"Hardware type is {HARDWARE_TYPES.get(product.get('hardware_type'), product.get('hardware_type'))}, "
            f"required {HARDWARE_TYPES.get(requirement.get('hardware_type'), requirement.get('hardware_type'))}"
        )

    min_throughput = number(requirement.get("min_throughput_gbps"))
    product_throughput = number(product.get("primary_throughput_gbps"))
    if min_throughput > 0 and product_throughput < min_throughput:
        failures.append(f"Primary throughput is {product_throughput:g} Gbps, required at least {min_throughput:g} Gbps")

    advisory_fields = set()
    if requirement.get("allow_partial_recommendation"):
        advisory_fields.update({"concurrent_sessions", "new_connections_per_second"})

    for field, (label, _) in requirement_metrics(requirement).items():
        if field in advisory_fields:
            continue
        required_value = number(requirement.get(field))
        product_value = number(product.get(field))
        if required_value > 0 and product_value < required_value:
            failures.append(f"{label} is {product_value:g}, required at least {required_value:g}")

    if requirement.get("support_in_india", True) and not product.get("support_in_india"):
        failures.append("India support is not confirmed")

    if requirement.get("ha_required", True) and not product.get("ha_supported"):
        failures.append("High availability is not confirmed")

    required_interfaces = normalize_list(requirement.get("required_interfaces"))
    product_interfaces = " ".join(normalize_list(product.get("interfaces")))
    missing_interfaces = [
        item for item in required_interfaces
        if item.replace(" ", "") not in product_interfaces.replace(" ", "")
    ]
    if missing_interfaces:
        failures.append("Required interfaces are missing: " + ", ".join(missing_interfaces))

    return failures


def source_quality_score(product: dict[str, Any]) -> float:
    score = 45.0
    if product.get("source_url"):
        score += 25.0
    if product.get("source_file"):
        score += 10.0
    if str(product.get("review_status", "")).lower() in TRUSTED_REVIEW_STATUSES:
        score += 10.0
    if str(product.get("extraction_confidence", "")).lower() == "high":
        score += 10.0
    if "vendor confirmation required" in str(product.get("evidence", "")).lower():
        score -= 20.0
    return max(20.0, min(100.0, score))


def feature_score(requirement: dict[str, Any], product: dict[str, Any]) -> float:
    checks = [
        bool(product.get("ha_supported")),
        bool(product.get("centralized_management")),
        bool(product.get("logging_reporting")),
        bool(product.get("support_in_india")),
    ]
    if requirement.get("api_required"):
        checks.append(bool(product.get("api_available")))
    return sum(100.0 if check else 45.0 for check in checks) / len(checks)


def performance_details(requirement: dict[str, Any], product: dict[str, Any]) -> tuple[float, float, float, list[dict[str, Any]]]:
    metrics = [
        (
            "primary_throughput_gbps",
            str(product.get("primary_metric") or "Primary throughput"),
            number(requirement.get("min_throughput_gbps")),
            number(product.get("primary_throughput_gbps")),
            0.44,
        )
    ]
    metrics.extend(
        (
            field,
            label,
            number(requirement.get(field)),
            number(product.get(field)),
            weight,
        )
        for field, (label, weight) in requirement_metrics(requirement).items()
    )

    active = []
    for field, label, required, actual, weight in metrics:
        if required <= 0:
            continue
        headroom = round((actual / required - 1.0) * 100.0, 2) if actual > 0 else None
        active.append(
            {
                "field": field,
                "label": label,
                "required": required,
                "product": actual,
                "score": round(ratio_score(actual, required), 2),
                "efficiency": round(efficiency_score(actual, required), 2),
                "met": actual >= required,
                "headroom_percent": headroom,
                "weight": weight,
            }
        )

    if not active:
        return 50.0, 50.0, 50.0, []

    total_weight = sum(item["weight"] for item in active)
    perf = sum(item["score"] * item["weight"] for item in active) / total_weight
    efficiency = sum(item["efficiency"] * item["weight"] for item in active) / total_weight
    headroom_scores = []
    for item in active:
        if item["product"] <= 0:
            value = 0.0
        elif item["product"] < item["required"]:
            value = 60.0 * item["product"] / item["required"]
        elif item["headroom_percent"] is not None and item["headroom_percent"] < 15:
            value = 82.0
        elif item["headroom_percent"] is not None and item["headroom_percent"] < 50:
            value = 92.0
        else:
            value = 100.0
        headroom_scores.append((value, item["weight"]))
    headroom = sum(value * weight for value, weight in headroom_scores) / total_weight
    return perf, efficiency, headroom, active


def data_quality_score(requirement: dict[str, Any], product: dict[str, Any], active_details: list[dict[str, Any]]) -> float:
    checks = []
    for detail in active_details:
        checks.append((100.0 if detail["product"] > 0 else 20.0, detail["weight"]))
    for field in ["manufacturer", "model", "hardware_type", "interfaces", "deployment_mode"]:
        checks.append((100.0 if product.get(field) else 45.0, 0.08))
    checks.append((source_quality_score(product), 0.22))
    if not checks:
        return source_quality_score(product)
    total_weight = sum(weight for _, weight in checks)
    return sum(value * weight for value, weight in checks) / total_weight


def score_hardware_product(requirement: dict[str, Any], product: dict[str, Any]) -> dict[str, Any]:
    failures = product_failures(requirement, product)
    trust_issues = hardware_trust_issues(product)
    required = number(requirement.get("min_throughput_gbps"))
    throughput = number(product.get("primary_throughput_gbps"))
    perf, efficiency, headroom_score, perf_details = performance_details(requirement, product)
    source = source_quality_score(product)
    quality = data_quality_score(requirement, product, perf_details)
    features = feature_score(requirement, product)
    india = 100.0 if product.get("support_in_india") else 40.0

    component_values = {
        "performance": perf,
        "sizing_efficiency": efficiency,
        "headroom": headroom_score,
        "data_quality": quality,
        "features": features,
        "source_quality": source,
        "india_support": india,
        "trust": 100.0 if not trust_issues else 60.0,
    }
    score = sum(HARDWARE_SCORE_WEIGHTS[key] * value for key, value in component_values.items())
    if failures:
        score = min(score, 49.0)
    score = max(0.0, min(100.0, score))

    headroom = None
    if required > 0 and throughput > 0:
        headroom = round((throughput / required - 1.0) * 100.0, 2)

    return {
        "manufacturer": product.get("manufacturer", "Unknown"),
        "model": product.get("model", "Unknown"),
        "hardware_type": product.get("hardware_type"),
        "eligible": not failures,
        "score": round(score, 2),
        "fit_band": fit_band(score, not failures),
        "confidence": confidence_band(0.70 * score + 0.30 * source - (0 if not trust_issues else 20)),
        "failures": failures,
        "trust_issues": trust_issues,
        "trusted_for_recommendation": not trust_issues,
        "primary_throughput_gbps": throughput,
        "required_throughput_gbps": required,
        "headroom_percent": headroom,
        "score_breakdown": {
            "performance": round(perf, 2),
            "sizing_efficiency": round(efficiency, 2),
            "headroom": round(headroom_score, 2),
            "data_quality": round(quality, 2),
            "features": round(features, 2),
            "source_quality": round(source, 2),
            "india_support": round(india, 2),
            "trust": 100.0 if not trust_issues else 60.0,
        },
        "performance_details": perf_details,
        "decision_factors": decision_factors(product, throughput, required, failures, trust_issues),
        "product": product,
    }


def fit_band(score: float, eligible: bool) -> str:
    if not eligible:
        return "Not eligible"
    if score >= 90:
        return "Excellent fit"
    if score >= 80:
        return "Strong fit"
    if score >= 70:
        return "Acceptable fit"
    return "Eligible but weak fit"


def confidence_band(score: float) -> str:
    if score >= 85:
        return "High"
    if score >= 70:
        return "Medium"
    if score >= 50:
        return "Low"
    return "Very low"


def decision_factors(
    product: dict[str, Any],
    throughput: float,
    required: float,
    failures: list[str],
    trust_issues: list[str],
) -> list[str]:
    lines = []
    if not failures:
        if required > 0:
            lines.append("Meets mandatory type, throughput, HA, India support, and interface checks.")
        else:
            lines.append("Meets mandatory type, feature, support, and evidence checks for a functional platform requirement.")
    if required > 0 and throughput >= required:
        lines.append(f"Primary throughput headroom is {round((throughput / required - 1.0) * 100, 1):g}%.")
    if product.get("deployment_mode"):
        lines.append(f"Deployment mode: {product['deployment_mode']}.")
    if product.get("notes"):
        lines.append(str(product["notes"]))
    if trust_issues:
        lines.append("Trust caution: " + "; ".join(trust_issues[:2]) + ".")
    return lines[:5]


def rank_hardware_products(
    requirement: dict[str, Any],
    products: list[dict[str, Any]],
    trusted_only: bool = True,
) -> list[dict[str, Any]]:
    scored = [
        score_hardware_product(requirement, product)
        for product in products
        if product.get("hardware_type") == requirement.get("hardware_type")
    ]
    if trusted_only:
        scored = [item for item in scored if item["trusted_for_recommendation"]]
    return sorted(
        scored,
        key=lambda item: (
            item["eligible"],
            item["score"],
            item["score_breakdown"]["performance"],
            item["score_breakdown"]["sizing_efficiency"],
            item["score_breakdown"]["headroom"],
            item["score_breakdown"]["data_quality"],
            item["score_breakdown"]["source_quality"],
        ),
        reverse=True,
    )


def rank_hardware_manufacturers(product_rankings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_vendor: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in product_rankings:
        by_vendor[item["manufacturer"]].append(item)

    rows = []
    for manufacturer, items in by_vendor.items():
        best = items[0]
        eligible_count = sum(1 for item in items if item["eligible"])
        portfolio_bonus = min(8.0, eligible_count * 1.5 + len(items) * 0.5)
        rows.append(
            {
                "manufacturer": manufacturer,
                "score": round(min(100.0, best["score"] * 0.86 + portfolio_bonus), 2),
                "best_model": best["model"],
                "best_model_score": best["score"],
                "eligible_product_count": eligible_count,
                "products_tested": len(items),
                "confidence": best["confidence"],
                "fit_band": fit_band(best["score"], best["eligible"]),
                "best_product_result": best,
            }
        )
    return sorted(rows, key=lambda item: (item["eligible_product_count"] > 0, item["score"]), reverse=True)


def build_hardware_recommendation(requirement: dict[str, Any], products: list[dict[str, Any]]) -> dict[str, Any]:
    trusted_only = bool(requirement.get("trusted_only", True))
    active_requirement_fields = [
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
    has_active_sizing = any(number(requirement.get(field)) > 0 for field in active_requirement_fields)
    has_active_sizing = has_active_sizing or bool(normalize_list(requirement.get("required_interfaces")))
    has_functional_requirement = bool(requirement.get("functional_requirement_only") or requirement.get("allow_functional_match"))
    platform_sizing_required = (
        requirement.get("hardware_type") in PLATFORM_HARDWARE_TYPES
        and not has_active_sizing
        and not requirement.get("allow_unsized_platform_recommendation")
    )
    if requirement.get("requirement_source_missing") or (not has_active_sizing and not has_functional_requirement):
        hardware_label = HARDWARE_TYPES.get(requirement.get("hardware_type"), str(requirement.get("hardware_type")))
        reason = (
            f"No {hardware_label} section was extracted from the uploaded PDF."
            if requirement.get("requirement_source_missing")
            else f"No active sizing values were provided for {hardware_label}."
        )
        return {
            "recommended_manufacturer": None,
            "recommended_model": None,
            "manufacturer_score": 0,
            "confidence": "Very low",
            "recommendation_ready": False,
            "closest_manufacturer": None,
            "closest_model": None,
            "closest_score": 0,
            "closest_failures": [],
            "explanation": [
                reason,
                "Upload a requirement that contains this hardware type or enter at least one technical sizing value before ranking.",
            ],
            "warnings": [reason],
            "eligible_product_count": 0,
            "products_tested": 0,
            "products_available": len([product for product in products if product.get("hardware_type") == requirement.get("hardware_type")]),
            "excluded_by_trust_count": 0,
            "manufacturer_rankings": [],
            "product_rankings": [],
            "all_product_rankings": [],
        }
    product_rankings = rank_hardware_products(requirement, products, trusted_only=trusted_only)
    all_product_rankings = rank_hardware_products(requirement, products, trusted_only=False)
    manufacturer_rankings = rank_hardware_manufacturers(product_rankings)
    eligible = [item for item in product_rankings if item["eligible"]]
    closest_product = product_rankings[0] if product_rankings else None
    winner = manufacturer_rankings[0] if manufacturer_rankings and manufacturer_rankings[0]["eligible_product_count"] else None
    eligible_vendors = {item["manufacturer"] for item in eligible}
    comparison_vendors = {item["manufacturer"] for item in product_rankings}
    minimum_products = max(1, int(requirement.get("minimum_comparison_products", 2)))
    minimum_vendors = max(1, int(requirement.get("minimum_comparison_vendors", 2)))
    comparison_ready = len(product_rankings) >= minimum_products and len(comparison_vendors) >= minimum_vendors
    if trusted_only and winner and not comparison_ready and not requirement.get("allow_single_vendor_recommendation"):
        winner = None
    if winner and platform_sizing_required:
        winner = None
    hardware_label = HARDWARE_TYPES.get(requirement.get("hardware_type"), str(requirement.get("hardware_type")))

    if winner:
        explanation = [
            f"{winner['manufacturer']} ranks first for {hardware_label} because {winner['best_model']} is the strongest eligible model in the current verified catalog.",
            f"It scored {winner['score']} with confidence {winner['confidence']}.",
        ]
    elif product_rankings:
        closest = product_rankings[0]
        if platform_sizing_required:
            capacity_field = PLATFORM_CAPACITY_FIELD[requirement.get("hardware_type")]
            capacity_label = PLATFORM_CAPACITY_METRICS[capacity_field][0]
            explanation = [
                f"No final {hardware_label} winner is declared because the RFP has no {capacity_label.lower()} sizing value.",
                f"{closest['manufacturer']} {closest['model']} is a functional shortlist candidate only; obtain or enter sizing before procurement ranking.",
            ]
        elif eligible and not comparison_ready:
            explanation = [
                f"No final {hardware_label} winner is declared because the trusted catalog has only {len(product_rankings)} comparable product(s) across {len(comparison_vendors)} vendor(s).",
                f"Closest reviewed option is {closest['manufacturer']} {closest['model']}; add at least {minimum_products} eligible products across {minimum_vendors} vendors for a defensible comparison.",
            ]
        else:
            explanation = [
                f"No {hardware_label} vendor is finally recommended because no trusted product meets all mandatory checks.",
                f"Closest trusted product is {closest['manufacturer']} {closest['model']}: " + "; ".join(closest["failures"][:3]),
            ]
    else:
        explanation = [
            f"No {hardware_label} product is available under the current trusted-only/filter settings.",
            "Add official datasheets or turn off trusted-only mode for research comparison.",
        ]

    warnings = []
    excluded = len(all_product_rankings) - len(product_rankings)
    if trusted_only and excluded:
        warnings.append(f"{excluded} product(s) are excluded because source confidence or vendor confirmation is insufficient.")
    if number(requirement.get("min_throughput_gbps")) <= 0 and not has_functional_requirement:
        warnings.append("Minimum throughput is zero; set the RFP sizing value before final recommendation.")
    if has_functional_requirement:
        warnings.append("Functional platform requirement: ranking is based on vendor/product evidence, features, support, and trust because the RFP section has no numeric sizing metric.")
    if platform_sizing_required:
        capacity_field = PLATFORM_CAPACITY_FIELD[requirement.get("hardware_type")]
        warnings.append(
            f"Final recommendation blocked until {PLATFORM_CAPACITY_METRICS[capacity_field][0].lower()} is supplied and documented for candidate products."
        )
    if trusted_only and eligible and not comparison_ready:
        warnings.append(
            f"Comparative depth is insufficient: {len(product_rankings)} comparable product(s) across {len(comparison_vendors)} vendor(s); "
            f"minimum is {minimum_products} products across {minimum_vendors} vendors."
        )

    return {
        "recommended_manufacturer": winner["manufacturer"] if winner else None,
        "recommended_model": winner["best_model"] if winner else None,
        "manufacturer_score": winner["score"] if winner else 0,
        "confidence": winner["confidence"] if winner else "Very low",
        "closest_manufacturer": closest_product["manufacturer"] if closest_product else None,
        "closest_model": closest_product["model"] if closest_product else None,
        "closest_score": closest_product["score"] if closest_product else 0,
        "closest_failures": closest_product.get("failures", []) if closest_product else [],
        "recommendation_ready": bool(winner),
        "explanation": explanation,
        "warnings": warnings,
        "eligible_product_count": len(eligible),
        "eligible_vendor_count": len(eligible_vendors),
        "comparison_product_count": len(product_rankings),
        "comparison_vendor_count": len(comparison_vendors),
        "comparison_ready": comparison_ready,
        "platform_sizing_required": platform_sizing_required,
        "products_tested": len(product_rankings),
        "products_available": len(all_product_rankings),
        "excluded_by_trust_count": excluded,
        "manufacturer_rankings": manufacturer_rankings,
        "product_rankings": product_rankings,
        "all_product_rankings": all_product_rankings,
    }


def hardware_catalog_summary_rows(products: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for hardware_type, label in HARDWARE_TYPES.items():
        if hardware_type == "firewall":
            continue
        items = [product for product in products if product.get("hardware_type") == hardware_type]
        vendors = sorted({product.get("manufacturer", "Unknown") for product in items})
        trusted = [product for product in items if is_hardware_trusted(product)]
        eligible_defaults = [
            score_hardware_product(
                {
                    "hardware_type": hardware_type,
                    "min_throughput_gbps": RFP_DEFAULTS.get(hardware_type, 0.0),
                    "ha_required": True,
                    "support_in_india": True,
                    "required_interfaces": [],
                },
                product,
            )
            for product in trusted
        ]
        eligible_count = sum(1 for item in eligible_defaults if item["eligible"])
        rows.append(
            {
                "Hardware": label,
                "Products": len(items),
                "Vendors": len(vendors),
                "Trusted products": len(trusted),
                "Eligible for RFP default": eligible_count,
                "Vendor list": ", ".join(vendors),
                "Readiness": hardware_readiness_band(len(items), len(vendors), len(trusted), eligible_count),
            }
        )
    return rows


def hardware_readiness_band(products: int, vendors: int, trusted: int, eligible: int) -> str:
    if products >= 8 and vendors >= 5 and trusted >= 6 and eligible >= 2:
        return "Strong"
    if products >= 5 and vendors >= 3 and trusted >= 3 and eligible >= 1:
        return "Usable"
    if products >= 2 and vendors >= 2:
        return "Needs enrichment"
    return "Thin"


def hardware_gap_rows(requirement: dict[str, Any], products: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rankings = rank_hardware_products(requirement, products, trusted_only=False)
    rows = []
    for item in rankings:
        if item["eligible"] and item["trusted_for_recommendation"]:
            continue
        rows.append(
            {
                "Manufacturer": item["manufacturer"],
                "Model": item["model"],
                "Eligible": "Yes" if item["eligible"] else "No",
                "Trusted": "Yes" if item["trusted_for_recommendation"] else "No",
                "What to fix": "; ".join(item["failures"] or item["trust_issues"] or ["Ranked lower"]),
                "Source": item["product"].get("source_url", ""),
            }
        )
    return rows


def build_hardware_markdown_report(requirement: dict[str, Any], recommendation: dict[str, Any]) -> str:
    hardware_label = HARDWARE_TYPES.get(requirement.get("hardware_type"), requirement.get("hardware_type", "Hardware"))
    safe = lambda value: html.escape(str(value or ""), quote=True)
    lines = [
        f"# {hardware_label} Recommendation Report",
        "",
        "## Executive Recommendation",
        "",
        f"Recommended manufacturer: **{safe(recommendation['recommended_manufacturer'])}**",
        f"Recommended model: **{safe(recommendation['recommended_model'])}**",
        f"Manufacturer score: **{recommendation['manufacturer_score']}**",
        f"Confidence: **{recommendation['confidence']}**",
        "",
        "## Why This Recommendation",
        "",
    ]
    lines.extend(f"- {safe(item)}" for item in recommendation["explanation"])
    lines.extend(["", "## Requirement Summary", ""])
    lines.append(f"- Minimum primary throughput: {number(requirement.get('min_throughput_gbps')):g} Gbps")
    for field, (label, _) in requirement_metrics(requirement).items():
        value = number(requirement.get(field))
        if value > 0:
            lines.append(f"- {label}: {value:g}")

    lines.extend(["", "## Manufacturer Ranking", ""])
    for index, item in enumerate(recommendation["manufacturer_rankings"], start=1):
        lines.append(
            f"{index}. {safe(item['manufacturer'])} - {item['score']} ({safe(item['fit_band'])}), "
            f"best model: {safe(item['best_model'])}, confidence: {safe(item['confidence'])}"
        )

    lines.extend(["", "## Product Ranking", ""])
    for index, item in enumerate(recommendation["product_rankings"][:10], start=1):
        lines.append(f"### {index}. {safe(item['manufacturer'])} {safe(item['model'])}")
        lines.append(f"- Score: {item['score']} ({item['fit_band']})")
        lines.append(f"- Eligible: {'Yes' if item['eligible'] else 'No'}")
        lines.append(f"- Primary throughput: {item['primary_throughput_gbps']:g} Gbps")
        if item["decision_factors"]:
            lines.append("- Decision factors: " + " ".join(safe(value) for value in item["decision_factors"]))
        if item["failures"] or item["trust_issues"]:
            lines.append("- Gaps: " + "; ".join(safe(value) for value in (item["failures"] or item["trust_issues"])))
    if recommendation["warnings"]:
        lines.extend(["", "## Warnings", ""])
        lines.extend(f"- {safe(warning)}" for warning in recommendation["warnings"])
    return "\n".join(lines) + "\n"


def build_hardware_html_report(requirement: dict[str, Any], recommendation: dict[str, Any]) -> str:
    hardware_label = HARDWARE_TYPES.get(requirement.get("hardware_type"), requirement.get("hardware_type", "Hardware"))
    safe = lambda value: html.escape(str(value or ""), quote=True)
    product_rows = []
    for index, item in enumerate(recommendation["product_rankings"][:12], start=1):
        product_rows.append(
            "<tr>"
            f"<td>{index}</td><td>{safe(item['manufacturer'])}</td><td>{safe(item['model'])}</td>"
            f"<td>{item['score']}</td><td>{safe(item['fit_band'])}</td>"
            f"<td>{'Yes' if item['eligible'] else 'No'}</td>"
            f"<td>{item['primary_throughput_gbps']:g}</td>"
            "</tr>"
        )
    explanation = "".join(f"<li>{safe(line)}</li>" for line in recommendation["explanation"])
    warnings = "".join(f"<li>{safe(warning)}</li>" for warning in recommendation["warnings"])
    return f"""<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>{safe(hardware_label)} Recommendation Report</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 32px; color: #0f172a; }}
    .hero {{ background: #123b7a; color: white; padding: 24px; border-radius: 14px; }}
    .cards {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 18px 0; }}
    .card {{ border: 1px solid #dbe3ef; border-radius: 12px; padding: 14px; background: #f8fbff; }}
    .label {{ color: #64748b; font-size: 12px; text-transform: uppercase; }}
    .value {{ font-size: 20px; font-weight: bold; margin-top: 6px; }}
    table {{ width: 100%; border-collapse: collapse; margin: 12px 0 24px; }}
    th, td {{ border: 1px solid #dbe3ef; padding: 8px; text-align: left; }}
    th {{ background: #eff6ff; }}
  </style>
</head>
<body>
  <div class="hero">
    <h1>{safe(hardware_label)} Recommendation Report</h1>
    <p>Transparent ranking based on mandatory fit, performance, headroom, features, India support, data quality, and evidence.</p>
  </div>
  <div class="cards">
    <div class="card"><div class="label">Manufacturer</div><div class="value">{safe(recommendation['recommended_manufacturer'])}</div></div>
    <div class="card"><div class="label">Model</div><div class="value">{safe(recommendation['recommended_model'])}</div></div>
    <div class="card"><div class="label">Score</div><div class="value">{recommendation['manufacturer_score']}</div></div>
    <div class="card"><div class="label">Confidence</div><div class="value">{safe(recommendation['confidence'])}</div></div>
  </div>
  <h2>Why This Recommendation</h2>
  <ul>{explanation}</ul>
  <h2>Product Ranking</h2>
  <table><tr><th>Rank</th><th>Manufacturer</th><th>Model</th><th>Score</th><th>Fit</th><th>Eligible</th><th>Primary Gbps</th></tr>{''.join(product_rows)}</table>
  <h2>Warnings</h2>
  <ul>{warnings or '<li>No warnings.</li>'}</ul>
</body>
</html>
"""


def hardware_product_rows(product_rankings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for index, item in enumerate(product_rankings, start=1):
        product = item["product"]
        rows.append(
            {
                "Rank": index,
                "Manufacturer": item["manufacturer"],
                "Model": item["model"],
                "Hardware": HARDWARE_TYPES.get(item["hardware_type"], item["hardware_type"]),
                "Score": item["score"],
                "Fit": item["fit_band"],
                "Confidence": item["confidence"],
                "Eligible": "Yes" if item["eligible"] else "No",
                "Primary throughput Gbps": item["primary_throughput_gbps"],
                "Required Gbps": item["required_throughput_gbps"],
                "Headroom %": item["headroom_percent"],
                "Why not selected": "; ".join(item["failures"] or item["trust_issues"] or ["Ranked lower"]),
                "Interfaces": ", ".join(product.get("interfaces") or []),
                "Deployment": product.get("deployment_mode", ""),
                "Verification": product.get("verification_status", ""),
                "Evidence": product.get("evidence", ""),
                "Source": product.get("source_url", ""),
            }
        )
    return rows


def hardware_manufacturer_rows(manufacturer_rankings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "Rank": index,
            "Manufacturer": item["manufacturer"],
            "Score": item["score"],
            "Best model": item["best_model"],
            "Best model score": item["best_model_score"],
            "Eligible products": f"{item['eligible_product_count']}/{item['products_tested']}",
            "Confidence": item["confidence"],
            "Fit": item["fit_band"],
        }
        for index, item in enumerate(manufacturer_rankings, start=1)
    ]
