from __future__ import annotations

from collections import defaultdict
from functools import lru_cache
import html
from math import log10
from typing import Any

from catalog_trust import catalog_trust_issues


PERFORMANCE_FIELDS = {
    "firewall_throughput_gbps": "Firewall throughput",
    "threat_prevention_throughput_gbps": "Threat prevention throughput",
    "ips_throughput_gbps": "IPS throughput",
    "vpn_throughput_gbps": "VPN throughput",
    "concurrent_sessions": "Concurrent sessions",
    "new_sessions_per_second": "New sessions per second",
}

PERFORMANCE_WEIGHTS = {
    "firewall_throughput_gbps": 0.20,
    "threat_prevention_throughput_gbps": 0.25,
    "ips_throughput_gbps": 0.20,
    "vpn_throughput_gbps": 0.10,
    "concurrent_sessions": 0.15,
    "new_sessions_per_second": 0.10,
}

MIN_ACTIVE_TECHNICAL_FIELDS = 4
TRUSTED_REVIEW_STATUSES = {"reviewed", "verified"}
TRUSTED_EXTRACTION_CONFIDENCE = {"medium", "high"}

SCORE_WEIGHTS = {
    "mandatory_fit": 0.10,
    "performance": 0.45,
    "features": 0.15,
    "support": 0.10,
    "cost": 0.10,
    "evidence": 0.10,
}

SCORING_PROFILES = {
    "balanced": SCORE_WEIGHTS,
    "performance": {
        "mandatory_fit": 0.10,
        "performance": 0.60,
        "features": 0.10,
        "support": 0.08,
        "cost": 0.04,
        "evidence": 0.08,
    },
    "budget": {
        "mandatory_fit": 0.12,
        "performance": 0.34,
        "features": 0.12,
        "support": 0.08,
        "cost": 0.24,
        "evidence": 0.10,
    },
    "compliance": {
        "mandatory_fit": 0.24,
        "performance": 0.30,
        "features": 0.10,
        "support": 0.12,
        "cost": 0.04,
        "evidence": 0.20,
    },
}

REQUIRED_PRODUCT_FIELDS = [
    "manufacturer",
    "model",
    "category",
    "firewall_throughput_gbps",
    "threat_prevention_throughput_gbps",
    "ips_throughput_gbps",
    "vpn_throughput_gbps",
    "concurrent_sessions",
    "new_sessions_per_second",
    "interfaces",
    "ha_supported",
    "support_in_india",
]

TEXT_ALIASES = {
    "1ge": {"1ge", "1 ge", "1gbe", "1 gbe", "gigabit ethernet"},
    "10ge": {"10ge", "10 ge", "10gbe", "10 gbe", "10g", "10 gigabit"},
    "25ge": {"25ge", "25 ge", "25gbe", "25 gbe", "25g", "25 gigabit"},
    "40ge": {"40ge", "40 ge", "40gbe", "40 gbe", "40g", "40 gigabit"},
    "100ge": {"100ge", "100 ge", "100gbe", "100 gbe", "100g", "100 gigabit"},
    "common criteria": {"common criteria", "cc"},
    "fips": {"fips", "fips 140", "fips 140-2", "fips 140-3"},
    "icsa": {"icsa"},
}


def number(value: Any, default: float = 0.0) -> float:
    if value is None:
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def pct(value: float) -> str:
    return f"{round(value, 1):g}%"


def normalize_text_list(values: list[str] | None) -> list[str]:
    if not values:
        return []
    return [str(value).strip().lower() for value in values if str(value).strip()]


@lru_cache(maxsize=1024)
def normalized_variants(value: str) -> set[str]:
    normalized = " ".join(str(value).strip().lower().replace("-", " ").split())
    variants = {normalized}
    compact = normalized.replace(" ", "")
    variants.add(compact)
    variants.update(TEXT_ALIASES.get(normalized, set()))
    variants.update(TEXT_ALIASES.get(compact, set()))
    return variants


def active_performance_fields(requirement: dict[str, Any]) -> list[str]:
    minimums = requirement.get("mandatory_minimums", {})
    return [field for field in PERFORMANCE_FIELDS if number(minimums.get(field)) > 0]


def has_active_technical_requirement(requirement: dict[str, Any]) -> bool:
    active_count = len(active_performance_fields(requirement))
    if requirement.get("allow_partial_recommendation"):
        return active_count > 0
    return active_count >= MIN_ACTIVE_TECHNICAL_FIELDS


def product_trust_issues(product: dict[str, Any]) -> list[str]:
    return catalog_trust_issues(product)


def is_product_trusted(product: dict[str, Any]) -> bool:
    return not product_trust_issues(product)


def weighted_average(values: list[tuple[float, float]], default: float = 50.0) -> float:
    total_weight = sum(weight for _, weight in values)
    if total_weight <= 0:
        return default
    return sum(value * weight for value, weight in values) / total_weight


def missing_required(product_values: list[str] | None, required_values: list[str] | None) -> list[str]:
    required = normalize_text_list(required_values)
    if not required:
        return []

    product_terms = set()
    product_blob = " ".join(normalize_text_list(product_values))
    for value in normalize_text_list(product_values):
        product_terms.update(normalized_variants(value))

    missing = []
    for required_item in required:
        variants = normalized_variants(required_item)
        if not any(variant in product_terms or variant in product_blob for variant in variants):
            missing.append(required_item)
    return missing


def contains_required(product_values: list[str] | None, required_values: list[str] | None) -> bool:
    return not missing_required(product_values, required_values)


def ratio_score(product_value: Any, required_value: Any) -> float:
    required = number(required_value)
    product = number(product_value)

    if required <= 0:
        return 100.0
    if product <= 0:
        return 0.0
    if product >= required:
        headroom_ratio = product / required
        if headroom_ratio <= 1.15:
            return 82.0 + 8.0 * ((headroom_ratio - 1.0) / 0.15)
        if headroom_ratio <= 2.0:
            return 90.0 + 8.0 * ((headroom_ratio - 1.15) / 0.85)
        if headroom_ratio <= 5.0:
            return 98.0 + 2.0 * (log10(headroom_ratio / 2.0) / log10(2.5))
        return 98.5
    return 80.0 * (product / required)


def sizing_efficiency_score(perf_details: list[dict[str, Any]]) -> float:
    active = [detail for detail in perf_details if detail["required"] > 0 and detail["product"] > 0]
    if not active:
        return 50.0
    scores = []
    for detail in active:
        ratio = detail["product"] / detail["required"]
        if ratio < 1:
            scores.append(35.0 * ratio)
        elif ratio <= 1.25:
            scores.append(92.0 + 8.0 * ((ratio - 1.0) / 0.25))
        elif ratio <= 2.0:
            scores.append(100.0 - 4.0 * ((ratio - 1.25) / 0.75))
        elif ratio <= 4.0:
            scores.append(96.0 - 24.0 * ((ratio - 2.0) / 2.0))
        elif ratio <= 8.0:
            scores.append(72.0 - 24.0 * ((ratio - 4.0) / 4.0))
        elif ratio <= 15.0:
            scores.append(48.0 - 18.0 * ((ratio - 8.0) / 7.0))
        else:
            scores.append(24.0)
    return sum(scores) / len(scores)


def requirement_pressure(requirement: dict[str, Any]) -> float:
    active = active_performance_fields(requirement)
    return len(active) / max(1, len(PERFORMANCE_FIELDS))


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


def price_score(product_band: str | None, preferred_band: str | None) -> float:
    if not preferred_band or preferred_band == "any":
        return 100.0

    order = {"low": 1, "medium": 2, "high": 3}
    product_level = order.get(str(product_band or "medium").lower(), 2)
    preferred_level = order.get(str(preferred_band).lower(), 2)
    if product_level <= preferred_level:
        return 100.0
    return max(40.0, 100.0 - 30.0 * (product_level - preferred_level))


def product_failures(requirement: dict[str, Any], product: dict[str, Any]) -> list[str]:
    failures = []

    required_category = str(requirement.get("category", "any")).lower()
    if required_category != "any" and product.get("category") != required_category:
        failures.append(f"Category is {product.get('category')}, required {required_category}")

    for field, required_value in requirement.get("mandatory_minimums", {}).items():
        if number(required_value) > 0 and number(product.get(field)) < number(required_value):
            failures.append(
                f"{PERFORMANCE_FIELDS.get(field, field)} is {product.get(field)}, "
                f"required at least {required_value}"
            )

    for field, required_value in requirement.get("mandatory_booleans", {}).items():
        if bool(required_value) and not bool(product.get(field)):
            failures.append(f"{field} is {product.get(field)}, required {required_value}")

    missing_interfaces = missing_required(product.get("interfaces"), requirement.get("required_interfaces"))
    if missing_interfaces:
        failures.append(f"Required interfaces are missing: {', '.join(missing_interfaces)}")

    missing_certifications = missing_required(product.get("certifications"), requirement.get("required_certifications"))
    if missing_certifications:
        failures.append(f"Required certifications are missing: {', '.join(missing_certifications)}")

    return failures


def validate_requirement(requirement: dict[str, Any]) -> list[str]:
    warnings = []
    minimums = requirement.get("mandatory_minimums", {})
    if not minimums:
        warnings.append("No mandatory performance minimums were supplied.")

    for field in PERFORMANCE_FIELDS:
        value = number(minimums.get(field))
        if value < 0:
            warnings.append(f"{field} cannot be negative.")

    active_count = len(active_performance_fields(requirement))
    if active_count == 0:
        warnings.append(
            f"All performance minimums are zero. No vendor will be recommended until at least {MIN_ACTIVE_TECHNICAL_FIELDS} technical sizing values are greater than 0."
        )
    elif active_count < MIN_ACTIVE_TECHNICAL_FIELDS and not requirement.get("allow_partial_recommendation"):
        warnings.append(
            f"Only {active_count} technical sizing value(s) are greater than 0. "
            f"At least {MIN_ACTIVE_TECHNICAL_FIELDS} are required for a meaningful recommendation."
        )
    elif active_count < MIN_ACTIVE_TECHNICAL_FIELDS:
        warnings.append(
            f"Only {active_count} technical sizing value(s) were extracted from the PDF. "
            "A recommendation is shown as a best-fit draft; review the values before procurement use."
        )

    category = str(requirement.get("category", "any")).lower()
    if category not in {"any", "branch", "midrange", "datacenter"}:
        warnings.append(f"Unknown category '{category}'. Expected any, branch, midrange, or datacenter.")

    preferred_price = str(requirement.get("preferred", {}).get("price_band", "any")).lower()
    if preferred_price not in {"any", "low", "medium", "high"}:
        warnings.append(f"Unknown preferred price band '{preferred_price}'.")

    return warnings


def validate_products(products: list[dict[str, Any]]) -> list[str]:
    warnings = []
    if not products:
        return ["No products are loaded, so no recommendation can be produced."]

    seen = set()
    for index, product in enumerate(products, start=1):
        label = f"{product.get('manufacturer', 'Unknown')} {product.get('model', f'#{index}')}"
        key = (product.get("manufacturer"), product.get("model"))
        if key in seen:
            warnings.append(f"Duplicate product entry found: {label}.")
        seen.add(key)

        missing = [field for field in REQUIRED_PRODUCT_FIELDS if field not in product]
        if missing:
            warnings.append(f"{label} is missing fields: {', '.join(missing)}.")

        if "seed/demo" in str(product.get("evidence", "")).lower():
            warnings.append(f"{label} still uses seed/demo evidence and should be verified.")

        zero_metrics = [
            PERFORMANCE_FIELDS[field]
            for field in PERFORMANCE_FIELDS
            if field in product and number(product.get(field)) <= 0
        ]
        if zero_metrics:
            warnings.append(f"{label} has zero or blank values for: {', '.join(zero_metrics[:3])}.")

    return warnings


def performance_details(requirement: dict[str, Any], product: dict[str, Any]) -> tuple[float, list[dict[str, Any]]]:
    details = []
    weighted_total = 0.0
    active_weight = 0.0

    for field, label in PERFORMANCE_FIELDS.items():
        required_value = number(requirement.get("mandatory_minimums", {}).get(field))
        product_value = number(product.get(field))
        score = ratio_score(product_value, required_value) if required_value > 0 else None
        met = required_value <= 0 or product_value >= required_value
        headroom = None
        if required_value > 0 and product_value > 0:
            headroom = round((product_value / required_value - 1.0) * 100.0, 2)

        details.append(
            {
                "field": field,
                "label": label,
                "required": required_value,
                "product": product_value,
                "score": round(score, 2) if score is not None else None,
                "met": met,
                "headroom_percent": headroom,
                "risk": performance_risk(required_value, product_value),
            }
        )

        weight = PERFORMANCE_WEIGHTS.get(field, 0)
        if required_value > 0:
            weighted_total += score * weight
            active_weight += weight

    if active_weight <= 0:
        return 50.0, details
    return weighted_total / active_weight, details


def data_quality_score(requirement: dict[str, Any], product: dict[str, Any]) -> float:
    checks: list[tuple[float, float]] = []

    for field in active_performance_fields(requirement):
        checks.append((100.0 if number(product.get(field)) > 0 else 20.0, PERFORMANCE_WEIGHTS.get(field, 0.1)))

    for field in ["manufacturer", "model", "category", "interfaces", "certifications"]:
        value = product.get(field)
        populated = bool(value) and value != []
        checks.append((100.0 if populated else 45.0, 0.08))

    source_score = 35.0
    if product.get("source_url"):
        source_score += 30.0
    if product.get("source_file"):
        source_score += 25.0

    evidence_text = str(product.get("evidence", "")).lower()
    if "seed/demo" in evidence_text or "review before official use" in evidence_text:
        source_score -= 20.0
    if any(word in evidence_text for word in ["page", "table", "datasheet", "specsheet", "matrix", "chart"]):
        source_score += 10.0

    checks.append((max(20.0, min(100.0, source_score)), 0.22))
    return weighted_average(checks, default=55.0)


def headroom_consistency_score(perf_details: list[dict[str, Any]]) -> float:
    scores: list[tuple[float, float]] = []
    for detail in perf_details:
        if detail["required"] <= 0:
            continue

        required = detail["required"]
        product = detail["product"]
        weight = PERFORMANCE_WEIGHTS.get(detail["field"], 0.1)
        if product <= 0:
            scores.append((0.0, weight))
            continue

        ratio = product / required
        if ratio < 1:
            score = 60.0 * ratio
        elif ratio < 1.15:
            score = 78.0 + 10.0 * ((ratio - 1.0) / 0.15)
        elif ratio < 1.5:
            score = 88.0 + 7.0 * ((ratio - 1.15) / 0.35)
        elif ratio < 3.0:
            score = 95.0 + 5.0 * ((ratio - 1.5) / 1.5)
        else:
            score = 100.0
        scores.append((score, weight))

    return weighted_average(scores, default=50.0)


def match_margin(perf_details: list[dict[str, Any]]) -> float | None:
    active_headroom = [
        detail["headroom_percent"]
        for detail in perf_details
        if detail["required"] > 0 and detail["headroom_percent"] is not None
    ]
    if not active_headroom:
        return None
    return round(min(active_headroom), 2)


def performance_risk(required_value: float, product_value: float) -> str:
    if required_value <= 0:
        return "Not tested"
    if product_value < required_value:
        return "Below requirement"
    ratio = product_value / required_value
    if ratio < 1.15:
        return "Tight headroom"
    if ratio < 1.5:
        return "Moderate headroom"
    return "Comfortable headroom"


def evidence_score(product: dict[str, Any]) -> float:
    evidence = str(product.get("evidence", "")).lower()
    source_file = str(product.get("source_file", ""))
    source_url = str(product.get("source_url", ""))

    score = 55.0
    if source_file:
        score += 15.0
    if source_url:
        score += 15.0
    if "verify" in evidence or "seed/demo" in evidence:
        score -= 20.0
    if any(word in evidence for word in ["page", "datasheet", "specsheet", "matrix", "chart"]):
        score += 10.0
    return max(20.0, min(100.0, score))


def mandatory_fit_score(failures: list[str]) -> float:
    if not failures:
        return 100.0
    return max(0.0, 100.0 - len(failures) * 25.0)


def decision_factors(
    requirement: dict[str, Any],
    product: dict[str, Any],
    perf_details: list[dict[str, Any]],
    failures: list[str],
    score_breakdown: dict[str, float],
) -> tuple[list[str], list[str]]:
    positives = []
    risks = []

    if not failures:
        positives.append("Meets all mandatory eligibility checks.")
    else:
        risks.append(f"Fails {len(failures)} mandatory check(s).")

    comfortable = [
        detail["label"]
        for detail in perf_details
        if detail["required"] > 0 and detail["risk"] == "Comfortable headroom"
    ]
    tight = [
        detail["label"]
        for detail in perf_details
        if detail["required"] > 0 and detail["risk"] == "Tight headroom"
    ]
    below = [
        detail["label"]
        for detail in perf_details
        if detail["required"] > 0 and detail["risk"] == "Below requirement"
    ]

    if comfortable:
        positives.append("Comfortable headroom on " + ", ".join(comfortable[:3]) + ".")
    if tight:
        risks.append("Limited sizing buffer on " + ", ".join(tight[:3]) + ".")
    if below:
        risks.append("Below requirement on " + ", ".join(below[:3]) + ".")

    preferred = requirement.get("preferred", {})
    missing_preferred = [
        field.replace("_", " ")
        for field in ["centralized_management", "logging", "reporting"]
        if preferred.get(field) and not product.get(field)
    ]
    if missing_preferred:
        risks.append("Missing preferred feature(s): " + ", ".join(missing_preferred) + ".")

    evidence = score_breakdown["evidence"]
    if evidence < 70:
        risks.append("Evidence quality is low until product values are verified from official sources.")
    else:
        positives.append("Evidence quality is acceptable for the current dataset.")

    data_quality = score_breakdown.get("data_quality", 100.0)
    if data_quality < 70:
        risks.append("Product record is incomplete for this requirement, so verify missing fields before final selection.")

    if product.get("support_in_india"):
        positives.append("India support is marked available.")
    else:
        risks.append("India support is not confirmed.")

    return positives[:5], risks[:5]


def scoring_weights(requirement: dict[str, Any]) -> dict[str, float]:
    profile = str(requirement.get("scoring_profile", "balanced")).lower()
    return SCORING_PROFILES.get(profile, SCORE_WEIGHTS)


def score_product(requirement: dict[str, Any], product: dict[str, Any]) -> dict[str, Any]:
    failures = product_failures(requirement, product)
    trust_issues = product_trust_issues(product)

    performance_score, perf_details = performance_details(requirement, product)
    efficiency_score = sizing_efficiency_score(perf_details)
    quality_score = data_quality_score(requirement, product)
    headroom_score = headroom_consistency_score(perf_details)

    preferred = requirement.get("preferred", {})
    feature_scores = []
    for field in ["centralized_management", "logging", "reporting"]:
        if preferred.get(field):
            feature_scores.append(100.0 if product.get(field) else 30.0)

    feature_score = sum(feature_scores) / len(feature_scores) if feature_scores else 100.0
    support_score = 100.0 if product.get("support_in_india") else 25.0
    cost_score = price_score(product.get("price_band"), preferred.get("price_band"))
    evidence = evidence_score(product)
    mandatory_score = mandatory_fit_score(failures)
    score_breakdown = {
        "mandatory_fit": round(mandatory_score, 2),
        "performance": round(performance_score, 2),
        "sizing_efficiency": round(efficiency_score, 2),
        "headroom": round(headroom_score, 2),
        "data_quality": round(quality_score, 2),
        "features": round(feature_score, 2),
        "support": round(support_score, 2),
        "cost": round(cost_score, 2),
        "evidence": round(evidence, 2),
    }

    weights = scoring_weights(requirement)
    total = (
        weights["mandatory_fit"] * mandatory_score
        + weights["performance"] * (
            0.58 * performance_score
            + 0.26 * efficiency_score
            + 0.08 * headroom_score
            + 0.08 * quality_score
        )
        + weights["features"] * feature_score
        + weights["support"] * support_score
        + weights["cost"] * cost_score
        + weights["evidence"] * (0.78 * evidence + 0.22 * quality_score)
    )

    if failures:
        total = min(total, 49.0)

    strengths = []
    gaps = []
    for field, label in PERFORMANCE_FIELDS.items():
        required_value = number(requirement.get("mandatory_minimums", {}).get(field))
        product_value = number(product.get(field))
        if required_value <= 0:
            continue
        line = f"{label}: product {product_value:g}, required {required_value:g}"
        if product_value >= required_value:
            strengths.append(line)
        else:
            gaps.append(line)

    rounded_total = round(total, 2)
    positives, risks = decision_factors(requirement, product, perf_details, failures, score_breakdown)
    if trust_issues:
        risks.append("Not trusted for final recommendation: " + "; ".join(trust_issues[:3]) + ".")
    return {
        "manufacturer": product["manufacturer"],
        "model": product["model"],
        "eligible": not failures,
        "score": rounded_total,
        "fit_band": fit_band(rounded_total, not failures),
        "failures": failures,
        "failure_count": len(failures),
        "trusted_for_recommendation": not trust_issues,
        "trust_issues": trust_issues,
        "strengths": strengths,
        "gaps": gaps,
        "decision_factors": positives,
        "risk_flags": risks,
        "performance_details": perf_details,
        "score_breakdown": score_breakdown,
        "scoring_profile": str(requirement.get("scoring_profile", "balanced")).lower(),
        "active_metric_count": len(active_performance_fields(requirement)),
        "match_margin_percent": match_margin(perf_details),
        "product": product,
    }


def rank_products(
    requirement: dict[str, Any],
    products: list[dict[str, Any]],
    trusted_only: bool = False,
) -> list[dict[str, Any]]:
    scored = [score_product(requirement, product) for product in products]
    if trusted_only:
        scored = [item for item in scored if item["trusted_for_recommendation"]]
    return sorted(
        scored,
        key=lambda item: (
            item["eligible"],
            item["score"],
            -item["failure_count"],
            item["score_breakdown"]["performance"],
            item["score_breakdown"]["sizing_efficiency"],
            item["score_breakdown"]["headroom"],
            item["score_breakdown"]["data_quality"],
            item["score_breakdown"]["evidence"],
        ),
        reverse=True,
    )


def rank_manufacturers(
    requirement: dict[str, Any],
    products: list[dict[str, Any]],
    trusted_only: bool = False,
) -> list[dict[str, Any]]:
    product_rankings = rank_products(requirement, products, trusted_only=trusted_only)
    by_manufacturer: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in product_rankings:
        by_manufacturer[item["manufacturer"]].append(item)

    manufacturer_rankings = []
    for manufacturer, items in by_manufacturer.items():
        best_item = items[0]
        eligible_items = [item for item in items if item["eligible"]]
        eligible_count = len(eligible_items)
        average_top_score = sum(item["score"] for item in items[:3]) / min(len(items), 3)
        average_eligible_score = (
            sum(item["score"] for item in eligible_items[:3]) / min(len(eligible_items), 3)
            if eligible_items
            else 0.0
        )
        average_quality = sum(item["score_breakdown"]["data_quality"] for item in items[:3]) / min(len(items), 3)
        eligible_ratio = eligible_count / len(items)
        portfolio_bonus = min(8.0, eligible_count * 1.6 + eligible_ratio * 2.0)
        final_score = min(
            100.0,
            best_item["score"] * 0.64
            + average_top_score * 0.12
            + average_eligible_score * 0.12
            + average_quality * 0.04
            + portfolio_bonus,
        )

        manufacturer_rankings.append(
            {
                "manufacturer": manufacturer,
                "score": round(final_score, 2),
                "fit_band": fit_band(final_score, best_item["eligible"]),
                "best_model": best_item["model"],
                "best_model_score": best_item["score"],
                "best_model_eligible": best_item["eligible"],
                "eligible_product_count": eligible_count,
                "eligible_ratio": round(eligible_ratio, 2),
                "products_tested": len(items),
                "confidence": confidence_band(
                    (best_item["score"] * 0.70)
                    + (best_item["score_breakdown"]["evidence"] * 0.18)
                    + (best_item["score_breakdown"]["data_quality"] * 0.12)
                    - (0 if best_item["eligible"] else 40)
                ),
                "manufacturer_risks": manufacturer_risks(items),
                "best_product_result": best_item,
            }
        )

    return sorted(
        manufacturer_rankings,
        key=lambda item: (item["best_model_eligible"], item["score"], item["eligible_product_count"]),
        reverse=True,
    )


def manufacturer_risks(items: list[dict[str, Any]]) -> list[str]:
    risks = []
    eligible_items = [item for item in items if item["eligible"]]
    if not eligible_items:
        risks.append("No fully eligible product found for this requirement.")
    if len(eligible_items) == 1:
        risks.append("Only one eligible product in the current dataset.")
    if any(item["score_breakdown"]["evidence"] < 70 for item in items):
        risks.append("Some product values still need official source verification.")
    if any(item["score_breakdown"].get("data_quality", 100) < 70 for item in items):
        risks.append("Some product records are incomplete for active scoring metrics.")
    return risks


def explain_winner(manufacturer_rankings: list[dict[str, Any]]) -> list[str]:
    if not manufacturer_rankings:
        return ["No manufacturers were available to rank."]

    winner = manufacturer_rankings[0]
    best = winner["best_product_result"]
    explanation = [
        f"{winner['manufacturer']} ranks first because {best['model']} is the strongest eligible product for the supplied requirement.",
        f"The winning product scored {best['score']} ({best['fit_band']}) with a manufacturer score of {winner['score']}.",
    ]

    if len(manufacturer_rankings) > 1:
        runner_up = manufacturer_rankings[1]
        gap = round(winner["score"] - runner_up["score"], 2)
        explanation.append(f"It leads the next manufacturer, {runner_up['manufacturer']}, by {gap} points.")

    if best["decision_factors"]:
        explanation.append("Main strengths: " + " ".join(best["decision_factors"][:2]))
    if best["risk_flags"]:
        explanation.append("Main caution: " + " ".join(best["risk_flags"][:2]))

    return explanation


def ranking_differentiators(product_rankings: list[dict[str, Any]]) -> list[str]:
    if len(product_rankings) < 2:
        return ["Not enough products to compare differentiators."]

    winner = product_rankings[0]
    runner_up = product_rankings[1]
    diff = round(winner["score"] - runner_up["score"], 2)
    lines = [
        f"{winner['manufacturer']} {winner['model']} leads {runner_up['manufacturer']} {runner_up['model']} by {diff} points."
    ]

    for key, label in [
        ("performance", "performance"),
        ("sizing_efficiency", "right-sized fit"),
        ("headroom", "headroom consistency"),
        ("data_quality", "data completeness"),
        ("evidence", "evidence quality"),
        ("cost", "cost fit"),
    ]:
        gap = round(winner["score_breakdown"][key] - runner_up["score_breakdown"][key], 2)
        if abs(gap) >= 1:
            direction = "better" if gap > 0 else "weaker"
            lines.append(f"The winner is {abs(gap)} points {direction} on {label}.")

    tight_metrics = [
        detail["label"]
        for detail in winner["performance_details"]
        if detail["risk"] == "Tight headroom"
    ]
    if tight_metrics:
        lines.append("The winning product is close to the requirement on: " + ", ".join(tight_metrics[:3]) + ".")

    return lines


def requirement_sensitivity_notes(requirement: dict[str, Any], product_rankings: list[dict[str, Any]]) -> list[str]:
    minimums = requirement.get("mandatory_minimums", {})
    active_fields = active_performance_fields(requirement)
    disabled_fields = [PERFORMANCE_FIELDS[field] for field in PERFORMANCE_FIELDS if number(minimums.get(field)) <= 0]
    notes = []

    if active_fields:
        highest = max(active_fields, key=lambda field: number(minimums.get(field)))
        notes.append(f"Active sizing checks: {len(active_fields)} of {len(PERFORMANCE_FIELDS)} metrics.")
        notes.append(f"Largest numeric requirement currently set: {PERFORMANCE_FIELDS[highest]} = {number(minimums.get(highest)):g}.")
    else:
        notes.append("No performance metrics are active; ranking relies on category, features, support, cost, and evidence.")

    if disabled_fields:
        notes.append("Ignored zero-value metrics: " + ", ".join(disabled_fields) + ".")

    if product_rankings:
        near_fail = []
        for detail in product_rankings[0]["performance_details"]:
            if detail["required"] > 0 and detail["headroom_percent"] is not None and 0 <= detail["headroom_percent"] <= 25:
                near_fail.append(detail["label"])
        if near_fail:
            notes.append("Small increases may affect the winner because headroom is tight on: " + ", ".join(near_fail[:3]) + ".")

    return notes


def build_recommendation(requirement: dict[str, Any], products: list[dict[str, Any]]) -> dict[str, Any]:
    trusted_only = bool(requirement.get("trusted_only", True))
    manufacturer_rankings = rank_manufacturers(requirement, products, trusted_only=trusted_only)
    product_rankings = rank_products(requirement, products, trusted_only=trusted_only)
    all_product_rankings = rank_products(requirement, products, trusted_only=False)
    warnings = validate_requirement(requirement) + validate_products(products)
    eligible_products = [item for item in product_rankings if item["eligible"]]
    closest_product = product_rankings[0] if product_rankings else None
    has_technical_requirement = has_active_technical_requirement(requirement)
    excluded_by_trust = len(all_product_rankings) - len(product_rankings)
    if trusted_only and excluded_by_trust:
        warnings.append(
            f"{excluded_by_trust} product(s) were excluded from final ranking because they are draft, low-confidence, seed/demo, or missing official source data."
        )
    if has_technical_requirement and closest_product and not eligible_products:
        miss = "; ".join(closest_product.get("failures", [])[:3]) or "mandatory checks are not fully met"
        warnings.append(
            f"No compliant single firewall model found. Closest trusted fit is {closest_product['manufacturer']} {closest_product['model']} ({miss})."
        )

    winner = (
        manufacturer_rankings[0]
        if manufacturer_rankings
        and has_technical_requirement
        and manufacturer_rankings[0]["best_model_eligible"]
        else None
    )
    explanation = explain_winner(manufacturer_rankings)
    if not has_technical_requirement:
        active_count = len(active_performance_fields(requirement))
        explanation = [
            f"No firewall vendor is recommended because only {active_count} of {len(PERFORMANCE_FIELDS)} technical sizing requirements are active.",
            "Enter at least one non-zero technical sizing value from the RFP before producing a recommendation.",
        ]
    elif manufacturer_rankings and not manufacturer_rankings[0]["best_model_eligible"]:
        explanation = [
            "No firewall vendor is recommended because no trusted product meets all mandatory requirements.",
            "Review the closest-match ranking below, adjust requirements only if appropriate, or add verified products with the missing mandatory capabilities.",
        ]

    recommendation = {
        "recommended_manufacturer": winner["manufacturer"] if winner else None,
        "recommended_model": winner["best_model"] if winner else None,
        "manufacturer_score": winner["score"] if winner else 0,
        "confidence": winner["confidence"] if winner else "Very low",
        "closest_manufacturer": closest_product["manufacturer"] if closest_product else None,
        "closest_model": closest_product["model"] if closest_product else None,
        "closest_score": closest_product["score"] if closest_product else 0,
        "closest_failures": closest_product.get("failures", []) if closest_product else [],
        "recommendation_ready": has_technical_requirement and bool(winner),
        "explanation": explanation,
        "warnings": warnings,
        "differentiators": ranking_differentiators(product_rankings),
        "sensitivity_notes": requirement_sensitivity_notes(requirement, product_rankings),
        "eligible_product_count": len(eligible_products),
        "products_tested": len(product_rankings),
        "products_available": len(all_product_rankings),
        "trusted_only": trusted_only,
        "excluded_by_trust_count": excluded_by_trust,
        "manufacturer_rankings": manufacturer_rankings,
        "product_rankings": product_rankings,
        "all_product_rankings": all_product_rankings,
    }
    return recommendation


def build_markdown_report(requirement: dict[str, Any], recommendation: dict[str, Any]) -> str:
    safe = lambda value: html.escape(str(value or ""), quote=True)
    lines = [
        "# Firewall Recommendation Report",
        "",
        "## Executive Recommendation",
        "",
        f"Recommended manufacturer: **{safe(recommendation['recommended_manufacturer'])}**",
        f"Recommended model: **{safe(recommendation['recommended_model'])}**",
        f"Manufacturer score: **{recommendation['manufacturer_score']}**",
        f"Confidence: **{recommendation['confidence']}**",
        "",
        "## Why This Recommendation Won",
        "",
    ]
    lines.extend(f"- {safe(item)}" for item in recommendation["explanation"])

    lines.extend(["", "## What Drives The Result", ""])
    lines.extend(f"- {safe(item)}" for item in recommendation.get("differentiators", []))

    lines.extend(["", "## Requirement Sensitivity", ""])
    lines.extend(f"- {safe(item)}" for item in recommendation.get("sensitivity_notes", []))

    lines.extend(["", "## Requirement Summary", ""])
    for field, label in PERFORMANCE_FIELDS.items():
        value = number(requirement.get("mandatory_minimums", {}).get(field))
        if value > 0:
            lines.append(f"- {label}: at least {value:g}")

    lines.extend(["", "## Manufacturer Ranking", ""])
    for index, item in enumerate(recommendation["manufacturer_rankings"], start=1):
        lines.append(
            f"{index}. {safe(item['manufacturer'])} - {item['score']} ({safe(item['fit_band'])}), "
            f"best model: {safe(item['best_model'])}, confidence: {safe(item['confidence'])}"
        )

    lines.extend(["", "## Top Product Findings", ""])
    for index, item in enumerate(recommendation["product_rankings"][:5], start=1):
        lines.append(f"### {index}. {safe(item['manufacturer'])} {safe(item['model'])}")
        lines.append(f"- Score: {item['score']} ({item['fit_band']})")
        lines.append(f"- Eligible: {'Yes' if item['eligible'] else 'No'}")
        if item["decision_factors"]:
            lines.append("- Strengths: " + " ".join(safe(value) for value in item["decision_factors"]))
        if item["risk_flags"]:
            lines.append("- Risks: " + " ".join(safe(value) for value in item["risk_flags"]))

    if recommendation["warnings"]:
        lines.extend(["", "## Data Quality Warnings", ""])
        lines.extend(f"- {safe(warning)}" for warning in recommendation["warnings"][:15])

    return "\n".join(lines) + "\n"


def build_html_report(requirement: dict[str, Any], recommendation: dict[str, Any]) -> str:
    safe = lambda value: html.escape(str(value or ""), quote=True)
    rows = []
    for index, item in enumerate(recommendation["manufacturer_rankings"], start=1):
        rows.append(
            "<tr>"
            f"<td>{index}</td>"
            f"<td>{safe(item['manufacturer'])}</td>"
            f"<td>{item['score']}</td>"
            f"<td>{safe(item['fit_band'])}</td>"
            f"<td>{safe(item['best_model'])}</td>"
            f"<td>{safe(item['confidence'])}</td>"
            "</tr>"
        )

    product_rows = []
    for index, item in enumerate(recommendation["product_rankings"][:10], start=1):
        status = "Eligible" if item["eligible"] else "Not eligible"
        product_rows.append(
            "<tr>"
            f"<td>{index}</td>"
            f"<td>{safe(item['manufacturer'])}</td>"
            f"<td>{safe(item['model'])}</td>"
            f"<td>{item['score']}</td>"
            f"<td>{safe(item['fit_band'])}</td>"
            f"<td>{status}</td>"
            "</tr>"
        )

    req_rows = []
    for field, label in PERFORMANCE_FIELDS.items():
        req_rows.append(
            "<tr>"
            f"<td>{label}</td>"
            f"<td>{number(requirement.get('mandatory_minimums', {}).get(field)):g}</td>"
            "</tr>"
        )

    warnings = "".join(f"<li>{safe(warning)}</li>" for warning in recommendation["warnings"][:12])
    explanation = "".join(f"<li>{safe(line)}</li>" for line in recommendation["explanation"])

    return f"""<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Firewall Recommendation Report</title>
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
    h2 {{ margin-top: 28px; }}
  </style>
</head>
<body>
  <div class="hero">
    <h1>Firewall Recommendation Report</h1>
    <p>Transparent manufacturer and product ranking based on mandatory requirements, performance headroom, features, support, cost, and evidence quality.</p>
  </div>
  <div class="cards">
    <div class="card"><div class="label">Manufacturer</div><div class="value">{safe(recommendation['recommended_manufacturer'])}</div></div>
    <div class="card"><div class="label">Model</div><div class="value">{safe(recommendation['recommended_model'])}</div></div>
    <div class="card"><div class="label">Score</div><div class="value">{recommendation['manufacturer_score']}</div></div>
    <div class="card"><div class="label">Confidence</div><div class="value">{safe(recommendation['confidence'])}</div></div>
  </div>
  <h2>Why This Won</h2>
  <ul>{explanation}</ul>
  <h2>Requirement Summary</h2>
  <table><tr><th>Metric</th><th>Required</th></tr>{''.join(req_rows)}</table>
  <h2>Manufacturer Ranking</h2>
  <table><tr><th>Rank</th><th>Manufacturer</th><th>Score</th><th>Fit</th><th>Best Model</th><th>Confidence</th></tr>{''.join(rows)}</table>
  <h2>Product Ranking</h2>
  <table><tr><th>Rank</th><th>Manufacturer</th><th>Model</th><th>Score</th><th>Fit</th><th>Status</th></tr>{''.join(product_rows)}</table>
  <h2>Warnings</h2>
  <ul>{warnings or '<li>No warnings.</li>'}</ul>
</body>
</html>
"""
