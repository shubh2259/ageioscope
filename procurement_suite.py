from __future__ import annotations

from typing import Any

import pandas as pd

from security_hardware_ranker import (
    HARDWARE_TYPES,
    RFP_PRESETS,
    SECONDARY_METRICS,
    build_hardware_recommendation,
    hardware_gap_rows,
    number,
)
from ranker import build_recommendation


FIREWALL_TYPE_PROFILES = [
    {
        "line_item": "Type-1 Branch Firewall",
        "firewall_throughput_gbps": 2.0,
        "threat_prevention_throughput_gbps": 1.0,
        "ips_throughput_gbps": 1.0,
        "vpn_throughput_gbps": 0.5,
        "concurrent_sessions": 500_000,
        "new_sessions_per_second": 10_000,
    },
    {
        "line_item": "Type-2 Distribution Firewall",
        "firewall_throughput_gbps": 10.0,
        "threat_prevention_throughput_gbps": 4.0,
        "ips_throughput_gbps": 5.0,
        "vpn_throughput_gbps": 2.0,
        "concurrent_sessions": 2_000_000,
        "new_sessions_per_second": 50_000,
    },
    {
        "line_item": "Type-3 Data Centre Firewall",
        "firewall_throughput_gbps": 40.0,
        "threat_prevention_throughput_gbps": 15.0,
        "ips_throughput_gbps": 20.0,
        "vpn_throughput_gbps": 8.0,
        "concurrent_sessions": 10_000_000,
        "new_sessions_per_second": 150_000,
    },
    {
        "line_item": "Type-4 High-End Data Centre Firewall",
        "firewall_throughput_gbps": 100.0,
        "threat_prevention_throughput_gbps": 30.0,
        "ips_throughput_gbps": 40.0,
        "vpn_throughput_gbps": 20.0,
        "concurrent_sessions": 30_000_000,
        "new_sessions_per_second": 300_000,
    },
]


def firewall_type_requirements(trusted_only: bool = True) -> list[dict[str, Any]]:
    requirements = []
    for profile in FIREWALL_TYPE_PROFILES:
        requirements.append(
            {
                "name": profile["line_item"],
                "category": "any",
                "mandatory_minimums": {
                    "firewall_throughput_gbps": profile["firewall_throughput_gbps"],
                    "threat_prevention_throughput_gbps": profile["threat_prevention_throughput_gbps"],
                    "ips_throughput_gbps": profile["ips_throughput_gbps"],
                    "vpn_throughput_gbps": profile["vpn_throughput_gbps"],
                    "concurrent_sessions": profile["concurrent_sessions"],
                    "new_sessions_per_second": profile["new_sessions_per_second"],
                },
                "mandatory_booleans": {"ha_supported": True, "support_in_india": True},
                "required_interfaces": [],
                "required_certifications": [],
                "preferred": {"price_band": "any", "centralized_management": True, "logging": True, "reporting": True},
                "trusted_only": trusted_only,
            }
        )
    return requirements




def firewall_profile_requirement(profile: dict[str, Any], trusted_only: bool = True) -> dict[str, Any]:
    minimums = profile.get("mandatory_minimums", {})
    return {
        "name": profile.get("label") or f"Firewall profile page {profile.get('page', '')}",
        "category": "any",
        "mandatory_minimums": {
            "firewall_throughput_gbps": number(minimums.get("firewall_throughput_gbps")),
            "threat_prevention_throughput_gbps": number(minimums.get("threat_prevention_throughput_gbps")),
            "ips_throughput_gbps": number(minimums.get("ips_throughput_gbps")),
            "vpn_throughput_gbps": number(minimums.get("vpn_throughput_gbps")),
            "concurrent_sessions": int(number(minimums.get("concurrent_sessions"))),
            "new_sessions_per_second": int(number(minimums.get("new_sessions_per_second"))),
        },
        "mandatory_booleans": {"ha_supported": True, "support_in_india": True},
        "required_interfaces": profile.get("required_interfaces", []),
        "required_certifications": profile.get("required_certifications", []),
        "preferred": {"price_band": "any", "centralized_management": True, "logging": True, "reporting": True},
        "trusted_only": trusted_only,
        "allow_partial_recommendation": True,
    }


def build_extracted_firewall_profile_recommendations(
    profiles: list[dict[str, Any]] | None,
    products: list[dict[str, Any]],
    trusted_only: bool = True,
) -> list[dict[str, Any]]:
    rows = []
    for index, profile in enumerate(profiles or [], start=1):
        requirement = firewall_profile_requirement(profile, trusted_only=trusted_only)
        recommendation = build_recommendation(requirement, products)
        closest_model = recommendation.get("closest_model") or "No model"
        closest_vendor = recommendation.get("closest_manufacturer") or "No vendor"
        failures = recommendation.get("closest_failures", [])
        rows.append(
            {
                "Profile": f"PDF Firewall Profile {index}",
                "RFP Label": requirement["name"],
                "Page": profile.get("page", ""),
                "Required Firewall Gbps": requirement["mandatory_minimums"]["firewall_throughput_gbps"],
                "Required Threat Gbps": requirement["mandatory_minimums"]["threat_prevention_throughput_gbps"],
                "Required Sessions": requirement["mandatory_minimums"]["concurrent_sessions"],
                "Required New Sessions/Sec": requirement["mandatory_minimums"]["new_sessions_per_second"],
                "Recommended Vendor": recommendation["recommended_manufacturer"] or closest_vendor,
                "Recommended Model": recommendation["recommended_model"] or closest_model,
                "Score": recommendation["manufacturer_score"] or recommendation.get("closest_score", 0),
                "Ready": "Yes" if recommendation["recommendation_ready"] else "Closest only",
                "Eligible Products": recommendation["eligible_product_count"],
                "Products Tested": recommendation["products_tested"],
                "Gaps / Notes": "; ".join(failures[:4] or recommendation["explanation"]),
            }
        )
    return rows

def build_firewall_type_recommendations(products: list[dict[str, Any]], trusted_only: bool = True) -> list[dict[str, Any]]:
    rows = []
    for requirement in firewall_type_requirements(trusted_only=trusted_only):
        recommendation = build_recommendation(requirement, products)
        best = recommendation["product_rankings"][0] if recommendation["product_rankings"] else None
        rows.append(
            {
                "Line Item": requirement["name"],
                "Hardware": "Firewall",
                "Required Gbps": requirement["mandatory_minimums"]["firewall_throughput_gbps"],
                "Recommended Vendor": recommendation["recommended_manufacturer"] or "No recommendation",
                "Recommended Model": recommendation["recommended_model"] or "No model",
                "Score": recommendation["manufacturer_score"],
                "Confidence": recommendation["confidence"],
                "Ready": "Yes" if recommendation["recommendation_ready"] else "No",
                "Eligible Products": recommendation["eligible_product_count"],
                "Products Tested": recommendation["products_tested"],
                "Closest / Notes": "; ".join(best["failures"] if best and best.get("failures") else recommendation["explanation"]),
            }
        )
    return rows


def rfp_bundle_requirements(trusted_only: bool = True) -> list[dict[str, Any]]:
    bundle = []
    for hardware_type, presets in RFP_PRESETS.items():
        if hardware_type == "firewall":
            continue
        for label, throughput in presets:
            bundle.append(
                {
                    "line_item": label,
                    "hardware_type": hardware_type,
                    "min_throughput_gbps": throughput,
                    "trusted_only": trusted_only,
                    "ha_required": True,
                    "support_in_india": True,
                    "required_interfaces": [],
                }
            )
    return bundle


def build_bundle_recommendations(products: list[dict[str, Any]], trusted_only: bool = True) -> list[dict[str, Any]]:
    rows = []
    for requirement in rfp_bundle_requirements(trusted_only=trusted_only):
        recommendation = build_hardware_recommendation(requirement, products)
        best = recommendation["product_rankings"][0] if recommendation["product_rankings"] else None
        rows.append(
            {
                "Line Item": requirement["line_item"],
                "Hardware": HARDWARE_TYPES.get(requirement["hardware_type"], requirement["hardware_type"]),
                "Required Gbps": requirement["min_throughput_gbps"],
                "Recommended Vendor": recommendation["recommended_manufacturer"] or "No recommendation",
                "Recommended Model": recommendation["recommended_model"] or "No model",
                "Score": recommendation["manufacturer_score"],
                "Confidence": recommendation["confidence"],
                "Ready": "Yes" if recommendation["recommendation_ready"] else "No",
                "Eligible Products": recommendation["eligible_product_count"],
                "Products Tested": recommendation["products_tested"],
                "Closest / Notes": "; ".join(best["failures"] if best else recommendation["explanation"]),
            }
        )
    return rows


def build_full_hardware_compliance(products: list[dict[str, Any]], trusted_only: bool = True) -> pd.DataFrame:
    rows = []
    for requirement in rfp_bundle_requirements(trusted_only=trusted_only):
        recommendation = build_hardware_recommendation(requirement, products)
        for item in recommendation["product_rankings"][:5]:
            product = item["product"]
            rows.append(
                {
                    "Line Item": requirement["line_item"],
                    "Hardware": HARDWARE_TYPES.get(requirement["hardware_type"], requirement["hardware_type"]),
                    "Manufacturer": item["manufacturer"],
                    "Model": item["model"],
                    "Required Gbps": requirement["min_throughput_gbps"],
                    "Offered Gbps": item.get("primary_throughput_gbps", 0),
                    "Compliant": "Yes" if item["eligible"] else "No",
                    "Trusted": "Yes" if item["trusted_for_recommendation"] else "No",
                    "Score": item["score"],
                    "Confidence": item["confidence"],
                    "Gap / Evidence Issue": "; ".join(item["failures"] or item["trust_issues"] or ["Compliant"]),
                    "Source": product.get("source_url", ""),
                }
            )
        if not recommendation["product_rankings"]:
            rows.append(
                {
                    "Line Item": requirement["line_item"],
                    "Hardware": HARDWARE_TYPES.get(requirement["hardware_type"], requirement["hardware_type"]),
                    "Manufacturer": "",
                    "Model": "",
                    "Required Gbps": requirement["min_throughput_gbps"],
                    "Offered Gbps": 0,
                    "Compliant": "No",
                    "Trusted": "No",
                    "Score": 0,
                    "Confidence": "Very low",
                    "Gap / Evidence Issue": "No product rows available",
                    "Source": "",
                }
            )
    return pd.DataFrame(rows)


def hardware_vendor_response_template(requirement: dict[str, Any]) -> pd.DataFrame:
    rows = [
        {
            "Line Item": requirement.get("line_item", HARDWARE_TYPES.get(requirement.get("hardware_type"), "")),
            "Hardware Type": HARDWARE_TYPES.get(requirement.get("hardware_type"), requirement.get("hardware_type", "")),
            "Requirement": "Primary throughput Gbps",
            "Required Value": number(requirement.get("min_throughput_gbps")),
            "Offered Value": "",
            "Compliant (Yes/No)": "",
            "Offered Manufacturer": "",
            "Offered Model": "",
            "Vendor Remarks": "",
            "Evidence Page/URL": "",
        }
    ]
    for field, (label, _) in SECONDARY_METRICS.items():
        required = number(requirement.get(field))
        if required > 0:
            rows.append(
                {
                    "Line Item": requirement.get("line_item", HARDWARE_TYPES.get(requirement.get("hardware_type"), "")),
                    "Hardware Type": HARDWARE_TYPES.get(requirement.get("hardware_type"), requirement.get("hardware_type", "")),
                    "Requirement": label,
                    "Required Value": required,
                    "Offered Value": "",
                    "Compliant (Yes/No)": "",
                    "Offered Manufacturer": "",
                    "Offered Model": "",
                    "Vendor Remarks": "",
                    "Evidence Page/URL": "",
                }
            )
    for label, required in [
        ("High availability", requirement.get("ha_required", True)),
        ("India support", requirement.get("support_in_india", True)),
        ("Required interfaces", ", ".join(requirement.get("required_interfaces") or [])),
    ]:
        if required:
            rows.append(
                {
                    "Line Item": requirement.get("line_item", HARDWARE_TYPES.get(requirement.get("hardware_type"), "")),
                    "Hardware Type": HARDWARE_TYPES.get(requirement.get("hardware_type"), requirement.get("hardware_type", "")),
                    "Requirement": label,
                    "Required Value": "Yes" if required is True else required,
                    "Offered Value": "",
                    "Compliant (Yes/No)": "",
                    "Offered Manufacturer": "",
                    "Offered Model": "",
                    "Vendor Remarks": "",
                    "Evidence Page/URL": "",
                }
            )
    return pd.DataFrame(rows)


def full_hardware_vendor_response_workbook(products: list[dict[str, Any]], trusted_only: bool = True) -> dict[str, pd.DataFrame]:
    sheets: dict[str, pd.DataFrame] = {}
    for requirement in rfp_bundle_requirements(trusted_only=trusted_only):
        safe_name = requirement["line_item"].replace("/", "-").replace(":", "-")[:31]
        sheets[safe_name] = hardware_vendor_response_template(requirement)
    sheets["Bundle Recommendation"] = pd.DataFrame(build_bundle_recommendations(products, trusted_only=trusted_only))
    sheets["Full Compliance"] = build_full_hardware_compliance(products, trusted_only=trusted_only)
    gap_rows = []
    for requirement in rfp_bundle_requirements(trusted_only=trusted_only):
        for row in hardware_gap_rows(requirement, products):
            gap_rows.append({"Line Item": requirement["line_item"], **row})
    sheets["Gap Analysis"] = pd.DataFrame(gap_rows)
    return sheets
