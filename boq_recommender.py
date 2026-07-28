from __future__ import annotations

import re
from typing import Any

import pandas as pd

from boq_extractor import normalize_space
from ranker import build_recommendation
from security_hardware_ranker import HARDWARE_TYPES, build_hardware_recommendation


CATEGORY_TO_HARDWARE_TYPE = {
    "firewall": "firewall",
    "ngfw": "firewall",
    "utm": "firewall",
    "web application firewall": "waf",
    "waf": "waf",
    "anti-ddos": "anti_ddos",
    "anti ddos": "anti_ddos",
    "ddos": "anti_ddos",
    "ndr": "ndr",
    "nips": "nips",
    "network ips": "nips",
    "anti-apt": "anti_apt",
    "anti apt": "anti_apt",
    "sandbox": "anti_apt",
    "ssl offloader": "ssl_offloader",
    "ssl visibility": "ssl_offloader",
    "siem": "siem",
    "soar": "soar",
    "dam": "dam",
    "database activity monitoring": "dam",
    "pam": "pam",
    "privileged access": "pam",
    "ztna": "ztna",
    "zero trust": "ztna",
    "edr": "edr",
    "endpoint detection": "edr",
    "swg": "swg",
    "secure web gateway": "swg",
    "email security": "email_security",
}

FUNCTIONAL_TYPES = {"siem", "soar", "pam", "ztna", "edr", "swg", "email_security", "dam"}


def detect_hardware_type(row: dict[str, Any]) -> str:
    blob = " ".join(
        normalize_space(row.get(field))
        for field in ["Category", "Product / Hardware", "Item Description", "Specification", "Source Evidence"]
    ).lower()
    for keyword, hardware_type in CATEGORY_TO_HARDWARE_TYPE.items():
        if keyword in blob:
            return hardware_type
    return ""


def extract_gbps_requirement(text: str) -> float:
    values = []
    for match in re.finditer(r"(\d+(?:\.\d+)?)\s*(tbps|gbps|mbps|g)\b", text, re.I):
        value = float(match.group(1))
        unit = match.group(2).lower()
        if unit == "tbps":
            value *= 1000
        elif unit == "mbps":
            value /= 1000
        values.append(value)
    return max(values or [0.0])


def extract_count_requirement(text: str, keywords: list[str]) -> float:
    lower = text.lower()
    best = 0.0
    for keyword in keywords:
        for match in re.finditer(rf"{re.escape(keyword)}[^0-9]{{0,40}}(\d[\d,]*)", lower):
            try:
                best = max(best, float(match.group(1).replace(",", "")))
            except ValueError:
                pass
    return best


def firewall_requirement_from_row(row: dict[str, Any], trusted_only: bool) -> dict[str, Any]:
    text = " ".join(str(row.get(field, "")) for field in ["Item Description", "Specification", "Source Evidence"])
    gbps = extract_gbps_requirement(text)
    sessions = extract_count_requirement(text, ["concurrent sessions", "sessions"])
    cps = extract_count_requirement(text, ["new sessions", "connections per second", "cps"])
    return {
        "name": "BOQ row firewall recommendation",
        "category": "any",
        "mandatory_minimums": {
            "firewall_throughput_gbps": gbps,
            "threat_prevention_throughput_gbps": 0,
            "ips_throughput_gbps": 0,
            "vpn_throughput_gbps": 0,
            "concurrent_sessions": sessions,
            "new_sessions_per_second": cps,
        },
        "mandatory_booleans": {"ha_supported": False, "support_in_india": False},
        "required_interfaces": [],
        "required_certifications": [],
        "trusted_only": trusted_only,
        "allow_partial_recommendation": True,
    }


def hardware_requirement_from_row(row: dict[str, Any], hardware_type: str, trusted_only: bool) -> dict[str, Any]:
    text = " ".join(str(row.get(field, "")) for field in ["Item Description", "Specification", "Source Evidence"])
    gbps = extract_gbps_requirement(text)
    functional = hardware_type in FUNCTIONAL_TYPES and gbps <= 0
    return {
        "name": f"BOQ row {HARDWARE_TYPES.get(hardware_type, hardware_type)} recommendation",
        "hardware_type": hardware_type,
        "min_throughput_gbps": gbps,
        "clean_traffic_gbps": gbps if hardware_type == "anti_ddos" else 0,
        "max_mitigation_throughput_gbps": 0,
        "ssl_bulk_throughput_gbps": gbps if hardware_type in {"waf", "ssl_offloader"} else 0,
        "ssl_inspection_throughput_gbps": gbps if hardware_type == "nips" else 0,
        "concurrent_sessions": extract_count_requirement(text, ["concurrent sessions", "sessions"]),
        "new_connections_per_second": extract_count_requirement(text, ["new connections", "connections per second", "cps"]),
        "required_interfaces": [],
        "trusted_only": trusted_only,
        "ha_required": False,
        "support_in_india": False,
        "api_required": False,
        "allow_partial_recommendation": True,
        "allow_functional_match": functional,
        "functional_requirement_only": functional,
    }


def recommendation_summary(recommendation: dict[str, Any]) -> dict[str, Any]:
    return {
        "Recommended Manufacturer": recommendation.get("recommended_manufacturer") or recommendation.get("closest_manufacturer") or "",
        "Recommended Model": recommendation.get("recommended_model") or recommendation.get("closest_model") or "",
        "Recommendation Score": recommendation.get("manufacturer_score") or recommendation.get("closest_score") or 0,
        "Recommendation Confidence": recommendation.get("confidence") or "",
        "Recommendation Ready": bool(recommendation.get("recommendation_ready", recommendation.get("recommended_model"))),
        "Recommendation Notes": " ".join((recommendation.get("warnings") or recommendation.get("explanation") or [])[:2]),
    }


def recommend_for_boq_rows(
    boq_df: pd.DataFrame,
    *,
    firewall_products: list[dict[str, Any]],
    hardware_products: list[dict[str, Any]],
    trusted_only: bool,
) -> pd.DataFrame:
    rows = []
    last_hardware_type = ""
    for row in boq_df.fillna("").to_dict("records"):
        output = dict(row)
        hardware_type = detect_hardware_type(row)
        if not hardware_type and last_hardware_type:
            hardware_type = last_hardware_type
        output["Detected Hardware Type"] = hardware_type
        if hardware_type == "firewall":
            rec = build_recommendation(firewall_requirement_from_row(row, trusted_only), firewall_products)
            output.update(recommendation_summary(rec))
        elif hardware_type:
            rec = build_hardware_recommendation(hardware_requirement_from_row(row, hardware_type, trusted_only), hardware_products)
            output.update(recommendation_summary(rec))
        else:
            output.update(
                {
                    "Recommended Manufacturer": "",
                    "Recommended Model": "",
                    "Recommendation Score": 0,
                    "Recommendation Confidence": "Not classified",
                    "Recommendation Ready": False,
                    "Recommendation Notes": "No supported recommendation category detected for this BOQ row.",
                }
            )
        if hardware_type:
            last_hardware_type = hardware_type
        rows.append(output)
    return pd.DataFrame(rows)
