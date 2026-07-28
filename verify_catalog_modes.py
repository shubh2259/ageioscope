from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd

from catalog_sqlite import catalog_counts, load_catalog_rows
from ranker import build_recommendation
from security_hardware_ranker import HARDWARE_TYPES, RFP_DEFAULTS, build_hardware_recommendation


APP_DIR = Path(__file__).resolve().parent
OUTPUT_DIR = APP_DIR / "outputs"
DEFAULT_REQUIREMENT_PATH = APP_DIR / "data" / "nic_test_requirement.json"


def load_default_firewall_requirement() -> dict[str, Any]:
    if DEFAULT_REQUIREMENT_PATH.exists():
        return json.loads(DEFAULT_REQUIREMENT_PATH.read_text(encoding="utf-8"))
    return {
        "name": "Catalog mode verification firewall requirement",
        "category": "any",
        "mandatory_minimums": {
            "firewall_throughput_gbps": 10,
            "threat_prevention_throughput_gbps": 2,
            "ips_throughput_gbps": 3,
            "vpn_throughput_gbps": 2,
            "concurrent_sessions": 1000000,
            "new_sessions_per_second": 50000,
        },
        "required_interfaces": [],
        "required_certifications": [],
    }


def top_label(recommendation: dict[str, Any]) -> str:
    manufacturer = recommendation.get("recommended_manufacturer") or recommendation.get("closest_manufacturer") or ""
    model = recommendation.get("recommended_model") or recommendation.get("closest_model") or ""
    return f"{manufacturer} {model}".strip()


def verify_firewall() -> dict[str, Any]:
    trusted_products = load_catalog_rows(kind="firewall", trust_view="Trusted only")
    full_products = load_catalog_rows(kind="firewall", trust_view="All rows")
    trusted_requirement = load_default_firewall_requirement()
    trusted_requirement["trusted_only"] = True
    full_requirement = dict(trusted_requirement)
    full_requirement["trusted_only"] = False
    trusted_rec = build_recommendation(trusted_requirement, trusted_products)
    full_rec = build_recommendation(full_requirement, full_products)
    return {
        "hardware_type": "firewall",
        "trusted_rows_loaded": len(trusted_products),
        "full_rows_loaded": len(full_products),
        "trusted_top": top_label(trusted_rec),
        "trusted_score": trusted_rec.get("manufacturer_score", 0),
        "full_top": top_label(full_rec),
        "full_score": full_rec.get("manufacturer_score", 0),
        "recommendation_changed": top_label(trusted_rec) != top_label(full_rec),
        "trusted_products_tested": trusted_rec.get("products_tested", 0),
        "full_products_tested": full_rec.get("products_tested", 0),
    }


def hardware_requirement(hardware_type: str) -> dict[str, Any]:
    return {
        "name": f"Catalog mode verification - {HARDWARE_TYPES.get(hardware_type, hardware_type)}",
        "hardware_type": hardware_type,
        "min_throughput_gbps": float(RFP_DEFAULTS.get(hardware_type, 1.0)),
        "clean_traffic_gbps": float(RFP_DEFAULTS.get(hardware_type, 1.0)) if hardware_type == "anti_ddos" else 0,
        "max_mitigation_throughput_gbps": 0,
        "ssl_bulk_throughput_gbps": float(RFP_DEFAULTS.get(hardware_type, 1.0)) if hardware_type == "ssl_offloader" else 0,
        "ssl_inspection_throughput_gbps": 0,
        "concurrent_sessions": 0,
        "new_connections_per_second": 0,
        "required_interfaces": [],
        "ha_required": False,
        "support_in_india": False,
        "api_required": False,
        "allow_functional_match": hardware_type in {"siem", "soar", "pam", "ztna", "edr", "swg", "email_security"},
    }


def verify_hardware_type(hardware_type: str) -> dict[str, Any]:
    trusted_products = load_catalog_rows(kind="hardware", hardware_type=hardware_type, trust_view="Trusted only")
    full_products = load_catalog_rows(kind="hardware", hardware_type=hardware_type, trust_view="All rows")
    trusted_requirement = hardware_requirement(hardware_type)
    trusted_requirement["trusted_only"] = True
    full_requirement = dict(trusted_requirement)
    full_requirement["trusted_only"] = False
    trusted_rec = build_hardware_recommendation(trusted_requirement, trusted_products)
    full_rec = build_hardware_recommendation(full_requirement, full_products)
    return {
        "hardware_type": hardware_type,
        "label": HARDWARE_TYPES.get(hardware_type, hardware_type),
        "trusted_rows_loaded": len(trusted_products),
        "full_rows_loaded": len(full_products),
        "trusted_top": top_label(trusted_rec),
        "trusted_score": trusted_rec.get("manufacturer_score", 0),
        "full_top": top_label(full_rec),
        "full_score": full_rec.get("manufacturer_score", 0),
        "recommendation_changed": top_label(trusted_rec) != top_label(full_rec),
        "trusted_products_tested": trusted_rec.get("products_tested", 0),
        "full_products_tested": full_rec.get("products_tested", 0),
        "trusted_excluded_by_trust": trusted_rec.get("excluded_by_trust_count", 0),
        "full_excluded_by_trust": full_rec.get("excluded_by_trust_count", 0),
    }


def main() -> None:
    OUTPUT_DIR.mkdir(exist_ok=True)
    rows = [verify_firewall()]
    rows.extend(verify_hardware_type(hardware_type) for hardware_type in HARDWARE_TYPES if hardware_type != "firewall")
    summary = {
        "catalog_counts": catalog_counts(),
        "rows": rows,
        "changed_recommendations": sum(1 for row in rows if row["recommendation_changed"]),
        "total_categories_checked": len(rows),
        "all_categories_have_full_rows": all(row["full_rows_loaded"] > 0 for row in rows),
    }
    (OUTPUT_DIR / "catalog_mode_verification.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    pd.DataFrame(rows).to_csv(OUTPUT_DIR / "catalog_mode_verification.csv", index=False)
    print(json.dumps(
        {
            "total_categories_checked": summary["total_categories_checked"],
            "changed_recommendations": summary["changed_recommendations"],
            "all_categories_have_full_rows": summary["all_categories_have_full_rows"],
            "csv": str(OUTPUT_DIR / "catalog_mode_verification.csv"),
            "json": str(OUTPUT_DIR / "catalog_mode_verification.json"),
        },
        indent=2,
    ))


if __name__ == "__main__":
    main()
