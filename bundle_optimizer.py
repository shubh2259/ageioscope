from __future__ import annotations

from typing import Any

from security_hardware_ranker import HARDWARE_TYPES, build_hardware_recommendation
from tco_engine import estimate_tco


def optimize_bundle(requirements: dict[str, dict[str, Any]], products: list[dict[str, Any]], trusted_only: bool = True, years: int = 5) -> list[dict[str, Any]]:
    rows = []
    for hardware_type, requirement in requirements.items():
        if hardware_type == "firewall":
            continue
        scoped = [product for product in products if product.get("hardware_type") == hardware_type]
        req = dict(requirement)
        req["trusted_only"] = trusted_only
        recommendation = build_hardware_recommendation(req, scoped)
        rankings = recommendation.get("product_rankings", [])
        eligible = [item for item in rankings if item.get("eligible")] or rankings
        if not eligible:
            rows.append({"Hardware": HARDWARE_TYPES.get(hardware_type, hardware_type), "Vendor": "No recommendation", "Model": "No model", "Score": 0, "Estimated TCO lakh": 0, "Ready": "No", "Reason": "No ranked products available"})
            continue
        best_value = max(eligible, key=lambda item: float(item.get("score") or 0) / max(1, estimate_tco(item, years=years)["Estimated TCO INR"] / 100_000))
        tco = estimate_tco(best_value, years=years)
        rows.append({
            "Hardware": HARDWARE_TYPES.get(hardware_type, hardware_type),
            "Vendor": best_value.get("manufacturer"),
            "Model": best_value.get("model"),
            "Score": best_value.get("score"),
            "Estimated TCO lakh": tco["TCO lakh"],
            "Ready": "Yes" if recommendation.get("recommendation_ready") else "Review",
            "Reason": "; ".join((best_value.get("decision_factors") or best_value.get("failures") or best_value.get("risk_flags") or [])[:2]),
        })
    return rows


def bundle_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(rows)
    ready = sum(1 for row in rows if row.get("Ready") == "Yes")
    tco = sum(float(row.get("Estimated TCO lakh") or 0) for row in rows)
    return {"items": total, "ready": ready, "review": total - ready, "estimated_tco_lakh": round(tco, 2)}
