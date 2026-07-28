from __future__ import annotations

from typing import Any

PRICE_BAND_BASE_INR = {
    "low": 450_000,
    "medium": 1_400_000,
    "high": 4_500_000,
    "premium": 9_000_000,
    "very high": 16_000_000,
}


def price_band_base(product: dict[str, Any]) -> int:
    band = str(product.get("price_band") or "medium").strip().lower()
    return PRICE_BAND_BASE_INR.get(band, PRICE_BAND_BASE_INR["medium"])


def estimate_tco(item: dict[str, Any], years: int = 5, ha_pair: bool = True, support_percent: float = 18.0, license_percent: float = 22.0) -> dict[str, Any]:
    product = item.get("product", {}) if item else {}
    appliance_count = 2 if ha_pair else 1
    hardware = price_band_base(product) * appliance_count
    annual_support = hardware * (support_percent / 100.0)
    annual_license = hardware * (license_percent / 100.0)
    total = hardware + years * (annual_support + annual_license)
    return {
        "Vendor": item.get("manufacturer", "") if item else "",
        "Model": item.get("model", "") if item else "",
        "Score": item.get("score", 0) if item else 0,
        "Price band": product.get("price_band", "medium"),
        "HA pair": "Yes" if ha_pair else "No",
        "Years": years,
        "Estimated hardware INR": round(hardware),
        "Annual support INR": round(annual_support),
        "Annual license INR": round(annual_license),
        "Estimated TCO INR": round(total),
        "TCO lakh": round(total / 100_000, 2),
    }


def tco_rows(product_rankings: list[dict[str, Any]], years: int = 5, ha_pair: bool = True) -> list[dict[str, Any]]:
    rows = [estimate_tco(item, years=years, ha_pair=ha_pair) for item in product_rankings[:25]]
    return sorted(rows, key=lambda row: (row["Estimated TCO INR"], -float(row.get("Score") or 0)))


def tco_decision_rows(product_rankings: list[dict[str, Any]], years: int = 5, ha_pair: bool = True) -> list[dict[str, Any]]:
    if not product_rankings:
        return []
    eligible = [item for item in product_rankings if item.get("eligible")] or product_rankings
    tco_lookup = {f"{row['Vendor']} {row['Model']}": row for row in tco_rows(eligible, years=years, ha_pair=ha_pair)}
    cheapest_key = min(tco_lookup, key=lambda key: tco_lookup[key]["Estimated TCO INR"])
    performance = max(eligible, key=lambda item: item.get("score_breakdown", {}).get("performance", item.get("score", 0)))
    value = max(
        eligible,
        key=lambda item: float(item.get("score") or 0) / max(1, tco_lookup.get(f"{item['manufacturer']} {item['model']}", {}).get("Estimated TCO INR", 1) / 100_000),
    )
    picks = [("Lowest TCO", cheapest_key), ("Best performance", f"{performance['manufacturer']} {performance['model']}"), ("Best value", f"{value['manufacturer']} {value['model']}")]
    rows = []
    for option, key in picks:
        row = dict(tco_lookup.get(key, {}))
        row["Option"] = option
        rows.append(row)
    return rows
