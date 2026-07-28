from __future__ import annotations

import pandas as pd

from ranker import PERFORMANCE_FIELDS


def manufacturer_score_chart_data(manufacturer_rankings: list[dict]) -> pd.DataFrame:
    return pd.DataFrame(
        [
            {
                "Manufacturer": item["manufacturer"],
                "Score": item["score"],
                "Eligible Products": item["eligible_product_count"],
            }
            for item in manufacturer_rankings
        ]
    )


def product_score_chart_data(product_rankings: list[dict], limit: int = 10) -> pd.DataFrame:
    return pd.DataFrame(
        [
            {
                "Product": f"{item['manufacturer']} {item['model']}",
                "Score": item["score"],
                "Evidence": item["score_breakdown"]["evidence"],
                "Performance": item["score_breakdown"]["performance"],
            }
            for item in product_rankings[:limit]
        ]
    )


def active_product_score_chart_data(product_rankings: list[dict], limit: int = 10) -> pd.DataFrame:
    rows = []
    for item in product_rankings[:limit]:
        breakdown = item.get("score_breakdown", {})
        rows.append(
            {
                "Product": f"{item['manufacturer']} {item['model']}",
                "Score": item["score"],
                "Evidence": breakdown.get("evidence", breakdown.get("source_quality", 0)),
                "Performance": breakdown.get("performance", 0),
                "Data quality": breakdown.get("data_quality", 0),
            }
        )
    return pd.DataFrame(rows)


def active_throughput_chart_data(product_rankings: list[dict], limit: int = 5) -> pd.DataFrame:
    rows = []
    for item in product_rankings[:limit]:
        product = item["product"]
        label = f"{item['manufacturer']} {item['model']}"
        if item.get("hardware_type"):
            metrics = {
                "primary_throughput_gbps": product.get("primary_metric") or "Primary throughput",
                "ssl_bulk_throughput_gbps": "SSL bulk throughput",
                "ssl_inspection_throughput_gbps": "SSL inspection throughput",
                "max_mitigation_throughput_gbps": "Max mitigation throughput",
                "concurrent_sessions": "Concurrent sessions",
                "new_connections_per_second": "New connections/sec",
            }
        else:
            metrics = PERFORMANCE_FIELDS
        for field, metric in metrics.items():
            value = product.get(field, 0)
            if value:
                rows.append({"Product": label, "Metric": metric, "Value": value})
    return pd.DataFrame(rows)


def throughput_chart_data(product_rankings: list[dict], limit: int = 5) -> pd.DataFrame:
    rows = []
    for item in product_rankings[:limit]:
        product = item["product"]
        label = f"{item['manufacturer']} {item['model']}"
        for field, metric in PERFORMANCE_FIELDS.items():
            rows.append({"Product": label, "Metric": metric, "Value": product.get(field, 0)})
    return pd.DataFrame(rows)
