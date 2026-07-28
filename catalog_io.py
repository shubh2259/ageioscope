from __future__ import annotations

import json
import re
from io import BytesIO
from typing import Any

import pandas as pd


REQUIRED_COLUMNS = [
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
    "centralized_management",
    "logging",
    "reporting",
    "certifications",
    "price_band",
    "source_file",
    "source_url",
    "verification_status",
    "review_status",
    "source_page",
    "source_table",
    "extraction_confidence",
    "evidence",
]

LIST_FIELDS = {"interfaces", "certifications"}
BOOL_FIELDS = {"ha_supported", "support_in_india", "centralized_management", "logging", "reporting"}
NUMERIC_FIELDS = {
    "firewall_throughput_gbps",
    "threat_prevention_throughput_gbps",
    "ips_throughput_gbps",
    "vpn_throughput_gbps",
    "concurrent_sessions",
    "new_sessions_per_second",
}


def split_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    return [item.strip() for item in str(value or "").split(",") if item.strip()]


def parse_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "y", "supported", "available"}


def products_to_dataframe(products: list[dict[str, Any]]) -> pd.DataFrame:
    rows = []
    for product in products:
        row = dict(product)
        for field in LIST_FIELDS:
            row[field] = ", ".join(product.get(field) or [])
        rows.append(row)
    return pd.DataFrame(rows)


def dataframe_to_products(df: pd.DataFrame) -> list[dict[str, Any]]:
    products = []
    for row in df.fillna("").to_dict("records"):
        product = dict(row)
        for field in LIST_FIELDS:
            product[field] = split_list(product.get(field))
        for field in BOOL_FIELDS:
            product[field] = parse_bool(product.get(field))
        for field in NUMERIC_FIELDS:
            try:
                product[field] = float(product.get(field) or 0)
            except (TypeError, ValueError):
                product[field] = 0.0
        products.append(product)
    return products


def parse_catalog_upload(uploaded_file) -> list[dict[str, Any]]:
    filename = uploaded_file.name.lower()
    if filename.endswith(".json"):
        raw = json.loads(uploaded_file.getvalue().decode("utf-8"))
        if isinstance(raw, list):
            return raw
        if isinstance(raw, dict) and isinstance(raw.get("products"), list):
            return raw["products"]
        raise ValueError("JSON catalog must be a list or an object with a 'products' list.")

    if filename.endswith(".csv"):
        frame = pd.read_csv(uploaded_file)
        validate_catalog_frame(frame)
        return dataframe_to_products(frame)

    if filename.endswith((".xlsx", ".xls")):
        frame = pd.read_excel(uploaded_file)
        validate_catalog_frame(frame)
        return dataframe_to_products(frame)

    raise ValueError("Unsupported catalog format. Upload JSON, CSV, or Excel.")


def excel_bytes(sheets: dict[str, pd.DataFrame]) -> bytes:
    output = BytesIO()
    with pd.ExcelWriter(output, engine="openpyxl") as writer:
        for name, frame in sheets.items():
            safe_name = name[:31] or "Sheet"
            safe_frame = frame.copy()
            for column in safe_frame.select_dtypes(include=["object"]).columns:
                safe_frame[column] = safe_frame[column].map(_safe_excel_value)
            safe_frame.to_excel(writer, index=False, sheet_name=safe_name)
    return output.getvalue()


def _safe_excel_value(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    text = value.replace("\x00", " ")
    text = re.sub(r"[\x01-\x08\x0b\x0c\x0e-\x1f]", " ", text)
    if text.lstrip().startswith(("=", "+", "-", "@")):
        text = "'" + text
    return text[:32000]


def validate_catalog_frame(df: pd.DataFrame) -> list[str]:
    missing = [column for column in REQUIRED_COLUMNS if column not in df.columns]
    if missing:
        raise ValueError("Missing required columns: " + ", ".join(missing))
    return []


def catalog_template_dataframe() -> pd.DataFrame:
    return pd.DataFrame(
        [
            {
                "manufacturer": "Example Vendor",
                "model": "Example Firewall 100",
                "category": "midrange",
                "firewall_throughput_gbps": 10,
                "threat_prevention_throughput_gbps": 2,
                "ips_throughput_gbps": 3,
                "vpn_throughput_gbps": 2,
                "concurrent_sessions": 1000000,
                "new_sessions_per_second": 50000,
                "interfaces": "1GE, 10GE",
                "ha_supported": "yes",
                "support_in_india": "yes",
                "centralized_management": "yes",
                "logging": "yes",
                "reporting": "yes",
                "certifications": "Common Criteria",
                "price_band": "medium",
                "source_file": "official-datasheet.pdf",
                "source_url": "https://vendor.example/datasheet",
                "verification_status": "Official source verified",
                "review_status": "Verified",
                "source_page": "3",
                "source_table": "Product specification table",
                "extraction_confidence": "High",
                "evidence": "Page 3, product specification table.",
            }
        ],
        columns=REQUIRED_COLUMNS,
    )
