from __future__ import annotations

import re
from pathlib import Path
from typing import Any


MODEL_RE = re.compile(r"\b(?:(?:FG|FWF|FG/FWF)-[A-Z0-9]+(?:-[A-Z0-9]+)?|PA-\d+[A-Z0-9-]*)\b")
THROUGHPUT_RE = re.compile(r"(\d+(?:\.\d+)?(?:\s*/\s*\d+(?:\.\d+)?){0,2})\s*(Gbps|Mbps)", re.I)
SESSION_RE = re.compile(r"(\d+(?:\.\d+)?(?:\s*/\s*\d+(?:\.\d+)?)?)\s*(Million|Mllion|M|K)?", re.I)


def model_names(text: str) -> list[str]:
    names = MODEL_RE.findall(text)
    cleaned = []
    for name in names:
        if name not in cleaned:
            cleaned.append(name)
    return cleaned


def throughput_values(text: str) -> list[float]:
    values = []
    for match in THROUGHPUT_RE.finditer(text):
        raw = match.group(1)
        first_value = float(re.split(r"\s*/\s*", raw)[0])
        unit = match.group(2).lower()
        if unit == "mbps":
            first_value /= 1000
        values.append(first_value)
    return values


def integer_values(text: str) -> list[int]:
    cleaned = text.replace(",", "")
    million_matches = re.findall(r"(\d+(?:\.\d+)?)\s*(Million|Mllion|M)\b", cleaned, flags=re.I)
    if million_matches:
        return [int(float(value) * 1_000_000) for value, _unit in million_matches]

    tokens = re.findall(r"\d+", cleaned)
    values = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if index + 1 < len(tokens) and len(token) <= 3 and len(tokens[index + 1]) == 3:
            values.append(int(token + tokens[index + 1]))
            index += 2
        else:
            values.append(int(token))
            index += 1
    return values


def normalize_row_text(text: str) -> str:
    return " ".join(text.replace("\n", " ").split())


def empty_product(manufacturer: str, model: str, category: str, source_file: str, page: int) -> dict[str, Any]:
    return {
        "manufacturer": manufacturer,
        "model": model,
        "category": category,
        "source_file": source_file,
        "source_url": "",
        "firewall_throughput_gbps": 0,
        "threat_prevention_throughput_gbps": 0,
        "ips_throughput_gbps": 0,
        "vpn_throughput_gbps": 0,
        "concurrent_sessions": 0,
        "new_sessions_per_second": 0,
        "interfaces": [],
        "ha_supported": True,
        "support_in_india": True,
        "centralized_management": True,
        "logging": True,
        "reporting": True,
        "certifications": [],
        "price_band": "medium",
        "verification_status": "Extracted from PDF table",
        "evidence": f"Draft table extraction from {source_file}, page {page}. Review before official use.",
    }


def assign_values(products: list[dict[str, Any]], field: str, values: list[Any]) -> None:
    if len(values) < len(products):
        return
    for product, value in zip(products, values):
        product[field] = value


def row_values_after_label(text: str, labels: list[str]) -> str:
    lower = text.lower()
    positions = [lower.find(label) for label in labels if lower.find(label) >= 0]
    if not positions:
        return text
    start = min(positions)
    label = max((label for label in labels if lower.find(label) == start), key=len)
    return text[start + len(label) :]


def extract_products_from_pdf(pdf_path: Path, manufacturer: str, category: str = "midrange") -> list[dict[str, Any]]:
    import fitz

    document = fitz.open(pdf_path)
    extracted: list[dict[str, Any]] = []

    for page_index in range(document.page_count):
        page = document.load_page(page_index)
        blocks = sorted(page.get_text("blocks"), key=lambda block: (block[1], block[0]))
        current_products: list[dict[str, Any]] = []

        for block in blocks:
            text = normalize_row_text(block[4])
            if not text:
                continue

            names = model_names(text)
            if len(names) >= 2:
                current_products = [
                    empty_product(manufacturer, name, category, pdf_path.name, page_index + 1)
                    for name in names
                ]
                extracted.extend(current_products)
                continue

            if not current_products:
                continue

            lower = text.lower()
            if "firewall throughput" in lower:
                assign_values(current_products, "firewall_throughput_gbps", throughput_values(row_values_after_label(text, ["firewall throughput"])))
            elif "ipsec vpn throughput" in lower or "vpn throughput" in lower:
                assign_values(current_products, "vpn_throughput_gbps", throughput_values(row_values_after_label(text, ["ipsec vpn throughput", "vpn throughput"])))
            elif "ips throughput" in lower and "ssl inspection" not in lower:
                assign_values(current_products, "ips_throughput_gbps", throughput_values(row_values_after_label(text, ["ips throughput"])))
            elif "threat protection throughput" in lower or "threat prevention throughput" in lower:
                assign_values(current_products, "threat_prevention_throughput_gbps", throughput_values(row_values_after_label(text, ["threat protection throughput", "threat prevention throughput"])))
            elif "concurrent sessions" in lower and "ssl vpn" not in lower:
                assign_values(current_products, "concurrent_sessions", integer_values(row_values_after_label(text, ["concurrent sessions"])))
            elif "new sessions/sec" in lower or "new sessions per second" in lower:
                assign_values(current_products, "new_sessions_per_second", integer_values(row_values_after_label(text, ["new sessions/sec", "new sessions per second"])))
            elif lower.startswith("interfaces"):
                for product in current_products:
                    product["interfaces"] = interface_labels(text)

    return dedupe_products(extracted)


def interface_labels(text: str) -> list[str]:
    found = []
    blob = text.lower()
    for label in ["1GE", "10GE", "25GE", "40GE", "100GE"]:
        compact = label.lower()
        spaced = compact.replace("ge", " ge")
        if compact in blob or spaced in blob or compact.replace("ge", "g") in blob:
            found.append(label)
    return found


def dedupe_products(products: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen = set()
    output = []
    for product in products:
        key = (product["manufacturer"], product["model"])
        if key in seen:
            continue
        seen.add(key)
        output.append(product)
    return output
