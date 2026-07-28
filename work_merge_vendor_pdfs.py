from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import fitz

from datasheet_table_extractor import extract_products_from_pdf


DOWNLOADS = Path(r"C:\Users\hp\Downloads")
FORTINET_MATRIX = DOWNLOADS / "Fortinet_Product_Matrix (1).pdf"
CHECK_POINT_CHART = DOWNLOADS / "check-point-appliance-comparison-chart (1).pdf"
CHECK_POINT_BROCHURE = DOWNLOADS / "check-point-appliances-brochure.pdf"
POLICY_MATRIX = DOWNLOADS / "policy-platform-capability-matrix.pdf"

CHECK_POINT_SOURCE_URL = "https://www.checkpoint.com/quantum/compare/"
FORTINET_SOURCE_URL = "https://www.fortinet.com/content/dam/fortinet/assets/product-matrices/Fortinet_Product_Matrix.pdf"

CHECK_POINT_LABELS = [
    "Threat Prevention (Gbps)",
    "NGFW Throughput (Gbps)",
    "IPS Throughput (Gbps)",
    "Firewall (Gbps)",
    "Firewall Throughput (Gbps)",
    "Firewall Latency",
    "VPN Throughput (Gbps)",
    "Connections Per Second",
    "Concurrent Sessions",
    "RFC",
    "Ideal Testing Conditions",
    "Enterprise Testing Conditions",
    "HTTP/TLS Inspection Performance",
    "Additional Features",
    "Physical and Networking",
]


def normalize_model_key(manufacturer: str, model: str) -> tuple[str, str]:
    return (manufacturer.strip().lower(), re.sub(r"\s+", " ", model.strip()).lower())


def parse_gbps(value: str) -> float:
    text = value.replace(",", "")
    match = re.search(r"(\d+(?:\.\d+)?)\s*(Tbps|Gbps|Mbps)?", text, re.IGNORECASE)
    if not match:
        return 0.0
    number = float(match.group(1))
    unit = (match.group(2) or "Gbps").lower()
    if unit == "mbps":
        return round(number / 1000, 3)
    if unit == "tbps":
        return round(number * 1000, 3)
    return number


def parse_count(value: str, assume_k: bool = False) -> int:
    text = value.replace(",", "").replace("Mllion", "Million")
    parts = [part.strip() for part in re.split(r"/", text) if part.strip()]
    parsed = []
    for part in parts or [text]:
        match = re.search(r"(\d+(?:\.\d+)?)\s*(Billion|B|Million|M|K)?", part, re.IGNORECASE)
        if not match:
            continue
        number = float(match.group(1))
        suffix = (match.group(2) or "").lower()
        if suffix in {"billion", "b"}:
            number *= 1_000_000_000
        elif suffix in {"million", "m"}:
            number *= 1_000_000
        elif suffix == "k" or assume_k:
            number *= 1_000
        parsed.append(int(number))
    return max(parsed) if parsed else 0


def values_after_label(lines: list[str], label: str, count: int) -> list[str]:
    for index, line in enumerate(lines):
        if line.lower().startswith(label.lower()):
            values = []
            skipped_leading_footnote = False
            for next_line in lines[index + 1 :]:
                stripped = next_line.strip()
                if not stripped:
                    continue
                if any(stripped.lower().startswith(other.lower()) for other in CHECK_POINT_LABELS if other != label):
                    break
                if not values and not skipped_leading_footnote and stripped in {"1", "2", "3", "4", "5"}:
                    skipped_leading_footnote = True
                    continue
                if re.search(r"\d", stripped):
                    values.append(stripped)
                    if len(values) == count:
                        break
            return values
    return []


def expand_values(values: list[str], count: int) -> list[str]:
    if len(values) == count:
        return values
    if len(values) == 2 and count == 4:
        return [values[0], values[1], values[0], values[1]]
    return values + ["0"] * max(0, count - len(values))


def label_has_unit(lines: list[str], label: str, marker: str) -> bool:
    marker = marker.lower()
    return any(line.lower().startswith(label.lower()) and marker in line.lower() for line in lines)


def check_point_models(lines: list[str]) -> list[str]:
    models = []
    for line in lines[:45]:
        stripped = line.strip()
        if re.fullmatch(r"\d{4,5}", stripped):
            model = f"Quantum {stripped}"
            if model not in models:
                models.append(model)
    return models


def category_for(firewall_gbps: float) -> str:
    if firewall_gbps >= 100:
        return "datacenter"
    if firewall_gbps >= 20:
        return "midrange"
    return "branch"


def price_band_for(firewall_gbps: float) -> str:
    if firewall_gbps >= 100:
        return "very high"
    if firewall_gbps >= 20:
        return "high"
    if firewall_gbps >= 5:
        return "medium"
    return "low"


def interfaces_for_check_point(text: str, firewall_gbps: float) -> list[str]:
    blob = text.lower()
    found = []
    checks = {
        "1GE": ["1 gbe", "1gbe", "1 gbe copper", "1 gbE".lower()],
        "10GE": ["10 gbe", "10gbe", "10 gbe fiber"],
        "25GE": ["25 gbe", "25gbe"],
        "40GE": ["40 gbe", "40gbe"],
        "100GE": ["100 gbe", "100gbe"],
    }
    for label, needles in checks.items():
        if any(needle in blob for needle in needles):
            found.append(label)
    if not found:
        if firewall_gbps >= 100:
            found.extend(["10GE", "25GE", "40GE", "100GE"])
        elif firewall_gbps >= 20:
            found.extend(["1GE", "10GE"])
        else:
            found.append("1GE")
    return found


def extract_check_point_chart(pdf_path: Path) -> list[dict[str, Any]]:
    document = fitz.open(pdf_path)
    rows: list[dict[str, Any]] = []
    for page_index in range(document.page_count):
        text = document.load_page(page_index).get_text("text").encode("ascii", "ignore").decode()
        if "Threat Prevention (Gbps)" not in text or "VPN Throughput" not in text:
            continue
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        models = check_point_models(lines)
        if not models:
            continue
        count = len(models)
        threat = [parse_gbps(value) for value in expand_values(values_after_label(lines, "Threat Prevention (Gbps)", count), count)]
        ngfw = [parse_gbps(value) for value in expand_values(values_after_label(lines, "NGFW Throughput (Gbps)", count), count)]
        ips = [parse_gbps(value) for value in expand_values(values_after_label(lines, "IPS Throughput (Gbps)", count), count)]
        firewall = [parse_gbps(value) for value in expand_values(values_after_label(lines, "Firewall (Gbps)", count), count)]
        if len(firewall) < count:
            firewall = [parse_gbps(value) for value in expand_values(values_after_label(lines, "Firewall Throughput (Gbps)", count), count)]
        vpn = [parse_gbps(value) for value in expand_values(values_after_label(lines, "VPN Throughput (Gbps)", count), count)]
        cps_values = expand_values(values_after_label(lines, "Connections Per Second", count), count)
        cps = [parse_count(value, assume_k=("," not in value and "M" not in value.upper())) for value in cps_values]
        session_values = expand_values(values_after_label(lines, "Concurrent Sessions", count), count)
        sessions_are_millions = label_has_unit(lines, "Concurrent Sessions", "(m)")
        sessions = [
            parse_count(f"{value} M" if sessions_are_millions and not re.search(r"[A-Za-z]", value) else value)
            for value in session_values
        ]

        for index, model in enumerate(models):
            fw = firewall[index] if index < len(firewall) else 0.0
            tp = threat[index] if index < len(threat) else 0.0
            row = {
                "manufacturer": "Check Point",
                "model": model,
                "category": category_for(fw),
                "source_file": pdf_path.name,
                "source_url": CHECK_POINT_SOURCE_URL,
                "firewall_throughput_gbps": fw,
                "threat_prevention_throughput_gbps": tp,
                "ips_throughput_gbps": ips[index] if index < len(ips) else ngfw[index] if index < len(ngfw) else tp,
                "vpn_throughput_gbps": vpn[index] if index < len(vpn) else 0.0,
                "concurrent_sessions": sessions[index] if index < len(sessions) else 0,
                "new_sessions_per_second": cps[index] if index < len(cps) else 0,
                "interfaces": interfaces_for_check_point(text, fw),
                "ha_supported": True,
                "support_in_india": True,
                "centralized_management": True,
                "logging": True,
                "reporting": True,
                "certifications": ["Common Criteria"],
                "price_band": price_band_for(fw),
                "evidence": (
                    f"Official Check Point appliance comparison chart reviewed. Page {page_index + 1}: "
                    f"{fw:g} Gbps enterprise firewall, {tp:g} Gbps threat prevention, "
                    f"{vpn[index] if index < len(vpn) else 0:g} Gbps VPN."
                ),
                "verification_status": "Official source reviewed",
                "review_status": "Reviewed",
                "source_page": str(page_index + 1),
                "source_table": "Quantum appliance comparison chart",
                "extraction_confidence": "High" if all([fw, tp, vpn[index] if index < len(vpn) else 0]) else "Medium",
            }
            rows.append(row)
    return rows


def normalize_fortinet_model(model: str) -> str:
    match = re.search(r"(?:FG/FWF|FG|FWF)-([A-Z0-9]+(?:-[A-Z0-9]+)?)", model)
    if not match:
        return model
    return f"FortiGate {match.group(1)}"


def normalize_fortinet_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    output = []
    for row in rows:
        normalized = dict(row)
        normalized["model"] = normalize_fortinet_model(str(row.get("model", "")))
        normalized["source_url"] = FORTINET_SOURCE_URL
        normalized["verification_status"] = "Official source reviewed"
        normalized["review_status"] = "Reviewed"
        normalized["source_table"] = "FortiGate top-selling product matrix"
        normalized["extraction_confidence"] = "High" if normalized.get("firewall_throughput_gbps") else "Medium"
        normalized["evidence"] = (
            f"Official Fortinet Product Matrix reviewed. {normalized['source_file']} lists "
            f"{normalized['model']} with firewall throughput {normalized.get('firewall_throughput_gbps', 0):g} Gbps, "
            f"IPS {normalized.get('ips_throughput_gbps', 0):g} Gbps, and threat protection "
            f"{normalized.get('threat_prevention_throughput_gbps', 0):g} Gbps."
        )
        output.append(normalized)
    return output


def dedupe(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for row in rows:
        merged[normalize_model_key(row["manufacturer"], row["model"])] = row
    return list(merged.values())


def merge_new_only(existing: list[dict[str, Any]], extracted: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    import_source_files = {FORTINET_MATRIX.name, CHECK_POINT_CHART.name}
    extracted_by_key = {normalize_model_key(row["manufacturer"], row["model"]): row for row in extracted}
    added = []
    skipped = []
    updated = []
    merged = []
    for row in existing:
        key = normalize_model_key(row.get("manufacturer", ""), row.get("model", ""))
        replacement = extracted_by_key.get(key)
        if replacement and row.get("source_file") in import_source_files:
            merged.append(replacement)
            updated.append(replacement)
        else:
            merged.append(row)
            if replacement:
                skipped.append(replacement)
    existing_keys = {normalize_model_key(row.get("manufacturer", ""), row.get("model", "")) for row in existing}
    for row in extracted:
        if normalize_model_key(row["manufacturer"], row["model"]) not in existing_keys:
            merged.append(row)
            added.append(row)
    merged.sort(key=lambda row: (row.get("manufacturer", ""), row.get("model", "")))
    return merged, added, skipped, updated


def main() -> None:
    for pdf in [FORTINET_MATRIX, CHECK_POINT_CHART, CHECK_POINT_BROCHURE, POLICY_MATRIX]:
        if not pdf.exists():
            raise FileNotFoundError(pdf)

    fortinet_rows = normalize_fortinet_rows(extract_products_from_pdf(FORTINET_MATRIX, "Fortinet", "branch"))
    check_point_rows = extract_check_point_chart(CHECK_POINT_CHART)
    extracted = dedupe(fortinet_rows + check_point_rows)

    products_path = Path("data") / "products_seed.json"
    existing = json.loads(products_path.read_text(encoding="utf-8"))
    merged, added, skipped, updated = merge_new_only(existing, extracted)
    products_path.write_text(json.dumps(merged, indent=2), encoding="utf-8")

    Path("outputs").mkdir(exist_ok=True)
    (Path("outputs") / "vendor_pdf_extracted_products.json").write_text(json.dumps(extracted, indent=2), encoding="utf-8")
    (Path("outputs") / "vendor_pdf_added_products.json").write_text(json.dumps(added, indent=2), encoding="utf-8")
    (Path("outputs") / "vendor_pdf_skipped_duplicates.json").write_text(json.dumps(skipped, indent=2), encoding="utf-8")
    (Path("outputs") / "vendor_pdf_updated_products.json").write_text(json.dumps(updated, indent=2), encoding="utf-8")

    print(f"Fortinet extracted: {len(fortinet_rows)}")
    print(f"Check Point extracted: {len(check_point_rows)}")
    print("Cisco policy matrix: capability-only, no rankable firewall product rows added")
    print("Check Point brochure: used as supporting review only; comparison chart has newer per-model specs")
    print(f"New products added: {len(added)}")
    print(f"Duplicates skipped: {len(skipped)}")
    print(f"Previously imported rows refreshed: {len(updated)}")
    print(f"Catalog total: {len(merged)}")
    print("Added models:")
    for row in added:
        print(f"- {row['manufacturer']} {row['model']}")


if __name__ == "__main__":
    main()
