from __future__ import annotations

import re
from io import BytesIO
from typing import Any

import fitz
import pandas as pd


DEFAULT_BOQ_COLUMNS = [
    "S.No",
    "Category",
    "Product / Hardware",
    "Item Description",
    "Specification",
    "Quantity",
    "Unit",
    "Compliance / Remarks",
    "Source Page",
    "Source Evidence",
    "Extraction Confidence",
]

HARDWARE_KEYWORDS = {
    "Firewall": ["firewall", "ngfw", "utm", "unified threat management"],
    "WAF": ["web application firewall", "waf"],
    "Anti-DDoS": ["anti-ddos", "anti ddos", "ddos mitigation", "ddos protection"],
    "NIPS": ["nips", "intrusion prevention", "ips appliance", "network ips"],
    "NDR": ["ndr", "network detection", "network detection and response"],
    "Anti-APT": ["anti-apt", "anti apt", "sandbox", "advanced threat protection"],
    "SIEM": ["siem", "security information and event management"],
    "SOAR": ["soar", "security orchestration"],
    "PAM": ["pam", "privileged access management"],
    "ZTNA": ["ztna", "zero trust network access"],
    "EDR": ["edr", "endpoint detection and response"],
    "SWG": ["swg", "secure web gateway"],
    "Email Security": ["email security", "mail security", "email gateway"],
    "SSL Offloader": ["ssl offload", "ssl visibility", "ssl inspection"],
    "Server": ["server", "rack server", "blade server", "compute node"],
    "Storage": ["storage", "san", "nas", "object storage"],
    "Switch": ["switch", "network switch", "core switch", "access switch"],
    "Router": ["router", "edge router", "wan router"],
    "Rack": ["rack", "network rack", "server rack"],
    "UPS": ["ups", "uninterruptible power", "power backup"],
}

HEADER_ALIASES = {
    "S.No": ["s.no", "s no", "sr no", "serial", "item no", "sl no"],
    "Category": ["category", "type", "solution", "product category"],
    "Product / Hardware": ["product", "hardware", "item", "equipment", "component"],
    "Item Description": ["description", "item description", "particulars", "name of item", "scope"],
    "Specification": ["specification", "technical specification", "minimum specification", "requirement"],
    "Quantity": ["qty", "quantity", "nos", "number", "count"],
    "Unit": ["unit", "uom"],
    "Compliance / Remarks": ["remarks", "compliance", "notes"],
}

BOQ_SECTION_HINTS = [
    "bill of quantity",
    "bill of quantities",
    "boq",
    "schedule of requirement",
    "schedule of requirements",
    "scope of supply",
    "item description",
    "quantity",
    "technical specification",
]

SPEC_HINTS = [
    "minimum",
    "shall",
    "should",
    "must",
    "support",
    "throughput",
    "sessions",
    "ports",
    "interface",
    "cpu",
    "core",
    "ram",
    "memory",
    "storage",
    "redundant",
    "ha",
    "license",
    "subscription",
]


def normalize_space(value: Any) -> str:
    text = str(value or "").replace("\x00", " ")
    text = re.sub(r"[\x01-\x08\x0b\x0c\x0e-\x1f]", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def sanitize_excel_text(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    text = value.replace("\x00", " ")
    text = re.sub(r"[\x01-\x08\x0b\x0c\x0e-\x1f]", " ", text)
    if text.lstrip().startswith(("=", "+", "-", "@")):
        text = "'" + text
    return text[:32000]


def sanitize_excel_frame(frame: pd.DataFrame) -> pd.DataFrame:
    if frame is None or frame.empty:
        return pd.DataFrame() if frame is None else frame
    cleaned = frame.copy()
    object_columns = cleaned.select_dtypes(include=["object"]).columns
    for column in object_columns:
        cleaned[column] = cleaned[column].map(sanitize_excel_text)
    return cleaned


def canonical_category(text: str) -> str:
    blob = text.lower()
    for category, keywords in HARDWARE_KEYWORDS.items():
        if any(keyword in blob for keyword in keywords):
            return category
    return ""


def looks_like_boq_context(text: str) -> bool:
    blob = text.lower()
    return any(hint in blob for hint in BOQ_SECTION_HINTS)


def confidence_for_row(row: dict[str, Any]) -> str:
    score = 0
    if row.get("Category"):
        score += 2
    if row.get("Product / Hardware"):
        score += 1
    if row.get("Specification"):
        score += 2
    if row.get("Quantity"):
        score += 1
    if row.get("Source Evidence"):
        score += 1
    if score >= 6:
        return "High"
    if score >= 4:
        return "Medium"
    return "Low"


def split_quantity(text: str) -> tuple[str, str]:
    match = re.search(r"\b(?:qty|quantity)\s*[:\-]?\s*(\d+(?:\.\d+)?)\s*(nos\.?|numbers?|units?|sets?|licenses?|appliances?|pairs?)?\b", text, re.I)
    if not match:
        match = re.search(r"\b(\d+(?:\.\d+)?)\s+(nos\.?|numbers?|units?|sets?|licenses?|appliances?|pairs?)\b", text, re.I)
    if not match:
        return "", ""
    return match.group(1), normalize_space(match.group(2) or "")


def best_header_mapping(headers: list[str]) -> dict[int, str]:
    mapping: dict[int, str] = {}
    for index, header in enumerate(headers):
        normalized = normalize_space(header).lower()
        for canonical, aliases in HEADER_ALIASES.items():
            if normalized == canonical.lower() or any(alias in normalized for alias in aliases):
                mapping[index] = canonical
                break
    return mapping


def row_from_table_values(values: list[str], page_number: int, section_context: str) -> dict[str, Any] | None:
    cleaned = [normalize_space(value) for value in values]
    if not any(cleaned):
        return None

    header_mapping = best_header_mapping(cleaned)
    if len(header_mapping) >= 2:
        return None

    row = {column: "" for column in DEFAULT_BOQ_COLUMNS}
    row["Source Page"] = page_number
    row["Source Evidence"] = " | ".join(value for value in cleaned if value)[:600]

    joined = " ".join(cleaned)
    row["Category"] = canonical_category(joined) or canonical_category(section_context)

    # If the table had recognizable headers on the previous row this function is
    # still useful as a fallback. For unstructured rows, infer common positions.
    if len(cleaned) >= 1:
        row["S.No"] = cleaned[0] if re.fullmatch(r"\d+[.)]?", cleaned[0]) else ""
    if len(cleaned) >= 2:
        row["Product / Hardware"] = cleaned[1] if row["S.No"] else cleaned[0]
    if len(cleaned) >= 3:
        row["Item Description"] = cleaned[2] if row["S.No"] else cleaned[1]
    if len(cleaned) >= 4:
        row["Specification"] = " ".join(cleaned[3:-2] if len(cleaned) > 5 else cleaned[2:])
    else:
        row["Specification"] = joined

    qty, unit = split_quantity(joined)
    row["Quantity"] = qty
    row["Unit"] = unit
    if not row["Product / Hardware"]:
        row["Product / Hardware"] = row["Category"]
    row["Extraction Confidence"] = confidence_for_row(row)
    return row if row["Category"] or looks_like_boq_context(section_context + " " + joined) else None


def rows_from_tables(page: fitz.Page, page_number: int) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        tables = page.find_tables()
    except Exception:
        return rows

    page_context = normalize_space(page.get_text("text")[:1500])
    for table in getattr(tables, "tables", []):
        extracted = table.extract()
        if not extracted:
            continue
        header_mapping: dict[int, str] = {}
        for raw_row in extracted:
            values = [normalize_space(value) for value in raw_row]
            if not any(values):
                continue
            possible_mapping = best_header_mapping(values)
            if len(possible_mapping) >= 2:
                header_mapping = possible_mapping
                continue
            if header_mapping:
                row = {column: "" for column in DEFAULT_BOQ_COLUMNS}
                row["Source Page"] = page_number
                row["Source Evidence"] = " | ".join(value for value in values if value)[:600]
                for index, canonical in header_mapping.items():
                    if index < len(values):
                        row[canonical] = values[index]
                joined = " ".join(values)
                row["Category"] = row["Category"] or canonical_category(joined) or canonical_category(page_context)
                row["Product / Hardware"] = row["Product / Hardware"] or row["Category"]
                if not row["Quantity"]:
                    qty, unit = split_quantity(joined)
                    row["Quantity"] = qty
                    row["Unit"] = row["Unit"] or unit
                row["Extraction Confidence"] = confidence_for_row(row)
            else:
                row = row_from_table_values(values, page_number, page_context)
            if row:
                rows.append(row)
    return rows


def rows_from_text(text: str, page_number: int) -> list[dict[str, Any]]:
    lines = [normalize_space(line) for line in text.splitlines()]
    lines = [line for line in lines if len(line) >= 12]
    rows: list[dict[str, Any]] = []
    current_section = ""
    in_boq_area = False

    for index, line in enumerate(lines):
        lower = line.lower()
        if looks_like_boq_context(line):
            current_section = line
            in_boq_area = True
            continue
        if re.match(r"^\d+(\.\d+)*\s+[A-Z].{8,}$", line):
            current_section = line
            in_boq_area = looks_like_boq_context(line) or in_boq_area

        category = canonical_category(line) or canonical_category(current_section)
        has_spec = any(hint in lower for hint in SPEC_HINTS)
        has_qty = bool(re.search(r"\bqty\b|\bquantity\b|\b\d+\s*(nos|units|licenses|appliances|sets)\b", lower))
        numbered_item = bool(re.match(r"^\s*(\d+[.)]|\d+\.\d+)\s+", line))

        if not category and not (in_boq_area and (has_qty or has_spec or numbered_item)):
            continue
        if not (category or has_qty or has_spec):
            continue

        window = " ".join(lines[index : min(index + 4, len(lines))])
        qty, unit = split_quantity(window)
        row = {column: "" for column in DEFAULT_BOQ_COLUMNS}
        row["S.No"] = re.match(r"^\s*([\d.]+)[.)]?", line).group(1) if re.match(r"^\s*([\d.]+)[.)]?", line) else ""
        row["Category"] = category
        row["Product / Hardware"] = category or "Hardware item"
        row["Item Description"] = line[:300]
        row["Specification"] = window[:900]
        row["Quantity"] = qty
        row["Unit"] = unit
        row["Compliance / Remarks"] = "Extracted from text; review against original RFP."
        row["Source Page"] = page_number
        row["Source Evidence"] = window[:600]
        row["Extraction Confidence"] = confidence_for_row(row)
        rows.append(row)

    return rows


def merge_duplicate_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    for row in rows:
        key = (
            normalize_space(row.get("Category")).lower(),
            normalize_space(row.get("Product / Hardware")).lower(),
            normalize_space(row.get("Specification"))[:120].lower(),
            str(row.get("Source Page", "")),
        )
        if key in seen:
            continue
        seen.add(key)
        row = dict(row)
        row["S.No"] = row.get("S.No") or len(merged) + 1
        row["Extraction Confidence"] = row.get("Extraction Confidence") or confidence_for_row(row)
        merged.append(row)
    return merged


def extract_boq_from_pdf_bytes(pdf_bytes: bytes) -> tuple[pd.DataFrame, dict[str, Any]]:
    document = fitz.open(stream=pdf_bytes, filetype="pdf")
    all_rows: list[dict[str, Any]] = []
    pages_with_rows: set[int] = set()
    for page_index, page in enumerate(document):
        page_number = page_index + 1
        table_rows = rows_from_tables(page, page_number)
        text_rows = rows_from_text(page.get_text("text"), page_number)
        page_rows = table_rows + text_rows
        if page_rows:
            pages_with_rows.add(page_number)
        all_rows.extend(page_rows)

    rows = merge_duplicate_rows(all_rows)
    frame = pd.DataFrame(rows, columns=DEFAULT_BOQ_COLUMNS)
    diagnostics = {
        "page_count": document.page_count,
        "rows": len(frame),
        "pages_with_boq_hits": sorted(pages_with_rows),
        "categories": sorted([value for value in frame.get("Category", pd.Series(dtype=str)).dropna().unique().tolist() if value]),
        "high_confidence_rows": int((frame.get("Extraction Confidence", pd.Series(dtype=str)) == "High").sum()) if not frame.empty else 0,
        "medium_confidence_rows": int((frame.get("Extraction Confidence", pd.Series(dtype=str)) == "Medium").sum()) if not frame.empty else 0,
        "low_confidence_rows": int((frame.get("Extraction Confidence", pd.Series(dtype=str)) == "Low").sum()) if not frame.empty else 0,
    }
    return frame, diagnostics


def page_text_rows(document: fitz.Document) -> pd.DataFrame:
    rows = []
    for page_index, page in enumerate(document):
        page_number = page_index + 1
        text = normalize_space(page.get_text("text"))
        rows.append(
            {
                "Page": page_number,
                "Characters": len(text),
                "Words": len(text.split()),
                "Text": text,
            }
        )
    return pd.DataFrame(rows, columns=["Page", "Characters", "Words", "Text"])


def table_inventory_rows(document: fitz.Document) -> tuple[pd.DataFrame, pd.DataFrame]:
    table_rows = []
    cell_rows = []
    for page_index, page in enumerate(document):
        page_number = page_index + 1
        try:
            tables = page.find_tables()
        except Exception:
            continue
        for table_index, table in enumerate(getattr(tables, "tables", []), start=1):
            extracted = table.extract() or []
            row_count = len(extracted)
            column_count = max((len(row) for row in extracted), default=0)
            table_rows.append(
                {
                    "Page": page_number,
                    "Table": table_index,
                    "Rows": row_count,
                    "Columns": column_count,
                    "Preview": " | ".join(normalize_space(value) for row in extracted[:3] for value in row if normalize_space(value))[:700],
                }
            )
            for row_index, raw_row in enumerate(extracted, start=1):
                values = [normalize_space(value) for value in raw_row]
                cell_rows.append(
                    {
                        "Page": page_number,
                        "Table": table_index,
                        "Row": row_index,
                        "Joined Row": " | ".join(value for value in values if value),
                        **{f"Column {index + 1}": value for index, value in enumerate(values)},
                    }
                )
    return pd.DataFrame(table_rows), pd.DataFrame(cell_rows)


def requirement_clause_rows(document: fitz.Document) -> pd.DataFrame:
    rows = []
    clause_pattern = re.compile(
        r"(^|\s)(\d+(?:\.\d+){0,5}|[a-z]\)|[ivxlcdm]+\))\s+(.{20,})",
        re.I,
    )
    requirement_words = {
        "shall",
        "must",
        "should",
        "required",
        "minimum",
        "support",
        "provide",
        "supply",
        "install",
        "commission",
        "warranty",
        "license",
        "compliance",
    }
    for page_index, page in enumerate(document):
        page_number = page_index + 1
        lines = [normalize_space(line) for line in page.get_text("text").splitlines()]
        lines = [line for line in lines if len(line) >= 20]
        for line in lines:
            lower = line.lower()
            has_requirement_word = any(word in lower for word in requirement_words)
            numbered = clause_pattern.search(line)
            if not has_requirement_word and not numbered:
                continue
            category = canonical_category(line)
            rows.append(
                {
                    "Page": page_number,
                    "Clause No": numbered.group(2) if numbered else "",
                    "Category": category,
                    "Requirement Text": line[:1500],
                    "Signal": "Numbered clause" if numbered else "Requirement language",
                }
            )
    return pd.DataFrame(rows, columns=["Page", "Clause No", "Category", "Requirement Text", "Signal"])


def key_value_rows(document: fitz.Document) -> pd.DataFrame:
    rows = []
    for page_index, page in enumerate(document):
        page_number = page_index + 1
        lines = [normalize_space(line) for line in page.get_text("text").splitlines()]
        for line in lines:
            if len(line) < 5 or len(line) > 500:
                continue
            match = re.match(r"^([^:]{2,90})\s*:\s*(.{1,350})$", line)
            if not match:
                match = re.match(r"^(.{2,90}?)\s{2,}(.{1,350})$", line)
            if not match:
                continue
            key = normalize_space(match.group(1))
            value = normalize_space(match.group(2))
            if not key or not value:
                continue
            rows.append(
                {
                    "Page": page_number,
                    "Key": key,
                    "Value": value,
                    "Category": canonical_category(key + " " + value),
                    "Evidence": line,
                }
            )
    return pd.DataFrame(rows, columns=["Page", "Key", "Value", "Category", "Evidence"])


def hardware_mention_rows(document: fitz.Document) -> pd.DataFrame:
    rows = []
    for page_index, page in enumerate(document):
        page_number = page_index + 1
        lines = [normalize_space(line) for line in page.get_text("text").splitlines()]
        lines = [line for line in lines if line]
        for index, line in enumerate(lines):
            category = canonical_category(line)
            if not category:
                continue
            start = max(0, index - 1)
            end = min(len(lines), index + 3)
            context = " ".join(lines[start:end])
            rows.append(
                {
                    "Page": page_number,
                    "Category": category,
                    "Line": line[:500],
                    "Context": context[:1200],
                    "Quantity": split_quantity(context)[0],
                    "Unit": split_quantity(context)[1],
                }
            )
    return pd.DataFrame(rows, columns=["Page", "Category", "Line", "Context", "Quantity", "Unit"])


def extraction_summary(
    *,
    document: fitz.Document,
    boq_df: pd.DataFrame,
    tables_df: pd.DataFrame,
    clauses_df: pd.DataFrame,
    key_values_df: pd.DataFrame,
    hardware_mentions_df: pd.DataFrame,
) -> dict[str, Any]:
    categories = sorted(
        {
            str(value)
            for frame in (boq_df, clauses_df, key_values_df, hardware_mentions_df)
            if "Category" in frame.columns
            for value in frame["Category"].dropna().tolist()
            if str(value).strip()
        }
    )
    return {
        "page_count": document.page_count,
        "boq_rows": len(boq_df),
        "tables_detected": len(tables_df),
        "requirement_clauses": len(clauses_df),
        "key_value_pairs": len(key_values_df),
        "hardware_mentions": len(hardware_mentions_df),
        "categories_detected": ", ".join(categories),
        "extraction_note": "Review low-confidence rows against the original RFP before using the BOQ commercially.",
    }


def extract_complete_rfp_details_from_pdf_bytes(pdf_bytes: bytes) -> tuple[dict[str, pd.DataFrame], dict[str, Any]]:
    document = fitz.open(stream=pdf_bytes, filetype="pdf")
    boq_df, boq_diagnostics = extract_boq_from_pdf_bytes(pdf_bytes)
    pages_df = page_text_rows(document)
    tables_df, table_cells_df = table_inventory_rows(document)
    clauses_df = requirement_clause_rows(document)
    key_values_df = key_value_rows(document)
    hardware_mentions_df = hardware_mention_rows(document)
    summary = extraction_summary(
        document=document,
        boq_df=boq_df,
        tables_df=tables_df,
        clauses_df=clauses_df,
        key_values_df=key_values_df,
        hardware_mentions_df=hardware_mentions_df,
    )
    summary.update({f"boq_{key}": value for key, value in boq_diagnostics.items() if key != "categories"})
    sheets = {
        "Extraction Summary": pd.DataFrame([summary]),
        "BOQ": boq_df,
        "Requirement Clauses": clauses_df,
        "Hardware Mentions": hardware_mentions_df,
        "Key Value Pairs": key_values_df,
        "Tables": tables_df,
        "Table Rows": table_cells_df,
        "Page Text": pages_df,
    }
    return sheets, summary


def parse_custom_columns(value: str) -> list[str]:
    columns = [normalize_space(part) for part in re.split(r"[\n,]+", value or "") if normalize_space(part)]
    return columns or DEFAULT_BOQ_COLUMNS


def shape_boq_for_columns(frame: pd.DataFrame, columns: list[str]) -> pd.DataFrame:
    if frame.empty:
        return pd.DataFrame(columns=columns)
    aliases = {column.lower(): column for column in DEFAULT_BOQ_COLUMNS}
    shaped = pd.DataFrame()
    for requested in columns:
        canonical = aliases.get(requested.lower())
        if canonical and canonical in frame.columns:
            shaped[requested] = frame[canonical]
        else:
            matched = next((source for source in DEFAULT_BOQ_COLUMNS if requested.lower() in source.lower() or source.lower() in requested.lower()), "")
            shaped[requested] = frame[matched] if matched and matched in frame.columns else ""
    return shaped


def boq_excel_bytes(frame: pd.DataFrame, diagnostics: dict[str, Any], columns: list[str] | None = None) -> bytes:
    requested_columns = columns or DEFAULT_BOQ_COLUMNS
    shaped = frame[requested_columns] if set(requested_columns).issubset(frame.columns) else shape_boq_for_columns(frame, requested_columns)
    output = BytesIO()
    with pd.ExcelWriter(output, engine="openpyxl") as writer:
        sanitize_excel_frame(shaped).to_excel(writer, index=False, sheet_name="BOQ")
        sanitize_excel_frame(pd.DataFrame([diagnostics])).to_excel(writer, index=False, sheet_name="BOQ Diagnostics")
    return output.getvalue()


def rfp_extraction_excel_bytes(sheets: dict[str, pd.DataFrame]) -> bytes:
    output = BytesIO()
    with pd.ExcelWriter(output, engine="openpyxl") as writer:
        for name, frame in sheets.items():
            safe_name = name[:31] or "Sheet"
            sanitize_excel_frame(frame).to_excel(writer, index=False, sheet_name=safe_name)
    return output.getvalue()
