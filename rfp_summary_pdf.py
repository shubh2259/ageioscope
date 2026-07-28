from __future__ import annotations

import io
import re
from collections import Counter
from pathlib import Path
from textwrap import wrap
from typing import Any

import fitz
import pandas as pd

from scm_boq_builder import SourceFile, expand_sources, normalize_space


SUMMARY_TERMS = {
    "boq": "BOQ / commercial schedule",
    "bill of quantity": "BOQ / commercial schedule",
    "price schedule": "price schedule",
    "financial bid": "financial bid",
    "technical specification": "technical specification",
    "scope of work": "scope of work",
    "firewall": "firewall",
    "waf": "WAF",
    "anti-ddos": "Anti-DDoS",
    "ddos": "Anti-DDoS",
    "siem": "SIEM",
    "soar": "SOAR",
    "switch": "switch",
    "router": "router",
    "server": "server",
    "storage": "storage",
    "cctv": "CCTV",
    "camera": "camera",
    "ups": "UPS",
    "rack": "rack",
    "license": "license",
}

KEY_LINE_PATTERNS = [
    r"\b(?:bid|tender|gem)\s*(?:no|number|id)\b.{0,140}",
    r"\b(?:scope of work|technical specification|bill of quantity|price schedule)\b.{0,180}",
    r"\b(?:firewall|waf|anti[- ]?ddos|siem|soar|switch|router|server|storage|cctv|camera|ups|rack|license)\b.{0,180}",
    r"\b\d+(?:\.\d+)?\s*(?:gbps|tbps|tb|gb|pb|pib|ports?|cameras?|licenses?|users?|kva|kw|u|mtr|km)\b.{0,160}",
]


def _source_text(source: SourceFile, max_pages: int = 35, max_chars: int = 50000) -> tuple[str, dict[str, Any]]:
    suffix = Path(source.name).suffix.lower()
    details: dict[str, Any] = {"Source": source.name, "Type": suffix or "unknown", "Text Chars": 0, "Pages/Rows": ""}
    text = ""
    try:
        if suffix == ".pdf":
            doc = fitz.open(stream=source.data, filetype="pdf")
            details["Pages/Rows"] = doc.page_count
            pieces = []
            for page_index in range(min(doc.page_count, max_pages)):
                page_text = normalize_space(doc.load_page(page_index).get_text("text"))
                if page_text:
                    pieces.append(f"Page {page_index + 1}: {page_text}")
                if sum(len(piece) for piece in pieces) >= max_chars:
                    break
            text = "\n".join(pieces)
            doc.close()
        elif suffix in {".xlsx", ".xlsm", ".xls", ".csv"}:
            if suffix == ".csv":
                raw = source.data.decode("utf-8-sig", errors="ignore")
                text = raw[:max_chars]
                details["Pages/Rows"] = len(raw.splitlines())
            else:
                sheets = pd.read_excel(io.BytesIO(source.data), sheet_name=None, header=None)
                rows = []
                for sheet_name, frame in sheets.items():
                    sample = frame.head(80).fillna("").astype(str)
                    rows.append(f"Sheet {sheet_name}:")
                    for _, row in sample.iterrows():
                        line = " | ".join(normalize_space(value) for value in row.tolist() if normalize_space(value))
                        if line:
                            rows.append(line)
                    if len("\n".join(rows)) >= max_chars:
                        break
                text = "\n".join(rows)[:max_chars]
                details["Pages/Rows"] = sum(len(frame) for frame in sheets.values())
        elif suffix == ".docx":
            from docx import Document

            document = Document(io.BytesIO(source.data))
            blocks = [normalize_space(paragraph.text) for paragraph in document.paragraphs if normalize_space(paragraph.text)]
            details["Pages/Rows"] = len(blocks)
            text = "\n".join(blocks)[:max_chars]
    except Exception as exc:
        details["Status"] = f"Summary text failed: {exc}"
    details["Text Chars"] = len(text)
    return text, details


def _key_lines(text: str, limit: int = 12) -> list[str]:
    lines = []
    seen = set()
    compact = normalize_space(text)
    for pattern in KEY_LINE_PATTERNS:
        for match in re.finditer(pattern, compact, flags=re.I):
            line = normalize_space(match.group(0)).strip(" -:;,.")
            key = line.lower()[:120]
            if len(line) >= 18 and key not in seen:
                seen.add(key)
                lines.append(line[:260])
                if len(lines) >= limit:
                    return lines
    return lines


def build_rfp_summary_data(
    sources: list[SourceFile],
    ready_df: pd.DataFrame | None = None,
    diagnostics: pd.DataFrame | None = None,
    quality_report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    expanded, expand_diagnostics = expand_sources(sources)
    inventory = []
    text_parts = []
    for source in expanded[:120]:
        text, details = _source_text(source)
        inventory.append(details)
        if text:
            text_parts.append(text)
    combined_text = "\n".join(text_parts)
    lower = combined_text.lower()
    term_counts = Counter()
    for term, label in SUMMARY_TERMS.items():
        count = lower.count(term)
        if count:
            term_counts[label] += count
    source_types = Counter(Path(source.name).suffix.lower() or "unknown" for source in expanded)
    rows: list[dict[str, Any]] = []
    if ready_df is not None and not ready_df.empty:
        for _, row in ready_df.head(30).iterrows():
            rows.append(
                {
                    "Sr": str(len(rows) + 1),
                    "Item": normalize_space(row.get("Particulars"))[:180],
                    "Qty": normalize_space(row.get("Qty")),
                    "UOM": normalize_space(row.get("UOM")),
                    "Category": normalize_space(row.get("Category")),
                }
            )
    warning_rows = []
    if diagnostics is not None and not diagnostics.empty and "Status" in diagnostics.columns:
        for _, row in diagnostics.tail(40).iterrows():
            status = normalize_space(row.get("Status"))
            if any(token in status.lower() for token in ["failed", "skipped", "missing", "no extracted", "blocked"]):
                warning_rows.append(
                    {
                        "Source": normalize_space(row.get("Source")),
                        "Status": status,
                        "Details": normalize_space(row.get("Details") or row.get("Candidate") or row.get("Evidence"))[:260],
                    }
                )
    return {
        "source_count": len(expanded),
        "source_types": dict(source_types),
        "inventory": inventory,
        "expand_diagnostics": expand_diagnostics,
        "top_terms": term_counts.most_common(20),
        "key_lines": _key_lines(combined_text),
        "boq_preview_rows": rows,
        "quality_report": quality_report or {},
        "warning_rows": warning_rows[:25],
    }


def _add_page_header(page, title: str) -> None:
    page.draw_rect((0, 0, 595, 64), fill=(0.06, 0.12, 0.23), color=(0.06, 0.12, 0.23))
    page.insert_text((36, 39), title, fontsize=16, color=(1, 1, 1))


def _write_wrapped(page, text: Any, x: float, y: float, size: int = 9, width: int = 94, line_gap: float = 12) -> float:
    for paragraph in str(text or "").splitlines() or [""]:
        for line in wrap(paragraph, width=width) or [""]:
            if y > 790:
                return y
            page.insert_text((x, y), line, fontsize=size)
            y += line_gap
    return y


def _new_page(doc, title: str):
    page = doc.new_page()
    _add_page_header(page, title)
    return page


def build_rfp_summary_pdf_bytes(
    sources: list[SourceFile],
    ready_df: pd.DataFrame | None = None,
    diagnostics: pd.DataFrame | None = None,
    quality_report: dict[str, Any] | None = None,
    title: str = "RFP Summary Report",
) -> bytes:
    data = build_rfp_summary_data(sources, ready_df, diagnostics, quality_report)
    doc = fitz.open()

    page = _new_page(doc, title)
    page.draw_circle((520, 58), 88, color=(0.10, 0.40, 0.82), fill=(0.10, 0.40, 0.82))
    page.insert_text((36, 115), "Executive Summary", fontsize=20)
    y = 150
    quality = data["quality_report"]
    summary_rows = [
        ("Uploaded/expanded sources", data["source_count"]),
        ("Source types", ", ".join(f"{key}: {value}" for key, value in data["source_types"].items()) or "Not available"),
        ("SCM status", quality.get("Status", "Not generated")),
        ("SCM confidence", quality.get("Confidence", "Not generated")),
        ("Final SCM rows", quality.get("Final Rows", "Not generated")),
        ("Raw candidates", quality.get("Raw Candidate Rows", "Not generated")),
    ]
    for label, value in summary_rows:
        page.insert_text((48, y), f"{label}:", fontsize=10, color=(0.27, 0.32, 0.40))
        y = _write_wrapped(page, value, 195, y, size=10, width=62, line_gap=13)
        y += 6
    y += 10
    page.insert_text((48, y), "Recommended Action", fontsize=14)
    y += 18
    y = _write_wrapped(page, quality.get("Recommended Action", "Review extracted requirements, BOQ rows, and source evidence before procurement use."), 54, y, size=9, width=88)
    y += 12
    if quality.get("Issues"):
        page.insert_text((48, y), "Risk Notes", fontsize=14)
        y += 18
        _write_wrapped(page, quality.get("Issues"), 54, y, size=9, width=88)

    page = _new_page(doc, "Detected Content")
    y = 90
    page.insert_text((36, y), "Top Detected Topics", fontsize=15)
    y += 22
    if data["top_terms"]:
        for label, count in data["top_terms"][:12]:
            y = _write_wrapped(page, f"- {label}: {count} mention(s)", 48, y, size=10, width=86)
    else:
        y = _write_wrapped(page, "No strong procurement topics detected in readable text.", 48, y, size=10, width=86)
    y += 14
    page.insert_text((36, y), "Important Lines", fontsize=15)
    y += 22
    for line in data["key_lines"] or ["No key requirement lines detected from readable text."]:
        line_count = max(1, len(wrap(f"- {line}", width=92)))
        if y + (line_count * 11) > 770:
            page = _new_page(doc, "Detected Content Continued")
            y = 90
        y = _write_wrapped(page, f"- {line}", 48, y, size=8.5, width=92, line_gap=11)

    page = _new_page(doc, "BOQ / SCM Preview")
    y = 90
    if data["boq_preview_rows"]:
        headers = ["Sr", "Item", "Qty", "UOM", "Category"]
        col_x = [36, 70, 365, 415, 465]
        for x, header in zip(col_x, headers):
            page.insert_text((x, y), header, fontsize=8, color=(0.08, 0.20, 0.40))
        y += 14
        for row in data["boq_preview_rows"][:28]:
            page.insert_text((36, y), str(row["Sr"])[:5], fontsize=7.5)
            page.insert_text((70, y), str(row["Item"])[:62], fontsize=7.5)
            page.insert_text((365, y), str(row["Qty"])[:10], fontsize=7.5)
            page.insert_text((415, y), str(row["UOM"])[:10], fontsize=7.5)
            page.insert_text((465, y), str(row["Category"])[:28], fontsize=7.0)
            y += 16
            if y > 780:
                break
    else:
        _write_wrapped(page, "No final SCM BOQ rows were supplied to the summary builder. Build the SCM workbook to enrich this report with BOQ rows.", 44, y)

    page = _new_page(doc, "Source Inventory And Warnings")
    y = 90
    page.insert_text((36, y), "Source Inventory", fontsize=15)
    y += 22
    for item in data["inventory"][:35]:
        line = f"- {item.get('Source')} | {item.get('Type')} | pages/rows: {item.get('Pages/Rows')} | text chars: {item.get('Text Chars')}"
        y = _write_wrapped(page, line, 48, y, size=8, width=94, line_gap=10)
        if y > 760:
            page = _new_page(doc, "Source Inventory Continued")
            y = 90
    if data["warning_rows"]:
        if y > 650:
            page = _new_page(doc, "Warnings")
            y = 90
        y += 16
        page.insert_text((36, y), "Warnings / Review Queue", fontsize=15)
        y += 22
        for row in data["warning_rows"]:
            y = _write_wrapped(page, f"- {row['Source']}: {row['Status']} {row['Details']}", 48, y, size=8.5, width=92, line_gap=11)
            if y > 760:
                page = _new_page(doc, "Warnings Continued")
                y = 90

    output = doc.tobytes()
    doc.close()
    return output
