from __future__ import annotations

import csv
import io
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import fitz
import pandas as pd


STOPWORDS = {
    "the",
    "and",
    "for",
    "with",
    "from",
    "this",
    "that",
    "shall",
    "should",
    "must",
    "will",
    "have",
    "been",
    "into",
    "only",
    "item",
    "items",
    "page",
    "table",
    "section",
    "including",
    "required",
}

BOQ_TERMS = {
    "boq",
    "bill",
    "quantity",
    "quantities",
    "price",
    "schedule",
    "financial",
    "sor",
    "supply",
    "sitc",
    "installation",
    "hardware",
    "software",
    "server",
    "storage",
    "switch",
    "firewall",
    "camera",
    "cctv",
    "ups",
    "rack",
    "license",
    "cable",
    "ofc",
    "conduit",
}

MISSING_ITEM_TERMS = {
    "server",
    "storage",
    "switch",
    "router",
    "firewall",
    "waf",
    "ddos",
    "siem",
    "soar",
    "camera",
    "cctv",
    "ups",
    "battery",
    "rack",
    "packet broker",
    "network tap",
    "load balancer",
    "license",
    "subscription",
    "cable",
    "ofc",
    "conduit",
    "installation",
    "commissioning",
    "amc",
    "maintenance service",
    "engineer",
    "administrator",
    "manpower",
}

NON_ITEM_PHRASES = {
    "purchase preference",
    "public procurement policy",
    "terms and conditions",
    "eligibility criteria",
    "pre-qualification",
    "financial statements",
    "balance sheets",
    "completion certificate",
    "bidder request",
    "bidder is advised",
    "contract process",
    "generic option clause",
    "abbreviations table",
    "date of final issue",
    "payment against",
    "time-barred claims",
    "purchase order",
    "compliance minimum specifications",
    "minimum specifications (document",
    "authorise <bidder",
    "authorize <bidder",
}

QUANTITY_SHAPE_RE = re.compile(
    r"\b(?:qty|quantity)\s*[:=-]?\s*\d+(?:\.\d+)?\b|"
    r"\b\d+(?:\.\d+)?\s*(?:nos?\.?|units?|sets?|lots?|licenses?|users?|months?|years?|appliances?)\b|"
    r"\b(?:supply|procure|provide|install(?:ation)?)\s+(?:of\s+)?\d+(?:\.\d+)?\b",
    re.I,
)

STRUCTURED_BOQ_RE = re.compile(
    r"(?:\|[^|]{1,180}){2,}\|?|"
    r"\b(?:s\.?\s*no\.?|item\s+no\.?|line\s+item)\b.{0,300}\b(?:qty|quantity|uom|unit)\b",
    re.I,
)

METRIC_RE = re.compile(
    r"\b\d+(?:\.\d+)?\s*(?:gbps|tbps|mbps|mpps|tb|gb|mb|pb|pib|core|cores|ports?|mp|kva|kw|va|u|mtr|rmt|km|years?|months?|licenses?|users?)\b",
    re.I,
)


@dataclass
class RagChunk:
    source: str
    locator: str
    text: str
    tokens: set[str]


def normalize_space(value: Any) -> str:
    try:
        if bool(pd.isna(value)):
            return ""
    except (TypeError, ValueError):
        pass
    text = str(value or "").replace("\x00", " ")
    text = re.sub(r"[\x01-\x08\x0b\x0c\x0e-\x1f]", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def tokens(value: Any) -> set[str]:
    return {
        token
        for token in re.findall(r"[a-z0-9][a-z0-9+./-]{2,}", normalize_space(value).lower())
        if token not in STOPWORDS and not token.isdigit()
    }


def split_text(text: str, max_chars: int = 900) -> list[str]:
    clean = normalize_space(text)
    if not clean:
        return []
    parts = re.split(r"(?<=[.;:])\s+|\n+", clean)
    chunks: list[str] = []
    current = ""
    for part in parts:
        part = normalize_space(part)
        if not part:
            continue
        if len(current) + len(part) + 1 > max_chars and current:
            chunks.append(current)
            current = part
        else:
            current = f"{current} {part}".strip()
    if current:
        chunks.append(current)
    return chunks


def chunks_from_pdf(name: str, data: bytes) -> list[RagChunk]:
    chunks: list[RagChunk] = []
    try:
        document = fitz.open(stream=data, filetype="pdf")
    except Exception:
        return chunks
    page_texts: list[str] = []
    for page_index, page in enumerate(document, start=1):
        text = page.get_text("text", sort=True)
        page_texts.append(text)
        for chunk_index, chunk in enumerate(split_text(text), start=1):
            chunk_tokens = tokens(chunk)
            if len(chunk_tokens) < 3:
                continue
            chunks.append(RagChunk(name, f"Page {page_index} Chunk {chunk_index}", chunk[:1200], chunk_tokens))

    force_layout = str(os.getenv("ENABLE_LAYOUT_RAG", "")).strip().lower() in {"1", "true", "yes"}
    if force_layout or len(chunks) < 4:
        try:
            import pymupdf4llm

            max_pages = max(1, int(os.getenv("LAYOUT_RAG_MAX_PAGES", "30")))
            candidate_pages = [
                index
                for index, text in enumerate(page_texts)
                if len(text.strip()) < 100 or any(term in text.lower() for term in BOQ_TERMS)
            ]
            if not candidate_pages:
                candidate_pages = list(range(len(page_texts)))
            candidate_pages = candidate_pages[:max_pages]
            layout_pages = pymupdf4llm.to_markdown(
                document,
                pages=candidate_pages,
                page_chunks=True,
                header=False,
                footer=False,
                use_ocr=True,
                write_images=False,
                show_progress=False,
            )
            for fallback_index, page_chunk in enumerate(layout_pages or []):
                metadata = page_chunk.get("metadata", {}) if isinstance(page_chunk, dict) else {}
                page_number = int(metadata.get("page_number") or (candidate_pages[fallback_index] + 1))
                markdown = page_chunk.get("text", "") if isinstance(page_chunk, dict) else str(page_chunk)
                for chunk_index, chunk in enumerate(split_text(markdown), start=1):
                    chunk_tokens = tokens(chunk)
                    if len(chunk_tokens) >= 3:
                        chunks.append(RagChunk(name, f"Layout Page {page_number} Chunk {chunk_index}", chunk[:1200], chunk_tokens))
        except Exception:
            # The deterministic text path remains available when the optional
            # layout model or OCR engine cannot process a document.
            pass
    return chunks


def chunks_from_tabular(name: str, data: bytes, suffix: str) -> list[RagChunk]:
    chunks: list[RagChunk] = []
    try:
        if suffix == ".csv":
            text = data.decode("utf-8", errors="ignore")
            rows = list(csv.reader(io.StringIO(text)))
            sheets = {"CSV": pd.DataFrame(rows)}
        else:
            sheets = pd.read_excel(io.BytesIO(data), sheet_name=None, header=None)
    except Exception:
        return chunks
    for sheet_name, frame in sheets.items():
        if frame.empty:
            continue
        for start in range(0, len(frame), 12):
            rows = frame.iloc[start : start + 12].astype("object").where(pd.notna(frame.iloc[start : start + 12]), "").astype(str)
            lines = []
            for _, row in rows.iterrows():
                line = " | ".join(normalize_space(value) for value in row.tolist() if normalize_space(value))
                if line:
                    lines.append(line)
            text = " ; ".join(lines)
            chunk_tokens = tokens(text)
            if len(chunk_tokens) < 3:
                continue
            chunks.append(RagChunk(name, f"{sheet_name} rows {start + 1}-{start + len(rows)}", text[:1200], chunk_tokens))
    return chunks


def chunks_from_docx(name: str, data: bytes) -> list[RagChunk]:
    chunks: list[RagChunk] = []
    try:
        from docx import Document

        document = Document(io.BytesIO(data))
    except Exception:
        return chunks
    blocks: list[str] = []
    for paragraph in document.paragraphs:
        text = normalize_space(paragraph.text)
        if text:
            blocks.append(text)
    for table_index, table in enumerate(document.tables, start=1):
        for row_index, table_row in enumerate(table.rows, start=1):
            text = " | ".join(normalize_space(cell.text) for cell in table_row.cells if normalize_space(cell.text))
            if text:
                blocks.append(f"Table {table_index} row {row_index}: {text}")
    for chunk_index, chunk in enumerate(split_text("\n".join(blocks)), start=1):
        chunk_tokens = tokens(chunk)
        if len(chunk_tokens) >= 3:
            chunks.append(RagChunk(name, f"DOCX Chunk {chunk_index}", chunk[:1200], chunk_tokens))
    return chunks


def build_rag_chunks(sources: list[Any], max_chunks: int = 6000) -> list[RagChunk]:
    chunks: list[RagChunk] = []
    for source in sources:
        name = getattr(source, "name", "")
        data = getattr(source, "data", b"")
        suffix = Path(name).suffix.lower()
        if suffix == ".pdf":
            chunks.extend(chunks_from_pdf(name, data))
        elif suffix in {".xlsx", ".xlsm", ".xls", ".csv"}:
            chunks.extend(chunks_from_tabular(name, data, suffix))
        elif suffix == ".docx":
            chunks.extend(chunks_from_docx(name, data))
        if len(chunks) >= max_chunks:
            return chunks[:max_chunks]
    return chunks


def retrieve_chunks(chunks: list[RagChunk], query: str, limit: int = 4) -> list[dict[str, Any]]:
    query_tokens = tokens(query)
    if not query_tokens:
        return []
    scored: list[tuple[float, RagChunk]] = []
    for chunk in chunks:
        overlap = query_tokens & chunk.tokens
        if not overlap:
            continue
        score = len(overlap) * 4.0
        score += min(len(overlap) / max(len(query_tokens), 1), 1.0) * 8.0
        if METRIC_RE.search(chunk.text):
            score += 3.0
        low = chunk.text.lower()
        if any(term in low for term in ["boq", "price schedule", "bill of quantity", "technical specification"]):
            score += 2.0
        scored.append((score, chunk))
    scored.sort(key=lambda item: item[0], reverse=True)
    results = []
    seen: set[tuple[str, str]] = set()
    for score, chunk in scored:
        key = (chunk.source, chunk.locator)
        if key in seen:
            continue
        seen.add(key)
        results.append(
            {
                "RAG Source": chunk.source,
                "RAG Locator": chunk.locator,
                "RAG Score": round(score, 2),
                "RAG Evidence": chunk.text[:700],
            }
        )
        if len(results) >= limit:
            break
    return results


def missing_item_candidates(chunks: list[RagChunk], extracted_texts: list[str], limit: int = 80) -> list[dict[str, Any]]:
    extracted_tokens = [tokens(text) for text in extracted_texts if normalize_space(text)]
    rows: list[dict[str, Any]] = []
    for chunk in chunks:
        low = chunk.text.lower()
        if len(chunk.text) > 500:
            # Page-wide specification and policy blocks are useful retrieval
            # evidence, but they are not reviewable BOQ line candidates.
            continue
        if any(
            phrase in low
            for phrase in [
                "specification of item mentioned",
                "original clause",
                "revised content",
                "clarification",
                "modified as",
                "corrigendum",
                "query response",
                "bidder request",
            ]
        ):
            continue
        if any(phrase in low for phrase in NON_ITEM_PHRASES):
            continue
        if not (chunk.tokens & BOQ_TERMS):
            continue
        if not any(term in low for term in ["boq", "price", "bill of quantity", "schedule", "qty", "quantity", "supply", "sitc"]):
            continue
        has_item_term = any(term in low for term in MISSING_ITEM_TERMS)
        has_quantity_shape = bool(QUANTITY_SHAPE_RE.search(chunk.text))
        has_explicit_boq = any(term in low for term in ["boq", "bill of quantity", "price schedule", "schedule of requirement"])
        has_structured_boq = has_explicit_boq and bool(STRUCTURED_BOQ_RE.search(chunk.text))
        if not has_item_term or not (has_quantity_shape or has_structured_boq):
            continue
        best_overlap = 0.0
        for ext_tokens in extracted_tokens:
            if not ext_tokens:
                continue
            best_overlap = max(best_overlap, len(chunk.tokens & ext_tokens) / max(len(chunk.tokens | ext_tokens), 1))
            if best_overlap >= 0.32:
                break
        if best_overlap >= 0.32:
            continue
        rows.append(
            {
                "Review Type": "Possible missing BOQ/spec item",
                "Source File": chunk.source,
                "Source Location": chunk.locator,
                "Similarity To Extracted Rows": round(best_overlap, 3),
                "Evidence": chunk.text[:900],
            }
        )
        if len(rows) >= limit:
            break
    return rows
