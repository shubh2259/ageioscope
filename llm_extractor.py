from __future__ import annotations

import json
import os
from typing import Any

import pandas as pd

from boq_extractor import DEFAULT_BOQ_COLUMNS, normalize_space


LLM_SYSTEM_PROMPT = """You extract BOQ/procurement line items from Indian RFP text.
Return only valid JSON with a top-level key "rows".
Each row must contain these keys:
S.No, Category, Product / Hardware, Item Description, Specification, Quantity, Unit,
Compliance / Remarks, Source Page, Source Evidence, Extraction Confidence.

Rules:
- Extract hardware/software/security/procurement line items even when the document does not say BOQ.
- Preserve specification details in the Specification field.
- Infer Category conservatively, e.g. Firewall, WAF, Anti-DDoS, Server, Storage, Switch, SIEM, SOAR.
- Do not invent quantities. Leave Quantity blank if not explicit.
- Use Source Page when page numbers are present in the text.
- Keep Source Evidence short and copied from the provided text.
- Mark confidence High only when category, item, spec, and quantity are explicit.
"""


def llm_available(api_key: str | None = None) -> bool:
    return bool(api_key or os.getenv("OPENAI_API_KEY"))


def compact_pages_for_llm(pages_df: pd.DataFrame, max_chars: int = 45000) -> str:
    chunks = []
    used = 0
    if pages_df.empty:
        return ""
    for row in pages_df.to_dict("records"):
        page = row.get("Page", "")
        text = normalize_space(row.get("Text", ""))
        if not text:
            continue
        chunk = f"\n\n[PAGE {page}]\n{text[:6000]}"
        if used + len(chunk) > max_chars:
            break
        chunks.append(chunk)
        used += len(chunk)
    return "".join(chunks)


def coerce_llm_rows(payload: Any) -> pd.DataFrame:
    rows = payload.get("rows", []) if isinstance(payload, dict) else []
    cleaned = []
    for index, row in enumerate(rows, start=1):
        if not isinstance(row, dict):
            continue
        cleaned_row = {column: normalize_space(row.get(column, "")) for column in DEFAULT_BOQ_COLUMNS}
        cleaned_row["S.No"] = cleaned_row.get("S.No") or str(index)
        cleaned_row["Extraction Confidence"] = cleaned_row.get("Extraction Confidence") or "Medium"
        cleaned_row["Compliance / Remarks"] = (
            (cleaned_row.get("Compliance / Remarks") + " | " if cleaned_row.get("Compliance / Remarks") else "")
            + "LLM-assisted extraction; review before final BOQ."
        )
        if cleaned_row["Category"] or cleaned_row["Product / Hardware"] or cleaned_row["Specification"]:
            cleaned.append(cleaned_row)
    return pd.DataFrame(cleaned, columns=DEFAULT_BOQ_COLUMNS)


def extract_boq_with_llm(
    *,
    pages_df: pd.DataFrame,
    api_key: str | None = None,
    model: str = "gpt-4.1-mini",
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Optional OpenAI-based extraction for hard RFPs.

    The import is intentionally inside the function so the app still runs without
    the OpenAI package or an API key.
    """
    api_key = api_key or os.getenv("OPENAI_API_KEY")
    if not api_key:
        return pd.DataFrame(columns=DEFAULT_BOQ_COLUMNS), {"enabled": False, "reason": "OPENAI_API_KEY is not configured."}

    prompt_text = compact_pages_for_llm(pages_df)
    if not prompt_text:
        return pd.DataFrame(columns=DEFAULT_BOQ_COLUMNS), {"enabled": False, "reason": "No page text available for LLM extraction."}

    try:
        from openai import OpenAI
    except Exception as exc:
        return pd.DataFrame(columns=DEFAULT_BOQ_COLUMNS), {"enabled": False, "reason": f"OpenAI SDK is not installed: {exc}"}

    client = OpenAI(api_key=api_key)
    try:
        response = client.responses.create(
            model=model,
            input=[
                {"role": "system", "content": LLM_SYSTEM_PROMPT},
                {"role": "user", "content": prompt_text},
            ],
            temperature=0,
            text={"format": {"type": "json_object"}},
        )
        text = getattr(response, "output_text", "") or ""
    except TypeError:
        response = client.chat.completions.create(
            model=model,
            messages=[
                {"role": "system", "content": LLM_SYSTEM_PROMPT},
                {"role": "user", "content": prompt_text},
            ],
            temperature=0,
            response_format={"type": "json_object"},
        )
        text = response.choices[0].message.content or ""
    payload = json.loads(text)
    frame = coerce_llm_rows(payload)
    return frame, {"enabled": True, "model": model, "rows": len(frame)}
