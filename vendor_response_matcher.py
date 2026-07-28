from __future__ import annotations

import re
from typing import Any

import pandas as pd


def _norm(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "").strip().lower())


def _find_col(columns: list[str], names: list[str]) -> str | None:
    normalized = {_norm(col): col for col in columns}
    for name in names:
        if _norm(name) in normalized:
            return normalized[_norm(name)]
    for col in columns:
        low = _norm(col)
        if any(name in low for name in names):
            return col
    return None


def load_vendor_response(uploaded_file) -> pd.DataFrame:
    name = str(getattr(uploaded_file, "name", "")).lower()
    if name.endswith(".csv"):
        return pd.read_csv(uploaded_file)
    return pd.read_excel(uploaded_file)


def match_vendor_response(response_df: pd.DataFrame, clause_rows: list[dict[str, Any]]) -> pd.DataFrame:
    if response_df is None or response_df.empty:
        return pd.DataFrame()
    columns = list(response_df.columns)
    req_col = _find_col(columns, ["requirement", "clause", "specification", "item"])
    offered_col = _find_col(columns, ["offered value", "offered", "response", "compliance", "answer"])
    compliant_col = _find_col(columns, ["compliant", "compliance yes/no", "yes/no"])
    model_col = _find_col(columns, ["offered model", "model"])
    evidence_col = _find_col(columns, ["evidence", "page", "url", "datasheet"])
    if not req_col:
        return pd.DataFrame([{"Issue": "Could not find a Requirement/Clause column in vendor response."}])

    response_records = []
    for _, row in response_df.iterrows():
        text = _norm(row.get(req_col, ""))
        tokens = set(re.findall(r"[a-z0-9]{4,}", text))
        response_records.append((tokens, row))

    rows = []
    for clause in clause_rows:
        clause_text = _norm(clause.get("Clause", ""))
        clause_tokens = set(re.findall(r"[a-z0-9]{4,}", clause_text))
        best_score = 0
        best_row = None
        for tokens, response_row in response_records:
            if not tokens or not clause_tokens:
                continue
            score = len(tokens & clause_tokens) / max(1, len(clause_tokens))
            if score > best_score:
                best_score = score
                best_row = response_row
        if best_row is None or best_score < 0.18:
            rows.append({**clause, "Vendor Match": "No matching response", "Vendor Offered": "", "Vendor Compliant": "", "Vendor Model": "", "Vendor Evidence": "", "Match Score": round(best_score, 2)})
            continue
        rows.append(
            {
                **clause,
                "Vendor Match": str(best_row.get(req_col, ""))[:360],
                "Vendor Offered": best_row.get(offered_col, "") if offered_col else "",
                "Vendor Compliant": best_row.get(compliant_col, "") if compliant_col else "",
                "Vendor Model": best_row.get(model_col, "") if model_col else "",
                "Vendor Evidence": best_row.get(evidence_col, "") if evidence_col else "",
                "Match Score": round(best_score, 2),
            }
        )
    return pd.DataFrame(rows)


def vendor_match_summary(match_df: pd.DataFrame) -> dict[str, Any]:
    if match_df is None or match_df.empty or "Vendor Match" not in match_df.columns:
        return {"rows": 0, "matched": 0, "match_percent": 0, "vendor_yes": 0, "vendor_no": 0}
    matched = int((match_df["Vendor Match"] != "No matching response").sum())
    comp = match_df.get("Vendor Compliant", pd.Series(dtype=str)).astype(str).str.lower()
    yes = int(comp.str.contains("yes|compliant|meet", regex=True).sum())
    no = int(comp.str.contains("no|not", regex=True).sum())
    total = len(match_df)
    return {"rows": total, "matched": matched, "match_percent": round(100 * matched / total, 2) if total else 0, "vendor_yes": yes, "vendor_no": no}
