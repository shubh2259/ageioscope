from __future__ import annotations

import json
import io
import re
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any

import pandas as pd

from scm_boq_builder import SourceFile, build_scm_boq_workbook, extract_scm_boq_from_sources, source_files_from_paths


DOWNLOADS = Path(r"C:\Users\hp\Downloads")
OUTPUT_DIR = Path("outputs/boq_training")


TRAINING_PAIRS = [
    {
        "name": "Grid India NOC",
        "sources": [
            DOWNLOADS / "4b. CombAmend_eca4b8c2-a595-4f3d-80b21776861789716_CC_CM_MGR1.pdf",
            DOWNLOADS / "3. ATCv0_6abcaffe-82b2-4cb0-91901770034792413_CC_CM_MGR2 (1).pdf",
            DOWNLOADS / "4a. GeM-Bidding-Corr-8916531-11.pdf",
            DOWNLOADS / "2. SOW.pdf",
            DOWNLOADS / "1. GeM-Bidding-8916531.pdf",
        ],
        "expected": DOWNLOADS / "Grid India - SCM Cost sheet - 26 May 26.xlsx",
    },
    {
        "name": "PowerGrid DC IT",
        "sources": [
            DOWNLOADS / "Volume-I - Upload-20260629T075552Z-3-001.zip",
            DOWNLOADS / "Volume-II - Upload-20260629T075552Z-3-001.zip",
            DOWNLOADS / "Volume-III - Upload-20260629T075553Z-3-001.zip",
        ],
        "expected": DOWNLOADS / "SCM Costing sheet version10.xlsx",
    },
    {
        "name": "PGCIL VOIP",
        "sources": [
            DOWNLOADS / "Vol-I.zip",
            DOWNLOADS / "Vol-II.zip",
            DOWNLOADS / "Vol-III.zip",
            DOWNLOADS / "Price_schedule.xlsx",
            DOWNLOADS / "First_Envelope_and_Bid_Forms.xlsx",
        ],
        "expected": DOWNLOADS / "SCM Cost Sheet PGCIL VOIP V6 07 Sep 2025.xlsx",
    },
    {
        "name": "NUNMS",
        "sources": [
            DOWNLOADS / "Volume-I-20260629T080110Z-3-001.zip",
            DOWNLOADS / "Volume-II-20260629T080111Z-3-001.zip",
            DOWNLOADS / "Volume-III-20260629T080113Z-3-001.zip",
        ],
        "expected": DOWNLOADS / "SCM Costing Sheet 17 July 25.xlsx",
    },
    {
        "name": "E-Learning",
        "sources": [
            DOWNLOADS / "IT infra for E-Learning Network.zip",
            DOWNLOADS / "GeM-Bidding-7125473.pdf",
            DOWNLOADS / "techspecs_2024-08-13_2024-11-11-16-34-23_b83bb49206ff2332218d88e16734f280 (1).pdf",
            DOWNLOADS / "boq_2024-11-11-16-34-23_4da31d21f28308fb8fd9a788e267e903.csv",
        ],
        "expected": DOWNLOADS / "SCM Cost Sheet Version 2 16 Jan 2025.xlsx",
    },
    {
        "name": "E-Learning Upload 2",
        "sources": [
            DOWNLOADS / "Corrigenum_a002440d-cfd5-4f8b-b3d41736396311929_gso1it_gem.pdf",
            DOWNLOADS / "Query Response - Mhow.pdf",
            DOWNLOADS / "GeM-Bidding-Corr-7125473-9.pdf",
            DOWNLOADS / "techspecs_2024-08-13_2024-11-11-16-34-23_b83bb49206ff2332218d88e16734f280 (1) (1).pdf",
            DOWNLOADS / "ATC_9a97da0f-075e-4fd2-b7761731324603637_gso1it_gem (1).doc",
            DOWNLOADS / "boq_2024-11-11-16-34-23_4da31d21f28308fb8fd9a788e267e903 (1).csv",
            DOWNLOADS / "GeM-Bidding-7125473 (1).pdf",
        ],
        "expected": DOWNLOADS / "SCM Cost Sheet Version 2 16 Jan 2025 (1).xlsx",
    },
    {
        "name": "BharatNet",
        "sources": [DOWNLOADS / "RFP for BharatNet Phase-3_ABP_GFGNL (1).pdf", DOWNLOADS / "Annexure-G - GP List.pdf"],
        "expected": DOWNLOADS / "SCM Costing Sheet 27 Apr 2025.xlsx",
    },
    {
        "name": "BharatNet Upload 2",
        "sources": [DOWNLOADS / "RFP for BharatNet Phase-3_ABP_GFGNL (1) (1).pdf", DOWNLOADS / "Annexure-G - GP List (1).pdf"],
        "expected": DOWNLOADS / "SCM Costing Sheet 27 Apr 2025 (1).xlsx",
    },
    {
        "name": "BharatNet Gujarat Amendments",
        "sources": [
            DOWNLOADS / "Master RFP_ABP_Phase-3 Corrigendum-VII.pdf",
            DOWNLOADS / "Corrigendum-IV_RFP_Phase-3_Gujarat_Part-02_v1.pdf",
            DOWNLOADS / "Master RFP for BharatNet Phase-3_ABP_GFGNL_Amendments.pdf",
            DOWNLOADS / "Corrigendum-IV_RFP_Phase-3_Gujarat_Part-01.pdf",
        ],
        "expected": DOWNLOADS / "SCM Costing Sheet 21 Apr 2025.xlsx",
    },
    {
        "name": "BSWAN 3",
        "sources": [
            DOWNLOADS / "51605_3_Prebid Queries and Response_BSWAN3.0_Revised_V2_140125_Eproc.pdf",
            DOWNLOADS / "50803_Corrigendum 1_BSWAN3.0_140125 pdf.pdf",
            DOWNLOADS / "HybridSolar UPS Servo Transformer BoQ.xlsx",
            DOWNLOADS / "UPS HybridSolarPower Isolation Specs.xlsx",
            DOWNLOADS / "RFP_BSWAN3.0.pdf",
        ],
        "expected": DOWNLOADS / "SCM Costing Sheet 28 Jan 2025.xlsx",
    },
    {
        "name": "PGCIL OT SOC",
        "sources": [
            DOWNLOADS / "16_Legends for Units.pdf",
            DOWNLOADS / "OT SOC TS.pdf",
            DOWNLOADS / "10-Section - IV GCC -S&I Rev 3-DCB.pdf",
            DOWNLOADS / "14_Appendix-III to SCC.pdf",
        ],
        "expected": DOWNLOADS / "PGCIL OT SOC - SCM Cost Sheet - 24 Mar 2026(Shekhar Kothari’s copy Mar 25 074020).xlsx",
    },
    {
        "name": "BSNL CLMMC",
        "sources": [
            DOWNLOADS / "Corrigendum31122025.pdf",
            DOWNLOADS / "Prebidqueries.pdf",
            DOWNLOADS / "BSNL CLMMC Queries.xlsx",
            DOWNLOADS / "BOQ_288767.xls",
            DOWNLOADS / "NOC08102025.pdf",
            DOWNLOADS / "Extension1.pdf",
            DOWNLOADS / "PRICESCHEDULE.pdf",
            DOWNLOADS / "extensionofbidsubmissiondate.pdf",
            DOWNLOADS / "Extension2.pdf",
            DOWNLOADS / "Extension3.pdf",
        ],
        "expected": DOWNLOADS / "SCM Cost sheet_BSNL CLMMC V2 21 Dec 25.xlsx",
    },
    {
        "name": "BOQ Edit Upload",
        "sources": [DOWNLOADS / "BOQ EDIT Final.xlsx"],
        "expected": DOWNLOADS / "SCM Cost Sheet V1.xls",
    },
    {
        "name": "ERNET",
        "sources": [DOWNLOADS / "GeM-Bidding-7173431.pdf", DOWNLOADS / "ERNET RFP 2.0.pdf"],
        "expected": DOWNLOADS / "SCM Costing version 2 02 Feb 2025.xlsx",
    },
    {
        "name": "CGSDC",
        "sources": [
            DOWNLOADS / "1. 160662_NITSDC.pdf",
            DOWNLOADS / "2. 160662_RFPCGSDC_2.pdf",
            DOWNLOADS / "3.160662_PriceBidFormatCGSDC2.xlsx",
            DOWNLOADS / "4. 136224_Pre Bid Date Change.pdf",
        ],
        "expected": DOWNLOADS / "SCM Costing sheet version 5 14 Jan 2025.xlsx",
    },
    {
        "name": "Tender BOQ",
        "sources": [
            DOWNLOADS / "TenderDocument (1).pdf",
            DOWNLOADS / "Tender Corrigendum2_15Apr2025.pdf",
            DOWNLOADS / "BOQ_2010996 (1).xls",
            DOWNLOADS / "Site Wise_BOQ_RevA_130525_by Paras.xlsx",
        ],
        "expected": DOWNLOADS / "SCM Costing Sheet 15 May 2025.xlsx",
    },
    {
        "name": "Bihar SecLAN",
        "sources": [DOWNLOADS / "RFP Bihar SecLAN 3.0.pdf", DOWNLOADS / "05383_Financial_of SecLAN3.0-Final.xlsx"],
        "expected": DOWNLOADS / "SCM Cost Sheet 01 Apr 2025 Ver 2.xlsx",
    },
    {
        "name": "Airforce CNPN",
        "sources": [DOWNLOADS / "RFP Bihar SecLAN 3.0.pdf"],
        "expected": DOWNLOADS / "SCM Costing Sheet _ Airforce CNPN _ 21 Sep 25 V2.xlsx",
    },
]


def tokens(value: Any) -> set[str]:
    return {
        token
        for token in re.findall(r"[a-z0-9]{3,}", str(value or "").lower())
        if token not in {"the", "and", "with", "for", "from", "including", "supply", "services"}
    }


def similarity(a: str, b: str) -> float:
    at = tokens(a)
    bt = tokens(b)
    if not at or not bt:
        return 0.0
    jaccard = len(at & bt) / len(at | bt)
    seq = SequenceMatcher(None, a.lower(), b.lower()).ratio()
    return max(jaccard, seq * 0.72)


def compare_items(generated: pd.DataFrame, expected: pd.DataFrame) -> dict[str, Any]:
    gen_col = "Item Description" if "Item Description" in generated.columns else "Particulars"
    exp_col = "Item Description" if "Item Description" in expected.columns else "Particulars"
    gen_items = [str(value) for value in generated.get(gen_col, pd.Series(dtype=str)).dropna().tolist() if str(value).strip()]
    exp_items = [str(value) for value in expected.get(exp_col, pd.Series(dtype=str)).dropna().tolist() if str(value).strip()]
    matches = []
    for expected_item in exp_items:
        best_score = 0.0
        best_item = ""
        for generated_item in gen_items:
            score = similarity(expected_item, generated_item)
            if score > best_score:
                best_score = score
                best_item = generated_item
        matches.append({"Expected Item": expected_item, "Best Generated Match": best_item, "Score": round(best_score, 3), "Matched": best_score >= 0.45})
    matched = sum(1 for row in matches if row["Matched"])
    return {
        "expected_rows": len(exp_items),
        "generated_rows": len(gen_items),
        "matched_rows": matched,
        "match_percent": round((matched / len(exp_items) * 100) if exp_items else 0, 2),
        "matches": matches,
    }


def standard_scm_rows_from_workbook_bytes(workbook_bytes: bytes) -> pd.DataFrame:
    item_header_aliases = {
        "item description",
        "item descriptions",
        "product / item",
        "product/item",
        "product item",
        "particulars",
        "description",
    }
    sr_header_aliases = {"s. no.", "s no", "sr. no.", "sr no", "sl no.", "sl no", "sr.no", "sl.no", "srno"}
    try:
        sheets = pd.read_excel(io.BytesIO(workbook_bytes), sheet_name=None, header=None)
    except Exception:
        return pd.DataFrame()
    for sheet_name, frame in sheets.items():
        if frame.empty:
            continue
        for row_index, values in frame.fillna("").iterrows():
            normalized = [str(value).strip().lower() for value in values.tolist()]
            item_label = next((value for value in normalized if value in item_header_aliases), "")
            if not item_label:
                continue
            if not any(value in sr_header_aliases for value in normalized):
                continue
            header = [str(value).strip() for value in values.tolist()]
            rows = frame.iloc[row_index + 1 :].copy()
            rows.columns = header
            rows = rows.dropna(how="all")
            item_col = next((col for col in rows.columns if str(col).strip().lower() in item_header_aliases), "")
            sr_col = next((col for col in rows.columns if str(col).strip().lower() in sr_header_aliases), "")
            if item_col not in rows.columns:
                continue
            if item_col != "Item Description":
                rows = rows.rename(columns={item_col: "Item Description"})
                item_col = "Item Description"
            if sr_col and sr_col != "S. No.":
                rows = rows.rename(columns={sr_col: "S. No."})
                sr_col = "S. No."
            item_values = rows[item_col].astype("object").where(pd.notna(rows[item_col]), "").astype(str)
            rows = rows[item_values.str.strip().ne("")]
            if sr_col:
                sr_values = rows[sr_col].astype("object").where(pd.notna(rows[sr_col]), "").astype(str)
                rows = rows[sr_values.str.strip().ne("")]
            rows = rows[~rows[item_col].astype(str).str.lower().str.contains("master file|total cost|note:", regex=True, na=False)]
            rows = rows.reset_index(drop=True)
            if len(rows):
                return rows
    return pd.DataFrame()


def standard_scm_rows_from_workbook(path: Path) -> pd.DataFrame:
    if not path.exists():
        return pd.DataFrame()
    return standard_scm_rows_from_workbook_bytes(path.read_bytes())


def expected_rows_from_workbook(path: Path) -> pd.DataFrame:
    standard = standard_scm_rows_from_workbook(path)
    if len(standard):
        return standard
    sources = source_files_from_paths([path])
    ready, raw, diagnostics = extract_scm_boq_from_sources(sources)
    # For expected workbooks, raw often includes the useful cost sheet even when
    # no source filename has BOQ/price hints. Prefer ready, fallback to raw.
    return ready if len(ready) >= 5 else raw


def run_pair(pair: dict[str, Any]) -> dict[str, Any]:
    sources = source_files_from_paths(pair["sources"])
    generated, diagnostics, workbook_bytes = build_scm_boq_workbook(sources, template_bytes=pair["expected"].read_bytes() if pair["expected"].exists() else None)
    generated_for_compare = standard_scm_rows_from_workbook_bytes(workbook_bytes) if workbook_bytes else pd.DataFrame()
    if generated_for_compare.empty:
        generated_for_compare = generated
    expected = expected_rows_from_workbook(pair["expected"]) if pair["expected"].exists() else pd.DataFrame()
    comparison = compare_items(generated_for_compare, expected)
    safe_name = re.sub(r"[^A-Za-z0-9_-]+", "_", pair["name"]).strip("_")
    (OUTPUT_DIR / f"{safe_name}_generated_scm_boq.xlsx").write_bytes(workbook_bytes)
    pd.DataFrame(comparison["matches"]).to_csv(OUTPUT_DIR / f"{safe_name}_matches.csv", index=False)
    return {
        "name": pair["name"],
        "source_count": len(sources),
        "expected": str(pair["expected"]),
        "generated_rows": comparison["generated_rows"],
        "expected_rows": comparison["expected_rows"],
        "matched_rows": comparison["matched_rows"],
        "match_percent": comparison["match_percent"],
        "diagnostic_rows": len(diagnostics),
        "generated_workbook": str(OUTPUT_DIR / f"{safe_name}_generated_scm_boq.xlsx"),
        "match_csv": str(OUTPUT_DIR / f"{safe_name}_matches.csv"),
    }


def main() -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    rows = []
    for pair in TRAINING_PAIRS:
        print(f"Evaluating {pair['name']}...")
        try:
            rows.append(run_pair(pair))
        except Exception as exc:
            rows.append({"name": pair["name"], "error": repr(exc)})
    summary = pd.DataFrame(rows)
    summary.to_csv(OUTPUT_DIR / "boq_training_evaluation_summary.csv", index=False)
    (OUTPUT_DIR / "boq_training_evaluation_summary.json").write_text(json.dumps(rows, indent=2), encoding="utf-8")
    print(summary.to_string(index=False))
    print((OUTPUT_DIR / "boq_training_evaluation_summary.csv").resolve())


if __name__ == "__main__":
    main()
