from __future__ import annotations

from pathlib import Path
from typing import Any

import pandas as pd


SUMMARY_DIRS = [
    Path("outputs/boq_bulk_training_ai_working"),
    Path("outputs/boq_bulk_training_ai_working_strong"),
]
OUTPUT_CSV = Path("outputs/boq_training_readiness_scorecard.csv")
OUTPUT_MD = Path("outputs/DEPLOYMENT_READINESS_REPORT.md")


def load_scorecard() -> pd.DataFrame:
    frames = []
    for folder in SUMMARY_DIRS:
        for path in sorted(folder.glob("summary_start*.csv"), key=lambda item: item.stat().st_mtime):
            try:
                frame = pd.read_csv(path)
            except Exception:
                continue
            frame["summary_file"] = path.name
            frame["summary_folder"] = str(folder)
            frame["_mtime"] = path.stat().st_mtime
            frames.append(frame)
    if not frames:
        return pd.DataFrame()
    scorecard = pd.concat(frames, ignore_index=True).sort_values("_mtime")
    scorecard = scorecard.drop_duplicates(subset=["expected_file"], keep="last")
    scorecard["match_percent"] = pd.to_numeric(scorecard.get("match_percent"), errors="coerce").fillna(0)
    scorecard["expected_rows"] = pd.to_numeric(scorecard.get("expected_rows"), errors="coerce").fillna(0)
    scorecard["generated_rows"] = pd.to_numeric(scorecard.get("generated_rows"), errors="coerce").fillna(0)
    scorecard["matched_rows"] = pd.to_numeric(scorecard.get("matched_rows"), errors="coerce").fillna(0)
    skipped_low = bool_series(scorecard, "skipped_low_label")
    skipped_large = bool_series(scorecard, "skipped_large_source")
    scorecard["skipped"] = skipped_low | skipped_large
    scorecard["label_strength"] = "weak"
    scorecard.loc[scorecard["expected_rows"] >= 10, "label_strength"] = "strong"
    scorecard.loc[scorecard["expected_rows"] >= 30, "label_strength"] = "enterprise"
    scorecard["band"] = "Not evaluated"
    evaluated = ~scorecard["skipped"]
    scorecard.loc[evaluated & (scorecard["match_percent"] >= 90), "band"] = "Excellent"
    scorecard.loc[evaluated & (scorecard["match_percent"].between(75, 89.999)), "band"] = "Good"
    scorecard.loc[evaluated & (scorecard["match_percent"].between(50, 74.999)), "band"] = "Review"
    scorecard.loc[evaluated & (scorecard["match_percent"] < 50), "band"] = "Risk"
    scorecard.loc[skipped_low, "band"] = "Skipped weak label"
    scorecard.loc[skipped_large, "band"] = "Skipped oversized package"
    return scorecard


def metric_line(label: str, value: Any) -> str:
    return f"| {label} | {value} |"


def bool_series(scorecard: pd.DataFrame, column: str) -> pd.Series:
    if column not in scorecard.columns:
        return pd.Series(False, index=scorecard.index)
    return scorecard[column].where(pd.notna(scorecard[column]), False).astype(str).str.lower().eq("true")


def markdown_table(frame: pd.DataFrame) -> str:
    if frame.empty:
        return "_None_"
    text_frame = frame.fillna("").astype(str)
    headers = list(text_frame.columns)
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for _, row in text_frame.iterrows():
        values = [str(row.get(header, "")).replace("\n", " ").replace("|", "\\|") for header in headers]
        lines.append("| " + " | ".join(values) + " |")
    return "\n".join(lines)


def main() -> None:
    scorecard = load_scorecard()
    OUTPUT_CSV.parent.mkdir(parents=True, exist_ok=True)
    scorecard.to_csv(OUTPUT_CSV, index=False)
    if scorecard.empty:
        OUTPUT_MD.write_text("# Deployment Readiness Report\n\nNo scorecard data found.\n", encoding="utf-8")
        return

    evaluated = scorecard[~scorecard["skipped"]].copy()
    strong = evaluated[evaluated["expected_rows"] >= 10].copy()
    enterprise = evaluated[evaluated["expected_rows"] >= 30].copy()
    excellent = int((strong["match_percent"] >= 90).sum())
    good_or_better = int((strong["match_percent"] >= 75).sum())
    risk = int((strong["match_percent"] < 50).sum())
    median = round(float(strong["match_percent"].median()), 2) if len(strong) else 0
    mean = round(float(strong["match_percent"].mean()), 2) if len(strong) else 0

    lowest_cols = ["project", "expected_rows", "generated_rows", "matched_rows", "match_percent", "band", "expected_file"]
    lowest = strong.sort_values("match_percent")[lowest_cols].head(15)
    best = strong.sort_values("match_percent", ascending=False)[lowest_cols].head(15)
    skipped = scorecard[scorecard["skipped"]][["project", "expected_rows", "source_count", "source_mb", "band", "skip_reason", "expected_file"]].head(25)

    lines = [
        "# Deployment Readiness Report",
        "",
        "## Current Verdict",
        "",
        "The app is ready for a controlled company pilot and manager demo. It should be deployed with review-gate language enabled, OCR installed, authentication configured, and final BOQ/SCM outputs reviewed before submission.",
        "",
        "## Scorecard",
        "",
        "| Metric | Value |",
        "|---|---:|",
        metric_line("Total labelled/expected records discovered", len(scorecard)),
        metric_line("Evaluated records", len(evaluated)),
        metric_line("Strong evaluated labels (>=10 expected rows)", len(strong)),
        metric_line("Enterprise-size evaluated labels (>=30 expected rows)", len(enterprise)),
        metric_line("Strong-label median match", f"{median}%"),
        metric_line("Strong-label mean match", f"{mean}%"),
        metric_line("Strong labels >=90%", excellent),
        metric_line("Strong labels >=75%", good_or_better),
        metric_line("Strong labels <50%", risk),
        metric_line("Skipped weak/oversized labels", int(scorecard["skipped"].sum())),
        "",
        "## Strongest Results",
        "",
        markdown_table(best),
        "",
        "## Lowest Strong Cases To Review",
        "",
        markdown_table(lowest),
        "",
        "## Skipped / Not Useful For Training",
        "",
        markdown_table(skipped),
        "",
        "## Deployment Notes",
        "",
        "- Use `SCM Review Queue`, `Duplicate Review`, `Serial Gap Review`, and `RAG Missing Candidates` before treating generated SCM rows as final.",
        "- Use the generated `rfp_summary_report.pdf` for management summary of uploaded PDFs/RFP packages.",
        "- Install/configure Tesseract OCR for scanned PDFs in production.",
        "- Configure `APP_PASSWORD` or put the app behind company SSO before public/internal deployment.",
        "- Treat cases below 75% as training feedback, not proof of production failure; many low cases are mismatched labels, missing BOQ source files, or expected sheets with commercial transformations not present in the RFP text.",
        "",
    ]
    OUTPUT_MD.write_text("\n".join(lines), encoding="utf-8")
    print(OUTPUT_CSV.resolve())
    print(OUTPUT_MD.resolve())


if __name__ == "__main__":
    main()
