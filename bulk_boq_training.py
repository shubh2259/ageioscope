from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pandas as pd

from boq_training_evaluator import compare_items, expected_rows_from_workbook, standard_scm_rows_from_workbook_bytes
from scm_boq_builder import build_scm_boq_workbook, extract_scm_boq_from_sources, source_files_from_paths


ROOT = Path("training_data/rfp_pack_20260702/New folder")
OUTPUT_DIR = Path("outputs/boq_bulk_training")

SUPPORTED_INPUT_SUFFIXES = {".pdf", ".docx", ".doc", ".xlsx", ".xlsm", ".xls", ".csv", ".zip"}
SUPPORTED_EXPECTED_SUFFIXES = {".xlsx", ".xlsm", ".xls", ".csv"}

EXPECTED_HINTS = [
    "scm",
    "cost sheet",
    "costing sheet",
    "price_schedule",
    "price schedule",
    "pricebid",
    "price bid",
    "financial",
    "pricesheet",
    "price sheet",
    "boq",
    "bill of quantity",
]

LOW_VALUE_EXPECTED_HINTS = [
    "pre bid query",
    "prebid query",
    "query format",
    "make model",
    "make & model",
    "oem matrix",
]


FINAL_SCM_SOURCE_HINTS = [
    "scm",
    "cost sheet",
    "costing sheet",
]

WRAPPER_FOLDER_NAMES = {"new folder", "ai working", "rfp", "rfps", "tender docs", "documents"}


def safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", value).strip("_")[:140] or "case"


def expected_score(path: Path) -> int:
    name = path.name.lower().replace("-", " ").replace("_", " ")
    if path.suffix.lower() not in SUPPORTED_EXPECTED_SUFFIXES:
        return 0
    if any(hint in name for hint in LOW_VALUE_EXPECTED_HINTS):
        return 0
    score = 0
    for index, hint in enumerate(EXPECTED_HINTS, start=1):
        if hint in name:
            score += 100 - index
    if "scm" in name:
        score += 200
    if "boq" in name:
        score += 120
    if "price" in name or "financial" in name:
        score += 90
    return score


def source_allowed_for_case(path: Path, expected: Path) -> bool:
    if path == expected or path.suffix.lower() not in SUPPORTED_INPUT_SUFFIXES:
        return False
    name = path.name.lower().replace("-", " ").replace("_", " ")
    expected_name = expected.name.lower().replace("-", " ").replace("_", " ")
    # Do not let another final SCM/costing workbook become an input answer key.
    if path.suffix.lower() in SUPPORTED_EXPECTED_SUFFIXES and any(hint in name for hint in FINAL_SCM_SOURCE_HINTS):
        if path != expected or any(hint in expected_name for hint in FINAL_SCM_SOURCE_HINTS):
            return False
    return True


def project_dirs_under(root: Path) -> list[Path]:
    projects: list[Path] = []
    for child in sorted(path for path in root.iterdir() if path.is_dir()):
        files = [path for path in child.rglob("*") if path.is_file()]
        expected_count = sum(1 for path in files if expected_score(path) > 0)
        if child.name.lower() in WRAPPER_FOLDER_NAMES and expected_count:
            projects.extend(project_dirs_under(child))
        else:
            projects.append(child)
    return projects


def discover_cases(root: Path) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    for project_dir in project_dirs_under(root):
        files = [path for path in project_dir.rglob("*") if path.is_file()]
        expected_files = sorted(
            [path for path in files if expected_score(path) > 0],
            key=lambda path: (-expected_score(path), str(path).lower()),
        )
        if not expected_files:
            continue
        for expected in expected_files:
            sources = [
                path
                for path in files
                if source_allowed_for_case(path, expected)
            ]
            if not sources:
                continue
            cases.append(
                {
                    "project": project_dir.name,
                    "expected": expected,
                    "sources": sources,
                    "expected_score": expected_score(expected),
                }
            )
    return cases


def expected_rows(path: Path) -> pd.DataFrame:
    if path.suffix.lower() == ".csv":
        ready, raw, _ = extract_scm_boq_from_sources(source_files_from_paths([path]))
        return ready if len(ready) >= 5 else raw
    return expected_rows_from_workbook(path)


def run_case(
    case: dict[str, Any],
    output_dir: Path = OUTPUT_DIR,
    skip_existing: bool = False,
    min_expected_rows: int = 0,
    max_source_mb: float = 0.0,
    case_index: int | None = None,
) -> dict[str, Any]:
    relative_id = hashlib.sha1(str(case["expected"]).encode("utf-8")).hexdigest()[:10]
    case_name = safe_name(f"{case['project']}__{case['expected'].stem}__{relative_id}")
    expected = case["expected"]
    sources = case["sources"]
    source_mb = round(sum(path.stat().st_size for path in sources if path.exists()) / 1024 / 1024, 2)
    output_workbook = output_dir / f"{case_name}_generated.xlsx"
    match_csv = output_dir / f"{case_name}_matches.csv"

    base_result = {
        "case_index": case_index,
        "project": case["project"],
        "expected_file": str(expected),
        "source_count": len(sources),
        "source_mb": source_mb,
        "generated_workbook": str(output_workbook),
        "match_csv": str(match_csv),
    }

    if skip_existing and output_workbook.exists() and match_csv.exists():
        return {**base_result, "skipped_existing": True}

    expected_frame = expected_rows(expected)
    if min_expected_rows and len(expected_frame) < min_expected_rows:
        return {
            **base_result,
            "expected_rows": len(expected_frame),
            "generated_rows": 0,
            "matched_rows": 0,
            "match_percent": 0,
            "skipped_low_label": True,
            "skip_reason": f"Expected rows below {min_expected_rows}",
        }

    if max_source_mb and source_mb > max_source_mb:
        return {
            **base_result,
            "expected_rows": len(expected_frame),
            "generated_rows": 0,
            "matched_rows": 0,
            "match_percent": 0,
            "skipped_large_source": True,
            "skip_reason": f"Source package {source_mb} MB exceeds {max_source_mb} MB",
        }

    template_bytes = expected.read_bytes() if expected.suffix.lower() in {".xlsx", ".xlsm", ".xls"} else None
    generated, diagnostics, workbook_bytes = build_scm_boq_workbook(source_files_from_paths(sources), template_bytes=template_bytes)
    generated_for_compare = standard_scm_rows_from_workbook_bytes(workbook_bytes)
    if generated_for_compare.empty:
        generated_for_compare = generated
    comparison = compare_items(generated_for_compare, expected_frame)

    output_workbook.write_bytes(workbook_bytes)
    pd.DataFrame(comparison["matches"]).to_csv(match_csv, index=False)

    return {
        **base_result,
        "expected_rows": comparison["expected_rows"],
        "generated_rows": comparison["generated_rows"],
        "matched_rows": comparison["matched_rows"],
        "match_percent": comparison["match_percent"],
        "diagnostic_rows": len(diagnostics),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Bulk BOQ extractor training/evaluation over tender folders.")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--start", type=int, default=0)
    parser.add_argument("--skip-existing", action="store_true")
    parser.add_argument("--output-dir", type=Path, default=OUTPUT_DIR)
    parser.add_argument("--min-expected-rows", type=int, default=0)
    parser.add_argument("--max-source-mb", type=float, default=0.0)
    args = parser.parse_args()

    args.output_dir.mkdir(parents=True, exist_ok=True)
    cases = discover_cases(args.root)
    selected = cases[args.start :]
    if args.limit:
        selected = selected[: args.limit]

    rows: list[dict[str, Any]] = []
    summary_path = args.output_dir / f"summary_start{args.start}_limit{args.limit or 'all'}.csv"
    summary_json = summary_path.with_suffix(".json")
    for index, case in enumerate(selected, start=args.start + 1):
        print(f"[{index}/{len(cases)}] {case['project']} -> {case['expected'].name}")
        try:
            rows.append(
                run_case(
                    case,
                    output_dir=args.output_dir,
                    skip_existing=args.skip_existing,
                    min_expected_rows=args.min_expected_rows,
                    max_source_mb=args.max_source_mb,
                    case_index=index,
                )
            )
        except Exception as exc:
            rows.append(
                {
                    "project": case["project"],
                    "expected_file": str(case["expected"]),
                    "source_count": len(case["sources"]),
                    "error": repr(exc),
                }
            )
        pd.DataFrame(rows).to_csv(summary_path, index=False)
        summary_json.write_text(json.dumps(rows, indent=2), encoding="utf-8")

    summary = pd.DataFrame(rows)
    summary.to_csv(summary_path, index=False)
    summary_json.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    if not summary.empty:
        print(summary.to_string(index=False))
    print(summary_path.resolve())


if __name__ == "__main__":
    main()
