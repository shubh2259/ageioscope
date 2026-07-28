from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import pandas as pd

from extract_requirement_pdf import build_draft_requirement, extract_candidate_lines, extract_pages, extraction_diagnostics, pdf_text_quality


def audit_pdf(path: Path) -> dict[str, Any]:
    pages = extract_pages(path)
    candidates = extract_candidate_lines(pages)
    draft = build_draft_requirement(candidates)
    draft["_pdf_text_quality"] = pdf_text_quality(pages)
    draft["_ocr_status"] = pages[0].get("_ocr_status", {}) if pages else {}
    diagnostics = extraction_diagnostics(candidates, draft)
    return {
        "file": str(path),
        "pages": draft.get("_pdf_text_quality", {}).get("page_count", len(pages)),
        "candidate_lines": len(candidates),
        "detected": ", ".join(diagnostics.get("detected_hardware_types", [])),
        "usable": ", ".join(diagnostics.get("usable_hardware_types", [])),
        "ignored": ", ".join(diagnostics.get("ignored_hardware_types", [])),
        "readiness_score": diagnostics.get("readiness", {}).get("score", 0),
        "readiness": diagnostics.get("readiness", {}).get("label", ""),
        "warnings": " | ".join(diagnostics.get("warnings", [])),
        "diagnostics": diagnostics,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit one or more RFP PDFs for extraction readiness.")
    parser.add_argument("pdfs", nargs="+", type=Path, help="PDF paths or directories containing PDFs")
    parser.add_argument("--output", type=Path, default=Path("outputs/pdf_extraction_audit.csv"))
    parser.add_argument("--json-output", type=Path, default=Path("outputs/pdf_extraction_audit.json"))
    args = parser.parse_args()

    pdfs: list[Path] = []
    for item in args.pdfs:
        if item.is_dir():
            pdfs.extend(sorted(item.glob("*.pdf")))
        elif item.exists():
            pdfs.append(item)
    rows = [audit_pdf(path) for path in pdfs]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    public_rows = [{k: v for k, v in row.items() if k != "diagnostics"} for row in rows]
    pd.DataFrame(public_rows).to_csv(args.output, index=False)
    args.json_output.write_text(json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({"pdfs": len(rows), "csv": str(args.output), "json": str(args.json_output)}, indent=2))


if __name__ == "__main__":
    main()
