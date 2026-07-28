from __future__ import annotations

import argparse
import json
from pathlib import Path


DEFAULT_PDFS = {
    "Palo Alto Networks": r"C:\Users\hp\Downloads\palo-alto-networks-product-summary-specsheet.pdf",
    "Check Point": r"C:\Users\hp\Downloads\check-point-appliance-comparison-chart.pdf",
    "Cisco": r"C:\Users\hp\Downloads\BRKSEC-2239.pdf",
    "Fortinet": r"C:\Users\hp\Downloads\Fortinet_Product_Matrix.pdf",
}


def extract_pages(pdf_path: Path) -> list[dict]:
    import fitz

    document = fitz.open(pdf_path)
    pages = []
    for page_index in range(document.page_count):
        page = document.load_page(page_index)
        pages.append(
            {
                "page": page_index + 1,
                "text": page.get_text("text"),
            }
        )
    return pages


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract raw text from manufacturer firewall PDFs.")
    parser.add_argument("--output-dir", type=Path, default=Path("extracted_text"))
    args = parser.parse_args()

    args.output_dir.mkdir(parents=True, exist_ok=True)

    for manufacturer, raw_path in DEFAULT_PDFS.items():
        pdf_path = Path(raw_path)
        if not pdf_path.exists():
            print(f"Missing: {pdf_path}")
            continue

        pages = extract_pages(pdf_path)
        safe_name = manufacturer.lower().replace(" ", "_")
        output_path = args.output_dir / f"{safe_name}.json"
        output_path.write_text(json.dumps({"manufacturer": manufacturer, "pages": pages}, indent=2), encoding="utf-8")
        print(f"{manufacturer}: extracted {len(pages)} pages -> {output_path}")


if __name__ == "__main__":
    main()
