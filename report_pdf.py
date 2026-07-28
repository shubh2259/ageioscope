from __future__ import annotations

from pathlib import Path
from textwrap import wrap
from typing import Any


def add_wrapped_text(page, text: str, x: float, y: float, size: int = 10, width: int = 95, line_gap: float = 14) -> float:
    for paragraph in str(text).splitlines() or [""]:
        lines = wrap(paragraph, width=width) or [""]
        for line in lines:
            page.insert_text((x, y), line, fontsize=size)
            y += line_gap
    return y


def draw_table(page, rows: list[list[Any]], x: float, y: float, widths: list[float], row_height: float = 22, size: int = 8) -> float:
    for row_index, row in enumerate(rows):
        cursor_x = x
        fill = (0.92, 0.96, 1.0) if row_index == 0 else None
        for col_index, cell in enumerate(row):
            rect = (cursor_x, y, cursor_x + widths[col_index], y + row_height)
            page.draw_rect(rect, color=(0.75, 0.82, 0.9), fill=fill)
            page.insert_text((cursor_x + 4, y + 14), str(cell)[:34], fontsize=size)
            cursor_x += widths[col_index]
        y += row_height
    return y


def build_pdf_report(
    path: Path,
    requirement: dict[str, Any],
    recommendation: dict[str, Any],
    prepared_for: str = "",
    prepared_by: str = "",
    report_title: str = "Firewall Recommendation",
    report_subtitle: str = "Manufacturer ranking, product comparison, and compliance report",
) -> Path:
    import fitz

    path.parent.mkdir(parents=True, exist_ok=True)
    doc = fitz.open()

    page = doc.new_page()
    page.draw_rect((0, 0, 595, 842), fill=(0.97, 0.99, 1.0), color=(0.97, 0.99, 1.0))
    page.draw_rect((0, 0, 595, 170), fill=(0.07, 0.18, 0.38), color=(0.07, 0.18, 0.38))
    page.draw_circle((520, 52), 88, color=(0.10, 0.45, 0.85), fill=(0.10, 0.45, 0.85))
    page.draw_circle((455, 118), 62, color=(0.02, 0.71, 0.83), fill=(0.02, 0.71, 0.83))
    page.insert_text((42, 58), report_title, fontsize=26, color=(1, 1, 1))
    page.insert_text((42, 92), report_subtitle, fontsize=12, color=(0.85, 0.92, 1))
    page.insert_text((42, 132), "NIC / STL Evaluation", fontsize=15, color=(1, 1, 1))

    page.insert_text((42, 230), "Prepared For", fontsize=10, color=(0.39, 0.45, 0.55))
    page.insert_text((42, 252), prepared_for or "Not specified", fontsize=16)
    page.insert_text((42, 292), "Prepared By", fontsize=10, color=(0.39, 0.45, 0.55))
    page.insert_text((42, 314), prepared_by or "Cyber Hardware Recommendation Studio", fontsize=16)
    page.insert_text((42, 354), "Recommended Manufacturer", fontsize=10, color=(0.39, 0.45, 0.55))
    page.insert_text((42, 378), str(recommendation.get("recommended_manufacturer")), fontsize=20)
    page.insert_text((42, 414), "Recommended Model", fontsize=10, color=(0.39, 0.45, 0.55))
    page.insert_text((42, 438), str(recommendation.get("recommended_model")), fontsize=20)

    page.insert_text((42, 505), "Executive Metrics", fontsize=16)
    y = 535
    summary = [
        ("Recommended Manufacturer", recommendation.get("recommended_manufacturer")),
        ("Recommended Model", recommendation.get("recommended_model")),
        ("Manufacturer Score", recommendation.get("manufacturer_score")),
        ("Confidence", recommendation.get("confidence")),
        ("Products Tested", recommendation.get("products_tested")),
        ("Eligible Products", recommendation.get("eligible_product_count")),
    ]
    for label, value in summary:
        page.insert_text((42, y), f"{label}: ", fontsize=11)
        page.insert_text((190, y), str(value), fontsize=11)
        y += 20

    y += 16
    page.insert_text((42, y), "Why This Recommendation Won", fontsize=15)
    y += 20
    for line in recommendation.get("explanation", []):
        y = add_wrapped_text(page, f"- {line}", 54, y, size=9, width=86, line_gap=12)

    y += 12
    if recommendation.get("differentiators"):
        page.insert_text((42, y), "What Drives The Result", fontsize=15)
        y += 20
        for line in recommendation.get("differentiators", []):
            y = add_wrapped_text(page, f"- {line}", 54, y, size=9, width=86, line_gap=12)

    if recommendation.get("sensitivity_notes"):
        y += 12
        page.insert_text((42, y), "Requirement Sensitivity", fontsize=15)
        y += 20
        for line in recommendation.get("sensitivity_notes", []):
            y = add_wrapped_text(page, f"- {line}", 54, y, size=9, width=86, line_gap=12)

    page = doc.new_page()
    page.draw_rect((0, 0, 595, 56), fill=(0.07, 0.18, 0.38), color=(0.07, 0.18, 0.38))
    page.insert_text((42, 36), report_title, fontsize=12, color=(1, 1, 1))
    page.insert_text((42, 42), "Manufacturer Ranking", fontsize=16)
    rows = [["Rank", "Manufacturer", "Score", "Fit", "Best Model", "Confidence"]]
    for index, item in enumerate(recommendation.get("manufacturer_rankings", []), start=1):
        rows.append([index, item["manufacturer"], item["score"], item["fit_band"], item["best_model"], item["confidence"]])
    draw_table(page, rows, 36, 65, [35, 105, 55, 80, 120, 80])

    page = doc.new_page()
    page.insert_text((42, 42), "Top Product Ranking", fontsize=16)
    rows = [["Rank", "Manufacturer", "Model", "Score", "Status", "Fit"]]
    for index, item in enumerate(recommendation.get("product_rankings", [])[:12], start=1):
        rows.append([index, item["manufacturer"], item["model"], item["score"], "Eligible" if item["eligible"] else "Not eligible", item["fit_band"]])
    draw_table(page, rows, 28, 65, [35, 95, 120, 50, 75, 95])

    page = doc.new_page()
    page.insert_text((42, 42), "Compliance Matrix", fontsize=16)
    rows = [["Requirement", "Required", "Top Product Result"]]
    top_product = recommendation.get("product_rankings", [{}])[0] if recommendation.get("product_rankings") else {}
    for detail in top_product.get("performance_details", []):
        if detail.get("required", 0) > 0:
            rows.append(
                [
                    detail["label"],
                    detail["required"],
                    "Compliant" if detail["met"] else "Not compliant",
                ]
            )
    rows.append(["Overall eligibility", "All mandatory checks", "Eligible" if top_product.get("eligible") else "Not eligible"])
    draw_table(page, rows, 30, 65, [165, 110, 210], row_height=24, size=8)

    page = doc.new_page()
    page.insert_text((42, 42), "Source And Evidence Summary", fontsize=16)
    y = 70
    for item in recommendation.get("product_rankings", [])[:10]:
        product = item.get("product", {})
        line = (
            f"{item.get('manufacturer')} {item.get('model')}: "
            f"{product.get('verification_status', 'Unverified')} | "
            f"{product.get('source_file') or product.get('source_url') or 'No source'}"
        )
        y = add_wrapped_text(page, line, 42, y, size=9, width=92, line_gap=12)
        evidence = product.get("evidence", "")
        if evidence:
            y = add_wrapped_text(page, f"Evidence: {evidence}", 58, y, size=8, width=88, line_gap=11)
        y += 6
        if y > 760:
            page = doc.new_page()
            y = 42

    page = doc.new_page()
    page.insert_text((42, 42), "Risks And Verification Notes", fontsize=16)
    y = 70
    warnings = recommendation.get("warnings", [])[:20] or ["No warnings."]
    for warning in warnings:
        y = add_wrapped_text(page, f"- {warning}", 54, y, size=9, width=88, line_gap=12)
        if y > 760:
            page = doc.new_page()
            y = 42

    doc.save(path)
    doc.close()
    return path
