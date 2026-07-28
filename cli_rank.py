from __future__ import annotations

import argparse
import json
from pathlib import Path

from ranker import build_markdown_report, build_recommendation
from report_pdf import build_pdf_report


def load_json(path: Path):
    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def main() -> None:
    parser = argparse.ArgumentParser(description="Rank firewall manufacturers against NIC-style requirements.")
    parser.add_argument("--requirements", type=Path, default=Path("data/nic_test_requirement.json"))
    parser.add_argument("--products", type=Path, default=Path("data/products_seed.json"))
    parser.add_argument("--top", type=int, default=10)
    parser.add_argument("--json-output", type=Path, default=None)
    parser.add_argument("--report-output", type=Path, default=None)
    parser.add_argument("--pdf-output", type=Path, default=None)
    parser.add_argument(
        "--include-untrusted",
        action="store_true",
        help="Include draft, low-confidence, seed/demo, or unsourced products in final ranking.",
    )
    parser.add_argument(
        "--scoring-profile",
        choices=["balanced", "performance", "budget", "compliance"],
        default=None,
        help="Override scoring mode for this run.",
    )
    args = parser.parse_args()

    requirement = load_json(args.requirements)
    if args.scoring_profile:
        requirement["scoring_profile"] = args.scoring_profile
    requirement["trusted_only"] = not args.include_untrusted
    products = load_json(args.products)

    recommendation = build_recommendation(requirement, products)
    manufacturer_rankings = recommendation["manufacturer_rankings"]
    product_rankings = recommendation["product_rankings"]

    print("\nEXECUTIVE RECOMMENDATION")
    print("=" * 80)
    print(f"Recommended manufacturer: {recommendation['recommended_manufacturer']}")
    print(f"Recommended model: {recommendation['recommended_model']}")
    print(f"Manufacturer score: {recommendation['manufacturer_score']}")
    print(f"Confidence: {recommendation['confidence']}")
    for line in recommendation["explanation"]:
        print(f"- {line}")

    print("\nMANUFACTURER RANKING")
    print("=" * 80)
    for index, item in enumerate(manufacturer_rankings, start=1):
        status = "eligible" if item["best_model_eligible"] else "closest only"
        print(
            f"{index}. {item['manufacturer']} | score={item['score']} | "
            f"{item['fit_band']} | "
            f"best={item['best_model']} ({item['best_model_score']}, {status}) | "
            f"confidence={item['confidence']} | "
            f"eligible products={item['eligible_product_count']}/{item['products_tested']}"
        )
        if item["manufacturer_risks"]:
            print("   risks: " + "; ".join(item["manufacturer_risks"]))

    print("\nTOP PRODUCT MATCHES")
    print("=" * 80)
    for index, item in enumerate(product_rankings[: args.top], start=1):
        status = "eligible" if item["eligible"] else "not eligible"
        breakdown = item["score_breakdown"]
        print(
            f"{index}. {item['manufacturer']} {item['model']} | score={item['score']} | "
            f"{item['fit_band']} | {status}"
        )
        print(
            "   breakdown: "
            f"mandatory={breakdown['mandatory_fit']}, performance={breakdown['performance']}, "
            f"features={breakdown['features']}, support={breakdown['support']}, "
            f"cost={breakdown['cost']}, evidence={breakdown['evidence']}"
        )
        if item["failures"]:
            print("   failures: " + "; ".join(item["failures"][:3]))
        elif item["strengths"]:
            print("   strengths: " + "; ".join(item["strengths"][:3]))
        if item["risk_flags"]:
            print("   risks: " + "; ".join(item["risk_flags"][:3]))

    if recommendation["warnings"]:
        print("\nDATA QUALITY WARNINGS")
        print("=" * 80)
        for warning in recommendation["warnings"][:12]:
            print(f"- {warning}")

    if args.json_output:
        output = {"requirement": requirement, "recommendation": recommendation}
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(json.dumps(output, indent=2), encoding="utf-8")
        print(f"\nSaved JSON output to {args.json_output}")

    if args.report_output:
        args.report_output.parent.mkdir(parents=True, exist_ok=True)
        args.report_output.write_text(build_markdown_report(requirement, recommendation), encoding="utf-8")
        print(f"Saved Markdown report to {args.report_output}")

    if args.pdf_output:
        build_pdf_report(args.pdf_output, requirement, recommendation)
        print(f"Saved PDF report to {args.pdf_output}")


if __name__ == "__main__":
    main()
