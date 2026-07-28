from __future__ import annotations

import json
from pathlib import Path

from ranker import build_recommendation


APP_DIR = Path(__file__).resolve().parent


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def merge_products(*catalogs: list[dict]) -> list[dict]:
    merged = {}
    for catalog in catalogs:
        for product in catalog:
            key = (
                str(product.get("manufacturer", "")).strip().lower(),
                str(product.get("model", "")).strip().lower(),
            )
            if key != ("", ""):
                merged[key] = product
    return list(merged.values())


def main() -> None:
    requirement = load_json(APP_DIR / "data" / "nic_test_requirement.json")
    products = merge_products(
        load_json(APP_DIR / "data" / "products_seed.json"),
        load_json(APP_DIR / "data" / "official_open_products.json"),
    )
    recommendation = build_recommendation(requirement, products)

    if recommendation["products_tested"] <= 0:
        raise SystemExit("Health check failed: no products were tested.")
    if not recommendation.get("product_rankings"):
        raise SystemExit("Health check failed: product rankings are empty.")
    if "warnings" not in recommendation:
        raise SystemExit("Health check failed: warnings key missing.")

    print("OK")


if __name__ == "__main__":
    main()
