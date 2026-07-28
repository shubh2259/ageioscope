from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any


DB_DIR = Path(__file__).resolve().parent / "product_databases"


def default_database_path() -> Path:
    return DB_DIR / "verified_products.json"


def save_product_database(products: list[dict[str, Any]], name: str = "verified_products") -> Path:
    DB_DIR.mkdir(parents=True, exist_ok=True)
    path = DB_DIR / f"{name}.json"
    payload = {
        "saved_at": datetime.now().isoformat(timespec="seconds"),
        "products": products,
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def load_product_database(name: str = "verified_products") -> list[dict[str, Any]]:
    path = DB_DIR / f"{name}.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(payload, list):
        return payload
    return payload.get("products", [])


def list_product_databases() -> list[str]:
    if not DB_DIR.exists():
        return []
    return sorted(path.stem for path in DB_DIR.glob("*.json"))
