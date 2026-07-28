from __future__ import annotations

import json
from pathlib import Path
from typing import Any


REGISTRY_PATH = Path(__file__).resolve().parent / "data" / "official_vendor_sources.json"
MARKET_REFRESH_PATH = Path(__file__).resolve().parent / "data" / "market_refresh_sources.json"


def load_source_registry() -> list[dict[str, Any]]:
    sources = []
    if REGISTRY_PATH.exists():
        sources.extend(json.loads(REGISTRY_PATH.read_text(encoding="utf-8")))
    if MARKET_REFRESH_PATH.exists():
        for item in json.loads(MARKET_REFRESH_PATH.read_text(encoding="utf-8")):
            merged = dict(item)
            merged["status"] = merged.get("status", "Market refresh candidate")
            sources.append(merged)
    return sources


def source_registry_rows() -> list[dict[str, Any]]:
    return [
        {
            "Vendor": item.get("vendor", ""),
            "Source type": item.get("source_type", ""),
            "Official source": item.get("url", ""),
            "Use for": item.get("use_for", ""),
            "Status": item.get("status", ""),
        }
        for item in load_source_registry()
    ]
