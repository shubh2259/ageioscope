from __future__ import annotations

import json
import re
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


PROJECTS_DIR = Path(__file__).resolve().parent / "projects"


def slugify(value: str) -> str:
    value = re.sub(r"[^a-zA-Z0-9]+", "-", value.strip().lower()).strip("-")
    return value or "firewall-project"


def project_path(name: str) -> Path:
    return PROJECTS_DIR / f"{slugify(name)}.json"


def list_projects() -> list[str]:
    if not PROJECTS_DIR.exists():
        return []
    return sorted(path.stem for path in PROJECTS_DIR.glob("*.json"))


def save_project(name: str, requirement: dict[str, Any], products: list[dict[str, Any]], recommendation: dict[str, Any]) -> Path:
    PROJECTS_DIR.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": 2,
        "name": name,
        "saved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "requirement": requirement,
        "products": products,
        "product_count": len(products),
        "recommendation_summary": {
            "recommended_manufacturer": recommendation.get("recommended_manufacturer"),
            "recommended_model": recommendation.get("recommended_model"),
            "manufacturer_score": recommendation.get("manufacturer_score"),
            "confidence": recommendation.get("confidence"),
        },
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    payload["content_sha256"] = hashlib.sha256(canonical).hexdigest()
    path = project_path(name)
    temp_path = path.with_suffix(".json.tmp")
    temp_path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    temp_path.replace(path)
    return path


def load_project(slug: str) -> dict[str, Any]:
    path = PROJECTS_DIR / f"{slug}.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    claimed_hash = payload.get("content_sha256")
    if claimed_hash:
        hash_input = dict(payload)
        hash_input.pop("content_sha256", None)
        canonical = json.dumps(hash_input, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        if hashlib.sha256(canonical).hexdigest() != claimed_hash:
            raise ValueError("Saved project integrity check failed; file contents changed after saving.")
    return payload
