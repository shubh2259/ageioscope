from __future__ import annotations

import json
import hashlib
import http.client
import re
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import truststore

from catalog_trust import is_approved_official_url
from catalog_sqlite import firewall_products, hardware_products


APP_DIR = Path(__file__).resolve().parent
SOURCE_PATH = APP_DIR / "data" / "market_refresh_sources.json"
PRODUCTS_PATH = APP_DIR / "data" / "products_seed.json"
HARDWARE_PATH = APP_DIR / "data" / "security_hardware_catalog.json"
OUTPUT_DIR = APP_DIR / "outputs"
REFRESH_STATUS_PATH = OUTPUT_DIR / "catalog_refresh_status.json"
REFRESH_CANDIDATES_PATH = OUTPUT_DIR / "catalog_refresh_candidates.json"
REVIEWED_CANDIDATES_PATH = OUTPUT_DIR / "catalog_reviewed_promotions.json"

TARGET_ROWS_PER_HARDWARE_TYPE = 25
REQUEST_TIMEOUT_SECONDS = 25
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0 Safari/537.36 "
    "AegisScope-Catalog-Refresh/1.0"
)

truststore.inject_into_ssl()


def load_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def normalize_key(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip().lower()


def catalog_duplicate_exists(path: Path, manufacturer: str, model: str) -> bool:
    rows = load_json(path, [])
    target = (normalize_key(manufacturer), normalize_key(model))
    return any((normalize_key(row.get("manufacturer")), normalize_key(row.get("model"))) == target for row in rows)


def promote_candidate(
    candidate: dict[str, Any],
    *,
    target_catalog: str,
    primary_value_gbps: float,
    interfaces: list[str] | None = None,
    source_page: str = "",
    reviewer: str = "app reviewer",
    notes: str = "",
) -> dict[str, Any]:
    manufacturer = str(candidate.get("manufacturer", "")).strip()
    model = str(candidate.get("model", "")).strip()
    hardware_type = str(candidate.get("hardware_type", "")).strip() or "firewall"
    source_url = str(candidate.get("source_url", "")).strip()
    evidence = str(candidate.get("evidence", "")).strip()
    if not manufacturer or not model:
        raise ValueError("Candidate must include manufacturer and model.")
    if not is_approved_official_url(source_url):
        raise ValueError("Candidate source URL is not in the approved official manufacturer registry.")
    if primary_value_gbps < 0:
        raise ValueError("Verified throughput/capability value must be zero or higher.")

    interfaces = interfaces or ["Vendor-sized"]
    if target_catalog == "firewall":
        target_path = PRODUCTS_PATH
        if catalog_duplicate_exists(target_path, manufacturer, model):
            return {"promoted": False, "reason": "Duplicate model already exists in trusted firewall catalog."}
        row = {
            "manufacturer": manufacturer,
            "model": model,
            "category": "reviewed",
            "source_file": "official-source-refresh",
            "source_url": source_url,
            "firewall_throughput_gbps": primary_value_gbps,
            "threat_prevention_throughput_gbps": primary_value_gbps,
            "ips_throughput_gbps": primary_value_gbps,
            "vpn_throughput_gbps": 0,
            "concurrent_sessions": 0,
            "new_sessions_per_second": 0,
            "interfaces": interfaces,
            "ha_supported": True,
            "support_in_india": True,
            "centralized_management": True,
            "logging": True,
            "reporting": True,
            "certifications": [],
            "price_band": "unknown",
            "verification_status": "Official source reviewed",
            "review_status": "Reviewed",
            "source_page": source_page,
            "source_table": "Promoted from official-source refresh candidate",
            "extraction_confidence": "Manual review",
            "evidence": evidence,
            "notes": notes,
        }
    elif target_catalog == "hardware":
        target_path = HARDWARE_PATH
        if catalog_duplicate_exists(target_path, manufacturer, model):
            return {"promoted": False, "reason": "Duplicate model already exists in trusted hardware catalog."}
        row = {
            "manufacturer": manufacturer,
            "model": model,
            "hardware_type": hardware_type,
            "primary_metric": "Reviewer-verified official Gbps/capability value",
            "primary_throughput_gbps": primary_value_gbps,
            "interfaces": interfaces,
            "deployment_mode": "Vendor official-source reviewed",
            "ha_supported": True,
            "support_in_india": True,
            "centralized_management": True,
            "logging_reporting": True,
            "api_available": True,
            "source_url": source_url,
            "verification_status": "Official source reviewed",
            "review_status": "Reviewed",
            "source_page": source_page,
            "extraction_confidence": "Manual review",
            "evidence": evidence,
            "notes": notes,
        }
    else:
        raise ValueError("target_catalog must be 'firewall' or 'hardware'.")

    rows = load_json(target_path, [])
    rows.append(row)
    write_json(target_path, rows)

    history = load_json(REVIEWED_CANDIDATES_PATH, [])
    history.append(
        {
            "promoted_at_epoch": int(time.time()),
            "reviewer": reviewer,
            "target_catalog": target_catalog,
            "manufacturer": manufacturer,
            "model": model,
            "hardware_type": hardware_type,
            "source_url": source_url,
            "primary_value_gbps": primary_value_gbps,
            "source_page": source_page,
            "notes": notes,
        }
    )
    write_json(REVIEWED_CANDIDATES_PATH, history)
    return {"promoted": True, "target_path": str(target_path), "row": row}


def fetch_url(url: str) -> bytes:
    if not is_approved_official_url(url):
        raise ValueError("Refusing to fetch a URL outside the approved official manufacturer registry.")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
        return response.read()


def text_from_pdf_bytes(data: bytes) -> str:
    import fitz

    document = fitz.open(stream=data, filetype="pdf")
    return "\n".join(document.load_page(page_index).get_text("text") for page_index in range(document.page_count))


def text_from_html_bytes(data: bytes) -> str:
    html = data.decode("utf-8", errors="ignore")
    html = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", html)
    html = re.sub(r"(?s)<[^>]+>", " ", html)
    html = re.sub(r"&nbsp;|&#160;", " ", html)
    return re.sub(r"\s+", " ", html).strip()


def source_text(url: str, data: bytes) -> str:
    if url.lower().split("?", 1)[0].endswith(".pdf") or data[:4] == b"%PDF":
        return text_from_pdf_bytes(data)
    return text_from_html_bytes(data)


def metric_candidates(text: str) -> list[dict[str, Any]]:
    patterns = [
        ("throughput_gbps", r"(?i)(?:throughput|traffic|inspection|mitigation|clean traffic|ssl|tls|waf|ips|firewall)[^\n\r]{0,80}?(\d+(?:\.\d+)?)\s*(tbps|gbps|mbps|g)\b"),
        ("sessions", r"(?i)(?:sessions|connections)[^\n\r]{0,80}?(\d+(?:\.\d+)?)\s*(million|m|k)?\b"),
        ("interface", r"(?i)\b(1|10|25|40|100|400)\s*ge\b"),
    ]
    candidates = []
    for metric, pattern in patterns:
        for match in re.finditer(pattern, text):
            start = max(0, match.start() - 120)
            end = min(len(text), match.end() + 120)
            candidates.append(
                {
                    "metric": metric,
                    "value": match.group(0),
                    "context": re.sub(r"\s+", " ", text[start:end]).strip(),
                }
            )
            if len(candidates) >= 80:
                return candidates
    return candidates


def model_candidates(text: str, vendor: str, hardware_type: str, url: str) -> list[dict[str, Any]]:
    model_patterns = [
        r"\b(?:BIG-IP|Firebox|DefensePro|Thunder|FortiWeb|WAF|SRX|PA|NSa|NSsp|AED|EDA|AP|r\d{4,5}|XGS|Quantum)[A-Za-z0-9 ._-]{1,30}\b",
        r"\b[A-Z]{1,4}\s?\d{3,5}[A-Za-z0-9._-]*\b",
    ]
    seen = set()
    rows = []
    metrics = metric_candidates(text)
    for pattern in model_patterns:
        for match in re.finditer(pattern, text):
            model = re.sub(r"\s+", " ", match.group(0)).strip(" .,-")
            key = model.lower()
            if len(model) < 3 or key in seen:
                continue
            seen.add(key)
            start = max(0, match.start() - 300)
            end = min(len(text), match.end() + 500)
            context = re.sub(r"\s+", " ", text[start:end]).strip()
            local_metrics = [item for item in metrics if item["context"] in context or item["value"] in context][:8]
            rows.append(
                {
                    "manufacturer": vendor,
                    "model": model,
                    "hardware_type": hardware_type,
                    "source_url": url,
                    "candidate_status": "Needs review",
                    "review_reason": "Auto-discovered from official source; promote only after verifying exact model row and metric units.",
                    "metric_candidates": local_metrics,
                    "evidence": context[:800],
                }
            )
            if len(rows) >= 30:
                return rows
    return rows


def catalog_coverage(products: list[dict[str, Any]], hardware: list[dict[str, Any]]) -> dict[str, Any]:
    by_type: dict[str, list[dict[str, Any]]] = {}
    for item in hardware:
        by_type.setdefault(str(item.get("hardware_type", "unknown")), []).append(item)
    rows = []
    for hardware_type, items in sorted(by_type.items()):
        vendors = sorted({str(item.get("manufacturer", "Unknown")) for item in items})
        rows.append(
            {
                "hardware_type": hardware_type,
                "rows": len(items),
                "vendors": len(vendors),
                "target_rows": TARGET_ROWS_PER_HARDWARE_TYPE,
                "gap_to_target": max(0, TARGET_ROWS_PER_HARDWARE_TYPE - len(items)),
                "vendor_list": vendors,
            }
        )
    return {
        "firewall_rows": len(products),
        "firewall_vendors": sorted({str(item.get("manufacturer", "Unknown")) for item in products}),
        "hardware_rows": len(hardware),
        "hardware_coverage": rows,
    }


def candidate_key(row: dict[str, Any]) -> tuple[str, str, str, str]:
    return (
        normalize_key(row.get("manufacturer")),
        normalize_key(row.get("model")),
        normalize_key(row.get("hardware_type")),
        normalize_key(row.get("source_url")),
    )


def merge_candidates(existing: list[dict[str, Any]], discovered: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged_by_key: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    order: list[tuple[str, str, str, str]] = []
    for row in existing + discovered:
        key = candidate_key(row)
        if key not in merged_by_key:
            order.append(key)
            merged_by_key[key] = dict(row)
        else:
            merged_by_key[key].update(row)
    return [merged_by_key[key] for key in order]


def refresh_source(source: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    url = str(source.get("url", ""))
    started = time.perf_counter()
    discovered: list[dict[str, Any]] = []
    try:
        raw = fetch_url(url)
        source_text_value = source_text(url, raw)
        discovered = model_candidates(
            source_text_value,
            str(source.get("vendor", "")),
            str(source.get("hardware_type", "")),
            url,
        )
        retrieved_at = datetime.now(timezone.utc).isoformat()
        source_hash = hashlib.sha256(raw).hexdigest()
        for candidate in discovered:
            candidate["source_sha256"] = source_hash
            candidate["source_retrieved_at"] = retrieved_at
        row = {
            "vendor": source.get("vendor"),
            "hardware_type": source.get("hardware_type"),
            "url": url,
            "ok": True,
            "status": "Fetched",
            "text_length": len(source_text_value),
            "candidate_count": len(discovered),
            "error": "",
            "source_sha256": source_hash,
            "source_retrieved_at": retrieved_at,
            "source_bytes": len(raw),
        }
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, http.client.IncompleteRead) as exc:
        row = {
            "vendor": source.get("vendor"),
            "hardware_type": source.get("hardware_type"),
            "url": url,
            "ok": False,
            "status": "Failed",
            "text_length": 0,
            "candidate_count": 0,
            "error": str(exc),
        }
    row["seconds"] = round(time.perf_counter() - started, 2)
    return row, discovered


def refresh_sources(
    limit: int | None = None,
    offset: int = 0,
    merge_existing: bool = True,
    workers: int = 6,
) -> dict[str, Any]:
    sources = load_json(SOURCE_PATH, [])
    products = firewall_products()
    hardware = hardware_products()
    results_by_index: dict[int, dict[str, Any]] = {}
    candidates_by_index: dict[int, list[dict[str, Any]]] = {}
    candidates: list[dict[str, Any]] = []

    selected_sources = sources[offset : offset + limit if limit is not None else len(sources)]
    with ThreadPoolExecutor(max_workers=max(1, min(int(workers), 8))) as executor:
        futures = {
            executor.submit(refresh_source, source): index
            for index, source in enumerate(selected_sources)
        }
        for future in as_completed(futures):
            index = futures[future]
            row, discovered = future.result()
            results_by_index[index] = row
            candidates_by_index[index] = discovered

    results = [results_by_index[index] for index in range(len(selected_sources))]
    for index in range(len(selected_sources)):
        candidates.extend(candidates_by_index[index])

    existing_candidates = load_json(REFRESH_CANDIDATES_PATH, []) if merge_existing else []
    merged_candidates = merge_candidates(existing_candidates, candidates)
    payload = {
        "generated_at_epoch": int(time.time()),
        "coverage": catalog_coverage(products, hardware),
        "source_offset": offset,
        "sources_tested": len(results),
        "sources_ok": sum(1 for item in results if item["ok"]),
        "workers": max(1, min(int(workers), 8)),
        "results": results,
        "new_candidate_count": len(candidates),
        "candidate_count": len(merged_candidates),
        "candidates_output": str(REFRESH_CANDIDATES_PATH),
    }
    write_json(REFRESH_STATUS_PATH, payload)
    write_json(REFRESH_CANDIDATES_PATH, merged_candidates)
    return payload


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Refresh official source candidates and market coverage reports.")
    parser.add_argument("--limit", type=int, default=None, help="Limit number of official sources to fetch.")
    parser.add_argument("--offset", type=int, default=0, help="Skip this many sources before fetching.")
    parser.add_argument("--workers", type=int, default=6, help="Concurrent official-source fetch workers (1-8).")
    args = parser.parse_args()
    result = refresh_sources(limit=args.limit, offset=args.offset, workers=args.workers)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
