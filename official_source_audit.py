from __future__ import annotations

import argparse
import hashlib
import json
import time
import urllib.error
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import truststore

from catalog_sqlite import firewall_products, hardware_products, trusted_record
from catalog_trust import canonical_official_url, is_approved_official_url, source_domain


APP_DIR = Path(__file__).resolve().parent
OUTPUT_DIR = APP_DIR / "outputs"
LEDGER_PATH = OUTPUT_DIR / "official_source_evidence_ledger.json"
SUMMARY_PATH = OUTPUT_DIR / "official_source_evidence_summary.json"
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0 Safari/537.36 "
    "AegisScope-Evidence-Audit/1.0"
)
MAX_SOURCE_BYTES = 25 * 1024 * 1024

truststore.inject_into_ssl()


def trusted_source_inventory() -> list[dict[str, Any]]:
    products_by_url: dict[str, list[str]] = defaultdict(list)
    for row in firewall_products() + hardware_products():
        if not trusted_record(row):
            continue
        url = canonical_official_url(row.get("source_url"))
        if url:
            products_by_url[url].append(f"{row.get('manufacturer', 'Unknown')} {row.get('model', 'Unknown')}")
    return [
        {"url": url, "product_count": len(products), "products": sorted(products)}
        for url, products in sorted(products_by_url.items())
    ]


def fetch_evidence(item: dict[str, Any], timeout: int) -> dict[str, Any]:
    url = item["url"]
    started = time.perf_counter()
    result = {
        **item,
        "source_domain": source_domain(url),
        "approved_official_domain": is_approved_official_url(url),
        "retrieved_at": datetime.now(timezone.utc).isoformat(),
        "ok": False,
        "http_status": 0,
        "final_url": "",
        "content_type": "",
        "bytes": 0,
        "sha256": "",
        "truncated": False,
        "error": "",
    }
    if not result["approved_official_domain"]:
        result["error"] = "Source domain is not in the approved official registry."
        result["seconds"] = round(time.perf_counter() - started, 2)
        return result
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/pdf,*/*"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = response.read(MAX_SOURCE_BYTES + 1)
            result["http_status"] = int(getattr(response, "status", 200) or 200)
            result["final_url"] = str(response.geturl() or url)
            result["content_type"] = str(response.headers.get("Content-Type") or "")
        if len(data) > MAX_SOURCE_BYTES:
            data = data[:MAX_SOURCE_BYTES]
            result["truncated"] = True
        result["bytes"] = len(data)
        result["sha256"] = hashlib.sha256(data).hexdigest()
        result["ok"] = result["http_status"] == 200 and bool(data)
    except urllib.error.HTTPError as exc:
        result["http_status"] = int(exc.code or 0)
        result["error"] = str(exc)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        result["error"] = str(exc)
    result["seconds"] = round(time.perf_counter() - started, 2)
    return result


def audit_sources(*, workers: int = 4, timeout: int = 20, limit: int = 0) -> dict[str, Any]:
    inventory = trusted_source_inventory()
    if limit > 0:
        inventory = inventory[:limit]
    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max(1, min(workers, 8))) as executor:
        futures = {executor.submit(fetch_evidence, item, timeout): item for item in inventory}
        for future in as_completed(futures):
            results.append(future.result())
    results.sort(key=lambda row: row["url"])
    ok_count = sum(bool(row["ok"]) for row in results)
    product_total = sum(int(row["product_count"]) for row in results)
    products_with_live_source = sum(int(row["product_count"]) for row in results if row["ok"])
    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "strict_tls": True,
        "source_count": len(results),
        "sources_ok": ok_count,
        "source_success_ratio": round(ok_count / len(results), 4) if results else 0.0,
        "trusted_products_with_url": product_total,
        "trusted_products_with_live_source": products_with_live_source,
        "product_live_source_ratio": round(products_with_live_source / product_total, 4) if product_total else 0.0,
        "failed_sources": [
            {"url": row["url"], "http_status": row["http_status"], "error": row["error"]}
            for row in results
            if not row["ok"]
        ],
    }
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    LEDGER_PATH.write_text(json.dumps({"summary": summary, "sources": results}, indent=2), encoding="utf-8")
    SUMMARY_PATH.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Fetch and hash every official URL used by trusted catalog products.")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--timeout", type=int, default=20)
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--minimum-success-ratio", type=float, default=0.8)
    args = parser.parse_args()
    summary = audit_sources(workers=args.workers, timeout=max(2, args.timeout), limit=max(0, args.limit))
    print(json.dumps(summary, indent=2))
    if args.strict and summary["source_success_ratio"] < args.minimum_success_ratio:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
