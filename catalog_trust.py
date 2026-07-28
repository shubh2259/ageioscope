from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


APP_DIR = Path(__file__).resolve().parent
SOURCE_MANIFESTS = (
    APP_DIR / "data" / "official_vendor_sources.json",
    APP_DIR / "data" / "market_refresh_sources.json",
)
TRUSTED_REVIEW_STATUSES = {"reviewed", "verified"}
TRUSTED_CONFIDENCE = {"medium", "high", "manual review"}
BLOCKED_EVIDENCE_MARKERS = {
    "vendor confirmation required",
    "research-only",
    "seed/demo",
    "not published",
}
FIREWALL_NUMERIC_FIELDS = {
    "firewall_throughput_gbps",
    "threat_prevention_throughput_gbps",
    "ips_throughput_gbps",
    "vpn_throughput_gbps",
    "concurrent_sessions",
    "new_sessions_per_second",
}

# Manufacturer sites move product pages without preserving redirects. Keep this
# migration list explicit and reviewable so stale catalog rows resolve to a
# current official source without weakening the domain trust policy.
OFFICIAL_SOURCE_MIGRATIONS = {
    "https://www.a10networks.com/products/ddos-protection/": "https://www.a10networks.com/products/a10-defend/",
    "https://www.a10networks.com/products/thunder-tps/": "https://www.a10networks.com/products/a10-defend/",
    "https://www.checkpoint.com/quantum/compare/": "https://www.checkpoint.com/quantum/",
    "https://www.f5.com/content/dam/f5/corp/global/pdf/data-sheet/f5-application-delivery-controller-system-rseries-data-sheet.pdf": "https://www.f5.com/content/dam/f5/corp/global/pdf/products/f5-application-delivery-controller-system-rseries-data-sheet.pdf",
    "https://www.fortinet.com/content/dam/fortinet/assets/product-matrices/Fortinet_Product_Matrix.pdf": "https://www.fortinet.com/content/dam/fortinet/assets/data-sheets/Fortinet_Product_Matrix.pdf",
    "https://www.fortinet.com/content/dam/fortinet/assets/data-sheets/fortigate-3000g-series.pdf": "https://www.fortinet.com/content/dam/fortinet/assets/data-sheets/Fortinet_Product_Matrix.pdf",
    "https://www.fortinet.com/content/dam/fortinet/assets/data-sheets/fortigate-3500g-series.pdf": "https://www.fortinet.com/content/dam/fortinet/assets/data-sheets/Fortinet_Product_Matrix.pdf",
    "https://www.fortinet.com/content/dam/fortinet/assets/data-sheets/fortigate-3800g-series.pdf": "https://www.fortinet.com/content/dam/fortinet/assets/data-sheets/Fortinet_Product_Matrix.pdf",
    "https://www.fortinet.com/content/dam/fortinet/assets/data-sheets/fortigate-400g-series.pdf": "https://www.fortinet.com/content/dam/fortinet/assets/data-sheets/Fortinet_Product_Matrix.pdf",
    "https://www.fortinet.com/content/dam/fortinet/assets/data-sheets/fortigate-700g-series.pdf": "https://www.fortinet.com/content/dam/fortinet/assets/data-sheets/Fortinet_Product_Matrix.pdf",
    "https://www.netskope.com/products/next-gen-secure-web-gateway": "https://www.netskope.com/products/next-gen-swg",
    "https://www.radware.com/getattachment/3caec170-26eb-4860-b5c4-391f1d8c4bd7/RWI-106_Alteon_Tech_Spec_1197_04-02-2026_V-1.pdf.aspx": "https://www.radware.com/getattachment/af5f1c04-bd42-453d-b8b3-900a8d1b5a36/Radware_Alteon_TechSpec_05-2026_RWI_106.pdf.aspx",
    "https://www.trendmicro.com/content/dam/trendmicro/global/en/global/docs/data-sheet/ds-tippingpoint-family.pdf": "https://www.trendmicro.com/en_us/business/products/network/tipping-point.html",
}


def normalize(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip().lower()


def positive_number(value: Any) -> bool:
    try:
        return float(str(value or 0).replace(",", "")) > 0
    except (TypeError, ValueError):
        return False


def source_domain(url: Any) -> str:
    try:
        hostname = (urlparse(str(url or "").strip()).hostname or "").lower()
    except ValueError:
        return ""
    return hostname[4:] if hostname.startswith("www.") else hostname


def canonical_official_url(url: Any) -> str:
    value = str(url or "").strip()
    return OFFICIAL_SOURCE_MIGRATIONS.get(value, value)


@lru_cache(maxsize=1)
def approved_official_domains() -> frozenset[str]:
    domains: set[str] = set()
    for path in SOURCE_MANIFESTS:
        if not path.exists():
            continue
        try:
            rows = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        for row in rows if isinstance(rows, list) else []:
            domain = source_domain(row.get("url"))
            if domain:
                domains.add(domain)
    return frozenset(domains)


def is_approved_official_url(url: Any) -> bool:
    domain = source_domain(canonical_official_url(url))
    if not domain:
        return False
    return any(
        domain == approved
        or domain.endswith(f".{approved}")
        or approved.endswith(f".{domain}")
        for approved in approved_official_domains()
    )


def catalog_trust_issues(row: dict[str, Any]) -> list[str]:
    issues: list[str] = []
    review = normalize(row.get("review_status"))
    confidence = normalize(row.get("extraction_confidence"))
    evidence = normalize(row.get("evidence"))
    source_url = str(row.get("source_url") or "").strip()
    source_file = str(row.get("source_file") or "").strip()

    if not normalize(row.get("manufacturer")):
        issues.append("Manufacturer is missing")
    if not normalize(row.get("model")):
        issues.append("Model is missing")
    is_firewall_record = normalize(row.get("hardware_type")) in {"", "firewall"}
    if is_firewall_record and any(field in row for field in FIREWALL_NUMERIC_FIELDS) and not any(
        positive_number(row.get(field)) for field in FIREWALL_NUMERIC_FIELDS
    ):
        issues.append("No numeric firewall specification is available")
    if review not in TRUSTED_REVIEW_STATUSES:
        issues.append(f"Review status is {row.get('review_status', 'Unreviewed')}")
    if confidence and confidence not in TRUSTED_CONFIDENCE:
        issues.append(f"Extraction confidence is {row.get('extraction_confidence')}")
    if not source_url and not source_file:
        issues.append("No official source attached")
    elif source_url and not is_approved_official_url(source_url):
        issues.append(f"Source domain is not approved as an official manufacturer source: {source_domain(source_url) or 'invalid URL'}")
    for marker in BLOCKED_EVIDENCE_MARKERS:
        if marker in evidence:
            issues.append(f"Evidence contains blocked marker: {marker}")
    return issues


def trusted_catalog_record(row: dict[str, Any]) -> bool:
    return not catalog_trust_issues(row)


def evidence_grade(row: dict[str, Any]) -> str:
    if catalog_trust_issues(row):
        return "D"
    evidence = str(row.get("evidence") or "").strip()
    verification = normalize(row.get("verification_status"))
    source_url = str(row.get("source_url") or "").strip()
    source_file = str(row.get("source_file") or "").strip()
    locator = str(row.get("source_page") or row.get("source_table") or "").strip()
    pdf_source = source_url.lower().split("?", 1)[0].endswith(".pdf") or source_file.lower().endswith(".pdf")
    if len(evidence) >= 40 and "official source" in verification and (not pdf_source or locator):
        return "A"
    return "B"
