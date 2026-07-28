from __future__ import annotations

import re
from typing import Any

CLAUSE_KEYWORDS = [
    "shall", "should", "must", "minimum", "required", "support", "provide", "capable",
    "compliance", "throughput", "sessions", "interface", "certification", "ha", "high availability",
    "logging", "reporting", "management", "api", "ddos", "waf", "firewall", "ips", "vpn",
]

FIELD_TERMS = {
    "firewall_throughput_gbps": ["firewall throughput", "ngfw throughput", "throughput"],
    "threat_prevention_throughput_gbps": ["threat prevention", "ngtp", "threat protection"],
    "ips_throughput_gbps": ["ips throughput", "intrusion prevention"],
    "vpn_throughput_gbps": ["vpn throughput", "ipsec"],
    "concurrent_sessions": ["concurrent sessions", "sessions"],
    "new_sessions_per_second": ["new sessions", "connections per second", "sessions per second"],
}

FEATURE_TERMS = {
    "ha_supported": ["high availability", " ha ", "redundant"],
    "support_in_india": ["india support", "support in india", "local support"],
    "centralized_management": ["centralized management", "centralised management", "management"],
    "logging": ["logging", "syslog", "log"],
    "reporting": ["reporting", "report"],
}


def normalize_clause(text: str) -> str:
    text = re.sub(r"\s+", " ", str(text)).strip()
    text = re.sub(r"^[\-•\*\d\.\)\(\s]+", "", text).strip()
    return text


def extract_requirement_clauses(candidates: list[dict[str, Any]], limit: int = 250) -> list[dict[str, Any]]:
    clauses: list[dict[str, Any]] = []
    seen = set()
    for item in candidates:
        text = normalize_clause(item.get("text", ""))
        if len(text) < 12:
            continue
        low = f" {text.lower()} "
        if not any(keyword in low for keyword in CLAUSE_KEYWORDS):
            continue
        if text.lower() in seen:
            continue
        seen.add(text.lower())
        priority = "High" if any(term in low for term in ["minimum", "shall", "must", "required"]) else "Medium"
        if any(term in low for term in ["throughput", "sessions", "interface", "certification", "ha", "high availability"]):
            priority = "High"
        clauses.append({"Page": item.get("page"), "Clause": text[:420], "Priority": priority})
        if len(clauses) >= limit:
            break
    return clauses


def _product_value(item: dict[str, Any], field: str) -> Any:
    product = item.get("product", {}) if item else {}
    return product.get(field)


def _metric_lookup(item: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {detail.get("field"): detail for detail in (item or {}).get("performance_details", [])}


def _contains_any(text: str, terms: list[str]) -> bool:
    return any(term in text for term in terms)


def assess_clause(clause: dict[str, Any], item: dict[str, Any] | None) -> dict[str, Any]:
    text = f" {clause.get('Clause', '').lower()} "
    if not item:
        return {**clause, "Status": "Need vendor confirmation", "Evidence": "No ranked product selected.", "Product Value": ""}

    metrics = _metric_lookup(item)
    for field, terms in FIELD_TERMS.items():
        if _contains_any(text, terms):
            detail = metrics.get(field)
            if detail:
                status = "Met" if detail.get("met") else "Not met"
                evidence = f"Requested {detail.get('required')}; product {detail.get('product')}; {detail.get('risk', '')}".strip()
                return {**clause, "Status": status, "Evidence": evidence, "Product Value": detail.get("product", "")}
            return {**clause, "Status": "Need vendor confirmation", "Evidence": f"Clause mentions {field.replace('_', ' ')}, but no extracted numeric requirement was mapped.", "Product Value": _product_value(item, field) or ""}

    for field, terms in FEATURE_TERMS.items():
        if _contains_any(text, terms):
            value = bool(_product_value(item, field))
            return {
                **clause,
                "Status": "Met" if value else "Need vendor confirmation",
                "Evidence": f"Catalog field {field} is {'true' if value else 'not confirmed'}.",
                "Product Value": "Yes" if value else "Not confirmed",
            }

    if "interface" in text or "port" in text or "sfp" in text or "qsfp" in text:
        interfaces = _product_value(item, "interfaces") or []
        return {
            **clause,
            "Status": "Partially met" if interfaces else "Need vendor confirmation",
            "Evidence": "Interface families in catalog: " + (", ".join(interfaces) if interfaces else "not captured"),
            "Product Value": ", ".join(interfaces),
        }

    if "certification" in text or "common criteria" in text or "fips" in text or "icsa" in text:
        certs = _product_value(item, "certifications") or []
        return {
            **clause,
            "Status": "Partially met" if certs else "Need vendor confirmation",
            "Evidence": "Certifications in catalog: " + (", ".join(certs) if certs else "not captured"),
            "Product Value": ", ".join(certs),
        }

    evidence_bits = item.get("decision_factors") or item.get("risk_flags") or item.get("failures") or []
    return {
        **clause,
        "Status": "Need vendor confirmation",
        "Evidence": "; ".join(evidence_bits[:2]) or "Clause is textual/general and needs vendor response mapping.",
        "Product Value": "",
    }


def clause_compliance_rows(candidates: list[dict[str, Any]], item: dict[str, Any] | None, limit: int = 250) -> list[dict[str, Any]]:
    clauses = extract_requirement_clauses(candidates, limit=limit)
    return [assess_clause(clause, item) for clause in clauses]


def clause_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(rows)
    counts: dict[str, int] = {}
    for row in rows:
        counts[row.get("Status", "Unknown")] = counts.get(row.get("Status", "Unknown"), 0) + 1
    met = counts.get("Met", 0)
    return {
        "total": total,
        "met": met,
        "partially_met": counts.get("Partially met", 0),
        "not_met": counts.get("Not met", 0),
        "need_vendor_confirmation": counts.get("Need vendor confirmation", 0),
        "met_percent": round(100 * met / total, 2) if total else 0,
    }
