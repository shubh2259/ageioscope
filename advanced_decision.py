from __future__ import annotations

import math
import re
from typing import Any

PRICE_ORDER = {"low": 1, "medium": 2, "high": 3, "premium": 4, "very high": 5}


def _fmt(value: Any) -> str:
    if value is None or value == "":
        return "Not stated"
    if isinstance(value, float):
        if math.isclose(value, round(value)):
            return str(int(round(value)))
        return f"{value:.2f}"
    return str(value)


def explainable_requirement_rows(item: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not item:
        return []
    rows = []
    for detail in item.get("performance_details", []):
        rows.append(
            {
                "Requirement": detail.get("label") or str(detail.get("field", "")).replace("_", " ").title(),
                "Requested": _fmt(detail.get("required")),
                "Product value": _fmt(detail.get("product")),
                "Status": "Match" if detail.get("met") else "Gap",
                "Headroom": f"{detail.get('headroom_percent', 0)}%",
                "Risk": detail.get("risk", ""),
            }
        )
    for failure in item.get("failures", [])[:8]:
        rows.append(
            {
                "Requirement": "Mandatory check",
                "Requested": failure,
                "Product value": "Not compliant",
                "Status": "Gap",
                "Headroom": "",
                "Risk": "Blocks final recommendation",
            }
        )
    for issue in item.get("trust_issues", [])[:5]:
        rows.append(
            {
                "Requirement": "Evidence / trust",
                "Requested": "Verified official record",
                "Product value": issue,
                "Status": "Review",
                "Headroom": "",
                "Risk": "Research-only unless promoted",
            }
        )
    return rows


def gap_analysis(item: dict[str, Any] | None) -> dict[str, Any]:
    if not item:
        return {"coverage_percent": 0, "met": 0, "total": 0, "missing": ["No product ranking available."]}
    details = item.get("performance_details", [])
    total = len(details) + len(item.get("failures", [])) + len(item.get("trust_issues", []))
    met = sum(1 for detail in details if detail.get("met"))
    missing = []
    for detail in details:
        if not detail.get("met"):
            missing.append(
                f"{detail.get('label')}: requested {_fmt(detail.get('required'))}, product {_fmt(detail.get('product'))}"
            )
    missing.extend(item.get("failures", [])[:8])
    missing.extend(item.get("trust_issues", [])[:5])
    if total == 0:
        total = 1
    coverage = round(100 * met / total, 2)
    return {"coverage_percent": coverage, "met": met, "total": total, "missing": missing or ["No blocking gaps found."]}


def why_low_score(recommendation: dict[str, Any], catalog_backend: str, trusted_only: bool) -> list[str]:
    reasons = []
    rankings = recommendation.get("product_rankings", [])
    all_rankings = recommendation.get("all_product_rankings", [])
    top = rankings[0] if rankings else None
    if "research" in str(catalog_backend).lower() and trusted_only:
        reasons.append("Full research catalog is loaded, but trusted-only final ranking is still ON, so draft/research rows are excluded from the recommendation.")
    excluded = recommendation.get("excluded_by_trust_count", 0)
    if excluded:
        reasons.append(f"{excluded} catalog rows are visible for research but blocked by trust rules until promoted/verified.")
    if top:
        score = float(top.get("score") or 0)
        if score < 70:
            b = top.get("score_breakdown", {})
            weak = sorted(b.items(), key=lambda pair: pair[1])[:3]
            reasons.append("Lowest score components: " + ", ".join(f"{k.replace('_', ' ')} {v}" for k, v in weak) + ".")
        if top.get("failures"):
            reasons.append("Mandatory gaps: " + "; ".join(top.get("failures", [])[:3]) + ".")
        if top.get("trust_issues"):
            reasons.append("Evidence gaps: " + "; ".join(top.get("trust_issues", [])[:3]) + ".")
        if not top.get("performance_details"):
            reasons.append("The PDF did not produce enough numeric sizing fields, so the ranker has limited technical evidence.")
    elif all_rankings:
        reasons.append("Products exist in the catalog, but no product survived the active trust/eligibility filters.")
    else:
        reasons.append("No comparable product rows were available for this hardware type.")
    return reasons or ["Score is healthy; review the explainability table for exact matching details."]


def cost_optimization_rows(product_rankings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not product_rankings:
        return []
    eligible = [item for item in product_rankings if item.get("eligible")] or product_rankings

    def price_rank(item: dict[str, Any]) -> tuple[int, float]:
        band = str(item.get("product", {}).get("price_band") or "medium").lower()
        return PRICE_ORDER.get(band, 3), -float(item.get("score") or 0)

    cheapest = sorted(eligible, key=price_rank)[0]
    performance = sorted(eligible, key=lambda item: item.get("score_breakdown", {}).get("performance", 0), reverse=True)[0]
    value = sorted(
        eligible,
        key=lambda item: (
            float(item.get("score") or 0) - 3.5 * PRICE_ORDER.get(str(item.get("product", {}).get("price_band") or "medium").lower(), 3),
            item.get("score_breakdown", {}).get("sizing_efficiency", 0),
        ),
        reverse=True,
    )[0]
    rows = []
    for option, item in [("Budget", cheapest), ("Best performance", performance), ("Best value", value)]:
        product = item.get("product", {})
        rows.append(
            {
                "Option": option,
                "Vendor": item.get("manufacturer"),
                "Model": item.get("model"),
                "Score": item.get("score"),
                "Price band": product.get("price_band", "medium"),
                "Why": "; ".join((item.get("decision_factors") or item.get("risk_flags") or [])[:2]),
            }
        )
    return rows


def rag_evidence_rows(candidates: list[dict[str, Any]], item: dict[str, Any] | None, limit: int = 8) -> list[dict[str, Any]]:
    if not candidates:
        return []
    terms = set()
    if item:
        product = item.get("product", {})
        for value in [item.get("manufacturer"), item.get("model"), product.get("hardware_type"), product.get("category")]:
            for token in re.findall(r"[a-z0-9]{3,}", str(value).lower()):
                terms.add(token)
        for detail in item.get("performance_details", []):
            for token in re.findall(r"[a-z0-9]{3,}", str(detail.get("label", "")).lower()):
                terms.add(token)
    fallback_terms = {"firewall", "throughput", "sessions", "ddos", "waf", "minimum", "specification", "gbps"}
    terms |= fallback_terms
    scored = []
    for cand in candidates:
        text = cand.get("text", "")
        low = text.lower()
        score = sum(1 for term in terms if term in low)
        if re.search(r"\d+(?:\.\d+)?\s*(tbps|gbps|gbit|mbps|g)\b", low):
            score += 4
        if "minimum" in low or "required" in low:
            score += 2
        if score > 0:
            scored.append((score, cand))
    scored.sort(key=lambda pair: (pair[0], -int(pair[1].get("page") or 0)), reverse=True)
    rows = []
    seen = set()
    for score, cand in scored:
        text = cand.get("text", "")[:260]
        key = (cand.get("page"), text)
        if key in seen:
            continue
        seen.add(key)
        rows.append({"Page": cand.get("page"), "Retrieval score": score, "Evidence snippet": text})
        if len(rows) >= limit:
            break
    return rows


def agent_status_rows(diagnostics: dict[str, Any], recommendation: dict[str, Any], item: dict[str, Any] | None) -> list[dict[str, Any]]:
    warnings = diagnostics.get("warnings", []) if diagnostics else []
    return [
        {
            "Agent": "Requirement extraction",
            "Output": f"{diagnostics.get('candidate_lines', 0) if diagnostics else 0} candidate lines; {', '.join(diagnostics.get('usable_hardware_types', [])) if diagnostics else 'manual input'}",
            "Status": "Review" if warnings else "OK",
        },
        {
            "Agent": "Validation",
            "Output": "; ".join(warnings[:2]) if warnings else "No extraction warnings detected.",
            "Status": "Review" if warnings else "OK",
        },
        {
            "Agent": "Recommendation",
            "Output": recommendation.get("recommended_model") or "No final model",
            "Status": "OK" if recommendation.get("recommendation_ready") else "Needs review",
        },
        {
            "Agent": "Compliance",
            "Output": f"{gap_analysis(item)['coverage_percent']}% requirement coverage for current leader.",
            "Status": "OK" if item and item.get("eligible") else "Gap",
        },
    ]


def evaluation_proxy_rows(recommendation: dict[str, Any], candidates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rankings = recommendation.get("product_rankings", [])
    top_k = rankings[:5]
    trusted = [item for item in top_k if item.get("trusted_for_recommendation")]
    grounded = [item for item in top_k if item.get("product", {}).get("source_url") or item.get("product", {}).get("source_file")]
    eligible = [item for item in top_k if item.get("eligible")]
    warnings = recommendation.get("warnings", [])
    return [
        {"Metric": "Precision@5 proxy", "Value": f"{len(eligible)}/{len(top_k) or 1}", "Meaning": "Top-5 products passing mandatory checks."},
        {"Metric": "Trusted@5", "Value": f"{len(trusted)}/{len(top_k) or 1}", "Meaning": "Top-5 records allowed for procurement decisions."},
        {"Metric": "Groundedness score", "Value": f"{round(100 * len(grounded) / (len(top_k) or 1), 2)}%", "Meaning": "Top results with source evidence."},
        {"Metric": "Hallucination risk proxy", "Value": "High" if warnings or not candidates else "Low", "Meaning": "High when extraction had warnings or no RFP evidence lines."},
        {"Metric": "Answer accuracy proxy", "Value": "Needs ground truth" if not recommendation.get("recommendation_ready") else "Candidate-ready", "Meaning": "Formal accuracy needs labelled RFP/product outcomes."},
    ]


def architecture_rows() -> list[dict[str, str]]:
    return [
        {"Stage": "RFP Upload", "What happens": "User uploads PDF and app stores no permanent RFP copy by default."},
        {"Stage": "Text + Table Extraction", "What happens": "PyMuPDF text, block and word extraction feed candidate requirement lines."},
        {"Stage": "Chunking", "What happens": "Requirement candidate lines become retrieval chunks with page references."},
        {"Stage": "Retrieval", "What happens": "Lexical RAG retrieves the most relevant RFP evidence snippets for the current result."},
        {"Stage": "Re-ranking", "What happens": "Mandatory filters, trust rules, performance, sizing efficiency and evidence re-rank products."},
        {"Stage": "Agent Checks", "What happens": "Extraction, validation, recommendation and compliance agents summarize decision readiness."},
        {"Stage": "LLM Layer", "What happens": "Optional future API layer can generate narrative only from retrieved evidence and score tables."},
        {"Stage": "Recommendation Engine", "What happens": "Outputs vendor-neutral product, gaps, cost mode and exportable decision evidence."},
    ]
