from __future__ import annotations

import json
import io
import html
import os
import re
import tempfile
import time
import traceback
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import pandas as pd
import streamlit as st

from audit_log import read_audit_events, verify_audit_chain, write_audit_event
from advanced_decision import (
    agent_status_rows,
    architecture_rows,
    cost_optimization_rows,
    evaluation_proxy_rows,
    explainable_requirement_rows,
    gap_analysis,
    rag_evidence_rows,
    why_low_score,
)
from auth import current_identity, has_role, require_login
from boq_extractor import (
    DEFAULT_BOQ_COLUMNS,
    boq_excel_bytes,
    extract_complete_rfp_details_from_pdf_bytes,
    parse_custom_columns,
    rfp_extraction_excel_bytes,
    shape_boq_for_columns,
)
from boq_recommender import recommend_for_boq_rows
from bundle_optimizer import bundle_summary, optimize_bundle
from demo_mode import demo_candidates, demo_requirement
from background_refresh import read_background_status, start_background_refresh
from catalog_sqlite import catalog_counts, load_catalog_rows, promote_record_to_verified_catalog, rebuild_catalog_index, search_catalog_records
from catalog_refresh import (
    REFRESH_CANDIDATES_PATH,
    REFRESH_STATUS_PATH,
    REVIEWED_CANDIDATES_PATH,
    promote_candidate,
    refresh_sources,
)
from catalog_io import catalog_template_dataframe, excel_bytes, parse_catalog_upload, products_to_dataframe
from charts import active_product_score_chart_data, active_throughput_chart_data, manufacturer_score_chart_data, product_score_chart_data, throughput_chart_data
from compliance import compliance_matrix
from datasheet_table_extractor import extract_products_from_pdf
from dataset_readiness import dataset_readiness, readiness_summary_rows
from deployment_checks import deployment_check_rows, deployment_summary
from extract_requirement_pdf import apply_ocr_fallback, build_draft_requirement, compact_extracted_page_text, extract_candidate_lines, extraction_diagnostics, pdf_text_quality
from llm_extractor import extract_boq_with_llm
from governance import (
    approval_required,
    approve_record,
    get_review_record,
    list_review_records,
    load_artifact_bytes,
    register_artifact,
    reject_record,
    release_allowed,
    submit_for_review,
)
from project_store import list_projects, load_project, save_project
from procurement_suite import (
    build_bundle_recommendations,
    build_extracted_firewall_profile_recommendations,
    build_firewall_type_recommendations,
    build_full_hardware_compliance,
    firewall_profile_requirement,
    full_hardware_vendor_response_workbook,
    hardware_vendor_response_template,
)
from product_database import list_product_databases, load_product_database, save_product_database
from ranker import (
    PERFORMANCE_FIELDS,
    build_html_report,
    build_markdown_report,
    build_recommendation,
    number,
)
from report_pdf import build_pdf_report
from rfp_summary_pdf import build_rfp_summary_pdf_bytes
from rfp_compliance import clause_compliance_rows, clause_summary
from scm_boq_builder import SourceFile, build_scm_boq_workbook_with_quality
from tco_engine import tco_decision_rows, tco_rows
from vendor_response_matcher import load_vendor_response, match_vendor_response, vendor_match_summary
from security_hardware_ranker import (
    HARDWARE_TYPES,
    RFP_DEFAULTS,
    RFP_PRESETS,
    build_hardware_recommendation,
    build_hardware_html_report,
    build_hardware_markdown_report,
    hardware_catalog_summary_rows,
    hardware_gap_rows,
    hardware_manufacturer_rows,
    hardware_product_rows,
)
from source_registry import source_registry_rows
from security_controls import UploadSecurityError, ValidatedUpload, production_mode, validate_upload
from vendor_response import vendor_response_template


APP_DIR = Path(__file__).resolve().parent
PRODUCTS_PATH = APP_DIR / "data" / "products_seed.json"
OFFICIAL_OPEN_PRODUCTS_PATH = APP_DIR / "data" / "official_open_products.json"
DEFAULT_REQUIREMENT_PATH = APP_DIR / "data" / "nic_test_requirement.json"
INDIA_VENDORS_PATH = APP_DIR / "data" / "india_firewall_vendors.json"
SECURITY_HARDWARE_PATH = APP_DIR / "data" / "security_hardware_catalog.json"
AUTO_REFRESH_MAX_AGE_SECONDS = 24 * 60 * 60
APP_NAME = "AegisScope"
APP_TAGLINE = "Official-source cyber hardware intelligence"


class ValidatedUploadFile(io.BytesIO):
    def __init__(self, upload: ValidatedUpload):
        super().__init__(upload.data)
        self.name = upload.safe_name

    def getvalue(self) -> bytes:
        return super().getvalue()


@st.cache_data(show_spinner=False)
def validate_upload_cached(name: str, data: bytes, allowed_extensions: tuple[str, ...], policy_marker: str) -> ValidatedUpload:
    del policy_marker
    return validate_upload(name, data, allowed_extensions=allowed_extensions)


def secure_uploaded_file(uploaded_file, *, purpose: str, allowed_extensions: tuple[str, ...]) -> ValidatedUpload:
    data = uploaded_file.getvalue()
    policy_marker = "|".join(
        [
            os.environ.get("APP_ENV", ""),
            os.environ.get("REQUIRE_MALWARE_SCAN", ""),
            os.environ.get("CLAMSCAN_PATH", ""),
            os.environ.get("UPLOAD_MAX_FILE_MB", "200"),
        ]
    )
    upload = validate_upload_cached(uploaded_file.name, data, allowed_extensions, policy_marker)
    audited = st.session_state.setdefault("audited_upload_hashes", set())
    audit_key = f"{purpose}:{upload.sha256}"
    if audit_key not in audited:
        write_audit_event(
            "upload_validated",
            {
                "purpose": purpose,
                "file_name": upload.safe_name,
                "size_bytes": upload.size_bytes,
                "sha256": upload.sha256,
                "malware_scan": upload.malware_scan,
            },
        )
        audited.add(audit_key)
    return upload


def secure_uploaded_files(uploaded_files, *, purpose: str, allowed_extensions: tuple[str, ...]) -> list[ValidatedUpload]:
    uploads = [secure_uploaded_file(item, purpose=purpose, allowed_extensions=allowed_extensions) for item in uploaded_files]
    total_mb = sum(item.size_bytes for item in uploads) / (1024 * 1024)
    package_limit = int(os.environ.get("UPLOAD_MAX_PACKAGE_MB", "1024"))
    if total_mb > package_limit:
        raise UploadSecurityError(f"Upload package is {total_mb:.1f} MB; configured limit is {package_limit} MB.")
    duplicates = len(uploads) - len({item.sha256 for item in uploads})
    if duplicates:
        raise UploadSecurityError(f"Upload package contains {duplicates} duplicate file(s). Remove them and try again.")
    return uploads


def register_session_artifact(key: str, artifact_type: str, artifact_name: str, data: bytes, metadata: dict[str, Any] | None = None) -> dict[str, Any]:
    identity = current_identity()
    record = register_artifact(
        artifact_type,
        artifact_name,
        data,
        actor=identity.username,
        roles=identity.roles,
        metadata=metadata,
    )
    st.session_state[f"governance_record_{key}"] = record["record_id"]
    return record


def apply_hosted_production_defaults() -> None:
    """Prevent a public Render hostname from falling back to local bypass mode."""
    try:
        headers = st.context.headers
    except Exception:
        headers = {}
    host = str(headers.get("X-Forwarded-Host", headers.get("Host", ""))).split(",", 1)[0].strip().lower()
    if host.endswith(".onrender.com") or host.endswith(".render.com"):
        os.environ.setdefault("APP_ENV", "production")


apply_hosted_production_defaults()


@st.cache_data(show_spinner=False)
def cached_catalog_rows(kind: str, trust_view: str) -> list[dict[str, Any]]:
    """Keep tab reruns from rereading and decoding the full SQLite catalog."""
    return load_catalog_rows(kind=kind, trust_view=trust_view)


@st.cache_data(show_spinner=False)
def cached_firewall_recommendation(requirement: dict[str, Any], products: list[dict[str, Any]]) -> dict[str, Any]:
    return build_recommendation(requirement, products)


@st.cache_data(show_spinner=False)
def cached_hardware_recommendation(requirement: dict[str, Any], products: list[dict[str, Any]]) -> dict[str, Any]:
    return build_hardware_recommendation(requirement, products)


@st.cache_data(show_spinner=False)
def cached_extracted_profiles(profiles: list[dict[str, Any]], products: list[dict[str, Any]], trusted_only: bool) -> list[dict[str, Any]]:
    return build_extracted_firewall_profile_recommendations(profiles, products, trusted_only=trusted_only)


@st.cache_data(show_spinner=False)
def cached_firewall_type_rows(products: list[dict[str, Any]], trusted_only: bool) -> list[dict[str, Any]]:
    return build_firewall_type_recommendations(products, trusted_only=trusted_only)


@st.cache_data(show_spinner=False)
def cached_bundle_rows(products: list[dict[str, Any]], trusted_only: bool) -> list[dict[str, Any]]:
    return build_bundle_recommendations(products, trusted_only=trusted_only)


@st.cache_data(show_spinner=False)
def cached_full_hardware_compliance(products: list[dict[str, Any]], trusted_only: bool) -> pd.DataFrame:
    return build_full_hardware_compliance(products, trusted_only=trusted_only)


@st.cache_data(show_spinner=False)
def cached_optimized_bundle(requirements: dict[str, Any], products: list[dict[str, Any]], trusted_only: bool) -> list[dict[str, Any]]:
    return optimize_bundle(requirements, products, trusted_only=trusted_only)


def generate_scm_session_artifacts(sources: list[SourceFile], template_bytes: bytes | None = None) -> dict[str, Any]:
    """Build and register one consistent SCM workbook for the current upload."""
    scm_df, scm_diag, scm_bytes, scm_quality = build_scm_boq_workbook_with_quality(
        sources,
        template_bytes=template_bytes,
    )
    st.session_state.scm_boq_df = scm_df
    st.session_state.scm_boq_diagnostics = scm_diag
    st.session_state.scm_boq_workbook_bytes = scm_bytes
    st.session_state.scm_boq_quality = scm_quality
    st.session_state.scm_summary_pdf_bytes = build_rfp_summary_pdf_bytes(
        sources,
        ready_df=scm_df,
        diagnostics=scm_diag,
        quality_report=scm_quality,
        title="RFP And SCM Extraction Summary",
    )
    register_session_artifact(
        "scm_boq",
        "scm_boq",
        "scm_boq_generated.xlsx",
        scm_bytes,
        {
            "source_files": [source.name for source in sources],
            "quality": scm_quality,
            "rows": len(scm_df),
        },
    )
    register_session_artifact(
        "scm_summary",
        "rfp_summary",
        "rfp_summary_report.pdf",
        st.session_state.scm_summary_pdf_bytes,
        {"source_files": [source.name for source in sources], "quality": scm_quality},
    )
    return scm_quality


def render_artifact_approval(key: str, data: bytes) -> tuple[bool, str]:
    record_id = st.session_state.get(f"governance_record_{key}")
    record = get_review_record(record_id) if record_id else None
    if not record:
        allowed, reason = release_allowed(None, data)
        if approval_required():
            st.error(reason)
        return allowed, reason
    identity = current_identity()
    status = record.get("status", "Unknown")
    st.caption(
        f"Release control: {status} | record {record['record_id'][:8]} | "
        f"SHA-256 {record['artifact_sha256'][:16]}... | owner {record['created_by']}"
    )
    comment = st.text_input("Review comment", key=f"governance_comment_{key}", placeholder="Evidence checked, exceptions, or rejection reason")
    controls = st.columns(3)
    if controls[0].button("Submit for review", key=f"submit_artifact_{key}", disabled=status not in {"Draft", "Rejected"}):
        submit_for_review(record["record_id"], actor=identity.username, roles=identity.roles, comment=comment)
        st.rerun()
    reviewer_role = "catalog_reviewer" if record.get("artifact_type") == "catalog_record" else "procurement_reviewer"
    can_review = has_role(reviewer_role, "admin")
    if controls[1].button("Approve", key=f"approve_artifact_{key}", disabled=status != "In Review" or not can_review):
        try:
            approve_record(record["record_id"], actor=identity.username, roles=identity.roles, comment=comment)
            st.rerun()
        except (PermissionError, ValueError) as exc:
            st.error(str(exc))
    if controls[2].button("Reject", key=f"reject_artifact_{key}", disabled=status != "In Review" or not can_review):
        try:
            reject_record(record["record_id"], actor=identity.username, roles=identity.roles, comment=comment)
            st.rerun()
        except (PermissionError, ValueError) as exc:
            st.error(str(exc))
    return release_allowed(record["record_id"], data)

SCORE_COMPONENT_DESCRIPTIONS = {
    "mandatory_fit": "Pass/fail eligibility: category, HA, support, interfaces, certifications, and minimums.",
    "performance": "Raw technical sizing against active throughput, VPN, IPS, sessions, and new-session requirements.",
    "sizing_efficiency": "How right-sized the product is: enough capacity without excessive oversizing.",
    "headroom": "How consistently the product has buffer above each active requirement.",
    "data_quality": "Completeness and trust level of the product record for the active requirement.",
    "features": "Preferred management, logging, and reporting capabilities.",
    "support": "India support availability.",
    "cost": "Price-band fit against the selected preference.",
    "evidence": "Official source and verification quality.",
}


@st.cache_data
def load_json(path: Path):
    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def merge_products(*catalogs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for catalog in catalogs:
        for product in catalog:
            key = (
                str(product.get("manufacturer", "")).strip().lower(),
                str(product.get("model", "")).strip().lower(),
            )
            if key == ("", ""):
                continue
            merged[key] = product
    return list(merged.values())


def parse_csv(value: str) -> list[str]:
    return [item.strip() for item in str(value).split(",") if item.strip()]


def clean_model_name(filename: str) -> str:
    stem = Path(filename).stem
    stem = re.sub(r"[_-]+", " ", stem)
    return re.sub(r"\s+", " ", stem).strip().title()


@st.cache_data(show_spinner="Reading PDF text...")
def pdf_pages_from_bytes(pdf_bytes: bytes) -> list[dict[str, Any]]:
    import fitz

    document = fitz.open(stream=pdf_bytes, filetype="pdf")
    pages = []
    for page_index in range(document.page_count):
        page = document.load_page(page_index)
        pages.append({"page": page_index + 1, "text": compact_extracted_page_text(page)})
    pages, ocr_status = apply_ocr_fallback(document, pages)
    if pages:
        pages[0]["_ocr_status"] = ocr_status
    return pages


def pdf_pages_from_upload(uploaded_file) -> list[dict[str, Any]]:
    return pdf_pages_from_bytes(uploaded_file.getvalue())


@st.cache_data(show_spinner="Extracting requirement draft...")
def extract_requirement_from_pdf_bytes(file_name: str, pdf_bytes: bytes) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    pages = pdf_pages_from_bytes(pdf_bytes)
    candidates = extract_candidate_lines(pages)
    draft = build_draft_requirement(candidates)
    draft["_pdf_text_quality"] = pdf_text_quality(pages)
    draft["_ocr_status"] = pages[0].get("_ocr_status", {}) if pages else {}
    draft["name"] = f"Draft extracted from {file_name}"
    return draft, candidates


def extract_requirement_from_upload(uploaded_file) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    return extract_requirement_from_pdf_bytes(uploaded_file.name, uploaded_file.getvalue())


@st.cache_data(show_spinner="Extracting requirement draft from PDF package...")
def extract_requirement_from_pdf_package(files_payload: tuple[tuple[str, bytes], ...]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    all_candidates: list[dict[str, Any]] = []
    quality_rows: list[dict[str, Any]] = []
    ocr_rows: list[dict[str, Any]] = []
    for file_name, pdf_bytes in files_payload:
        pages = pdf_pages_from_bytes(pdf_bytes)
        candidates = extract_candidate_lines(pages)
        for candidate in candidates:
            enriched = dict(candidate)
            enriched["source_file"] = file_name
            enriched["text"] = f"[{file_name}] {candidate.get('text', '')}"
            all_candidates.append(enriched)
        quality_rows.append({"file": file_name, **pdf_text_quality(pages)})
        if pages:
            ocr_rows.append({"file": file_name, **pages[0].get("_ocr_status", {})})
    draft = build_draft_requirement(all_candidates)
    draft["_pdf_text_quality"] = quality_rows
    draft["_ocr_status"] = ocr_rows
    draft["name"] = "Draft extracted from uploaded PDF package"
    return draft, all_candidates


def first_number(lines: list[dict[str, Any]], words: list[str]) -> float:
    for item in lines:
        text = item["text"].lower()
        if any(word in text for word in words):
            match = re.search(r"(\d+(?:\.\d+)?)\s*(gbps|gbit|mbps|mbit|g)\b", text)
            if match:
                value = float(match.group(1))
                return value / 1000 if match.group(2) in {"mbps", "mbit"} else value
    return 0.0


def first_int(lines: list[dict[str, Any]], words: list[str]) -> int:
    for item in lines:
        text = item["text"].lower().replace(",", "")
        if any(word in text for word in words):
            match = re.search(r"\b(\d{4,})\b", text)
            if match:
                return int(match.group(1))
    return 0


def draft_product_from_datasheet(uploaded_file, manufacturer: str, model: str, category: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    pages = pdf_pages_from_upload(uploaded_file)
    candidates = extract_candidate_lines(pages)
    blob = " ".join(item["text"].lower() for item in candidates)
    interfaces = []
    for label in ["1GE", "10GE", "25GE", "40GE", "100GE"]:
        compact = label.lower()
        spaced = compact.replace("ge", " ge")
        if compact in blob or spaced in blob or compact.replace("ge", "g") in blob:
            interfaces.append(label)

    product = {
        "manufacturer": manufacturer,
        "model": model or clean_model_name(uploaded_file.name),
        "category": category,
        "source_file": uploaded_file.name,
        "source_url": "",
        "firewall_throughput_gbps": first_number(candidates, ["firewall throughput", "firewall", "throughput"]),
        "threat_prevention_throughput_gbps": first_number(candidates, ["threat prevention", "threat", "ngfw"]),
        "ips_throughput_gbps": first_number(candidates, ["ips"]),
        "vpn_throughput_gbps": first_number(candidates, ["vpn", "ipsec"]),
        "concurrent_sessions": first_int(candidates, ["concurrent session", "sessions"]),
        "new_sessions_per_second": first_int(candidates, ["new session", "sessions per second", "connections per second"]),
        "interfaces": interfaces,
        "ha_supported": "high availability" in blob or " ha " in f" {blob} ",
        "support_in_india": True,
        "centralized_management": "centralized management" in blob or "management" in blob,
        "logging": "logging" in blob or "log" in blob,
        "reporting": "reporting" in blob or "report" in blob,
        "certifications": [name for name in ["Common Criteria", "FIPS", "ICSA"] if name.lower() in blob],
        "price_band": "medium",
        "verification_status": "Extracted from PDF",
        "review_status": "Draft",
        "source_page": "",
        "source_table": "",
        "extraction_confidence": "Low" if not any([interfaces, first_number(candidates, ["firewall throughput", "firewall", "throughput"])]) else "Medium",
        "evidence": f"Draft extracted from uploaded datasheet {uploaded_file.name}. Review before official use.",
    }
    return product, candidates


def table_products_from_datasheet(uploaded_file, manufacturer: str, category: str) -> list[dict[str, Any]]:
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pdf") as temp_file:
        temp_file.write(uploaded_file.getvalue())
        temp_path = Path(temp_file.name)
    try:
        products = extract_products_from_pdf(temp_path, manufacturer, category)
        for product in products:
            product["source_file"] = uploaded_file.name
            product["evidence"] = product["evidence"].replace(temp_path.name, uploaded_file.name)
        return products
    finally:
        temp_path.unlink(missing_ok=True)


def parse_product_catalog(uploaded_file) -> list[dict[str, Any]] | None:
    if uploaded_file is None:
        return None
    raw = json.loads(uploaded_file.getvalue().decode("utf-8"))
    if isinstance(raw, list):
        return raw
    if isinstance(raw, dict) and isinstance(raw.get("products"), list):
        return raw["products"]
    raise ValueError("Catalog must be a JSON list or an object with a 'products' list.")


def df_to_products(df: pd.DataFrame) -> list[dict[str, Any]]:
    products = []
    for row in df.fillna("").to_dict("records"):
        product = dict(row)
        product["interfaces"] = parse_csv(product.get("interfaces", ""))
        product["certifications"] = parse_csv(product.get("certifications", ""))
        for key in [
            "firewall_throughput_gbps",
            "threat_prevention_throughput_gbps",
            "ips_throughput_gbps",
            "vpn_throughput_gbps",
            "concurrent_sessions",
            "new_sessions_per_second",
        ]:
            product[key] = number(product.get(key))
        for key in ["ha_supported", "support_in_india", "centralized_management", "logging", "reporting"]:
            product[key] = bool(product.get(key))
        products.append(product)
    return products


def products_to_df(products: list[dict[str, Any]]) -> pd.DataFrame:
    rows = []
    for product in products:
        row = dict(product)
        row["interfaces"] = ", ".join(product.get("interfaces") or [])
        row["certifications"] = ", ".join(product.get("certifications") or [])
        rows.append(row)
    return pd.DataFrame(rows)


def product_rows(product_rankings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for index, item in enumerate(product_rankings, start=1):
        product = item["product"]
        rows.append(
            {
                "Rank": index,
                "Manufacturer": item["manufacturer"],
                "Model": item["model"],
                "Score (0-100)": item["score"],
                "Score meaning": item["fit_band"],
                "Fit": item["fit_band"],
                "Eligible": "Yes" if item["eligible"] else "No",
                "Trusted for final": "Yes" if item.get("trusted_for_recommendation") else "No",
                "Trust issues": "; ".join(item.get("trust_issues", [])),
                "Why not selected": "; ".join(item["failures"] or item["risk_flags"] or ["Ranked lower than stronger matches"]),
                "Category": product.get("category", ""),
                "Firewall": product.get("firewall_throughput_gbps", 0),
                "Threat": product.get("threat_prevention_throughput_gbps", 0),
                "IPS": product.get("ips_throughput_gbps", 0),
                "VPN": product.get("vpn_throughput_gbps", 0),
                "Sessions": product.get("concurrent_sessions", 0),
                "New sessions/sec": product.get("new_sessions_per_second", 0),
                "Evidence score": item["score_breakdown"]["evidence"],
                "Verification": product.get("verification_status", "Unverified"),
                "Review status": product.get("review_status", "Unreviewed"),
                "Source page": product.get("source_page", ""),
                "Source table": product.get("source_table", ""),
                "Extraction confidence": product.get("extraction_confidence", ""),
            }
        )
    return rows


def manufacturer_rows(manufacturer_rankings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "Rank": index + 1,
            "Manufacturer": item["manufacturer"],
            "Score (0-100)": item["score"],
            "Score meaning": item["fit_band"],
            "Fit": item["fit_band"],
            "Best model": item["best_model"],
            "Best model score": item["best_model_score"],
            "Confidence": item["confidence"],
            "Eligible products": f"{item['eligible_product_count']}/{item['products_tested']}",
            "Risks": "; ".join(item["manufacturer_risks"]),
        }
        for index, item in enumerate(manufacturer_rankings)
    ]


def apply_product_filters(products: list[dict[str, Any]], categories: list[str], manufacturers: list[str], min_firewall: float) -> list[dict[str, Any]]:
    filtered = []
    for product in products:
        if categories and product.get("category") not in categories:
            continue
        if manufacturers and product.get("manufacturer") not in manufacturers:
            continue
        if number(product.get("firewall_throughput_gbps")) < min_firewall:
            continue
        filtered.append(product)
    return filtered


def render_score_breakdown(item: dict[str, Any]) -> None:
    st.dataframe(
        pd.DataFrame(
            [
                {
                    "Component": key.replace("_", " ").title(),
                    "Score (0-100)": value,
                    "Indicates": SCORE_COMPONENT_DESCRIPTIONS.get(key, "Scoring component used by the recommendation engine."),
                }
                for key, value in item["score_breakdown"].items()
            ]
        ),
        width="stretch",
        hide_index=True,
    )


def render_breakdown_chart(item: dict[str, Any]) -> None:
    breakdown = item["score_breakdown"]
    frame = pd.DataFrame(
        [
            {"Component": key.replace("_", " ").title(), "Score": value}
            for key, value in breakdown.items()
        ]
    )
    st.bar_chart(frame, x="Component", y="Score")


def render_performance(item: dict[str, Any]) -> None:
    rows = [
        {
            "Metric": detail["label"],
            "Required": detail["required"],
            "Product": detail["product"],
            "Met": "Yes" if detail["met"] else "No",
            "Headroom %": detail["headroom_percent"],
            "Risk": detail["risk"],
        }
        for detail in item["performance_details"]
        if detail["required"] > 0
    ]
    st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)


def badge(text: str, tone: str = "blue") -> str:
    safe_tone = tone if tone in {"blue", "green", "amber", "red"} else "blue"
    return f'<span class="badge badge-{safe_tone}">{html.escape(str(text or ""), quote=True)}</span>'


def tone_for_confidence(value: str) -> str:
    lookup = {"High": "green", "Medium": "blue", "Low": "amber", "Very low": "red"}
    return lookup.get(str(value), "blue")


def tone_for_fit(value: str) -> str:
    if "Excellent" in str(value):
        return "green"
    if "Strong" in str(value):
        return "blue"
    if "Acceptable" in str(value):
        return "amber"
    return "red"


def render_kpi_card(label: str, value: Any, helper: str = "", tone: str = "blue") -> None:
    safe_tone = tone if tone in {"blue", "green", "amber", "red"} else "blue"
    st.markdown(
        f"""
        <div class="kpi-card kpi-{safe_tone}">
          <div class="kpi-label">{html.escape(str(label or ""), quote=True)}</div>
          <div class="kpi-value">{html.escape(str(value or ""), quote=True)}</div>
          <div class="kpi-helper">{html.escape(str(helper or ""), quote=True)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def auto_detected_recommendation_rows(
    base_requirement: dict[str, Any],
    firewall_products: list[dict[str, Any]],
    hardware_products: list[dict[str, Any]],
    trusted_only: bool = True,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    hardware_requirements = base_requirement.get("hardware_requirements", {}) if isinstance(base_requirement, dict) else {}
    hardware_profiles = base_requirement.get("hardware_profiles", {}) if isinstance(base_requirement, dict) else {}
    rows: list[dict[str, Any]] = []
    recommendations: dict[str, dict[str, Any]] = {}

    def add_result_row(label: str, result_key: str, rec: dict[str, Any], *, profile: dict[str, Any] | None = None) -> None:
        ready = bool(rec.get("recommendation_ready"))
        rows.append(
            {
                "Hardware": label,
                "Status": "Recommended" if ready else ("Closest only" if rec.get("closest_model") else "Needs input"),
                "Recommended Vendor": rec.get("recommended_manufacturer") or rec.get("closest_manufacturer") or "No recommendation",
                "Recommended Model": rec.get("recommended_model") or rec.get("closest_model") or "No model",
                "Score": rec.get("manufacturer_score") or rec.get("closest_score") or 0,
                "Confidence": rec.get("confidence", "Very low") if ready else ("Needs vendor sizing" if rec.get("closest_model") else rec.get("confidence", "Very low")),
                "Eligible Products": rec.get("eligible_product_count", 0),
                "Products Tested": rec.get("products_tested", 0),
                "RFP Page": (profile or {}).get("page", ""),
                "Notes": "; ".join((rec.get("closest_failures") or rec.get("explanation") or [])[:3]),
            }
        )
        recommendations[result_key] = rec

    # A single merged firewall requirement is useful for the summary, but it is
    # not the procurement decision when the RFP defines Type-1/Type-2/etc.
    # Rank each extracted profile independently so one large profile cannot hide
    # smaller firewall line items.
    firewall_profiles = hardware_profiles.get("firewall", []) if isinstance(hardware_profiles, dict) else []
    if firewall_profiles:
        for index, profile in enumerate(firewall_profiles, start=1):
            requirement_copy = (
                firewall_profile_requirement(profile, trusted_only=trusted_only)
                if profile.get("mandatory_minimums")
                else dict(profile.get("requirement", {}))
            )
            requirement_copy["trusted_only"] = trusted_only
            rec = cached_firewall_recommendation(requirement_copy, firewall_products)
            profile_label = str(profile.get("label") or f"Firewall Type {index}").strip()
            add_result_row(
                f"Firewall: {profile_label[:120]}",
                f"firewall_profile_{index}",
                rec,
                profile=profile,
            )
    profile_hardware_types = set(hardware_profiles) if isinstance(hardware_profiles, dict) else set()
    for hardware_type in sorted(hardware_requirements):
        if hardware_type in profile_hardware_types:
            continue
        label = HARDWARE_TYPES.get(hardware_type, hardware_type.replace("_", " ").title())
        if hardware_type == "firewall":
            requirement_copy = dict(base_requirement)
            requirement_copy["trusted_only"] = trusted_only
            rec = cached_firewall_recommendation(requirement_copy, firewall_products)
        else:
            requirement_copy = dict(hardware_requirements[hardware_type])
            requirement_copy["hardware_type"] = hardware_type
            requirement_copy["trusted_only"] = trusted_only
            rec = cached_hardware_recommendation(requirement_copy, hardware_products)
        add_result_row(label, hardware_type, rec)
    for hardware_type in sorted(profile_hardware_types - {"firewall"}):
        for index, profile in enumerate(hardware_profiles.get(hardware_type, []), start=1):
            requirement_copy = dict(profile.get("requirement", {}))
            requirement_copy["hardware_type"] = hardware_type
            requirement_copy["trusted_only"] = trusted_only
            rec = cached_hardware_recommendation(requirement_copy, hardware_products)
            profile_label = str(profile.get("label") or f"{HARDWARE_TYPES.get(hardware_type, hardware_type)} Type {index}").strip()
            add_result_row(
                f"{HARDWARE_TYPES.get(hardware_type, hardware_type.replace('_', ' ').title())}: {profile_label[:120]}",
                f"{hardware_type}_profile_{index}",
                rec,
                profile=profile,
            )
    return rows, recommendations


def render_winner_comparison(items: list[dict[str, Any]], is_firewall: bool) -> None:
    if len(items) < 2:
        st.info("Add at least two ranked products to show winner-vs-runner-up analysis.")
        return
    winner = items[0]
    runner = items[1]
    score_gap = round(winner["score"] - runner["score"], 2)
    rows = [
        {"Metric": "Product", "Winner": f"{winner['manufacturer']} {winner['model']}", "Runner-up": f"{runner['manufacturer']} {runner['model']}", "Gap": ""},
        {"Metric": "Score", "Winner": winner["score"], "Runner-up": runner["score"], "Gap": score_gap},
        {"Metric": "Fit", "Winner": winner["fit_band"], "Runner-up": runner["fit_band"], "Gap": ""},
        {"Metric": "Evidence / source", "Winner": winner["score_breakdown"].get("evidence", winner["score_breakdown"].get("source_quality", "")), "Runner-up": runner["score_breakdown"].get("evidence", runner["score_breakdown"].get("source_quality", "")), "Gap": ""},
        {"Metric": "Data quality", "Winner": winner["score_breakdown"].get("data_quality", ""), "Runner-up": runner["score_breakdown"].get("data_quality", ""), "Gap": ""},
        {"Metric": "Headroom", "Winner": winner["score_breakdown"].get("headroom", winner.get("match_margin_percent", "")), "Runner-up": runner["score_breakdown"].get("headroom", runner.get("match_margin_percent", "")), "Gap": ""},
    ]
    if not is_firewall:
        rows.append({"Metric": "Primary throughput Gbps", "Winner": winner.get("primary_throughput_gbps", ""), "Runner-up": runner.get("primary_throughput_gbps", ""), "Gap": ""})
    display_frame = pd.DataFrame(rows).fillna("").astype(str)
    st.dataframe(display_frame, width="stretch", hide_index=True)


def render_evidence_panel(item: dict[str, Any]) -> None:
    product = item.get("product", {})
    st.markdown("### Evidence Viewer")
    evidence_cols = st.columns(3)
    with evidence_cols[0]:
        render_kpi_card("Verification", product.get("verification_status", "Unverified"), product.get("review_status", ""), "green" if item.get("trusted_for_recommendation") else "amber")
    with evidence_cols[1]:
        render_kpi_card("Confidence", product.get("extraction_confidence", "Unknown"), "Extraction / review quality", tone_for_confidence(product.get("extraction_confidence", "Low")))
    with evidence_cols[2]:
        render_kpi_card("Trusted final", "Yes" if item.get("trusted_for_recommendation") else "No", "; ".join(item.get("trust_issues", [])) or "Official source accepted", "green" if item.get("trusted_for_recommendation") else "red")
    if product.get("evidence"):
        st.write(product["evidence"])
    if product.get("source_url"):
        source_url = str(product["source_url"]).strip()
        parsed_source = urlparse(source_url)
        if parsed_source.scheme in {"http", "https"} and parsed_source.netloc:
            st.link_button("Open official source", source_url)
        else:
            st.warning("The product source URL is malformed or uses a blocked protocol.")
    if product.get("source_file"):
        st.write(f"Source file: {product['source_file']}")


st.set_page_config(page_title=f"{APP_NAME} | Cyber Hardware Recommender", layout="wide")

if not require_login():
    st.stop()

st.markdown(
    """
    <style>
    @keyframes floatIn {
        0% { opacity: 0; transform: translateY(14px); }
        100% { opacity: 1; transform: translateY(0); }
    }

    @keyframes shimmer {
        0% { background-position: -500px 0; }
        100% { background-position: 500px 0; }
    }

    @keyframes pulseGlow {
        0%, 100% { opacity: .55; transform: scale(1); }
        50% { opacity: .95; transform: scale(1.04); }
    }

    @keyframes driftLine {
        0% { transform: translateX(-10%) translateY(0) rotate(-8deg); opacity: .25; }
        50% { transform: translateX(6%) translateY(-8px) rotate(-5deg); opacity: .55; }
        100% { transform: translateX(-10%) translateY(0) rotate(-8deg); opacity: .25; }
    }

    @keyframes orbit3d {
        0% { transform: rotateX(64deg) rotateZ(0deg); }
        100% { transform: rotateX(64deg) rotateZ(360deg); }
    }

    @keyframes floatOrb {
        0%, 100% { transform: translate3d(0, 0, 0) scale(1); opacity: .62; }
        50% { transform: translate3d(12px, -20px, 48px) scale(1.08); opacity: .95; }
    }

    @keyframes scanBeam {
        0% { transform: translateX(-120%) rotate(12deg); opacity: 0; }
        18% { opacity: .45; }
        52% { opacity: .28; }
        100% { transform: translateX(130%) rotate(12deg); opacity: 0; }
    }

    @keyframes nodePulse {
        0%, 100% { box-shadow: 0 0 0 0 rgba(34,211,238,0), 0 0 30px rgba(217,180,111,.26); transform: rotateY(-14deg) rotateX(8deg) translateZ(34px) scale(1); }
        50% { box-shadow: 0 0 0 10px rgba(34,211,238,.08), 0 0 46px rgba(217,180,111,.44); transform: rotateY(-10deg) rotateX(7deg) translateZ(58px) scale(1.04); }
    }

    @keyframes cardRise {
        0% { opacity: 0; transform: translateY(18px) rotateX(7deg) scale(.98); }
        100% { opacity: 1; transform: translateY(0) rotateX(0) scale(1); }
    }

    :root {
        --navy: #080b12;
        --ink: #111827;
        --blue: #7c9cff;
        --cyan: #22d3ee;
        --gold: #d9b46f;
        --green: #16a34a;
        --amber: #f59e0b;
        --red: #dc2626;
        --muted: #9aa7bd;
        --line: rgba(218, 226, 240, .16);
        --soft: rgba(255,255,255,.06);
    }

    .stApp {
        background:
            radial-gradient(circle at 12% 0%, rgba(217,180,111,.18), transparent 28%),
            radial-gradient(circle at 86% 8%, rgba(34,211,238,.14), transparent 26%),
            radial-gradient(circle at 50% 95%, rgba(124,156,255,.16), transparent 32%),
            linear-gradient(135deg, #05070b 0%, #0c111d 38%, #111827 100%);
        color: #f8fafc;
    }

    .main .block-container {
        padding-top: .75rem;
        max-width: 1420px;
        animation: floatIn .55s ease-out;
        perspective: 1200px;
    }

    header[data-testid="stHeader"] {
        background: transparent;
    }

    div[data-testid="stToolbar"] {
        right: 1rem;
    }

    section[data-testid="stSidebar"] {
        background:
            radial-gradient(circle at 30% 0%, rgba(217,180,111,.18), transparent 24%),
            linear-gradient(180deg, rgba(8,11,18,.98) 0%, rgba(15,23,42,.96) 100%);
        color: white;
        border-right: 1px solid rgba(255,255,255,.08);
    }

    section[data-testid="stSidebar"] label,
    section[data-testid="stSidebar"] p,
    section[data-testid="stSidebar"] span,
    section[data-testid="stSidebar"] h1,
    section[data-testid="stSidebar"] h2,
    section[data-testid="stSidebar"] h3 {
        color: #e5eefc !important;
        font-size: .92rem;
    }

    section[data-testid="stSidebar"] h2,
    section[data-testid="stSidebar"] h3 {
        font-size: .95rem !important;
        letter-spacing: .08em;
        text-transform: uppercase;
    }

    section[data-testid="stSidebar"] div[data-testid="stExpander"] {
        background: rgba(255,255,255,.05);
        border-color: rgba(255,255,255,.12);
    }

    .stTextInput input,
    .stNumberInput input,
    .stSelectbox div[data-baseweb="select"],
    .stMultiSelect div[data-baseweb="select"] {
        border-radius: 14px !important;
    }

    div[data-testid="stFileUploader"] {
        border-radius: 18px;
        border: 1px dashed rgba(217,180,111,.38);
        background: rgba(255,255,255,.04);
    }

    section[data-testid="stSidebar"] div[data-testid="stFileUploader"] section {
        background: rgba(255,255,255,.90);
        border-radius: 14px;
    }

    section[data-testid="stSidebar"] div[data-testid="stFileUploader"] small,
    section[data-testid="stSidebar"] div[data-testid="stFileUploader"] span {
        color: #334155 !important;
    }

    .hero {
        position: relative;
        overflow: hidden;
        min-height: 300px;
        padding: 1.4rem 1.6rem 1.55rem;
        border-radius: 28px;
        background:
            linear-gradient(105deg, rgba(5,7,11,.98) 0%, rgba(11,15,24,.92) 45%, rgba(25,32,44,.72) 100%),
            radial-gradient(circle at 18% 12%, rgba(217,180,111,.26), transparent 18%),
            radial-gradient(circle at 78% 22%, rgba(124,156,255,.18), transparent 22%);
        color: white;
        box-shadow: 0 28px 80px rgba(0, 0, 0, .38);
        border: 1px solid rgba(255,255,255,.12);
        margin-bottom: .8rem;
        transform-style: preserve-3d;
        isolation: isolate;
    }

    .hero:after {
        content: "";
        position: absolute;
        inset: 0;
        background:
            linear-gradient(110deg, transparent, rgba(255,255,255,.13), transparent),
            repeating-linear-gradient(90deg, transparent 0 80px, rgba(255,255,255,.025) 81px 82px);
        background-size: 500px 100%;
        animation: shimmer 8s linear infinite;
        pointer-events: none;
        z-index: 1;
    }

    .hero:before {
        content: "";
        position: absolute;
        inset: -36% -10% auto -10%;
        height: 130%;
        background: linear-gradient(100deg, transparent 0 38%, rgba(34,211,238,.16) 48%, rgba(217,180,111,.18) 52%, transparent 64%);
        filter: blur(6px);
        animation: scanBeam 9s ease-in-out infinite;
        pointer-events: none;
        z-index: 1;
    }

    .hero-3d-scene {
        position: absolute;
        inset: 0;
        pointer-events: none;
        transform-style: preserve-3d;
        perspective: 900px;
        z-index: 1;
        opacity: .92;
    }

    .orbit-ring {
        position: absolute;
        width: 430px;
        height: 430px;
        right: -120px;
        top: -145px;
        border: 1px solid rgba(217,180,111,.28);
        border-radius: 50%;
        transform-style: preserve-3d;
        animation: orbit3d 18s linear infinite;
        box-shadow: inset 0 0 42px rgba(34,211,238,.08), 0 0 70px rgba(217,180,111,.08);
    }

    .orbit-ring:nth-child(2) {
        width: 310px;
        height: 310px;
        right: 38px;
        top: -72px;
        border-color: rgba(34,211,238,.28);
        animation-duration: 13s;
        animation-direction: reverse;
    }

    .orb {
        position: absolute;
        width: 14px;
        height: 14px;
        border-radius: 999px;
        background: radial-gradient(circle at 30% 30%, #fff8dc, #d9b46f 42%, rgba(217,180,111,.12) 70%);
        filter: drop-shadow(0 0 18px rgba(217,180,111,.72));
        animation: floatOrb 5.8s ease-in-out infinite;
    }

    .orb:nth-child(3) { right: 310px; top: 66px; animation-delay: -.7s; }
    .orb:nth-child(4) { right: 118px; top: 128px; width: 10px; height: 10px; animation-delay: -2s; }
    .orb:nth-child(5) { right: 440px; top: 188px; width: 8px; height: 8px; animation-delay: -3.4s; }

    .floating-node {
        position: absolute;
        right: 42px;
        bottom: 28px;
        min-width: 160px;
        padding: .78rem .9rem;
        border-radius: 18px;
        background: linear-gradient(145deg, rgba(255,255,255,.14), rgba(255,255,255,.045));
        border: 1px solid rgba(255,255,255,.18);
        color: #e0f2fe;
        box-shadow: 0 28px 70px rgba(0,0,0,.28);
        backdrop-filter: blur(18px);
        transform-style: preserve-3d;
        animation: nodePulse 4.8s ease-in-out infinite;
        z-index: 2;
    }

    .floating-node b {
        display: block;
        color: #fef3c7;
        font-size: .82rem;
        letter-spacing: .12em;
        text-transform: uppercase;
    }

    .floating-node span {
        display: block;
        margin-top: .2rem;
        color: #cbd5e1;
        font-size: .76rem;
    }

    .brand-row {
        position: relative;
        z-index: 3;
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 1rem;
        margin-bottom: 2.8rem;
    }

    .brand-lockup {
        display: flex;
        align-items: center;
        gap: .75rem;
        letter-spacing: .28em;
        text-transform: uppercase;
        font-size: .86rem;
        color: #f8fafc;
        font-weight: 800;
    }

    .app-logo {
        width: 42px;
        height: 42px;
        border-radius: 50%;
        display: grid;
        place-items: center;
        color: #f6e7c5;
        background:
            radial-gradient(circle at 35% 28%, rgba(255,255,255,.34), transparent 18%),
            conic-gradient(from 210deg, #d9b46f, #22d3ee, #7c9cff, #d9b46f);
        box-shadow: 0 0 38px rgba(217,180,111,.32);
        animation: pulseGlow 4.4s ease-in-out infinite;
    }

    .app-logo span {
        display: grid;
        place-items: center;
        width: 32px;
        height: 32px;
        border-radius: 50%;
        background: #080b12;
        font-weight: 900;
        letter-spacing: -.08em;
    }

    .hero-lines {
        position: absolute;
        top: 32px;
        left: -20px;
        width: 58%;
        height: 160px;
        opacity: .72;
        pointer-events: none;
        animation: driftLine 10s ease-in-out infinite;
    }

    .hero-lines i {
        position: absolute;
        height: 1px;
        width: 100%;
        background: linear-gradient(90deg, transparent, rgba(217,180,111,.74), transparent);
        transform-origin: left;
    }

    .hero-lines i:nth-child(1) { top: 12px; transform: rotate(18deg); }
    .hero-lines i:nth-child(2) { top: 64px; transform: rotate(-12deg); }
    .hero-lines i:nth-child(3) { top: 112px; transform: rotate(8deg); }

    .hero-title {
        position: relative;
        z-index: 3;
        max-width: 780px;
        margin: 0 auto;
        text-align: center;
        transform: translateZ(40px);
    }

    .hero-kicker {
        color: #d9b46f;
        text-transform: uppercase;
        letter-spacing: .22em;
        font-size: .72rem;
        font-weight: 800;
        margin-bottom: .8rem;
    }

    .hero h1 {
        margin: 0;
        font-family: Georgia, "Times New Roman", serif;
        font-size: clamp(2.35rem, 5vw, 4.75rem);
        line-height: .98;
        letter-spacing: -.055em;
        font-weight: 500;
    }

    .hero p {
        margin: 1rem auto 0;
        color: #cbd5e1;
        font-size: 1rem;
        max-width: 680px;
    }

    .hero-tags {
        position: relative;
        z-index: 2;
        display: flex;
        flex-wrap: wrap;
        justify-content: center;
        gap: .55rem;
        margin-top: 1.25rem;
    }

    .hero-tag {
        background: rgba(255,255,255,.08);
        border: 1px solid rgba(255,255,255,.14);
        border-radius: 999px;
        padding: .42rem .76rem;
        font-size: .82rem;
        color: #eff6ff;
        backdrop-filter: blur(10px);
        transition: transform .2s ease, background .2s ease, border-color .2s ease;
    }

    .hero-tag:hover {
        transform: translateY(-2px) translateZ(28px);
        background: rgba(217,180,111,.18);
        border-color: rgba(217,180,111,.34);
    }

    .command-strip {
        display: grid;
        grid-template-columns: repeat(4, minmax(0, 1fr));
        gap: .8rem;
        margin: .95rem 0 1rem;
        perspective: 1200px;
    }

    .command-tile {
        border-radius: 20px;
        padding: .95rem 1rem;
        background: rgba(255,255,255,.075);
        border: 1px solid rgba(255,255,255,.12);
        box-shadow: 0 18px 50px rgba(0,0,0,.18);
        backdrop-filter: blur(18px);
        transform-style: preserve-3d;
        transition: transform .22s ease, box-shadow .22s ease, border-color .22s ease, background .22s ease;
        animation: cardRise .55s ease-out both;
    }

    .command-tile:nth-child(2) { animation-delay: .06s; }
    .command-tile:nth-child(3) { animation-delay: .12s; }
    .command-tile:nth-child(4) { animation-delay: .18s; }

    .command-tile:hover {
        transform: translateY(-6px) rotateX(5deg) rotateY(-5deg) translateZ(24px);
        border-color: rgba(217,180,111,.32);
        background: rgba(255,255,255,.105);
        box-shadow: 0 28px 70px rgba(0,0,0,.25);
    }

    .command-tile b {
        display: block;
        color: #f8fafc;
        font-size: .94rem;
    }

    .command-tile span {
        display: block;
        color: #aebbd1;
        font-size: .78rem;
        margin-top: .2rem;
    }

    .kpi-card {
        min-height: 108px;
        padding: .9rem 1rem;
        border-radius: 20px;
        background: rgba(255,255,255,.90);
        border: 1px solid rgba(255,255,255,.20);
        box-shadow: 0 20px 55px rgba(0,0,0,.16);
        transition: transform .2s ease, box-shadow .2s ease, border-color .2s ease;
        backdrop-filter: blur(16px);
        transform-style: preserve-3d;
        animation: cardRise .45s ease-out both;
    }

    .kpi-card:hover {
        transform: translateY(-5px) rotateX(3deg) rotateY(2deg) translateZ(18px);
        border-color: rgba(34,211,238,.22);
        box-shadow: 0 28px 62px rgba(15,23,42,.18);
    }

    .kpi-card:before {
        content: "";
        display: block;
        height: 4px;
        width: 52px;
        border-radius: 999px;
        margin-bottom: .8rem;
        background: linear-gradient(90deg, var(--gold), var(--cyan));
    }

    .kpi-green:before { background: var(--green); }
    .kpi-blue:before { background: var(--blue); }
    .kpi-amber:before { background: var(--amber); }
    .kpi-red:before { background: var(--red); }

    .kpi-label {
        color: #64748b;
        text-transform: uppercase;
        letter-spacing: .08em;
        font-size: .72rem;
        font-weight: 700;
    }

    .kpi-value {
        margin-top: .35rem;
        color: #0f172a;
        font-size: 1.55rem;
        font-weight: 800;
        letter-spacing: -.02em;
        line-height: 1.15;
    }

    .kpi-helper {
        margin-top: .45rem;
        color: #64748b;
        font-size: .84rem;
    }

    .badge {
        display: inline-block;
        padding: .25rem .55rem;
        border-radius: 999px;
        font-size: .78rem;
        font-weight: 700;
        margin: .12rem .18rem .12rem 0;
    }

    .badge-blue { background: #dbeafe; color: #1d4ed8; }
    .badge-green { background: #dcfce7; color: #15803d; }
    .badge-amber { background: #fef3c7; color: #b45309; }
    .badge-red { background: #fee2e2; color: #b91c1c; }

    div[data-testid="stTabs"] button {
        border-radius: 999px !important;
        padding: .28rem .58rem !important;
        transition: all .18s ease;
        font-size: .80rem !important;
        color: #dbeafe !important;
    }

    div[data-testid="stTabs"] button[aria-selected="true"] {
        background: rgba(217,180,111,.18) !important;
        color: #f8fafc !important;
        font-weight: 800;
        box-shadow: inset 0 0 0 1px rgba(217,180,111,.38);
    }

    div[data-testid="stTabs"] [role="tablist"] {
        gap: .18rem;
        background: rgba(255,255,255,.055);
        border: 1px solid rgba(255,255,255,.10);
        border-radius: 999px;
        padding: .28rem;
        backdrop-filter: blur(16px);
    }

    .stButton > button,
    .stDownloadButton > button {
        border-radius: 999px;
        border: 1px solid rgba(37,99,235,.2);
        background: linear-gradient(135deg, #2563eb, #06b6d4);
        color: white;
        font-weight: 750;
        box-shadow: 0 10px 22px rgba(37,99,235,.20);
        transition: transform .16s ease, box-shadow .16s ease;
    }

    .stButton > button:hover,
    .stDownloadButton > button:hover {
        transform: translateY(-2px) translateZ(8px);
        box-shadow: 0 16px 30px rgba(37,99,235,.28);
        color: white;
    }

    div[data-testid="stDataFrame"],
    div[data-testid="stDataEditor"] {
        border-radius: 18px;
        overflow: hidden;
        border: 1px solid var(--line);
        box-shadow: 0 10px 28px rgba(15,23,42,.06);
    }

    div[data-testid="stExpander"] {
        border-radius: 18px;
        border: 1px solid rgba(255,255,255,.14);
        box-shadow: 0 14px 36px rgba(0,0,0,.14);
        background: rgba(255,255,255,.08);
        backdrop-filter: blur(16px);
    }

    div[data-testid="stExpander"] summary p,
    div[data-testid="stExpander"] summary span {
        color: #f8fafc !important;
        font-weight: 800;
    }

    .main label,
    .main label p,
    .main div[data-testid="stWidgetLabel"] p,
    .main div[data-testid="stWidgetLabel"] label,
    .main [data-testid="stMarkdownContainer"] > p {
        color: #dbeafe !important;
    }

    h2, h3 {
        letter-spacing: -.02em;
        color: #f8fafc;
    }

    @media (prefers-reduced-motion: reduce) {
        *, *::before, *::after {
            animation-duration: .001ms !important;
            animation-iteration-count: 1 !important;
            scroll-behavior: auto !important;
            transition-duration: .001ms !important;
        }
    }

    @media (max-width: 900px) {
        .command-strip { grid-template-columns: 1fr; }
        .floating-node { display: none; }
        .orbit-ring { opacity: .35; }
    }
    </style>
    """,
    unsafe_allow_html=True,
)

st.markdown(
    f"""
    <div class="hero">
      <div class="hero-lines"><i></i><i></i><i></i></div>
      <div class="hero-3d-scene" aria-hidden="true">
        <div class="orbit-ring"></div>
        <div class="orbit-ring"></div>
        <div class="orb"></div>
        <div class="orb"></div>
        <div class="orb"></div>
        <div class="floating-node">
          <b>AI Procurement</b>
          <span>RFP → BOQ → Ranking → Evidence</span>
        </div>
      </div>
      <div class="brand-row">
        <div class="brand-lockup">
          <div class="app-logo"><span>A</span></div>
          <div>{APP_NAME}</div>
        </div>
        <div class="hero-tag">Official specs only</div>
      </div>
      <div class="hero-title">
        <div class="hero-kicker">{APP_TAGLINE}</div>
        <h1>Find the right security hardware with confidence.</h1>
        <p>One elegant workspace for firewall, WAF, Anti-DDoS, NDR, NIPS, Anti-APT, ZTNA, SWG, email security, SSL visibility, and procurement-ready evidence.</p>
      </div>
      <div class="hero-tags">
        <span class="hero-tag">PDF to requirement</span>
        <span class="hero-tag">Manufacturer ranking</span>
        <span class="hero-tag">Product comparison</span>
        <span class="hero-tag">Reviewed candidate promotion</span>
        <span class="hero-tag">Verified catalog</span>
      </div>
    </div>
    <div class="command-strip">
      <div class="command-tile"><b>1. Choose Hardware</b><span>Pick firewall, WAF, DDoS, NDR, ZTNA and more from the left panel.</span></div>
      <div class="command-tile"><b>2. Upload RFP</b><span>Let {APP_NAME} extract requirements from long or short PDFs.</span></div>
      <div class="command-tile"><b>3. Review Ranking</b><span>See company, model, score, confidence, and evidence in one view.</span></div>
      <div class="command-tile"><b>4. Export Decision</b><span>Create reports, workbooks, compliance sheets, and vendor templates.</span></div>
    </div>
    """,
    unsafe_allow_html=True,
)

st.caption(
    "Use trusted-only mode for final procurement decisions. Research rows stay visible for exploration but are blocked from final ranking when evidence is incomplete."
)

catalog_backend = st.sidebar.radio(
    "Catalog backend",
    ["SQLite trusted catalog", "SQLite full research catalog", "JSON files"],
    index=0,
    help=(
        "SQLite trusted catalog is recommended for final decisions. "
        "SQLite full research catalog includes draft internet-discovery rows for exploration. "
        "JSON files are kept as a portable fallback/import format."
    ),
)
seed_products = load_json(PRODUCTS_PATH)
official_open_products = load_json(OFFICIAL_OPEN_PRODUCTS_PATH)
json_default_products = merge_products(seed_products, official_open_products)
json_security_hardware_products = load_json(SECURITY_HARDWARE_PATH)
try:
    effective_catalog_backend = catalog_backend
    if catalog_backend == "SQLite trusted catalog":
        default_products = cached_catalog_rows("firewall", "Trusted only")
        security_hardware_products = cached_catalog_rows("hardware", "Trusted only")
    elif catalog_backend == "SQLite full research catalog":
        default_products = cached_catalog_rows("firewall", "All rows")
        security_hardware_products = cached_catalog_rows("hardware", "All rows")
    else:
        default_products = json_default_products
        security_hardware_products = json_security_hardware_products
except Exception as exc:
    st.warning(f"SQLite catalog backend unavailable, falling back to JSON catalogs: {exc}")
    effective_catalog_backend = "JSON files (temporary fallback)"
    default_products = json_default_products
    security_hardware_products = json_security_hardware_products

default_req = load_json(DEFAULT_REQUIREMENT_PATH)
india_vendors = load_json(INDIA_VENDORS_PATH)

if os.getenv("AUTO_REFRESH_SOURCES", "").lower() in {"1", "true", "yes"}:
    refresh_age = 10**12
    if REFRESH_STATUS_PATH.exists():
        try:
            refresh_status_data = json.loads(REFRESH_STATUS_PATH.read_text(encoding="utf-8"))
            refresh_age = time.time() - float(refresh_status_data.get("generated_at_epoch", 0))
        except (ValueError, OSError, json.JSONDecodeError):
            refresh_age = 10**12
    if refresh_age > AUTO_REFRESH_MAX_AGE_SECONDS:
        with st.spinner("Refreshing official source candidates..."):
            try:
                refresh_sources()
            except Exception as exc:
                st.warning(f"Automatic source refresh failed: {exc}")

if st.session_state.get("catalog_backend") != effective_catalog_backend:
    st.session_state.products = default_products
    st.session_state.catalog_backend = effective_catalog_backend
elif "products" not in st.session_state:
    st.session_state.products = default_products
if "datasheet_candidates" not in st.session_state:
    st.session_state.datasheet_candidates = []
if "requirement_candidates" not in st.session_state:
    st.session_state.requirement_candidates = []
if "vendor_match_df" not in st.session_state:
    st.session_state.vendor_match_df = pd.DataFrame()
if "vendor_match_summary" not in st.session_state:
    st.session_state.vendor_match_summary = {"rows": 0, "matched": 0, "match_percent": 0, "vendor_yes": 0, "vendor_no": 0}
if "boq_df" not in st.session_state:
    st.session_state.boq_df = pd.DataFrame(columns=DEFAULT_BOQ_COLUMNS)
if "boq_diagnostics" not in st.session_state:
    st.session_state.boq_diagnostics = {}
if "rfp_extraction_sheets" not in st.session_state:
    st.session_state.rfp_extraction_sheets = {}
if "rfp_extraction_summary" not in st.session_state:
    st.session_state.rfp_extraction_summary = {}
if "reviewed_boq_df" not in st.session_state:
    st.session_state.reviewed_boq_df = pd.DataFrame(columns=DEFAULT_BOQ_COLUMNS)
if "boq_recommendations_df" not in st.session_state:
    st.session_state.boq_recommendations_df = pd.DataFrame()
if "llm_extraction_diagnostics" not in st.session_state:
    st.session_state.llm_extraction_diagnostics = {}
if "scm_boq_df" not in st.session_state:
    st.session_state.scm_boq_df = pd.DataFrame()
if "scm_boq_diagnostics" not in st.session_state:
    st.session_state.scm_boq_diagnostics = pd.DataFrame()
if "scm_boq_workbook_bytes" not in st.session_state:
    st.session_state.scm_boq_workbook_bytes = b""
if "scm_boq_quality" not in st.session_state:
    st.session_state.scm_boq_quality = {}
if "scm_summary_pdf_bytes" not in st.session_state:
    st.session_state.scm_summary_pdf_bytes = b""
if "loaded_project_name" not in st.session_state:
    st.session_state.loaded_project_name = ""

with st.sidebar:
    st.header("0. Saved Projects")
    projects = list_projects()
    selected_project = st.selectbox("Load saved project", [""] + projects)
    if selected_project and selected_project != st.session_state.loaded_project_name:
        try:
            project = load_project(selected_project)
            st.session_state.products = project["products"]
            st.session_state.loaded_requirement = project["requirement"]
            st.session_state.loaded_project_name = selected_project
            st.success(f"Loaded {project.get('name', selected_project)}")
        except Exception as exc:
            st.error(f"Could not load project: {exc}")

    if st.button("Load polished demo RFP"):
        st.session_state.loaded_requirement = demo_requirement()
        st.session_state.requirement_candidates = demo_candidates()
        st.session_state.requirement_diagnostics = {
            "candidate_lines": len(st.session_state.requirement_candidates),
            "detected_hardware_types": ["firewall", "waf", "anti_ddos", "siem"],
            "usable_hardware_types": ["firewall", "waf", "anti_ddos", "siem"],
            "warnings": ["Demo mode uses a synthetic RFP for presentation rehearsal."],
        }
        st.success("Demo RFP loaded. Review the automatic bundle and compliance tabs.")

    st.header("1. Solution")
    pending_solution_type = st.session_state.pop("_pending_solution_type", None)
    if pending_solution_type in HARDWARE_TYPES:
        st.session_state["solution_selector_label"] = HARDWARE_TYPES[pending_solution_type]
    solution_label = st.selectbox(
        "What do you want to recommend?",
        list(HARDWARE_TYPES.values()),
        key="solution_selector_label",
    )
    selected_solution_type = next(key for key, label in HARDWARE_TYPES.items() if label == solution_label)

    st.header("2. Requirement")
    enable_llm_extraction = st.toggle(
        "Use optional LLM extraction",
        value=False,
        help="Uses OpenAI only when an API key is configured. Deterministic extraction still runs first.",
        disabled=(
            production_mode()
            and os.environ.get("LLM_DATA_PROCESSING_APPROVED", "").lower() not in {"1", "true", "yes"}
        ),
    )
    if production_mode() and os.environ.get(
        "LLM_DATA_PROCESSING_APPROVED", ""
    ).lower() not in {"1", "true", "yes"}:
        st.caption("External LLM extraction is disabled until company data-processing approval is configured.")
    llm_model = st.text_input("LLM model", value=os.getenv("OPENAI_MODEL", "gpt-4.1-mini")) if enable_llm_extraction else "gpt-4.1-mini"
    llm_api_key = (
        st.text_input("OpenAI API key", value="", type="password", help="Optional. If blank, the app uses OPENAI_API_KEY from environment/secrets.")
        if enable_llm_extraction
        else ""
    )
    req_pdfs = st.file_uploader(
        "Upload requirement/specification PDF(s)",
        type=["pdf"],
        accept_multiple_files=True,
        help="Upload the complete RFP PDF package when requirements are split across bid, SOW, corrigendum, and technical-spec PDFs.",
        disabled=not has_role("analyst", "admin"),
    )
    extracted_req = None
    if req_pdfs:
        try:
            validated_req_uploads = secure_uploaded_files(
                req_pdfs,
                purpose="requirement_pdf",
                allowed_extensions=(".pdf",),
            )
            req_payload = tuple((file.safe_name, file.data) for file in validated_req_uploads)
            upload_signature = "|".join(
                f"{file.safe_name}:{file.sha256}" for file in validated_req_uploads
            )
            if st.session_state.get("_requirement_cache_signature") == upload_signature:
                extracted_req = st.session_state.get("_requirement_cache_draft")
                st.session_state.requirement_candidates = st.session_state.get(
                    "_requirement_cache_candidates",
                    [],
                )
                st.session_state.requirement_diagnostics = st.session_state.get(
                    "_requirement_cache_diagnostics",
                    {},
                )
            else:
                if len(req_payload) == 1:
                    extracted_req, st.session_state.requirement_candidates = extract_requirement_from_pdf_bytes(req_payload[0][0], req_payload[0][1])
                else:
                    extracted_req, st.session_state.requirement_candidates = extract_requirement_from_pdf_package(req_payload)
                st.session_state.requirement_diagnostics = extraction_diagnostics(
                    st.session_state.requirement_candidates,
                    extracted_req,
                )
                st.session_state["_requirement_cache_signature"] = upload_signature
                st.session_state["_requirement_cache_draft"] = extracted_req
                st.session_state["_requirement_cache_candidates"] = st.session_state.requirement_candidates
                st.session_state["_requirement_cache_diagnostics"] = st.session_state.requirement_diagnostics
                st.session_state["_detailed_extraction_signature"] = ""
                st.session_state.rfp_extraction_sheets = {}
                st.session_state.rfp_extraction_summary = {}
                st.session_state.boq_df = pd.DataFrame(columns=DEFAULT_BOQ_COLUMNS)
                st.session_state.reviewed_boq_df = pd.DataFrame(columns=DEFAULT_BOQ_COLUMNS)
                st.session_state.boq_diagnostics = {}
                st.session_state.boq_recommendations_df = pd.DataFrame()
                st.session_state.scm_boq_df = pd.DataFrame()
                st.session_state.scm_boq_diagnostics = pd.DataFrame()
                st.session_state.scm_boq_workbook_bytes = b""
                st.session_state.scm_boq_quality = {}
                st.session_state.scm_summary_pdf_bytes = b""

            detected_type = extracted_req.get("detected_hardware_type") if extracted_req else None
            if (
                detected_type in HARDWARE_TYPES
                and st.session_state.get("_auto_selected_upload_signature") != upload_signature
            ):
                st.session_state["_auto_selected_upload_signature"] = upload_signature
                st.session_state.loaded_requirement = extracted_req
                if detected_type != selected_solution_type:
                    st.session_state["_pending_solution_type"] = detected_type
                    st.rerun()

            primary_pdf_name, primary_pdf_bytes = req_payload[0]
            details_ready = st.session_state.get("_detailed_extraction_signature") == upload_signature
            detail_button_label = "Rebuild detailed BOQ and extraction workbook" if details_ready else "Build detailed BOQ and extraction workbook"
            build_details = st.button(
                detail_button_label,
                key=f"build_detailed_extraction_{upload_signature[:16]}",
                help="Runs deep table and BOQ extraction. Large RFPs can take one to two minutes.",
                disabled=not has_role("analyst", "admin"),
            )
            if build_details:
                with st.spinner("Deep-extracting tables and BOQ rows. Recommendation results remain cached..."):
                    st.session_state.rfp_extraction_sheets, st.session_state.rfp_extraction_summary = extract_complete_rfp_details_from_pdf_bytes(primary_pdf_bytes)
                    if len(req_payload) > 1:
                        st.session_state.rfp_extraction_summary["package_files_uploaded"] = len(req_payload)
                        st.session_state.rfp_extraction_summary["package_note"] = "Requirement recommendation used all uploaded PDFs; complete extraction workbook is generated from the first PDF only."
                    st.session_state.boq_df = st.session_state.rfp_extraction_sheets.get("BOQ", pd.DataFrame(columns=DEFAULT_BOQ_COLUMNS))
                    st.session_state.llm_extraction_diagnostics = {"enabled": False}
                    if enable_llm_extraction:
                        pages_for_llm = st.session_state.rfp_extraction_sheets.get("Page Text", pd.DataFrame())
                        try:
                            secret_api_key = st.secrets.get("OPENAI_API_KEY", "")
                        except Exception:
                            secret_api_key = ""
                        llm_boq_df, llm_diagnostics = extract_boq_with_llm(
                            pages_df=pages_for_llm,
                            api_key=llm_api_key or os.getenv("OPENAI_API_KEY") or secret_api_key or None,
                            model=llm_model,
                        )
                        st.session_state.llm_extraction_diagnostics = llm_diagnostics
                        if not llm_boq_df.empty:
                            st.session_state.boq_df = pd.concat([st.session_state.boq_df, llm_boq_df], ignore_index=True)
                            st.session_state.rfp_extraction_sheets["BOQ"] = st.session_state.boq_df
                            st.session_state.rfp_extraction_sheets["LLM BOQ"] = llm_boq_df
                    st.session_state.boq_diagnostics = {
                        "page_count": st.session_state.rfp_extraction_summary.get("page_count", 0),
                        "rows": len(st.session_state.boq_df),
                        "pages_with_boq_hits": st.session_state.rfp_extraction_summary.get("boq_pages_with_boq_hits", []),
                        "categories": [
                            item.strip()
                            for item in str(st.session_state.rfp_extraction_summary.get("categories_detected", "")).split(",")
                            if item.strip()
                        ],
                        "high_confidence_rows": st.session_state.rfp_extraction_summary.get("boq_high_confidence_rows", 0),
                        "medium_confidence_rows": st.session_state.rfp_extraction_summary.get("boq_medium_confidence_rows", 0),
                        "low_confidence_rows": st.session_state.rfp_extraction_summary.get("boq_low_confidence_rows", 0),
                    }
                    st.session_state.reviewed_boq_df = st.session_state.boq_df.copy()
                    st.session_state.boq_recommendations_df = pd.DataFrame()
                    st.session_state["_detailed_extraction_signature"] = upload_signature
                    details_ready = True

            summary_signature = f"{upload_signature}:{'detailed' if details_ready else 'quick'}"
            if st.session_state.get("_requirement_summary_signature") != summary_signature:
                st.session_state.requirement_summary_pdf_bytes = build_rfp_summary_pdf_bytes(
                    [SourceFile(name=name, data=data) for name, data in req_payload],
                    diagnostics=pd.DataFrame(st.session_state.requirement_candidates),
                    quality_report={
                        "Status": "Detailed extraction complete" if details_ready else "Fast requirement summary generated",
                        "Confidence": st.session_state.requirement_diagnostics.get("readiness", {}).get("label", "Review required"),
                        "Final Rows": len(st.session_state.boq_df) if details_ready else 0,
                        "Raw Candidate Rows": len(st.session_state.requirement_candidates),
                        "Recommended Action": "Review recommendations now; run detailed BOQ extraction when commercial outputs are required.",
                        "Issues": "Review extracted values before procurement use.",
                    },
                )
                register_session_artifact(
                    "requirement_summary",
                    "rfp_summary",
                    "rfp_summary_report.pdf",
                    st.session_state.requirement_summary_pdf_bytes,
                    {"source_files": [name for name, _ in req_payload], "detailed_extraction": details_ready},
                )
                st.session_state["_requirement_summary_signature"] = summary_signature

            if not details_ready:
                st.caption(
                    "Fast recommendation mode is active. Deep BOQ/table extraction is deferred so ranking appears first."
                )
            detected_type = extracted_req.get("detected_hardware_type")
            if detected_type in HARDWARE_TYPES:
                st.session_state["last_detected_requirement_type"] = detected_type
                usable_types = st.session_state.requirement_diagnostics.get("usable_hardware_types", [])
                usable_labels = [HARDWARE_TYPES[item] for item in usable_types if item in HARDWARE_TYPES]
                st.info(
                    f"Detected primary requirement: {HARDWARE_TYPES[detected_type]}. "
                    f"Usable recommendation sections: {', '.join(usable_labels) or HARDWARE_TYPES[detected_type]}."
                )
            st.success("Requirement draft extracted. Review values below.")
        except UploadSecurityError as exc:
            write_audit_event("upload_rejected", {"purpose": "requirement_pdf", "reason": str(exc)})
            st.error(f"Requirement upload was rejected: {exc}")
        except Exception as exc:
            st.error(f"PDF extraction failed: {exc}")

    base_req = extracted_req or st.session_state.get("loaded_requirement") or default_req
    if st.session_state.get("requirement_diagnostics"):
        with st.expander("PDF extraction diagnostics", expanded=False):
            diagnostics = st.session_state["requirement_diagnostics"]
            st.write(
                f"Mentioned sections: {', '.join(diagnostics.get('detected_hardware_types', [])) or 'None'}; "
                f"usable sections: {', '.join(diagnostics.get('usable_hardware_types', [])) or 'None'}; "
                f"candidate lines: {diagnostics.get('candidate_lines', 0)}; "
                f"pages with hits: {diagnostics.get('page_count_with_hits', 0)}."
            )
            if diagnostics.get("pdf_text_quality"):
                st.caption(f"PDF text quality: {diagnostics.get('pdf_text_quality')}")
            if diagnostics.get("ocr_status"):
                st.caption(f"OCR status: {diagnostics.get('ocr_status')}")
            readiness = diagnostics.get("readiness", {})
            if readiness:
                st.metric("Extraction readiness", f"{readiness.get('score', 0)}%", readiness.get("label", ""))
            section_report = diagnostics.get("section_report", [])
            if section_report:
                st.markdown("**Hardware section confidence**")
                st.dataframe(pd.DataFrame(section_report), width="stretch", hide_index=True)
            for warning in diagnostics.get("warnings", []):
                st.warning(warning)
            if base_req.get("firewall_profiles"):
                st.markdown("**Extracted firewall profiles**")
                st.dataframe(pd.DataFrame(base_req["firewall_profiles"]), width="stretch", hide_index=True)
            st.json(diagnostics, expanded=False)
    if not st.session_state.boq_df.empty:
        with st.expander("Extracted BOQ from uploaded RFP", expanded=True):
            boq_diagnostics = st.session_state.get("boq_diagnostics", {})
            st.write(
                f"Rows: {boq_diagnostics.get('rows', 0)}; "
                f"categories: {', '.join(boq_diagnostics.get('categories', [])) or 'Not classified'}; "
                f"pages with BOQ hits: {', '.join(map(str, boq_diagnostics.get('pages_with_boq_hits', []))) or 'None'}."
            )
            custom_boq_columns = st.text_area(
                "BOQ Excel columns",
                value=", ".join(DEFAULT_BOQ_COLUMNS),
                help="Paste your manager's exact column names here, separated by commas or new lines. The app will shape the BOQ Excel to this order.",
                key="boq_custom_columns",
            )
            selected_boq_columns = parse_custom_columns(custom_boq_columns)
            if st.session_state.get("llm_extraction_diagnostics", {}).get("enabled"):
                st.success(
                    f"LLM extraction added {st.session_state['llm_extraction_diagnostics'].get('rows', 0)} BOQ row(s) "
                    f"using {st.session_state['llm_extraction_diagnostics'].get('model', 'configured model')}."
                )
            elif st.session_state.get("llm_extraction_diagnostics", {}).get("reason"):
                st.info("LLM extraction was skipped: " + st.session_state["llm_extraction_diagnostics"]["reason"])
            shaped_boq_df = shape_boq_for_columns(st.session_state.boq_df, selected_boq_columns)
            reviewed_boq_df = st.data_editor(
                shaped_boq_df,
                width="stretch",
                hide_index=True,
                num_rows="dynamic",
                key="editable_boq_review_table",
            )
            st.session_state.reviewed_boq_df = reviewed_boq_df
            st.download_button(
                "Download reviewed BOQ Excel",
                data=boq_excel_bytes(reviewed_boq_df, boq_diagnostics, selected_boq_columns),
                file_name="rfp_extracted_boq.xlsx",
                mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
            st.caption("Edit categories, quantities, and specifications here before exporting or generating BOQ-row recommendations.")
    if st.session_state.get("rfp_extraction_sheets"):
        with st.expander("Complete RFP extraction workbook", expanded=False):
            extraction_summary = st.session_state.get("rfp_extraction_summary", {})
            st.dataframe(pd.DataFrame([extraction_summary]), width="stretch", hide_index=True)
            st.download_button(
                "Download complete RFP extraction Excel",
                data=rfp_extraction_excel_bytes(st.session_state["rfp_extraction_sheets"]),
                file_name="complete_rfp_extraction.xlsx",
                mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
            if st.session_state.get("requirement_summary_pdf_bytes"):
                summary_allowed, summary_release_reason = render_artifact_approval(
                    "requirement_summary", st.session_state.requirement_summary_pdf_bytes
                )
                st.download_button(
                    "Download RFP summary PDF",
                    data=st.session_state.requirement_summary_pdf_bytes,
                    file_name="rfp_summary_report.pdf",
                    mime="application/pdf",
                    disabled=not summary_allowed,
                    help=summary_release_reason,
                )
            st.caption("Includes page text, detected tables, table rows/cells, requirement clauses, key-value pairs, hardware mentions, and BOQ candidates.")
    with st.expander("SCM BOQ creator from full RFP package", expanded=False):
        st.caption(
            "Upload the full RFP package here: PDFs, ZIP volumes, price schedules, BOQ CSV/XLSX files, and technical annexures. "
            "Do not upload the completed SCM output as a source; use it only as the optional template."
        )
        scm_source_uploads = st.file_uploader(
            "Upload RFP/package source files",
            type=["pdf", "zip", "xlsx", "xlsm", "xls", "csv", "doc", "docx"],
            accept_multiple_files=True,
            key="scm_source_uploads",
            disabled=not has_role("analyst", "admin"),
        )
        scm_template_upload = st.file_uploader(
            "Optional SCM template/output Excel for column hints",
            type=["xlsx", "xlsm"],
            key="scm_template_upload",
            disabled=not has_role("analyst", "admin"),
        )
        if st.button("Build SCM BOQ workbook", disabled=not has_role("analyst", "admin")):
            if not scm_source_uploads:
                st.warning("Upload at least one RFP/package source file.")
            else:
                with st.spinner("Extracting SCM BOQ rows from uploaded RFP package..."):
                    try:
                        validated_sources = secure_uploaded_files(
                            scm_source_uploads,
                            purpose="scm_source_package",
                            allowed_extensions=(".pdf", ".zip", ".xlsx", ".xlsm", ".xls", ".csv", ".doc", ".docx"),
                        )
                        sources = [SourceFile(name=file.safe_name, data=file.data) for file in validated_sources]
                        validated_template = (
                            secure_uploaded_file(
                                scm_template_upload,
                                purpose="scm_template",
                                allowed_extensions=(".xlsx", ".xlsm"),
                            )
                            if scm_template_upload
                            else None
                        )
                        template_bytes = validated_template.data if validated_template else None
                        scm_quality = generate_scm_session_artifacts(sources, template_bytes=template_bytes)
                        confidence = scm_quality.get("Confidence", "Unknown")
                        if confidence in {"Blocked", "Low"}:
                            st.warning(f"SCM workbook generated with {scm_quality.get('Final Rows', 0)} final row(s), but confidence is {confidence}. Review missing-source guidance before using it.")
                        else:
                            st.success(f"SCM BOQ workbook generated with {scm_quality.get('Final Rows', 0)} final row(s). Confidence: {confidence}.")
                    except Exception as exc:
                        write_audit_event(
                            "scm_boq_generation_failed",
                            {
                                "error": str(exc),
                                "traceback": traceback.format_exc(limit=8),
                                "source_files": [file.name for file in scm_source_uploads],
                                "template_file": scm_template_upload.name if scm_template_upload else "",
                            },
                        )
                        st.error(f"SCM BOQ generation failed: {exc}")
        if st.session_state.get("scm_boq_quality"):
            quality = st.session_state.scm_boq_quality
            st.markdown("**SCM extraction quality gate**")
            quality_cols = st.columns(4)
            quality_cols[0].metric("Status", quality.get("Status", "Unknown"))
            quality_cols[1].metric("Confidence", quality.get("Confidence", "Unknown"))
            quality_cols[2].metric("Final rows", quality.get("Final Rows", 0))
            quality_cols[3].metric("Raw candidates", quality.get("Raw Candidate Rows", 0))
            if quality.get("Confidence") in {"Blocked", "Low"}:
                st.error(quality.get("Issues", "Low-confidence extraction."))
                st.info(quality.get("Recommended Action", "Upload full BOQ/price schedule package."))
            elif quality.get("Confidence") == "Medium":
                st.warning(quality.get("Issues", "Medium-confidence extraction."))
                st.info(quality.get("Recommended Action", "Review before final use."))
            else:
                st.info(quality.get("Recommended Action", "Review before final use."))
            scm_diag_for_rag = st.session_state.get("scm_boq_diagnostics", pd.DataFrame())
            if not scm_diag_for_rag.empty and "Status" in scm_diag_for_rag.columns:
                rag_summary = scm_diag_for_rag[
                    scm_diag_for_rag["Status"].fillna("").astype(str).str.contains("RAG retrieval completed", case=False, na=False)
                ]
                missing_rag = scm_diag_for_rag[
                    scm_diag_for_rag["Status"].fillna("").astype(str).str.contains("Possible missing", case=False, na=False)
                ]
                if not rag_summary.empty:
                    summary_row = rag_summary.iloc[-1]
                    st.caption(
                        f"RAG review: {summary_row.get('Rows', 0)} row evidence link(s), "
                        f"{summary_row.get('Chunks', 0)} searchable chunk(s), "
                        f"{len(missing_rag)} possible missing candidate(s). "
                        "Check workbook sheets: RAG Row Evidence and RAG Missing Candidates."
                    )
        if not st.session_state.scm_boq_df.empty:
            st.markdown("**Final SCM BOQ preview**")
            st.dataframe(st.session_state.scm_boq_df.head(200), width="stretch", hide_index=True)
            scm_allowed, scm_release_reason = render_artifact_approval(
                "scm_boq", st.session_state.scm_boq_workbook_bytes
            )
            if approval_required() and st.session_state.get("scm_boq_quality", {}).get("Confidence") in {"Low", "Blocked"}:
                scm_allowed = False
                scm_release_reason = "Production export is blocked because SCM extraction confidence is Low or Blocked. Resolve the review queue and regenerate."
                st.error(scm_release_reason)
            st.download_button(
                "Download SCM BOQ workbook",
                data=st.session_state.scm_boq_workbook_bytes,
                file_name="scm_boq_generated.xlsx",
                mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                disabled=not scm_allowed,
                help=scm_release_reason,
            )
            if st.session_state.get("scm_summary_pdf_bytes"):
                scm_summary_allowed, scm_summary_reason = render_artifact_approval(
                    "scm_summary", st.session_state.scm_summary_pdf_bytes
                )
                st.download_button(
                    "Download RFP summary PDF",
                    data=st.session_state.scm_summary_pdf_bytes,
                    file_name="rfp_summary_report.pdf",
                    mime="application/pdf",
                    disabled=not scm_summary_allowed,
                    help=scm_summary_reason,
                )
        if not st.session_state.scm_boq_diagnostics.empty:
            st.markdown("**Extraction diagnostics**")
            st.dataframe(st.session_state.scm_boq_diagnostics.tail(80), width="stretch", hide_index=True)
    pdf_hardware_requirements = base_req.get("hardware_requirements", {}) if isinstance(base_req, dict) else {}
    pdf_hardware_req = pdf_hardware_requirements.get(selected_solution_type, {})
    pdf_requirement_missing_for_type = bool(extracted_req and selected_solution_type != "firewall" and not pdf_hardware_req)
    if pdf_requirement_missing_for_type:
        st.warning(
            f"The uploaded PDF did not contain a usable {HARDWARE_TYPES[selected_solution_type]} sizing section. "
            "Enter sizing manually or switch to a hardware type detected from the PDF."
        )
    minimums = base_req.get("mandatory_minimums", {})
    category = "any"
    certs = ""
    firewall = threat = ips = vpn = 0.0
    sessions = new_sessions = 0
    hardware_min_throughput = 0.0
    hardware_secondary_throughput = 0.0
    hardware_ssl_throughput = 0.0
    hardware_sessions = 0
    hardware_new_connections = 0
    hardware_events_per_second = 0
    hardware_flows_per_minute = 0
    hardware_protected_endpoints = 0
    hardware_licensed_users = 0
    hardware_mailboxes = 0
    hardware_data_sources = 0
    hardware_api_required = False

    if selected_solution_type == "firewall":
        extracted_from_pdf = bool(extracted_req)
        category_options = ["any", "branch", "midrange", "datacenter"]
        category = st.selectbox("Category", category_options, index=category_options.index(base_req.get("category", "midrange")) if base_req.get("category", "midrange") in category_options else 0)
        firewall = st.number_input("Firewall Gbps", value=float(number(minimums.get("firewall_throughput_gbps", 10))), min_value=0.0, step=0.5)
        threat = st.number_input("Threat prevention Gbps", value=float(number(minimums.get("threat_prevention_throughput_gbps", 2))), min_value=0.0, step=0.1)
        ips = st.number_input("IPS Gbps", value=float(number(minimums.get("ips_throughput_gbps", 3))), min_value=0.0, step=0.1)
        vpn = st.number_input("VPN Gbps", value=float(number(minimums.get("vpn_throughput_gbps", 2))), min_value=0.0, step=0.1)
        sessions = st.number_input("Concurrent sessions", value=int(number(minimums.get("concurrent_sessions", 1000000))), min_value=0, step=50000)
        new_sessions = st.number_input("New sessions/sec", value=int(number(minimums.get("new_sessions_per_second", 50000))), min_value=0, step=1000)
        default_interfaces = base_req.get("required_interfaces")
        if default_interfaces is None:
            default_interfaces = [] if extracted_from_pdf else ["1GE", "10GE"]
        interfaces = st.text_input("Required interfaces", ", ".join(default_interfaces))
        certs = st.text_input("Required certifications", ", ".join(base_req.get("required_certifications") or []))
        scoring_profile = st.selectbox(
            "Scoring mode",
            ["balanced", "performance", "budget", "compliance"],
            index=["balanced", "performance", "budget", "compliance"].index(str(base_req.get("scoring_profile", "balanced")).lower())
            if str(base_req.get("scoring_profile", "balanced")).lower() in {"balanced", "performance", "budget", "compliance"}
            else 0,
            help="Balanced is default. Performance favors throughput. Budget favors price. Compliance favors evidence and mandatory fit.",
        )
    else:
        preset_labels = [label for label, _ in RFP_PRESETS.get(selected_solution_type, [])]
        selected_preset = st.selectbox("RFP sizing preset", preset_labels, index=0) if preset_labels else ""
        preset_value = 0.0 if pdf_requirement_missing_for_type else next(
            (value for label, value in RFP_PRESETS.get(selected_solution_type, []) if label == selected_preset),
            RFP_DEFAULTS.get(selected_solution_type, 0.0),
        )
        hardware_min_throughput = st.number_input(
            "Primary throughput Gbps",
            value=float(number(pdf_hardware_req.get("min_throughput_gbps", preset_value)) or preset_value),
            min_value=0.0,
            step=1.0,
            help="Default comes from the RFP sizing where available.",
        )
        if selected_solution_type == "anti_ddos":
            hardware_secondary_throughput = st.number_input(
                "Clean/max mitigation Gbps",
                value=float(
                    number(
                        pdf_hardware_req.get(
                            "clean_traffic_gbps",
                            pdf_hardware_req.get("max_mitigation_throughput_gbps", 0),
                        )
                    )
                ),
                min_value=0.0,
                step=10.0,
            )
        if selected_solution_type in {"waf", "ssl_offloader", "nips"}:
            hardware_ssl_throughput = st.number_input(
                "SSL/inspection Gbps",
                value=float(
                    number(
                        pdf_hardware_req.get(
                            "ssl_inspection_throughput_gbps",
                            pdf_hardware_req.get("ssl_bulk_throughput_gbps", 0),
                        )
                    )
                ),
                min_value=0.0,
                step=1.0,
            )
        hardware_sessions = st.number_input(
            "Concurrent sessions / devices",
            value=int(number(pdf_hardware_req.get("concurrent_sessions", 0))),
            min_value=0,
            step=10000,
        )
        hardware_new_connections = st.number_input(
            "New connections/sec",
            value=int(number(pdf_hardware_req.get("new_connections_per_second", 0))),
            min_value=0,
            step=1000,
        )
        if selected_solution_type == "siem":
            hardware_events_per_second = st.number_input(
                "Events per second (EPS)",
                value=int(number(pdf_hardware_req.get("events_per_second", 0))),
                min_value=0,
                step=1000,
            )
            hardware_flows_per_minute = st.number_input(
                "Flows per minute (FPM)",
                value=int(number(pdf_hardware_req.get("flows_per_minute", 0))),
                min_value=0,
                step=1000,
            )
        if selected_solution_type == "edr":
            hardware_protected_endpoints = st.number_input(
                "Protected endpoints",
                value=int(number(pdf_hardware_req.get("protected_endpoints", 0))),
                min_value=0,
                step=100,
            )
        if selected_solution_type in {"pam", "ztna", "swg"}:
            hardware_licensed_users = st.number_input(
                "Licensed users",
                value=int(number(pdf_hardware_req.get("licensed_users", 0))),
                min_value=0,
                step=100,
            )
        if selected_solution_type == "email_security":
            hardware_mailboxes = st.number_input(
                "Protected mailboxes",
                value=int(number(pdf_hardware_req.get("mailboxes", 0))),
                min_value=0,
                step=100,
            )
        if selected_solution_type in {"siem", "soar", "dam"}:
            hardware_data_sources = st.number_input(
                "Data/log sources or integrations",
                value=int(number(pdf_hardware_req.get("data_sources", 0))),
                min_value=0,
                step=10,
            )
        interfaces = st.text_input(
            "Required interfaces",
            value=", ".join(pdf_hardware_req.get("required_interfaces") or []),
            help="Example: 40GE, 100GE",
        )
        hardware_api_required = st.checkbox("Prefer API", value=bool(pdf_hardware_req.get("api_required", False)))
        scoring_profile = "balanced"

    ha_default = bool(base_req.get("mandatory_booleans", {}).get("ha_supported", True))
    india_default = bool(base_req.get("mandatory_booleans", {}).get("support_in_india", True))
    if selected_solution_type != "firewall" and pdf_hardware_req:
        ha_default = bool(pdf_hardware_req.get("ha_required", ha_default))
        india_default = bool(pdf_hardware_req.get("support_in_india", india_default))
    ha = st.checkbox("HA required", value=ha_default)
    india_support = st.checkbox("India support required", value=india_default)
    research_backend_active = catalog_backend == "SQLite full research catalog"
    trusted_only = st.toggle(
        "Final ranking uses trusted products only",
        value=not research_backend_active,
        key=f"trusted_only_mode_{catalog_backend}",
        help=(
            "ON = procurement-safe mode using only verified/trusted rows. "
            "OFF = research mode using all loaded rows, including draft rows that need vendor confirmation."
        ),
    )
    if research_backend_active and trusted_only:
        st.warning(
            "Full research catalog is loaded, but trusted-only final ranking is still enabled. "
            "Turn this toggle OFF to let the 14,000 research hardware rows affect recommendations."
        )
    elif research_backend_active and not trusted_only:
        st.info(
            "Research ranking mode is active: draft and unverified catalog rows can change recommendations. "
            "Use this for discovery only; promote/verify rows before final procurement."
        )

    st.header("3. Data")
    database_names = list_product_databases()
    selected_database = st.selectbox("Load saved product database", [""] + database_names)
    if selected_database:
        try:
            st.session_state.products = load_product_database(selected_database)
            st.success(f"Loaded database: {selected_database}")
        except Exception as exc:
            st.error(f"Database load failed: {exc}")

    catalog_upload = st.file_uploader(
        "Upload product catalog",
        type=["json", "csv", "xlsx", "xls"],
        disabled=not has_role("catalog_reviewer", "admin"),
    )
    if catalog_upload:
        try:
            validated_catalog = secure_uploaded_file(
                catalog_upload,
                purpose="product_catalog",
                allowed_extensions=(".json", ".csv", ".xlsx", ".xls"),
            )
            st.session_state.products = parse_catalog_upload(ValidatedUploadFile(validated_catalog))
            st.success("Catalog loaded.")
        except Exception as exc:
            st.error(f"Catalog load failed: {exc}")
            st.info("Download the Excel template below and keep the same column names.")

    st.download_button(
        "Download product catalog template",
        data=excel_bytes({"Template": catalog_template_dataframe()}),
        file_name="firewall_product_catalog_template.xlsx",
        mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    )

    if st.button("Reset to active backend catalog"):
        st.session_state.products = default_products
        st.success(f"Catalog restored from {catalog_backend}.")

    st.header("4. Report Branding")
    prepared_for = st.text_input("Prepared for", value="NIC / STL Evaluation Committee")
    prepared_by = st.text_input("Prepared by", value=APP_NAME)

requirement = {
    "name": base_req.get("name", "UI requirement"),
    "category": category,
    "mandatory_minimums": {
        "firewall_throughput_gbps": firewall,
        "threat_prevention_throughput_gbps": threat,
        "ips_throughput_gbps": ips,
        "vpn_throughput_gbps": vpn,
        "concurrent_sessions": sessions,
        "new_sessions_per_second": new_sessions,
    },
    "mandatory_booleans": {"ha_supported": ha, "support_in_india": india_support},
    "required_interfaces": parse_csv(interfaces),
    "required_certifications": parse_csv(certs),
    "preferred": {"price_band": "any", "centralized_management": True, "logging": True, "reporting": True},
    "scoring_profile": scoring_profile,
    "trusted_only": trusted_only,
    "allow_partial_recommendation": bool(base_req.get("allow_partial_recommendation")),
}

hardware_requirement = {
    "hardware_type": selected_solution_type,
    "min_throughput_gbps": hardware_min_throughput,
    "clean_traffic_gbps": hardware_secondary_throughput if selected_solution_type == "anti_ddos" else 0,
    "max_mitigation_throughput_gbps": hardware_secondary_throughput if selected_solution_type == "anti_ddos" else 0,
    "ssl_bulk_throughput_gbps": hardware_ssl_throughput if selected_solution_type in {"waf", "ssl_offloader"} else 0,
    "ssl_inspection_throughput_gbps": hardware_ssl_throughput if selected_solution_type == "nips" else 0,
    "concurrent_sessions": hardware_sessions,
    "new_connections_per_second": hardware_new_connections,
    "events_per_second": hardware_events_per_second,
    "flows_per_minute": hardware_flows_per_minute,
    "protected_endpoints": hardware_protected_endpoints,
    "licensed_users": hardware_licensed_users,
    "mailboxes": hardware_mailboxes,
    "data_sources": hardware_data_sources,
    "required_interfaces": parse_csv(interfaces),
    "trusted_only": trusted_only,
    "ha_required": ha,
    "support_in_india": india_support,
    "api_required": hardware_api_required,
    "allow_partial_recommendation": bool(pdf_hardware_req.get("allow_partial_recommendation")),
    "functional_requirement_only": bool(pdf_hardware_req.get("functional_requirement_only")),
    "requirement_source_missing": pdf_requirement_missing_for_type
    and not any(
        [
            hardware_min_throughput > 0,
            hardware_secondary_throughput > 0,
            hardware_ssl_throughput > 0,
            hardware_sessions > 0,
            hardware_new_connections > 0,
            hardware_events_per_second > 0,
            hardware_flows_per_minute > 0,
            hardware_protected_endpoints > 0,
            hardware_licensed_users > 0,
            hardware_mailboxes > 0,
            hardware_data_sources > 0,
            bool(parse_csv(interfaces)),
        ]
    ),
}

all_products = st.session_state.products
all_manufacturers = sorted({p.get("manufacturer", "Unknown") for p in all_products})
all_categories = sorted({p.get("category", "unknown") for p in all_products})

if selected_solution_type == "firewall":
    filter_col1, filter_col2, filter_col3 = st.columns(3)
    with filter_col1:
        manufacturer_filter = st.multiselect("Filter manufacturers", all_manufacturers)
    with filter_col2:
        category_filter = st.multiselect("Filter categories", all_categories)
    with filter_col3:
        min_firewall_filter = st.number_input("Minimum product firewall Gbps filter", value=0.0, min_value=0.0, step=1.0)
else:
    hardware_catalog_for_type = [product for product in security_hardware_products if product.get("hardware_type") == selected_solution_type]
    filter_col1, filter_col2 = st.columns(2)
    with filter_col1:
        hardware_filter = st.multiselect(
            "Filter manufacturers",
            sorted({product.get("manufacturer", "Unknown") for product in hardware_catalog_for_type}),
        )
    with filter_col2:
        st.metric("Catalog rows for selected hardware", len(hardware_catalog_for_type))
    if hardware_filter:
        security_hardware_products = [
            product
            for product in security_hardware_products
            if product.get("hardware_type") != selected_solution_type or product.get("manufacturer") in hardware_filter
        ]
    manufacturer_filter = []
    category_filter = []
    min_firewall_filter = 0.0

products = apply_product_filters(all_products, category_filter, manufacturer_filter, min_firewall_filter)
recommendation = cached_firewall_recommendation(requirement, products)
manufacturer_rankings = recommendation["manufacturer_rankings"]
product_rankings = recommendation["product_rankings"]
if selected_solution_type == "firewall":
    hardware_recommendation = {}
    hardware_manufacturer_rankings = []
    hardware_product_rankings = []
else:
    hardware_recommendation = cached_hardware_recommendation(hardware_requirement, security_hardware_products)
    hardware_manufacturer_rankings = hardware_recommendation["manufacturer_rankings"]
    hardware_product_rankings = hardware_recommendation["product_rankings"]

if not st.session_state.get("reviewed_boq_df", pd.DataFrame()).empty:
    with st.expander("BOQ row recommendations", expanded=False):
        st.caption(
            "This matches every reviewed BOQ row to the catalog where the category is supported. "
            "Rows like Server/Storage/Switch are preserved but marked as not classified until those catalogs are added."
        )
        if st.button("Recommend products for reviewed BOQ rows"):
            st.session_state.boq_recommendations_df = recommend_for_boq_rows(
                st.session_state.reviewed_boq_df,
                firewall_products=all_products,
                hardware_products=security_hardware_products,
                trusted_only=trusted_only,
            )
            st.success("BOQ row recommendations generated.")
        if not st.session_state.get("boq_recommendations_df", pd.DataFrame()).empty:
            st.dataframe(st.session_state.boq_recommendations_df, width="stretch", hide_index=True)
            st.download_button(
                "Download BOQ with recommendations Excel",
                data=excel_bytes({"BOQ Recommendations": st.session_state.boq_recommendations_df}),
                file_name="boq_with_product_recommendations.xlsx",
                mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
auto_recommendation_rows, auto_recommendations = auto_detected_recommendation_rows(
    base_req if isinstance(base_req, dict) else {},
    products,
    security_hardware_products,
    trusted_only=trusted_only,
)
readiness = dataset_readiness(all_products)
active_is_firewall = selected_solution_type == "firewall"
active_label = HARDWARE_TYPES[selected_solution_type]
active_recommendation = recommendation if active_is_firewall else hardware_recommendation
active_manufacturer_rows = (
    manufacturer_rows(manufacturer_rankings)
    if active_is_firewall
    else hardware_manufacturer_rows(hardware_manufacturer_rankings)
)
active_product_rows = (
    product_rows(product_rankings)
    if active_is_firewall
    else hardware_product_rows(hardware_product_rankings)
)
active_product_rankings = product_rankings if active_is_firewall else hardware_product_rankings
active_manufacturer_rankings = manufacturer_rankings if active_is_firewall else hardware_manufacturer_rankings
active_all_product_rows = (
    product_rows(recommendation["all_product_rankings"])
    if active_is_firewall
    else hardware_product_rows(hardware_recommendation["all_product_rankings"])
)
top_clause_item = active_product_rankings[0] if active_product_rankings else None
clause_compliance = clause_compliance_rows(st.session_state.get("requirement_candidates", []), top_clause_item)
clause_compliance_df = pd.DataFrame(
    clause_compliance,
    columns=["Page", "Clause", "Priority", "Status", "Evidence", "Product Value"],
)
clause_compliance_summary = clause_summary(clause_compliance)
compliance_df = compliance_matrix(requirement, product_rankings[: min(3, len(product_rankings))])
tco_table_rows = tco_rows(active_product_rankings)
tco_decisions = tco_decision_rows(active_product_rankings)
optimized_bundle_rows = cached_optimized_bundle(
    (base_req.get("hardware_requirements", {}) if isinstance(base_req, dict) else {}),
    security_hardware_products,
    trusted_only=trusted_only,
)
optimized_bundle_summary = bundle_summary(optimized_bundle_rows)

metric_cols = st.columns(5)
recommendation_ready = bool(active_recommendation.get("recommendation_ready"))
showing_closest = not recommendation_ready and bool(active_recommendation.get("closest_model"))
display_company = active_recommendation.get("recommended_manufacturer") or active_recommendation.get("closest_manufacturer") or "No recommendation"
display_model = active_recommendation.get("recommended_model") or active_recommendation.get("closest_model") or "No model"
display_score = active_recommendation.get("manufacturer_score") or active_recommendation.get("closest_score") or 0
top_fit = (
    active_recommendation["manufacturer_rankings"][0]["fit_band"]
    if recommendation_ready and active_recommendation["manufacturer_rankings"]
    else ("Closest fit only" if showing_closest else "Add technical specs")
)
company_label = "Recommended company" if recommendation_ready else ("Closest company" if showing_closest else "Recommended company")
model_label = "Recommended model" if recommendation_ready else ("Closest model" if showing_closest else "Recommended model")
confidence_value = active_recommendation["confidence"] if recommendation_ready else ("Needs vendor sizing" if showing_closest else active_recommendation["confidence"])
confidence_helper = "Compliant recommendation" if recommendation_ready else ("Not fully compliant; review gaps" if showing_closest else "Based on evidence quality")
with metric_cols[0]:
    render_kpi_card(
        company_label,
        display_company,
        active_label if recommendation_ready else ("No compliant single model" if showing_closest else active_label),
        "green" if recommendation_ready else ("amber" if showing_closest else "blue"),
    )
with metric_cols[1]:
    render_kpi_card(model_label, display_model, top_fit, tone_for_fit(top_fit) if recommendation_ready else ("amber" if showing_closest else "red"))
with metric_cols[2]:
    render_kpi_card(
        "Score",
        display_score,
        f"{active_recommendation['products_tested']}/{active_recommendation['products_available']} trusted products used",
        "green" if recommendation_ready else "amber",
    )
with metric_cols[3]:
    render_kpi_card("Confidence", confidence_value, confidence_helper, tone_for_confidence(active_recommendation["confidence"]) if recommendation_ready else "amber")
with metric_cols[4]:
    readiness_label = f"{readiness['score']}%" if active_is_firewall else f"{len(security_hardware_products)} rows"
    readiness_helper = readiness["status"] if active_is_firewall else "Official hardware catalog"
    render_kpi_card("Data readiness", readiness_label, readiness_helper, "green" if active_is_firewall and readiness["score"] >= 85 else "amber")

with st.container(border=True):
    st.markdown("### Automatic RFP Recommendations")
    if auto_recommendation_rows:
        st.caption(
            "All usable hardware sections detected in the uploaded PDF are ranked here. "
            "Use the left hardware selector only to inspect one result in detail."
        )
        auto_df = pd.DataFrame(auto_recommendation_rows)
        st.dataframe(auto_df, width="stretch", hide_index=True)
        auto_ready = int((auto_df["Status"] == "Recommended").sum()) if not auto_df.empty else 0
        auto_cols = st.columns(3)
        with auto_cols[0]:
            render_kpi_card("Detected hardware", len(auto_df), "From uploaded PDF", "blue")
        with auto_cols[1]:
            render_kpi_card(
                "Ready recommendations",
                auto_ready,
                "Trusted compliant results",
                "green" if auto_ready == len(auto_df) else "amber",
            )
        with auto_cols[2]:
            render_kpi_card(
                "Needs review",
                len(auto_df) - auto_ready,
                "Closest-fit or missing values",
                "red" if len(auto_df) - auto_ready else "green",
            )
    elif req_pdfs:
        diagnostics = st.session_state.get("requirement_diagnostics", {})
        mentioned_labels = [
            HARDWARE_TYPES[item]
            for item in diagnostics.get("detected_hardware_types", [])
            if item in HARDWARE_TYPES
        ]
        st.warning(
            "The PDF was read, but it did not produce a usable hardware requirement section for automatic ranking. "
            f"Mentioned hardware: {', '.join(mentioned_labels) or 'none detected'}. "
            "Open PDF extraction diagnostics in the left panel to review missing specification values."
        )
    else:
        st.info("Upload one or more RFP PDFs to generate automatic recommendations for every detected hardware category.")

if req_pdfs:
    with st.container(border=True):
        st.markdown("### SCM BOQ Output")
        st.caption(
            "Generate the SCM workbook directly from the RFP upload. For the most accurate costing sheet, upload the complete RFP package together with its BOQ, price schedule, or SCM template in the sidebar package uploader."
        )
        if st.button(
            "Generate SCM BOQ from uploaded RFP",
            key="generate_scm_from_requirement_main",
            help="Extracts BOQ rows, categories, quantities, specifications, duplicate review, serial checks, and RAG evidence into the SCM workbook.",
            disabled=not has_role("analyst", "admin"),
        ):
            with st.spinner("Generating SCM BOQ workbook from the uploaded RFP..."):
                try:
                    validated_sources = secure_uploaded_files(
                        req_pdfs,
                        purpose="scm_source_package",
                        allowed_extensions=(".pdf",),
                    )
                    scm_quality = generate_scm_session_artifacts(
                        [SourceFile(name=file.safe_name, data=file.data) for file in validated_sources]
                    )
                    confidence = scm_quality.get("Confidence", "Unknown")
                    message = f"SCM BOQ workbook generated with {scm_quality.get('Final Rows', 0)} final row(s). Confidence: {confidence}."
                    if confidence in {"Blocked", "Low"}:
                        st.warning(message + " Review the quality gate before using it.")
                    else:
                        st.success(message)
                except Exception as exc:
                    write_audit_event(
                        "scm_boq_generation_failed",
                        {"error": str(exc), "traceback": traceback.format_exc(limit=8), "source_files": [file.name for file in req_pdfs]},
                    )
                    st.error(f"SCM BOQ generation failed: {exc}")
        if st.session_state.get("scm_boq_quality"):
            scm_quality = st.session_state["scm_boq_quality"]
            output_cols = st.columns(4)
            output_cols[0].metric("Status", scm_quality.get("Status", "Unknown"))
            output_cols[1].metric("Confidence", scm_quality.get("Confidence", "Unknown"))
            output_cols[2].metric("Final rows", scm_quality.get("Final Rows", 0))
            output_cols[3].metric("Raw candidates", scm_quality.get("Raw Candidate Rows", 0))
            if scm_quality.get("Issues"):
                st.warning(scm_quality["Issues"])
            if not st.session_state.scm_boq_df.empty:
                st.dataframe(st.session_state.scm_boq_df.head(200), width="stretch", hide_index=True)
                scm_allowed, scm_reason = release_allowed(
                    st.session_state.get("governance_record_scm_boq"),
                    st.session_state.scm_boq_workbook_bytes,
                )
                if approval_required() and scm_quality.get("Confidence") in {"Low", "Blocked"}:
                    scm_allowed = False
                    scm_reason = "SCM export is blocked until the quality review queue is resolved."
                download_cols = st.columns(2)
                with download_cols[0]:
                    st.download_button(
                        "Download SCM BOQ workbook",
                        data=st.session_state.scm_boq_workbook_bytes,
                        file_name="scm_boq_generated.xlsx",
                        mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        disabled=not scm_allowed,
                        help=scm_reason,
                        key="download_main_scm_boq",
                    )
                with download_cols[1]:
                    st.download_button(
                        "Download RFP summary PDF",
                        data=st.session_state.scm_summary_pdf_bytes,
                        file_name="rfp_summary_report.pdf",
                        mime="application/pdf",
                        disabled=not bool(st.session_state.scm_summary_pdf_bytes),
                        key="download_main_scm_summary",
                    )

with st.expander("Export, compliance, and project tools", expanded=False):
    downloads = st.columns(4)
    if active_is_firewall:
        downloads[0].download_button("Download report HTML", build_html_report(requirement, recommendation), "firewall_report.html", "text/html")
        downloads[1].download_button("Download report Markdown", build_markdown_report(requirement, recommendation), "firewall_report.md", "text/markdown")
    else:
        downloads[0].download_button("Download report HTML", build_hardware_html_report(hardware_requirement, hardware_recommendation), "hardware_report.html", "text/html")
        downloads[1].download_button("Download report Markdown", build_hardware_markdown_report(hardware_requirement, hardware_recommendation), "hardware_report.md", "text/markdown")
    downloads[2].download_button("Download product ranking CSV", pd.DataFrame(active_product_rows).to_csv(index=False), "product_ranking.csv", "text/csv")
    downloads[3].download_button("Download product catalog JSON", json.dumps(all_products if active_is_firewall else security_hardware_products, indent=2), "product_catalog.json", "application/json")

    pdf_path = APP_DIR / "outputs" / ("firewall_recommendation_report.pdf" if active_is_firewall else "hardware_recommendation_report.pdf")
    pdf_key = f"pdf_report_bytes_{selected_solution_type}"
    if st.button("Generate PDF report", disabled=not has_role("analyst", "admin")):
        try:
            build_pdf_report(
                pdf_path,
                requirement if active_is_firewall else hardware_requirement,
                active_recommendation,
                prepared_for=prepared_for,
                prepared_by=prepared_by,
                report_title=f"{active_label} Recommendation",
                report_subtitle="Manufacturer ranking, product comparison, source evidence, and procurement gap report",
            )
            st.session_state[pdf_key] = pdf_path.read_bytes()
            register_session_artifact(
                f"recommendation_pdf_{selected_solution_type}",
                "recommendation",
                pdf_path.name,
                st.session_state[pdf_key],
                {"hardware_type": selected_solution_type, "prepared_for": prepared_for},
            )
            st.success("PDF report generated.")
        except Exception as exc:
            st.warning(f"PDF report could not be generated: {exc}")
    if st.session_state.get(pdf_key):
        pdf_allowed, pdf_release_reason = render_artifact_approval(
            f"recommendation_pdf_{selected_solution_type}", st.session_state[pdf_key]
        )
        if approval_required() and not recommendation_ready:
            pdf_allowed = False
            pdf_release_reason = "Production export is blocked because no fully compliant trusted recommendation is available."
            st.error(pdf_release_reason)
        st.download_button(
            "Download PDF report",
            data=st.session_state[pdf_key],
            file_name=pdf_path.name,
            mime="application/pdf",
            disabled=not pdf_allowed,
            help=pdf_release_reason,
        )

    labels_for_shortlist = [f"{item['manufacturer']} {item['model']}" for item in product_rankings]
    default_shortlist = labels_for_shortlist[: min(3, len(labels_for_shortlist))]
    shortlist_labels = st.multiselect("Shortlist products for compliance/comparison", labels_for_shortlist, default=default_shortlist)
    shortlist_items = [item for item in product_rankings if f"{item['manufacturer']} {item['model']}" in shortlist_labels]
    compliance_df = compliance_matrix(requirement, shortlist_items or product_rankings[: min(3, len(product_rankings))])
    if st.button("Generate Excel workbook", disabled=not has_role("analyst", "admin")):
        st.session_state["excel_export_bytes"] = excel_bytes(
            {
                "Manufacturer Ranking": pd.DataFrame(manufacturer_rows(manufacturer_rankings)),
                "Product Ranking": pd.DataFrame(product_rows(product_rankings)),
                "Active Manufacturer Ranking": pd.DataFrame(active_manufacturer_rows),
                "Active Product Ranking": pd.DataFrame(active_product_rows),
                "Firewall Type Recommendation": pd.DataFrame(cached_firewall_type_rows(all_products, trusted_only=trusted_only)),
                "RFP Bundle Recommendation": pd.DataFrame(cached_bundle_rows(security_hardware_products, trusted_only=trusted_only)),
                "Full Hardware Compliance": cached_full_hardware_compliance(security_hardware_products, trusted_only=trusted_only),
                "Hardware Catalog Summary": pd.DataFrame(hardware_catalog_summary_rows(security_hardware_products)),
                "Hardware Gaps": pd.DataFrame(hardware_gap_rows(hardware_requirement, security_hardware_products)),
                "Shortlist Compliance": compliance_df,
                "Clause Compliance": clause_compliance_df,
                "Clause Compliance Summary": pd.DataFrame([clause_compliance_summary]),
                "Extracted BOQ": shape_boq_for_columns(
                    st.session_state.get("reviewed_boq_df", st.session_state.get("boq_df", pd.DataFrame(columns=DEFAULT_BOQ_COLUMNS))),
                    parse_custom_columns(st.session_state.get("boq_custom_columns", ", ".join(DEFAULT_BOQ_COLUMNS))),
                ),
                "BOQ Row Recommendations": st.session_state.get("boq_recommendations_df", pd.DataFrame()),
                "BOQ Diagnostics": pd.DataFrame([st.session_state.get("boq_diagnostics", {})]),
                "RFP Extraction Summary": st.session_state.get("rfp_extraction_sheets", {}).get("Extraction Summary", pd.DataFrame()),
                "RFP Requirement Clauses": st.session_state.get("rfp_extraction_sheets", {}).get("Requirement Clauses", pd.DataFrame()),
                "RFP Hardware Mentions": st.session_state.get("rfp_extraction_sheets", {}).get("Hardware Mentions", pd.DataFrame()),
                "RFP Key Value Pairs": st.session_state.get("rfp_extraction_sheets", {}).get("Key Value Pairs", pd.DataFrame()),
                "RFP Tables": st.session_state.get("rfp_extraction_sheets", {}).get("Tables", pd.DataFrame()),
                "RFP Table Rows": st.session_state.get("rfp_extraction_sheets", {}).get("Table Rows", pd.DataFrame()),
                "Extraction Section Confidence": pd.DataFrame(st.session_state.get("requirement_diagnostics", {}).get("section_report", [])),
                "Extraction Readiness": pd.DataFrame([st.session_state.get("requirement_diagnostics", {}).get("readiness", {})]),
                "TCO Estimates": pd.DataFrame(tco_table_rows),
                "TCO Decisions": pd.DataFrame(tco_decisions),
                "Optimized Bundle": pd.DataFrame(optimized_bundle_rows),
                "Vendor Response Match": st.session_state.get("vendor_match_df", pd.DataFrame()),
                "Data Readiness": pd.DataFrame(readiness_summary_rows(readiness)),
                "Readiness Issues": pd.DataFrame(readiness["issue_rows"]),
                "Official Sources": pd.DataFrame(source_registry_rows()),
                "Audit Trail": pd.DataFrame(read_audit_events()),
                "Product Catalog": products_to_dataframe(all_products),
                "Vendor Response": vendor_response_template(requirement),
            }
        )
        register_session_artifact(
            "recommendation_workbook",
            "recommendation",
            "firewall_recommendation_workbook.xlsx",
            st.session_state["excel_export_bytes"],
            {"hardware_type": selected_solution_type, "prepared_for": prepared_for},
        )
        st.success("Excel workbook generated.")
    if st.session_state.get("excel_export_bytes"):
        workbook_allowed, workbook_release_reason = render_artifact_approval(
            "recommendation_workbook", st.session_state["excel_export_bytes"]
        )
        if approval_required() and not recommendation_ready:
            workbook_allowed = False
            workbook_release_reason = "Production export is blocked because no fully compliant trusted recommendation is available."
            st.error(workbook_release_reason)
        st.download_button(
            "Download Excel workbook",
            data=st.session_state["excel_export_bytes"],
            file_name="firewall_recommendation_workbook.xlsx",
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            disabled=not workbook_allowed,
            help=workbook_release_reason,
        )

    if st.button("Generate vendor response sheet", disabled=not has_role("analyst", "admin")):
        st.session_state["vendor_response_bytes"] = excel_bytes(
            {"Vendor Response": vendor_response_template(requirement)}
            if active_is_firewall
            else {"Vendor Response": hardware_vendor_response_template(hardware_requirement)}
        )
        st.success("Vendor response sheet generated.")
    if st.session_state.get("vendor_response_bytes"):
        st.download_button(
            "Download vendor response sheet",
            data=st.session_state["vendor_response_bytes"],
            file_name="vendor_response_template.xlsx",
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )

    if st.button("Generate full RFP hardware vendor workbook", disabled=not has_role("analyst", "admin")):
        st.session_state["full_hardware_vendor_workbook_bytes"] = excel_bytes(
            full_hardware_vendor_response_workbook(security_hardware_products, trusted_only=trusted_only)
        )
        st.success("Full RFP hardware vendor workbook generated.")
    if st.session_state.get("full_hardware_vendor_workbook_bytes"):
        st.download_button(
            "Download full RFP hardware vendor workbook",
            data=st.session_state["full_hardware_vendor_workbook_bytes"],
            file_name="full_rfp_hardware_vendor_response.xlsx",
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )

    project_col1, project_col2 = st.columns([2, 1])
    with project_col1:
        project_name = st.text_input("Project name", value=f"{active_label} Recommendation")
    with project_col2:
        if st.button("Save project"):
            if not has_role("analyst", "admin"):
                st.error("Analyst or admin role required.")
            else:
                path = save_project(project_name, requirement, all_products, recommendation)
                write_audit_event(
                    "save_project",
                    {
                        "project": project_name,
                        "products": len(all_products),
                        "recommended_manufacturer": recommendation.get("recommended_manufacturer"),
                        "recommended_model": recommendation.get("recommended_model"),
                    },
                )
                st.success(f"Saved project: {path.name}")

tabs = st.tabs(["Decision", "Charts", "Bundle", "Readiness", "Sources", "India", "Vendors", "Products", "Compare", "Compliance", "Catalog", "Extract", "Audit", "Scoring", "JSON"])

with tabs[0]:
    st.subheader(f"Unified Recommendation: {active_label}")
    st.markdown(
        f"""
        <div class="kpi-card">
          <div class="kpi-label">Executive Decision Flow</div>
          <div class="kpi-value">1. Choose hardware -> 2. Apply RFP sizing -> 3. Review winner, evidence, and gaps</div>
          <div class="kpi-helper">Current selection: <b>{html.escape(active_label, quote=True)}</b>. Final recommendations use trusted official-source records only when trusted-only mode is enabled.</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.markdown(
        f"""
        <div class="kpi-card">
          <div class="kpi-label">Current Decision</div>
          <div class="kpi-value">{html.escape(str(active_recommendation["recommended_manufacturer"] or "No recommendation"), quote=True)} / {html.escape(str(active_recommendation["recommended_model"] or "No model"), quote=True)}</div>
          <div class="kpi-helper">
            {badge(active_recommendation["confidence"], tone_for_confidence(active_recommendation["confidence"]))}
            {badge(top_fit, tone_for_fit(top_fit))}
            {badge(active_label, "blue")}
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    for line in active_recommendation["explanation"]:
        st.write(f"- {line}")
    if active_is_firewall:
        st.markdown("### What Is Driving This Result")
        for line in recommendation["differentiators"]:
            st.write(f"- {line}")
        st.markdown("### Requirement Sensitivity")
        for line in recommendation["sensitivity_notes"]:
            st.write(f"- {line}")
    else:
        st.markdown("### Scoring Breakdown")
        if hardware_product_rankings:
            st.dataframe(
                pd.DataFrame(
                    [
                        {
                            "Component": key.replace("_", " ").title(),
                            "Score": value,
                        }
                        for key, value in hardware_product_rankings[0]["score_breakdown"].items()
                    ]
                ),
                width="stretch",
                hide_index=True,
            )
    if active_recommendation.get("excluded_by_trust_count", 0):
        st.info(
            f"{active_recommendation['excluded_by_trust_count']} product(s) are visible in the database but excluded from final ranking by trust rules. "
            "Turn off trusted-only mode in the sidebar for research comparison."
        )
    if not active_recommendation.get("recommendation_ready") and active_recommendation.get("manufacturer_rankings"):
        closest = active_recommendation["manufacturer_rankings"][0]["best_product_result"]
        st.error(
            f"Closest trusted product is {closest['manufacturer']} {closest['model']}, but it is not eligible: "
            + "; ".join(closest["failures"][:3])
        )
    if active_recommendation["warnings"]:
        with st.expander("Warnings"):
            for warning in active_recommendation["warnings"][:20]:
                st.warning(warning)
    st.markdown("### Quick Decision")
    quick_cols = st.columns(3)
    with quick_cols[0]:
        st.dataframe(pd.DataFrame(active_manufacturer_rows[:5]), width="stretch", hide_index=True)
    with quick_cols[1]:
        st.dataframe(pd.DataFrame(active_product_rows[:5]), width="stretch", hide_index=True)
    with quick_cols[2]:
        if active_product_rankings:
            top_item = active_product_rankings[0]
            st.markdown("**Why the leader is useful**")
            for line in (top_item.get("decision_factors") or top_item.get("risk_flags") or top_item.get("failures") or [])[:4]:
                st.write(f"- {line}")
        else:
            st.info("No ranked product is available yet.")
    with st.expander("Winner vs runner-up comparison", expanded=True):
        render_winner_comparison(active_product_rankings, active_is_firewall)
    if active_product_rankings:
        with st.expander("Evidence viewer for leading product", expanded=False):
            render_evidence_panel(active_product_rankings[0])
    if active_product_rankings:
        top_item = active_product_rankings[0]
        st.markdown("### Explainable Recommendation")
        explanation_rows = explainable_requirement_rows(top_item)
        if explanation_rows:
            st.dataframe(pd.DataFrame(explanation_rows), width="stretch", hide_index=True)
        gap = gap_analysis(top_item)
        gap_cols = st.columns(3)
        with gap_cols[0]:
            render_kpi_card("Requirement coverage", f"{gap['coverage_percent']}%", f"{gap['met']}/{gap['total']} checks met", "green" if gap["coverage_percent"] >= 85 else "amber")
        with gap_cols[1]:
            render_kpi_card("Cost mode", "3 options", "Budget, performance, value", "blue")
        with gap_cols[2]:
            render_kpi_card("RAG evidence", len(rag_evidence_rows(st.session_state.get("requirement_candidates", []), top_item)), "Retrieved PDF snippets", "green")
        with st.expander("Gap analysis", expanded=True):
            for missing in gap["missing"][:12]:
                st.write(f"- {missing}")
        with st.expander("Why this score may be low", expanded=True):
            for reason in why_low_score(active_recommendation, catalog_backend, trusted_only):
                st.write(f"- {reason}")
        cost_rows = cost_optimization_rows(active_product_rankings)
        if cost_rows:
            with st.expander("Cost optimization engine", expanded=False):
                st.dataframe(pd.DataFrame(cost_rows), width="stretch", hide_index=True)
        rag_rows = rag_evidence_rows(st.session_state.get("requirement_candidates", []), top_item)
        if rag_rows:
            with st.expander("RAG evidence snippets from uploaded PDF", expanded=False):
                st.dataframe(pd.DataFrame(rag_rows), width="stretch", hide_index=True)
        with st.expander("Multi-agent decision trace", expanded=False):
            st.dataframe(
                pd.DataFrame(agent_status_rows(st.session_state.get("requirement_diagnostics", {}), active_recommendation, top_item)),
                width="stretch",
                hide_index=True,
            )
        with st.expander("Executive procurement dashboard", expanded=True):
            dash_cols = st.columns(4)
            with dash_cols[0]:
                render_kpi_card("Clause met", f"{clause_compliance_summary['met_percent']}%", f"{clause_compliance_summary['met']}/{clause_compliance_summary['total']} clauses", "green" if clause_compliance_summary["met_percent"] >= 60 else "amber")
            with dash_cols[1]:
                render_kpi_card("Bundle ready", f"{optimized_bundle_summary['ready']}/{optimized_bundle_summary['items']}", "Auto-detected hardware", "green" if optimized_bundle_summary["review"] == 0 else "amber")
            with dash_cols[2]:
                render_kpi_card("5-year TCO", f"₹{tco_decisions[0]['TCO lakh']}L" if tco_decisions else "N/A", "Lowest TCO option", "blue")
            with dash_cols[3]:
                vms = st.session_state.get("vendor_match_summary", {})
                render_kpi_card("Vendor response", f"{vms.get('match_percent', 0)}%", "Matched clauses", "green" if vms.get("match_percent", 0) >= 70 else "amber")
            if tco_decisions:
                st.dataframe(pd.DataFrame(tco_decisions), width="stretch", hide_index=True)
    with st.expander("Full manufacturer and product ranking"):
        rank_left, rank_right = st.columns([1, 2])
        with rank_left:
            st.dataframe(pd.DataFrame(active_manufacturer_rows), width="stretch", hide_index=True)
        with rank_right:
            st.dataframe(pd.DataFrame(active_product_rows), width="stretch", hide_index=True)
    with st.expander("Research view: all products including draft/untrusted"):
        st.dataframe(pd.DataFrame(active_all_product_rows), width="stretch", hide_index=True)

with tabs[1]:
    st.subheader(f"Hardware Charts: {active_label}")
    st.markdown(
        """
        <div class="kpi-card">
          <div class="kpi-label">Presentation Charts</div>
          <div class="kpi-value">Score, evidence, data quality, and throughput comparison</div>
          <div class="kpi-helper">Charts follow the hardware type selected in the unified recommender.</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    chart_col1, chart_col2 = st.columns(2)
    with chart_col1:
        st.markdown("### Manufacturer Scores")
        st.bar_chart(manufacturer_score_chart_data(active_manufacturer_rankings), x="Manufacturer", y="Score")
    with chart_col2:
        st.markdown("### Product Scores")
        st.bar_chart(active_product_score_chart_data(active_product_rankings), x="Product", y=["Score", "Evidence", "Performance", "Data quality"])
    st.markdown("### Top Product Throughput Comparison")
    throughput_df = active_throughput_chart_data(active_product_rankings)
    if throughput_df.empty:
        st.info("No throughput values are available for the current selection.")
    else:
        st.bar_chart(throughput_df, x="Metric", y="Value", color="Product")

with tabs[2]:
    st.subheader("Full RFP Bundle Recommendation")
    st.markdown(
        """
        <div class="kpi-card">
          <div class="kpi-label">Procurement Assistant</div>
          <div class="kpi-value">Recommend firewall types and every hardware line in one table</div>
          <div class="kpi-helper">Uses trusted-only mode when enabled and shows ready/not-ready status for each RFP line item.</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    extracted_profile_rows = cached_extracted_profiles(
        base_req.get("firewall_profiles", []) if isinstance(base_req, dict) else [],
        all_products,
        trusted_only=trusted_only,
    )
    if extracted_profile_rows:
        extracted_profile_df = pd.DataFrame(extracted_profile_rows)
        st.markdown("### Extracted PDF Firewall Profiles")
        st.caption("When the uploaded RFP contains separate firewall types, each profile is ranked separately before the generic preset table.")
        st.dataframe(extracted_profile_df, width="stretch", hide_index=True)
        st.download_button(
            "Download extracted firewall profile recommendations CSV",
            extracted_profile_df.to_csv(index=False),
            "extracted_firewall_profile_recommendations.csv",
            "text/csv",
        )

    if auto_recommendation_rows:
        st.markdown("### Auto-Detected Hardware Recommendations")
        st.caption("These are generated directly from the uploaded PDF hardware sections.")
        st.dataframe(pd.DataFrame(auto_recommendation_rows), width="stretch", hide_index=True)
        st.download_button(
            "Download auto-detected recommendations CSV",
            pd.DataFrame(auto_recommendation_rows).to_csv(index=False),
            "auto_detected_hardware_recommendations.csv",
            "text/csv",
        )

    firewall_type_df = pd.DataFrame(cached_firewall_type_rows(all_products, trusted_only=trusted_only))
    st.markdown("### Firewall Type Recommendations")
    st.dataframe(firewall_type_df, width="stretch", hide_index=True)
    st.download_button(
        "Download firewall type recommendations CSV",
        firewall_type_df.to_csv(index=False),
        "firewall_type_recommendations.csv",
        "text/csv",
    )
    st.markdown("### Non-Firewall Hardware Bundle")
    bundle_df = pd.DataFrame(cached_bundle_rows(security_hardware_products, trusted_only=trusted_only))
    st.dataframe(bundle_df, width="stretch", hide_index=True)
    bundle_cols = st.columns(3)
    ready_count = int((bundle_df["Ready"] == "Yes").sum()) if not bundle_df.empty else 0
    with bundle_cols[0]:
        render_kpi_card("RFP lines", len(bundle_df), "Non-firewall hardware lines", "blue")
    with bundle_cols[1]:
        render_kpi_card("Ready lines", ready_count, "Trusted eligible recommendation", "green" if ready_count == len(bundle_df) else "amber")
    with bundle_cols[2]:
        render_kpi_card("Needs action", len(bundle_df) - ready_count, "Use gap analysis/vendor sheets", "red" if len(bundle_df) - ready_count else "green")
    st.download_button(
        "Download full RFP bundle recommendation CSV",
        bundle_df.to_csv(index=False),
        "full_rfp_bundle_recommendation.csv",
        "text/csv",
    )
    st.markdown("### Dynamic Bundle Optimizer From Uploaded PDF")
    if optimized_bundle_rows:
        st.caption("Optimizes the hardware sections detected in the uploaded/demo RFP using score plus estimated 5-year TCO.")
        st.dataframe(pd.DataFrame(optimized_bundle_rows), width="stretch", hide_index=True)
        st.download_button(
            "Download optimized bundle CSV",
            pd.DataFrame(optimized_bundle_rows).to_csv(index=False),
            "optimized_bundle.csv",
            "text/csv",
        )
    else:
        st.info("Upload a multi-hardware RFP or load the demo RFP to generate a dynamic optimized bundle.")
    full_compliance_df = cached_full_hardware_compliance(security_hardware_products, trusted_only=trusted_only)
    st.markdown("### Full Hardware Compliance")
    st.dataframe(full_compliance_df, width="stretch", hide_index=True)
    st.download_button(
        "Download full hardware compliance CSV",
        full_compliance_df.to_csv(index=False),
        "full_hardware_compliance.csv",
        "text/csv",
    )

with tabs[3]:
    st.subheader("Market Readiness")
    if active_is_firewall:
        st.markdown(
            f"""
            <div class="kpi-card">
              <div class="kpi-label">Dataset Readiness</div>
              <div class="kpi-value">{readiness["score"]}% - {readiness["status"]}</div>
              <div class="kpi-helper">Measures product depth, manufacturer coverage, verified sources, category coverage, and metric completeness.</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        ready_cols = st.columns(4)
        with ready_cols[0]:
            render_kpi_card("Products", readiness["total_products"], "Target: 25+", "blue")
        with ready_cols[1]:
            render_kpi_card("Manufacturers", readiness["manufacturer_count"], "Target: 6+", "blue")
        with ready_cols[2]:
            render_kpi_card("Verified", f"{readiness['verified_count']}/{readiness['total_products']}", "Source-backed records", "green" if readiness["verified_count"] == readiness["total_products"] else "amber")
        with ready_cols[3]:
            render_kpi_card("Metric completeness", f"{readiness['metric_completeness_percent']}%", "No blank/zero specs", "green" if readiness["metric_completeness_percent"] >= 95 else "amber")

        st.markdown("### What To Improve Next")
        for item in readiness["recommendations"]:
            st.write(f"- {item}")

        st.markdown("### Readiness Summary")
        st.dataframe(pd.DataFrame(readiness_summary_rows(readiness)), width="stretch", hide_index=True)

        st.markdown("### Product Data Issues")
        issue_df = pd.DataFrame(readiness["issue_rows"])
        if issue_df.empty:
            st.success("No product data readiness issues found.")
        else:
            st.dataframe(issue_df, width="stretch", hide_index=True)
            st.download_button(
                "Download readiness issues CSV",
                issue_df.to_csv(index=False),
                "readiness_issues.csv",
                "text/csv",
            )
    else:
        summary_df = pd.DataFrame(hardware_catalog_summary_rows(security_hardware_products))
        st.markdown(
            """
            <div class="kpi-card">
              <div class="kpi-label">Hardware Catalog Readiness</div>
              <div class="kpi-value">Coverage by category, vendors, trusted rows, and RFP eligibility</div>
              <div class="kpi-helper">Use this before customer demos to see which hardware categories still need vendor-confirmed data.</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.dataframe(summary_df, width="stretch", hide_index=True)
        st.download_button(
            "Download hardware readiness CSV",
            summary_df.to_csv(index=False),
            "hardware_readiness.csv",
            "text/csv",
        )
        st.markdown("### Current Selection Gaps")
        gaps_df = pd.DataFrame(hardware_gap_rows(hardware_requirement, security_hardware_products))
        if gaps_df.empty:
            st.success("No gaps found for the current trusted hardware selection.")
        else:
            st.dataframe(gaps_df, width="stretch", hide_index=True)
            st.download_button(
                "Download hardware gap analysis CSV",
                gaps_df.to_csv(index=False),
                "hardware_gap_analysis.csv",
                "text/csv",
            )

with tabs[4]:
    st.subheader("Official Source Registry")
    st.markdown(
        """
        <div class="kpi-card">
          <div class="kpi-label">Source Control</div>
          <div class="kpi-value">Use official vendor sources only</div>
          <div class="kpi-helper">This registry tells reviewers where product values should be verified before they are marked production-ready.</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    source_df = pd.DataFrame(source_registry_rows())
    st.dataframe(source_df, width="stretch", hide_index=True)
    st.download_button(
        "Download source registry CSV",
        source_df.to_csv(index=False),
        "official_vendor_sources.csv",
        "text/csv",
    )
    st.markdown("### Market Refresh")
    st.caption(
        "Fetch official vendor pages/PDFs, extract model/metric candidates, and show category coverage gaps. "
        "Candidates are queued for review instead of being blindly trusted."
    )
    refresh_limit = st.number_input("Refresh source limit", value=5, min_value=1, max_value=100, step=1)
    if st.button("Run official-source refresh"):
        try:
            refresh_result = refresh_sources(limit=int(refresh_limit))
            st.session_state["last_refresh_result"] = refresh_result
            st.success(
                f"Refresh checked {refresh_result['sources_tested']} sources; "
                f"{refresh_result['candidate_count']} candidates queued."
            )
        except Exception as exc:
            st.error(f"Refresh failed: {exc}")
    refresh_status = st.session_state.get("last_refresh_result")
    if not refresh_status and REFRESH_STATUS_PATH.exists():
        refresh_status = json.loads(REFRESH_STATUS_PATH.read_text(encoding="utf-8"))
    if refresh_status:
        rcols = st.columns(3)
        with rcols[0]:
            st.metric("Sources checked", refresh_status.get("sources_tested", 0))
        with rcols[1]:
            st.metric("Sources OK", refresh_status.get("sources_ok", 0))
        with rcols[2]:
            st.metric("Queued candidates", refresh_status.get("candidate_count", 0))
        coverage_rows = refresh_status.get("coverage", {}).get("hardware_coverage", [])
        if coverage_rows:
            st.dataframe(pd.DataFrame(coverage_rows), width="stretch", hide_index=True)
    if REFRESH_CANDIDATES_PATH.exists():
        candidates = json.loads(REFRESH_CANDIDATES_PATH.read_text(encoding="utf-8"))
        if candidates:
            st.markdown("### Reviewed Candidate Promotion")
            st.caption(
                "Promote only after you verify the exact model row, source page/table, metric, and units in the official source. "
                "The app prevents duplicate manufacturer/model entries."
            )
            candidate_df = pd.DataFrame(
                [
                    {
                        "Index": index,
                        "Manufacturer": item.get("manufacturer"),
                        "Model": item.get("model"),
                        "Type": item.get("hardware_type"),
                        "Metrics found": len(item.get("metric_candidates", [])),
                        "Source": item.get("source_url"),
                    }
                    for index, item in enumerate(candidates)
                ]
            )
            ccols = st.columns(3)
            with ccols[0]:
                vendor_filter = st.selectbox(
                    "Candidate vendor",
                    ["All"] + sorted(candidate_df["Manufacturer"].dropna().unique().tolist()),
                )
            with ccols[1]:
                type_filter = st.selectbox("Candidate type", ["All"] + sorted(candidate_df["Type"].dropna().unique().tolist()))
            with ccols[2]:
                search_text = st.text_input("Search model/source", "")
            filtered_candidates = candidate_df.copy()
            if vendor_filter != "All":
                filtered_candidates = filtered_candidates[filtered_candidates["Manufacturer"] == vendor_filter]
            if type_filter != "All":
                filtered_candidates = filtered_candidates[filtered_candidates["Type"] == type_filter]
            if search_text.strip():
                needle = search_text.strip().lower()
                filtered_candidates = filtered_candidates[
                    filtered_candidates["Model"].fillna("").str.lower().str.contains(needle)
                    | filtered_candidates["Source"].fillna("").str.lower().str.contains(needle)
                ]
            st.dataframe(filtered_candidates.head(250), width="stretch", hide_index=True)

            if not filtered_candidates.empty:
                selected_index = st.selectbox(
                    "Select candidate to review",
                    filtered_candidates["Index"].tolist(),
                    format_func=lambda idx: (
                        f"{candidates[idx].get('manufacturer')} | {candidates[idx].get('hardware_type')} | "
                        f"{candidates[idx].get('model')}"
                    ),
                )
                selected_candidate = candidates[int(selected_index)]
                st.markdown("**Official evidence excerpt**")
                st.code(selected_candidate.get("evidence", "")[:1600] or "No evidence excerpt captured.", language="text")
                metric_rows = selected_candidate.get("metric_candidates", [])
                if metric_rows:
                    st.markdown("**Metric candidates found near this model**")
                    st.dataframe(pd.DataFrame(metric_rows), width="stretch", hide_index=True)
                with st.form("promote_reviewed_candidate"):
                    default_target = "firewall" if selected_candidate.get("hardware_type") == "firewall" else "hardware"
                    target_catalog = st.radio("Promote into", ["hardware", "firewall"], index=0 if default_target == "hardware" else 1)
                    verified_value = st.number_input(
                        "Reviewer-verified Gbps/capability value",
                        min_value=0.0,
                        value=0.0,
                        step=0.1,
                        help="Use the exact official metric you verified. For software-only platforms, use 1.0 only when vendor sizing is required.",
                    )
                    interfaces_text = st.text_input("Verified interfaces", value="Vendor-sized")
                    source_page = st.text_input("Source page/table/section", value="")
                    reviewer_notes = st.text_area(
                        "Reviewer notes",
                        value="Promoted after manual official-source review.",
                        height=90,
                    )
                    submitted = st.form_submit_button("Promote reviewed candidate")
                if submitted:
                    try:
                        interfaces = [part.strip() for part in interfaces_text.split(",") if part.strip()]
                        promotion = promote_candidate(
                            selected_candidate,
                            target_catalog=target_catalog,
                            primary_value_gbps=float(verified_value),
                            interfaces=interfaces,
                            source_page=source_page,
                            reviewer="streamlit",
                            notes=reviewer_notes,
                        )
                        if promotion.get("promoted"):
                            load_json.clear()
                            st.success(
                                f"Promoted {selected_candidate.get('manufacturer')} {selected_candidate.get('model')} "
                                f"to the trusted {target_catalog} catalog."
                            )
                        else:
                            st.warning(promotion.get("reason", "Candidate was not promoted."))
                    except Exception as exc:
                        st.error(f"Promotion failed: {exc}")
        st.download_button(
            "Download refresh candidates JSON",
            data=REFRESH_CANDIDATES_PATH.read_bytes(),
            file_name="catalog_refresh_candidates.json",
            mime="application/json",
        )
    if REVIEWED_CANDIDATES_PATH.exists():
        st.download_button(
            "Download reviewed promotions JSON",
            data=REVIEWED_CANDIDATES_PATH.read_bytes(),
            file_name="catalog_reviewed_promotions.json",
            mime="application/json",
        )

with tabs[5]:
    st.subheader("India Firewall Vendor Coverage")
    covered_product_vendors = {product.get("manufacturer") for product in all_products}
    coverage_rows = []
    for vendor in india_vendors:
        coverage_rows.append(
            {
                "Vendor": vendor["vendor"],
                "Origin": vendor["origin"],
                "Category": vendor["category"],
                "Product data loaded": "Yes" if vendor["vendor"] in covered_product_vendors else "No",
                "Status": vendor["data_status"],
                "Source": vendor["source_url"],
                "Notes": vendor["notes"],
            }
        )
    coverage_df = pd.DataFrame(coverage_rows)
    loaded_count = sum(1 for row in coverage_rows if row["Product data loaded"] == "Yes")
    cols = st.columns(3)
    with cols[0]:
        render_kpi_card("Vendors tracked", len(coverage_rows), "India + global India availability", "blue")
    with cols[1]:
        render_kpi_card("Product data loaded", loaded_count, "Ready for ranking", "green" if loaded_count else "amber")
    with cols[2]:
        render_kpi_card("Needs datasheets", len(coverage_rows) - loaded_count, "Use PDF Extraction tab", "amber")
    st.dataframe(coverage_df, width="stretch", hide_index=True)
    st.download_button(
        "Download India vendor coverage CSV",
        coverage_df.to_csv(index=False),
        "india_firewall_vendor_coverage.csv",
        "text/csv",
    )
    st.info(
        "This tab tracks vendor coverage. A vendor only becomes rankable after product models and official specs are added to the product database."
    )

with tabs[6]:
    st.subheader(f"Ranking By Manufacturer: {active_label}")
    active_manufacturer_rankings = manufacturer_rankings if active_is_firewall else hardware_manufacturer_rankings
    if active_manufacturer_rankings:
        lead = active_manufacturer_rankings[0]
        st.markdown(
            f"""
            <div class="kpi-card">
              <div class="kpi-label">Portfolio Leader</div>
              <div class="kpi-value">{html.escape(str(lead["manufacturer"]), quote=True)}</div>
              <div class="kpi-helper">
                Best model: <b>{html.escape(str(lead["best_model"]), quote=True)}</b>
                {badge(lead["fit_band"], tone_for_fit(lead["fit_band"]))}
                {badge(lead["confidence"], tone_for_confidence(lead["confidence"]))}
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    st.dataframe(pd.DataFrame(active_manufacturer_rows), width="stretch", hide_index=True)
    for item in active_manufacturer_rankings:
        with st.expander(f"{item['manufacturer']} details"):
            st.write(f"Best model: **{item['best_model']}**")
            st.write(f"Confidence: **{item['confidence']}**")
            if active_is_firewall:
                render_score_breakdown(item["best_product_result"])
            else:
                st.json(item["best_product_result"]["score_breakdown"], expanded=True)

with tabs[7]:
    st.subheader(f"Ranking By Product: {active_label}")
    active_product_rankings = product_rankings if active_is_firewall else hardware_product_rankings
    if active_product_rankings:
        best_product = active_product_rankings[0]
        st.markdown(
            f"""
            <div class="kpi-card">
              <div class="kpi-label">Best Product Match</div>
              <div class="kpi-value">{html.escape(str(best_product["manufacturer"]), quote=True)} {html.escape(str(best_product["model"]), quote=True)}</div>
              <div class="kpi-helper">
                Score <b>{best_product["score"]}</b>
                {badge(best_product["fit_band"], tone_for_fit(best_product["fit_band"]))}
                {badge("Eligible" if best_product["eligible"] else "Not eligible", "green" if best_product["eligible"] else "red")}
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    st.dataframe(pd.DataFrame(active_product_rows), width="stretch", hide_index=True)
    if active_recommendation.get("excluded_by_trust_count", 0):
        with st.expander("Excluded draft / low-trust products"):
            excluded_items = [item for item in active_recommendation["all_product_rankings"] if not item["trusted_for_recommendation"]]
            st.dataframe(pd.DataFrame(product_rows(excluded_items) if active_is_firewall else hardware_product_rows(excluded_items)), width="stretch", hide_index=True)
    if active_product_rankings:
        selected = st.selectbox("Inspect product", [f"{p['manufacturer']} {p['model']}" for p in active_product_rankings])
        item = next(p for p in active_product_rankings if f"{p['manufacturer']} {p['model']}" == selected)
        left, right = st.columns(2)
        with left:
            st.markdown("### Why selected / not selected")
            for line in item["decision_factors"] or item["failures"] or item.get("risk_flags", []):
                st.write(f"- {line}")
            if active_is_firewall:
                render_score_breakdown(item)
                render_breakdown_chart(item)
            else:
                st.json(item["score_breakdown"], expanded=True)
        with right:
            st.markdown("### Performance fit")
            if active_is_firewall:
                render_performance(item)
            else:
                st.dataframe(pd.DataFrame(item["performance_details"]), width="stretch", hide_index=True)
        render_evidence_panel(item)

with tabs[8]:
    st.subheader(f"Compare Products: {active_label}")
    st.markdown(
        """
        <div class="kpi-card">
          <div class="kpi-label">Comparison Workspace</div>
          <div class="kpi-value">Select products and compare them side by side</div>
          <div class="kpi-helper">Use this to compare models from one vendor or across different vendors.</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    labels = [f"{item['manufacturer']} {item['model']}" for item in active_product_rankings]
    selected_labels = st.multiselect("Choose products", labels, default=labels[: min(3, len(labels))])
    selected_items = [item for item in active_product_rankings if f"{item['manufacturer']} {item['model']}" in selected_labels]
    st.dataframe(pd.DataFrame(product_rows(selected_items) if active_is_firewall else hardware_product_rows(selected_items)), width="stretch", hide_index=True)
    rows = []
    if active_is_firewall:
        for field, label in PERFORMANCE_FIELDS.items():
            row = {"Metric": label, "Required": requirement["mandatory_minimums"].get(field, 0)}
            for item in selected_items:
                row[item["model"]] = item["product"].get(field, 0)
            rows.append(row)
    else:
        for field, label in [
            ("primary_throughput_gbps", "Primary throughput Gbps"),
            ("ssl_bulk_throughput_gbps", "SSL bulk throughput Gbps"),
            ("ssl_inspection_throughput_gbps", "SSL inspection throughput Gbps"),
            ("max_mitigation_throughput_gbps", "Max mitigation throughput Gbps"),
            ("concurrent_sessions", "Concurrent sessions"),
            ("new_connections_per_second", "New connections/sec"),
            ("events_per_second", "Events per second (EPS)"),
            ("flows_per_minute", "Flows per minute (FPM)"),
            ("protected_endpoints", "Protected endpoints"),
            ("licensed_users", "Licensed users"),
            ("mailboxes", "Protected mailboxes"),
            ("data_sources", "Data/log sources or integrations"),
        ]:
            row = {"Metric": label, "Required": hardware_requirement.get(field, hardware_requirement.get("min_throughput_gbps") if field == "primary_throughput_gbps" else 0)}
            for item in selected_items:
                row[item["model"]] = item["product"].get(field, 0)
            rows.append(row)
    st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)

with tabs[9]:
    st.subheader("Tender Compliance Matrix")
    st.markdown(
        """
        <div class="kpi-card">
          <div class="kpi-label">Compliance View</div>
          <div class="kpi-value">Requirement-by-requirement comparison</div>
          <div class="kpi-helper">Uses your shortlisted products. If no shortlist is selected, it compares the top products.</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.markdown("### Clause-Wise RFP Compliance")
    if clause_compliance_df.empty:
        st.info("Upload a requirement PDF to generate clause-wise compliance.")
    else:
        summary_cols = st.columns(5)
        with summary_cols[0]:
            render_kpi_card("Clauses", clause_compliance_summary["total"], "Extracted requirement lines", "blue")
        with summary_cols[1]:
            render_kpi_card("Met", clause_compliance_summary["met"], f"{clause_compliance_summary['met_percent']}%", "green")
        with summary_cols[2]:
            render_kpi_card("Partial", clause_compliance_summary["partially_met"], "Needs detail review", "amber")
        with summary_cols[3]:
            render_kpi_card("Not met", clause_compliance_summary["not_met"], "Potential blocker", "red" if clause_compliance_summary["not_met"] else "green")
        with summary_cols[4]:
            render_kpi_card("Vendor confirm", clause_compliance_summary["need_vendor_confirmation"], "Needs response sheet", "amber")
        status_filter = st.multiselect(
            "Filter clause status",
            sorted(clause_compliance_df["Status"].dropna().unique().tolist()),
            default=sorted(clause_compliance_df["Status"].dropna().unique().tolist()),
        )
        filtered_clause_df = clause_compliance_df[clause_compliance_df["Status"].isin(status_filter)] if status_filter else clause_compliance_df
        st.dataframe(filtered_clause_df, width="stretch", hide_index=True)
        st.download_button(
            "Download clause-wise compliance CSV",
            clause_compliance_df.to_csv(index=False),
            "rfp_clause_compliance.csv",
            "text/csv",
        )
        st.markdown("### Vendor Response Matching")
        vendor_response_upload = st.file_uploader(
            "Upload filled vendor response Excel/CSV",
            type=["xlsx", "xls", "csv"],
            key="vendor_response_match_upload",
            disabled=not has_role("analyst", "admin"),
        )
        if vendor_response_upload:
            try:
                validated_response = secure_uploaded_file(
                    vendor_response_upload,
                    purpose="vendor_response",
                    allowed_extensions=(".xlsx", ".xls", ".csv"),
                )
                response_df = load_vendor_response(ValidatedUploadFile(validated_response))
                matched_df = match_vendor_response(response_df, clause_compliance)
                st.session_state.vendor_match_df = matched_df
                st.session_state.vendor_match_summary = vendor_match_summary(matched_df)
                st.success("Vendor response matched against extracted RFP clauses.")
            except Exception as exc:
                st.error(f"Vendor response match failed: {exc}")
        match_df = st.session_state.get("vendor_match_df", pd.DataFrame())
        if not match_df.empty:
            match_summary = st.session_state.get("vendor_match_summary", vendor_match_summary(match_df))
            match_cols = st.columns(4)
            with match_cols[0]:
                render_kpi_card("Matched", f"{match_summary['match_percent']}%", f"{match_summary['matched']}/{match_summary['rows']} clauses", "green" if match_summary["match_percent"] >= 70 else "amber")
            with match_cols[1]:
                render_kpi_card("Vendor yes", match_summary["vendor_yes"], "Self-declared compliant", "green")
            with match_cols[2]:
                render_kpi_card("Vendor no", match_summary["vendor_no"], "Self-declared gap", "red" if match_summary["vendor_no"] else "green")
            with match_cols[3]:
                render_kpi_card("Review needed", max(0, match_summary["rows"] - match_summary["matched"]), "Unmatched clauses", "amber")
            st.dataframe(match_df, width="stretch", hide_index=True)
            st.download_button("Download vendor response match CSV", match_df.to_csv(index=False), "vendor_response_match.csv", "text/csv")
    st.markdown("### Structured Technical Compliance")
    if active_is_firewall:
        st.dataframe(compliance_df, width="stretch", hide_index=True)
        st.download_button(
            "Download compliance matrix CSV",
            compliance_df.to_csv(index=False),
            "firewall_compliance_matrix.csv",
            "text/csv",
        )
    else:
        st.dataframe(pd.DataFrame(active_product_rows), width="stretch", hide_index=True)

with tabs[10]:
    st.subheader("Verified Product Database")
    st.markdown(
        f"""
        <div class="kpi-card">
          <div class="kpi-label">SQLite Catalog Workspace</div>
          <div class="kpi-value">{len(all_products)} firewall rows + {len(security_hardware_products)} hardware rows</div>
          <div class="kpi-helper">Search, paginate, verify, and refresh large catalogs without rendering every row at once.</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    db_col1, db_col2, db_col3 = st.columns(3)
    with db_col1:
        if st.button("Rebuild SQLite search index"):
            if not has_role("catalog_reviewer", "admin"):
                st.error("Catalog reviewer or admin role required.")
            else:
                result = rebuild_catalog_index()
                write_audit_event("rebuild_sqlite_catalog_index", result)
                st.success(f"Indexed {result['rows_indexed']} rows in {result['seconds']} seconds.")
    with db_col2:
        refresh_limit_bg = st.number_input("Background refresh limit", value=25, min_value=1, max_value=250, step=5)
    with db_col3:
        if st.button("Start background refresh"):
            if not has_role("catalog_reviewer", "admin"):
                st.error("Catalog reviewer or admin role required.")
            else:
                status = start_background_refresh(int(refresh_limit_bg))
                write_audit_event("start_background_refresh", status)
                st.success(f"Background refresh started. PID {status['pid']}.")
    with st.expander("Background refresh status", expanded=False):
        st.json(read_background_status())

    try:
        counts = catalog_counts()
        count_df = pd.DataFrame(counts.get("rows", []))
        if not count_df.empty:
            st.dataframe(count_df, width="stretch", hide_index=True)
    except Exception as exc:
        st.info(f"SQLite index is not ready yet: {exc}")

    st.markdown("### Paginated Catalog Search")
    search_cols = st.columns([1, 1, 1, 1, 1])
    with search_cols[0]:
        sqlite_kind = st.selectbox("Catalog", ["hardware", "firewall"], key="sqlite_kind")
    with search_cols[1]:
        sqlite_hw_type = st.selectbox("Hardware type", ["All"] + sorted([key for key in HARDWARE_TYPES if key != "firewall"]), key="sqlite_hw_type")
        if sqlite_kind == "firewall":
            sqlite_hw_type = "All"
    with search_cols[2]:
        sqlite_trust = st.selectbox("Trust", ["All rows", "Trusted only", "Research / needs review"], key="sqlite_trust")
    with search_cols[3]:
        sqlite_page_size = st.number_input("Rows/page", value=100, min_value=25, max_value=500, step=25, key="sqlite_page_size")
    with search_cols[4]:
        sqlite_page = st.number_input("Page", value=1, min_value=1, step=1, key="sqlite_page")
    sqlite_query = st.text_input("Search manufacturer, model, evidence, source URL", value="", key="sqlite_query")
    try:
        page_result = search_catalog_records(
            kind=sqlite_kind,
            hardware_type=sqlite_hw_type,
            query=sqlite_query,
            trust_view=sqlite_trust,
            page=int(sqlite_page),
            page_size=int(sqlite_page_size),
        )
        st.caption(f"Showing page {page_result['page']} of {page_result['max_page']} · {page_result['total']} matching rows")
        page_df = pd.DataFrame(page_result["rows"])
        st.dataframe(page_df, width="stretch", hide_index=True)
        st.download_button("Download current page CSV", page_df.to_csv(index=False), "catalog_search_page.csv", "text/csv")
    except Exception as exc:
        st.warning(f"Search index unavailable. Click rebuild SQLite search index. Details: {exc}")

    st.markdown("### Verification Promotion")
    st.caption("Use this only after checking the official source/datasheet. Promoted rows become eligible for trusted ranking.")
    promote_cols = st.columns([1, 1, 2])
    with promote_cols[0]:
        promote_record_id = st.number_input("SQLite record id", value=0, min_value=0, step=1)
    with promote_cols[1]:
        promote_value = st.number_input("Verified Gbps/capability", value=0.0, min_value=0.0, step=1.0)
    with promote_cols[2]:
        promote_notes = st.text_input("Reviewer notes / source table", value="")
    if st.button("Submit catalog promotion for review"):
        if not has_role("catalog_reviewer", "admin"):
            st.error("Catalog reviewer or admin role required.")
        elif promote_record_id <= 0:
            st.warning("Enter a valid SQLite record id from the search table.")
        elif len(promote_notes.strip()) < 12:
            st.warning("Add reviewer notes identifying the official source and verified specification location.")
        else:
            promotion_request = json.dumps(
                {
                    "record_id": int(promote_record_id),
                    "verified_value": float(promote_value),
                    "reviewer_notes": promote_notes.strip(),
                },
                sort_keys=True,
            ).encode("utf-8")
            record = register_session_artifact(
                "catalog_promotion",
                "catalog_record",
                f"catalog-record-{int(promote_record_id)}.json",
                promotion_request,
                {
                    "catalog_record_id": int(promote_record_id),
                    "verified_value": float(promote_value),
                    "reviewer_notes": promote_notes.strip(),
                },
            )
            identity = current_identity()
            if record.get("status") in {"Draft", "Rejected"}:
                submit_for_review(record["record_id"], actor=identity.username, roles=identity.roles, comment=promote_notes.strip())
            st.success("Catalog promotion submitted. A different catalog reviewer must approve it before the row can enter trusted ranking.")
            st.rerun()

    catalog_review_id = st.session_state.get("governance_record_catalog_promotion")
    catalog_review = get_review_record(catalog_review_id) if catalog_review_id else None
    if catalog_review:
        catalog_request_bytes = json.dumps(
            {
                "record_id": int(catalog_review.get("metadata", {}).get("catalog_record_id", 0)),
                "verified_value": float(catalog_review.get("metadata", {}).get("verified_value", 0)),
                "reviewer_notes": str(catalog_review.get("metadata", {}).get("reviewer_notes", "")),
            },
            sort_keys=True,
        ).encode("utf-8")
        render_artifact_approval("catalog_promotion", catalog_request_bytes)
        applied_catalog_records = st.session_state.setdefault("applied_catalog_governance_records", set())
        can_apply = catalog_review.get("status") == "Approved" and catalog_review["record_id"] not in applied_catalog_records
        if st.button("Apply approved catalog promotion", disabled=not can_apply):
            metadata = catalog_review.get("metadata", {})
            promotion = promote_record_to_verified_catalog(
                int(metadata.get("catalog_record_id", 0)),
                primary_value_gbps=float(metadata.get("verified_value", 0)),
                reviewer_notes=str(metadata.get("reviewer_notes", "")),
            )
            write_audit_event(
                "apply_approved_catalog_promotion",
                {**promotion, "governance_record_id": catalog_review["record_id"]},
            )
            if promotion.get("promoted"):
                applied_catalog_records.add(catalog_review["record_id"])
                st.success("Approved record promoted and SQLite index rebuilt.")
                st.rerun()
            else:
                st.warning(promotion.get("reason", "Promotion failed."))

    with st.expander("Legacy full-table editor", expanded=False):
        catalog_mode = st.radio("Catalog view", ["Active firewall catalog", "Security hardware catalog"], horizontal=True)
        if catalog_mode == "Active firewall catalog":
            st.caption("Use the full editor only for small curated edits. For large catalogs, use SQLite search above.")
            edited_df = st.data_editor(products_to_df(all_products[:500]), width="stretch", num_rows="dynamic")
            if st.button("Apply edited first 500 firewall rows in this session"):
                if not has_role("catalog_reviewer", "admin"):
                    st.error("Catalog reviewer or admin role required.")
                else:
                    st.session_state.products = df_to_products(edited_df) + all_products[500:]
                    write_audit_event("apply_partial_edited_catalog", {"products": len(st.session_state.products)})
                    st.success("Partial edited catalog applied in this session.")
                    st.rerun()
        else:
            st.caption("Showing only the first 500 hardware rows here. Use SQLite search for the full catalog.")
            legacy_df = pd.DataFrame(security_hardware_products[:500])
            st.dataframe(legacy_df, width="stretch", hide_index=True)
            st.download_button("Download first 500 hardware rows CSV", legacy_df.to_csv(index=False), "hardware_catalog_preview.csv", "text/csv")

with tabs[11]:
    st.subheader("Extract Product Draft From Manufacturer Datasheet")
    st.markdown(
        """
        <div class="kpi-card">
          <div class="kpi-label">Datasheet Builder</div>
          <div class="kpi-value">Upload a vendor PDF and create a draft product</div>
          <div class="kpi-helper">Extraction is a starting point. Always review and correct values before final use.</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.caption("This creates a draft product record. Review and correct it in Admin before trusting it.")
    ds_col1, ds_col2, ds_col3 = st.columns(3)
    with ds_col1:
        ds_manufacturer = st.text_input("Manufacturer name", value="Fortinet")
    with ds_col2:
        ds_model = st.text_input("Model name", value="")
    with ds_col3:
        ds_category = st.selectbox("Product category", ["branch", "midrange", "datacenter"], index=1)
    datasheet = st.file_uploader(
        "Upload manufacturer datasheet PDF",
        type=["pdf"],
        key="datasheet",
        disabled=not has_role("catalog_reviewer", "admin"),
    )
    if datasheet:
        try:
            validated_datasheet = secure_uploaded_file(
                datasheet,
                purpose="manufacturer_datasheet",
                allowed_extensions=(".pdf",),
            )
            datasheet_file = ValidatedUploadFile(validated_datasheet)
            table_products = table_products_from_datasheet(datasheet_file, ds_manufacturer, ds_category)
            if table_products:
                st.success(f"Table extractor found {len(table_products)} product records.")
                st.dataframe(products_to_df(table_products), width="stretch", hide_index=True)
                if st.button("Add all table-extracted products"):
                    st.session_state.products = all_products + table_products
                    write_audit_event(
                        "add_table_extracted_products",
                        {"manufacturer": ds_manufacturer, "count": len(table_products), "source_file": datasheet.name},
                    )
                    st.success("Table-extracted products added. Go to Verified Database to review and correct values.")
                    st.rerun()

            datasheet_file.seek(0)
            draft_product, candidates = draft_product_from_datasheet(datasheet_file, ds_manufacturer, ds_model, ds_category)
            st.session_state.datasheet_candidates = candidates
            st.markdown("### Single Product Draft Fallback")
            st.json(draft_product, expanded=True)
            if st.button("Add draft product to catalog"):
                st.session_state.products = all_products + [draft_product]
                write_audit_event(
                    "add_draft_product",
                    {"manufacturer": ds_manufacturer, "model": draft_product.get("model"), "source_file": datasheet.name},
                )
                st.success("Draft product added. Go to Admin / Edit Data to verify and correct it.")
                st.rerun()
        except Exception as exc:
            st.error(f"Datasheet extraction failed: {exc}")
    if st.session_state.datasheet_candidates:
        with st.expander("Datasheet candidate lines"):
            st.dataframe(pd.DataFrame(st.session_state.datasheet_candidates), width="stretch", hide_index=True)
    if st.session_state.requirement_candidates:
        with st.expander("Requirement PDF candidate lines"):
            st.dataframe(pd.DataFrame(st.session_state.requirement_candidates), width="stretch", hide_index=True)

with tabs[12]:
    st.subheader("Audit Trail")
    st.markdown(
        """
        <div class="kpi-card">
          <div class="kpi-label">Change Tracking</div>
          <div class="kpi-value">Project and database actions are logged</div>
          <div class="kpi-helper">Use this before production to prove who changed product data and when.</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    chain_status = verify_audit_chain()
    chain_cols = st.columns(4)
    chain_cols[0].metric("Chain integrity", "Valid" if chain_status["valid"] else "FAILED")
    chain_cols[1].metric("Chained events", chain_status["chained_events"])
    chain_cols[2].metric("Legacy events", chain_status["legacy_events"])
    chain_cols[3].metric("Errors", len(chain_status["errors"]))
    if not chain_status["valid"]:
        st.error("Audit-chain verification failed. Treat logs and affected outputs as untrusted until investigated.")
        st.json(chain_status["errors"][:20])
    audit_access = has_role("auditor", "catalog_reviewer", "procurement_reviewer", "admin")
    if not audit_access:
        st.warning("Audit and governance records require auditor, reviewer, or admin role.")
    st.markdown("### Governance Review Queue")
    governance_records = list_review_records() if audit_access else []
    if governance_records:
        governance_frame = pd.DataFrame(
            [
                {
                    "Record": record.get("record_id"),
                    "Type": record.get("artifact_type"),
                    "Artifact": record.get("artifact_name"),
                    "Status": record.get("status"),
                    "Owner": record.get("created_by"),
                    "Created": record.get("created_at"),
                    "Reviewer": record.get("reviewed_by") or "",
                    "SHA-256": record.get("artifact_sha256"),
                }
                for record in governance_records
            ]
        )
        st.dataframe(governance_frame, width="stretch", hide_index=True)
        review_options = {
            f"{record['status']} | {record['artifact_type']} | {record['artifact_name']} | {record['record_id'][:8]}": record
            for record in governance_records
        }
        selected_review_label = st.selectbox("Review artifact", [""] + list(review_options), key="governance_queue_selection")
        if selected_review_label:
            selected_review = review_options[selected_review_label]
            st.json(selected_review.get("metadata", {}), expanded=False)
            review_role = "catalog_reviewer" if selected_review.get("artifact_type") == "catalog_record" else "procurement_reviewer"
            authorized_reviewer = has_role(review_role, "admin")
            try:
                review_bytes = load_artifact_bytes(selected_review["record_id"])
                st.download_button(
                    "Download integrity-checked review copy",
                    data=review_bytes,
                    file_name=selected_review["artifact_name"],
                    mime="application/octet-stream",
                    disabled=not authorized_reviewer,
                    key=f"review_copy_{selected_review['record_id']}",
                )
            except (FileNotFoundError, ValueError) as exc:
                st.error(str(exc))
            queue_comment = st.text_input("Reviewer decision comment", key="governance_queue_comment")
            queue_controls = st.columns(2)
            identity = current_identity()
            queue_disabled = selected_review.get("status") != "In Review" or not authorized_reviewer
            if queue_controls[0].button("Approve selected artifact", disabled=queue_disabled, key="queue_approve"):
                try:
                    approve_record(
                        selected_review["record_id"], actor=identity.username, roles=identity.roles, comment=queue_comment
                    )
                    st.rerun()
                except (PermissionError, ValueError) as exc:
                    st.error(str(exc))
            if queue_controls[1].button("Reject selected artifact", disabled=queue_disabled, key="queue_reject"):
                try:
                    reject_record(
                        selected_review["record_id"], actor=identity.username, roles=identity.roles, comment=queue_comment
                    )
                    st.rerun()
                except (PermissionError, ValueError) as exc:
                    st.error(str(exc))
    elif audit_access:
        st.info("No governed artifacts have been generated yet.")
    audit_df = pd.DataFrame(read_audit_events()) if audit_access else pd.DataFrame()
    if audit_df.empty:
        if audit_access:
            st.info("No audit events recorded yet.")
    else:
        st.dataframe(audit_df, width="stretch", hide_index=True)
        st.download_button(
            "Download audit log CSV",
            audit_df.to_csv(index=False),
            "audit_log.csv",
            "text/csv",
        )

with tabs[13]:
    st.subheader("Scoring Explanation")
    st.markdown(
        """
        <div class="kpi-card">
          <div class="kpi-label">How Ranking Works</div>
          <div class="kpi-value">Mandatory checks first, scoring second</div>
          <div class="kpi-helper">Products that fail mandatory requirements are capped below eligible products.</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    scoring_rows = [
        {"Component": "Mandatory fit", "Meaning": "Pass/fail checks such as category, HA, support, interfaces, certifications"},
        {"Component": "Performance", "Meaning": "Throughput, sessions, VPN and IPS sizing against requirement values"},
        {"Component": "Sizing efficiency", "Meaning": "Rewards right-sized products and avoids blindly favoring oversized hardware"},
        {"Component": "Headroom", "Meaning": "Shows how much stable buffer the product has across active requirements"},
        {"Component": "Data quality", "Meaning": "Rewards complete, source-backed product records and flags weak data"},
        {"Component": "Features", "Meaning": "Centralized management, logging, and reporting preferences"},
        {"Component": "Support", "Meaning": "India support availability"},
        {"Component": "Cost", "Meaning": "Price-band preference when used"},
        {"Component": "Evidence", "Meaning": "Official source and verification quality"},
    ]
    st.dataframe(pd.DataFrame(scoring_rows), width="stretch", hide_index=True)
    st.info(
        "When a requirement value is 0, that metric is ignored in performance scoring. "
        "This prevents disabled metrics from giving every product an automatic perfect score."
    )
    st.markdown("### Scoring Modes")
    st.write("- Balanced: general purpose recommendation.")
    st.write("- Performance: prioritizes throughput and sizing.")
    st.write("- Budget: gives more weight to price band.")
    st.write("- Compliance: prioritizes mandatory checks and evidence quality.")

    st.markdown("### AI, RAG, And Agent Architecture")
    st.caption("This is a grounded RAG layer: it retrieves RFP evidence and explains deterministic ranking. LLM narrative can be added later with an API key, but final scores stay rule/evidence based.")
    st.dataframe(pd.DataFrame(architecture_rows()), width="stretch", hide_index=True)
    if active_product_rankings:
        st.markdown("### Evaluation Framework")
        st.dataframe(
            pd.DataFrame(evaluation_proxy_rows(active_recommendation, st.session_state.get("requirement_candidates", []))),
            width="stretch",
            hide_index=True,
        )
        st.markdown("### Agent Outputs")
        st.dataframe(
            pd.DataFrame(agent_status_rows(st.session_state.get("requirement_diagnostics", {}), active_recommendation, active_product_rankings[0])),
            width="stretch",
            hide_index=True,
        )
    st.markdown("### Production Hardening Checklist")
    hardening_rows = deployment_check_rows()
    hardening_summary = deployment_summary(hardening_rows)
    hardening_cols = st.columns(3)
    hardening_cols[0].metric("Deployment status", hardening_summary["status"])
    hardening_cols[1].metric("Blocking failures", hardening_summary["fail_count"])
    hardening_cols[2].metric("Warnings", hardening_summary["warn_count"])
    st.dataframe(pd.DataFrame(hardening_rows), width="stretch", hide_index=True)
    if hardening_summary["fail_count"]:
        st.error("Company deployment is blocked until all FAIL rows are fixed.")
    else:
        st.success("No blocking deployment checks failed. Review WARN rows before public/customer launch.")
    st.markdown("### Five-Year TCO Model")
    if tco_table_rows:
        st.dataframe(pd.DataFrame(tco_table_rows[:15]), width="stretch", hide_index=True)
    else:
        st.info("No ranked products available for TCO estimation yet.")

with tabs[14]:
    left, right = st.columns(2)
    with left:
        st.subheader("Requirement JSON")
        st.json(requirement if active_is_firewall else hardware_requirement, expanded=True)
    with right:
        st.subheader("Product Catalog JSON")
        st.json(all_products if active_is_firewall else security_hardware_products, expanded=False)
