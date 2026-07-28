from __future__ import annotations

import csv
import io
import re
import zipfile
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import fitz
import pandas as pd
from openpyxl import load_workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from scm_rag import build_rag_chunks, missing_item_candidates, retrieve_chunks


SCM_COLUMNS = [
    "Sr. No.",
    "Schedule",
    "Item Code",
    "Particulars",
    "UOM",
    "Qty",
    "Category",
    "Sub Category",
    "Major Category",
    "SCM SPOC",
    "Technical SPOC",
    "Make",
    "Model",
    "Supply Unit Cost",
    "Service Unit Cost",
    "Total Cost",
    "Key Technical Specs",
    "RAG Evidence",
    "RAG Source",
    "Source File",
    "Source Sheet / Page",
    "Source Row",
    "Extraction Confidence",
    "Evidence",
    "Remarks",
]

GRID_SCM_HEADERS = [
    "",
    "S. No.",
    "Material / Service Code",
    "Item Description",
    "UOM",
    "Capex/Opex",
    "Category-1",
    "SCM Category",
    "Hardware/Software",
    "SCM SPOC",
    "Qty",
    "Unit Rate - Supply",
    "Total Cost - Supply",
    "Unit Cost - Service",
    "Total Cost - Service",
    "Warranty (in Years)",
    "AMC (in Years)",
    "AMC %",
    "AMC Cost",
    "Total Cost ( Supply + Service + AMC)",
    "% Margin material",
    "Local Content %",
    "Local Content",
    "OEM",
    "Payment \nTerms",
    "Lead time",
    "Price Validity",
    "Offer \nYes/No",
    "Key Technical Specs",
    "Remarks",
]

HEADER_SYNONYMS = {
    "Sr. No.": ["sr no", "sr. no", "s no", "s. no", "sl no", "serial", "ser no", "item no", "item number", "item no."],
    "Schedule": ["schedule", "sch", "sor", "lot", "package", "phase"],
    "Item Code": ["material code", "material / service code", "service code", "part code", "model code", "code"],
    "Particulars": [
        "particulars",
        "item description",
        "item descriptions",
        "product / item",
        "product/item",
        "product item",
        "description",
        "description of item",
        "item name",
        "name of goods",
        "boq item",
        "item title",
        "name of items",
        "name of item",
        "components",
        "it equipment",
        "equipment",
        "accessories",
    ],
    "UOM": ["uom", "unit", "unit of measure", "unit of measurement", "unit b", "unit\nb", "units"],
    "Qty": ["qty", "quantity", "quantity to be", "indicative quantity", "item quantity", "total qty", "equipment quantity", "qty.", "quantity q", "qty required"],
    "Category": ["category", "price bid category", "supply vs i&c", "group"],
    "Sub Category": ["category-1", "subcategory", "sub category", "scm category", "mapping"],
    "Major Category": ["major category", "main category", "scm category", "group"],
    "SCM SPOC": ["scm spoc", "spoc"],
    "Technical SPOC": ["technical spoc", "tech spoc"],
    "Make": ["make", "oem", "vendor"],
    "Model": ["model", "part code/model", "make & model"],
    "Supply Unit Cost": ["supply unit rate", "supply: unit price", "unit cost", "cost per unit", "unit price", "unit rate"],
    "Service Unit Cost": ["service rate", "services: unit rate", "i&c unit price", "unit o&m cost"],
    "Total Cost": ["total cost", "total amount", "supply cost", "total price", "total value", "amount"],
}

BOQ_FILE_HINTS = [
    "boq",
    "price",
    "schedule",
    "sor",
    "financial",
    "cost",
    "oem matrix",
    "technical specification",
    "bill of material",
]

BOQ_TEXT_HINTS = [
    "bill of quantity",
    "bill of quantities",
    "boq",
    "schedule of rates",
    "schedule of prices",
    "schedule of requirement",
    "price schedule",
    "financial bid",
    "financial bid format",
    "bill of material",
    "bill of materials",
    "name of equipment",
    "total equipment quantities",
    "scope of supply",
    "item description",
]

NON_BOQ_FILE_HINTS = [
    "make & model",
    "make and model",
    "legends",
    "glossary",
    "nda",
    "integrity pact",
    "pre bid",
    "pre-bid",
]

UOM_VALUES = {
    "nos",
    "no",
    "ea",
    "set",
    "sets",
    "lot",
    "lumpsum",
    "ls",
    "mtr",
    "meter",
    "metre",
    "km",
    "kms",
    "year",
    "month",
    "man-day",
    "manday",
    "user",
    "users",
    "license",
    "licenses",
    "pair",
    "pairs",
    "appliance",
    "appliances",
    "job",
    "jobs",
    "each",
    "rmt",
    "sqmm",
    "sqm",
    "sqmt",
    "cum",
    "cubic",
    "mandays",
    "manmonth",
    "man-month",
    "manmonths",
}

PROCUREMENT_ITEM_HINTS = [
    "supply",
    "sitc",
    "installation",
    "commissioning",
    "implementation",
    "configuration",
    "hardware",
    "software",
    "license",
    "subscription",
    "support",
    "amc",
    "o&m",
    "operation and maintenance",
    "resource",
    "oem cost",
    "server",
    "switch",
    "router",
    "firewall",
    "ngfw",
    "ndr",
    "nms",
    "ncm",
    "apm",
    "itsm",
    "packet",
    "tap",
    "load balancer",
    "balancer",
    "monitoring",
    "web application firewall",
    "waf",
    "pfs",
    "workstation",
    "video wall",
    "cctv",
    "camera",
    "ptz",
    "dome camera",
    "bullet camera",
    "ip camera",
    "vms",
    "anpr",
    "nvr",
    "dvr",
    "joystick",
    "kvm",
    "rack",
    "junction box",
    "pole",
    "hdpe",
    "pvc conduit",
    "conduit",
    "pipe",
    "ofc",
    "fiber",
    "fibre",
    "cat 6",
    "cat6",
    "sftp",
    "utp",
    "cable",
    "cabling",
    "patch cord",
    "patch panel",
    "laying",
    "erection",
    "earthing",
    "civil",
    "ups",
    "battery",
    "power",
    "storage",
    "backup",
    "data diode",
    "air-gapped",
]

NON_SCM_ROW_HINTS = [
    "marks",
    "technical presentation",
    "experience certificates",
    "letter of award",
    "purchase order from owner",
    "taken over certificates",
    "project closure",
    "registered lease deed",
    "gst registration certificate",
    "pre-qualification",
    "qualification requirement",
    "eligibility",
    "evaluation criteria",
    "scoring",
    "demo ",
    "poc",
    "please confirm",
    "bidder request",
    "clarification",
    "shall be shared",
    "as per the clause",
    "deviation",
    "amendment",
    "corrigendum",
    "ts, page",
    "technical specification of bid document",
    "technical specification for implementation",
    "specification of item mentioned",
    "rfp particular",
    "content of rfp requiring clarification",
    "points of clarification",
    "justification for change",
    "prebid queries response",
    "query response",
    "compliance timeline",
    "worked out for all hardware",
    "miscellaneous cost. the bidder",
    "table of contents",
    "date: december",
    "grid-india/cc/engineering",
]

CATEGORY_RULES = [
    ("Professional Services", ["administrator", "technical support engineer", "resident engineer", "manpower resource"]),
    ("Web Application Firewall", ["web application firewall", "waf"]),
    ("Anti-DDoS", ["anti-ddos", "anti ddos", "ddos mitigation"]),
    ("Firewall", ["network firewall", "firewall", "ngfw"]),
    ("NIPS / IPS", ["nips", "intrusion prevention", "network ips"]),
    ("Security Solution", ["anti-apt", "anti apt", "edr", "hips", "endpoint security", "siem", "soar"]),
    ("CCTV/Surveillance", ["cctv", "camera", "ptz", "dome camera", "bullet camera", "vms", "anpr", "nvr", "dvr", "joystick"]),
    ("Load Balancer", ["load balancer", "application delivery controller", "adc appliance"]),
    ("Network Visibility", ["packet broker", "network tap", "network packet broker"]),
    ("Network Management", ["network monitoring system", "network management system", " nms ", " ncm "]),
    ("Switch", ["switch", "router", "sd-wan", "lan"]),
    ("Server", ["server", "blade", "rack server", "compute"]),
    ("Storage", ["storage", "san", "nas", "backup", "tape library"]),
    ("Passive", ["rack", "cable", "cat6", "cat 6", "ofc", "fiber", "fibre", "patch", "pdu", "earthing", "acdb", "dcdb", "hdpe", "pvc", "conduit", "pipe", "junction box", "pole"]),
    ("UPS", ["ups", "battery", "power backup"]),
    ("Software", ["software", "license", "virtualization", "database", "os ", "operating system", "nms"]),
    ("Services", ["installation", "commissioning", "deployment", "training", "survey", "support", "amc", "o&m", "manpower"]),
]


@dataclass
class SourceFile:
    name: str
    data: bytes


def normalize_space(value: Any) -> str:
    try:
        if bool(pd.isna(value)):
            return ""
    except (TypeError, ValueError):
        pass
    text = str(value or "").replace("\x00", " ")
    text = re.sub(r"[\x01-\x08\x0b\x0c\x0e-\x1f]", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def sanitize_excel_text(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    text = value.replace("\x00", " ")
    text = re.sub(r"[\x01-\x08\x0b\x0c\x0e-\x1f]", " ", text)
    if text.lstrip().startswith(("=", "+", "-", "@")):
        text = "'" + text
    return text[:32000]


def sanitize_excel_frame(frame: pd.DataFrame) -> pd.DataFrame:
    if frame is None or frame.empty:
        return pd.DataFrame() if frame is None else frame
    cleaned = frame.copy()
    object_columns = cleaned.select_dtypes(include=["object"]).columns
    for column in object_columns:
        cleaned[column] = cleaned[column].map(sanitize_excel_text)
    return cleaned


def normalize_key(value: Any) -> str:
    return re.sub(r"[^a-z0-9]+", " ", normalize_space(value).lower()).strip()


def numberish(value: Any) -> bool:
    text = normalize_space(value)
    if not text:
        return False
    if text.startswith("="):
        return True
    return bool(re.fullmatch(r"[\d,]+(?:\.\d+)?", text))


def to_float(value: Any) -> float:
    text = normalize_space(value).replace(",", "")
    if not text or text.startswith("="):
        return 0.0
    try:
        return float(text)
    except ValueError:
        return 0.0


def header_match(cell: Any) -> str:
    key = normalize_key(cell)
    if not key:
        return ""
    compact_key = key.replace(" ", "")
    if key == "activity description":
        return "Schedule"
    for canonical, synonyms in HEADER_SYNONYMS.items():
        for synonym in synonyms:
            syn = normalize_key(synonym)
            compact_syn = syn.replace(" ", "")
            if key == syn or syn in key or key in syn or compact_key == compact_syn or compact_syn in compact_key:
                return canonical
    return ""


def header_mapping(values: list[Any]) -> dict[int, str]:
    mapping: dict[int, str] = {}
    used: set[str] = set()
    for index, value in enumerate(values):
        canonical = header_match(value)
        if canonical and canonical not in used:
            mapping[index] = canonical
            used.add(canonical)
    return mapping


def header_score(values: list[Any]) -> int:
    mapping = header_mapping(values)
    score = len(mapping)
    for must in ["Particulars", "Qty", "UOM"]:
        if must in mapping.values():
            score += 2
    return score


def infer_category(text: str, existing: str = "") -> str:
    existing = normalize_space(existing)
    if existing and existing.lower() not in {"capex", "opex", "supply", "service", "services"}:
        return existing
    blob = text.lower()
    for category, keywords in CATEGORY_RULES:
        if any(keyword in blob for keyword in keywords):
            return category
    return existing


COST_DRIVER_SPEC_PATTERNS = [
    r"\b\d+(?:\.\d+)?\s*(?:gbps|tbps|mbps|mpps|tps|qps)\b",
    r"\b\d+(?:\.\d+)?\s*(?:tb|gb|mb|pb|pib|tib)\b",
    r"\b\d+\s*(?:core|cores|vcpus?|cpu|socket|sockets)\b",
    r"\b\d+(?:\.\d+)?\s*(?:ghz|mhz)\b",
    r"\b\d+\s*(?:mp|megapixel)\b",
    r"\b\d+\s*(?:port|ports)\b",
    r"\b\d+\s*(?:u|kva|kw|va|amp|amps)\b",
    r"\b\d+\s*(?:mtr|meter|metre|m|km|kms)\b",
    r"\b\d+\s*(?:year|years|month|months)\b",
    r"\b\d+\s*(?:user|users|license|licenses|node|nodes|endpoint|endpoints)\b",
    r"\b(?:raid\s*\d+|raid0|raid1|raid5|raid6|raid10)\b",
]

COST_DRIVER_KEYWORDS = [
    "throughput",
    "session",
    "connections",
    "concurrent",
    "new sessions",
    "ips",
    "ngfw",
    "vpn",
    "ssl",
    "waf",
    "ddos",
    "port",
    "ports",
    "sfp",
    "qsfp",
    "ethernet",
    "fiber",
    "fibre",
    "fc",
    "processor",
    "cpu",
    "core",
    "cores",
    "ram",
    "memory",
    "storage",
    "cache",
    "ssd",
    "hdd",
    "nvme",
    "usable",
    "raid",
    "camera",
    "resolution",
    "ir",
    "ptz",
    "zoom",
    "anpr",
    "vms",
    "rack",
    "pdu",
    "ups",
    "battery",
    "kva",
    "redundant",
    "ha",
    "dual",
    "license",
    "subscription",
    "warranty",
    "amc",
    "support",
    "manpower",
    "quantity",
    "capacity",
    "length",
    "diameter",
    "sqmm",
    "cat6",
    "ofc",
    "hdpe",
    "conduit",
]

QUALITATIVE_COST_DRIVER_KEYWORDS = [
    "redundant",
    "redundancy",
    "dual",
    "high availability",
    "ha",
    "hot spare",
    "hot-swap",
    "hot swappable",
    "warranty",
    "amc",
    "subscription",
    "license",
    "premium support",
    "onsite support",
]


def sentence_chunks(text: str) -> list[str]:
    normalized = normalize_space(text)
    if not normalized:
        return []
    chunks = re.split(r"(?:\s*\|\s*|(?<=[.;])\s+|(?:\s{2,}))", normalized)
    return [chunk.strip(" -:;,") for chunk in chunks if len(chunk.strip(" -:;,")) >= 4]


def clean_spec_chunk(chunk: str) -> str:
    cleaned = normalize_space(chunk).strip(" -:;,")
    cleaned = re.sub(r"^\d+(?:\.\d+)*\.?\s+", "", cleaned)
    cleaned = re.sub(r"\s+\d+(?:\.\d+)*\.?$", "", cleaned)
    return cleaned.strip(" -:;,")


def extract_key_technical_specs(row: dict[str, Any]) -> str:
    desc = normalize_space(row.get("Particulars"))
    evidence = normalize_space(row.get("Evidence"))
    source = " ".join([desc, evidence])
    candidates: list[str] = []
    seen: set[str] = set()
    desc_key = normalize_key(desc)
    for chunk in sentence_chunks(source):
        chunk = clean_spec_chunk(chunk)
        if not chunk:
            continue
        lower = chunk.lower()
        has_keyword = any(keyword in lower for keyword in COST_DRIVER_KEYWORDS)
        has_metric = any(re.search(pattern, lower, flags=re.I) for pattern in COST_DRIVER_SPEC_PATTERNS)
        has_qualitative_driver = any(keyword in lower for keyword in QUALITATIVE_COST_DRIVER_KEYWORDS)
        chunk_key = normalize_key(chunk)
        if not (has_keyword and (has_metric or has_qualitative_driver)):
            continue
        if (chunk_key == desc_key or chunk_key.strip("0123456789 ") == desc_key) and not (has_metric or has_qualitative_driver):
            continue
        if lower in {
            "item description",
            "technical specification",
            "as per technical specification",
            "as per rfp",
            "as per tender",
        }:
            continue
        key = chunk_key[:120]
        if key in seen:
            continue
        seen.add(key)
        candidates.append(chunk)
        if len(candidates) >= 5:
            break
    specs = "; ".join(candidates)
    return specs[:900]


def clean_row(row: dict[str, Any]) -> dict[str, Any]:
    cleaned = {column: normalize_space(row.get(column, "")) for column in SCM_COLUMNS}
    cleaned["Category"] = infer_category(
        " ".join([cleaned.get("Particulars", ""), cleaned.get("Sub Category", ""), cleaned.get("Major Category", "")]),
        cleaned.get("Category", ""),
    )
    if not cleaned["Key Technical Specs"]:
        cleaned["Key Technical Specs"] = extract_key_technical_specs(cleaned)
    if not cleaned["Major Category"]:
        cleaned["Major Category"] = cleaned["Category"]
    return cleaned


def valid_boq_row(row: dict[str, Any]) -> bool:
    desc = normalize_space(row.get("Particulars"))
    if len(desc) < 3:
        return False
    lower = desc.lower()
    if lower in {"item description", "description", "particulars", "components", "name of items"}:
        return False
    if lower.startswith("total ") or lower in {"grand total", "subtotal", "sub total"}:
        return False
    if "bidder" in lower and "name" in lower:
        return False
    qty_text = normalize_space(row.get("Qty"))
    evidence = normalize_space(row.get("Evidence"))
    if re.fullmatch(r"[A-Z][A-Z0-9/&-]{1,10}", desc) and qty_text and not numberish(qty_text):
        if len(qty_text.split()) >= 2 and not any(hint in qty_text.lower() for hint in PROCUREMENT_ITEM_HINTS):
            return False
    if re.fullmatch(r"[A-Z][A-Z0-9/&-]{1,10}\s+[A-Z][A-Za-z/&() -]{6,80}", evidence) and not any(numberish(part) for part in evidence.split("|")):
        return False
    has_qty = bool(qty_text)
    has_uom = normalize_space(row.get("UOM")).lower().strip(".") in UOM_VALUES or bool(normalize_space(row.get("UOM")))
    has_code = bool(normalize_space(row.get("Item Code")))
    has_cost = any(normalize_space(row.get(field)) for field in ["Supply Unit Cost", "Service Unit Cost", "Total Cost"])
    return has_qty or has_uom or has_code or has_cost


def looks_like_non_scm_row(row: dict[str, Any]) -> bool:
    blob = " ".join(
        normalize_space(row.get(field))
        for field in ["Particulars", "Evidence", "Schedule", "Source Sheet / Page"]
    ).lower()
    if any(hint in blob for hint in NON_SCM_ROW_HINTS):
        return True
    if re.search(r"\b\d+(?:\.\d+)?\s*marks?\b", blob):
        return True
    if re.search(r"\b(?:max(?:imum)?|minimum)\s+\d+(?:\.\d+)?\s*marks?\b", blob):
        return True
    return False


def looks_like_procurement_item(row: dict[str, Any]) -> bool:
    desc = normalize_space(row.get("Particulars")).lower()
    evidence = normalize_space(row.get("Evidence")).lower()
    blob = f"{desc} {evidence}"
    if any(hint in blob for hint in PROCUREMENT_ITEM_HINTS):
        return True
    uom = normalize_space(row.get("UOM")).lower().strip(".")
    return uom in UOM_VALUES and bool(normalize_space(row.get("Qty")))


def grid_scm_category_and_spoc(row: dict[str, Any]) -> tuple[str, str, str]:
    desc = normalize_space(row.get("Particulars")).lower()
    category = normalize_space(row.get("Category")).lower()
    if any(token in desc for token in ["network visibility", "network device configuration manager", "(ncm)", "ndr", "packet capturing", "tap", "pfs", "air-gapped", "firewall", "cyber"]):
        return "Cybersecurity", "Praneet", "HW/SW"
    if "initial tuning" in desc:
        return "Initial tuning & system configuration", "Chetan", "Service"
    if "managed l3 switch" in desc or "switch" in desc:
        return "Switches", "Vikas", "HW"
    if "video wall" in desc:
        return "Videowall", "Shekhar", "HW"
    if "workstation" in desc:
        return "Workstation", "Shekhar", "HW"
    if "backup" in desc:
        return "Backup", "Vikas", "HW/SW"
    if "server hardware" in desc or "trap server" in desc or category == "server":
        return "Server/Storage", "Vikas", "HW/SW"
    if "service management" in desc or "ticketing" in desc:
        return "NMS", "Praneet", "SW"
    if "installation" in desc or "configuration" in desc or "bidder efforts" in desc:
        return "I&C", "Chetan", "Service"
    if "l2 resource" in desc or "manpower" in desc:
        return "Manpower Cost", "Chetan", "Service"
    if "operation and maintenance" in desc or "o&m" in desc or "amc" in desc:
        return "AMC Cost", "Chetan", "Service"
    if category == "professional services" or any(token in desc for token in ["administrator", "support engineer"]):
        return "Professional Services", "Chetan", "Service"
    if "software" in desc or "db" in desc or "database" in desc:
        return "OS/DB", "Praneet", "SW"
    if category in {"storage"}:
        return "Backup", "Vikas", "HW/SW"
    if category in {"services"}:
        return "Services", "Chetan", "Service"
    return normalize_space(row.get("Major Category")) or "Cybersecurity", "Praneet", "HW/SW"


def normalize_uom_for_grid(value: Any) -> str:
    uom = normalize_space(value)
    if uom.lower().strip(".") == "month":
        return "Month"
    if uom.lower().strip(".") == "nos":
        return "Nos."
    return uom


def grid_item_description(row: dict[str, Any]) -> str:
    desc = normalize_space(row.get("Particulars"))
    if " 2. Other Hardware and software components" in desc:
        desc = desc.replace(" 2. Other Hardware and software components", "\n2. Other Hardware and software components")
    return desc


def should_insert_grid_noc_sections(ready_df: pd.DataFrame) -> bool:
    if ready_df.empty or "Particulars" not in ready_df.columns:
        return False
    text = " ".join(ready_df["Particulars"].fillna("").astype(str).str.lower().tolist())
    required_markers = [
        "network device configuration manager",
        "pfs with 48 x 10g",
        "bidder efforts",
        "deputation of l2 resource",
    ]
    return all(marker in text for marker in required_markers)


def apply_grid_scm_format(ws, last_row: int) -> None:
    last_row = max(last_row, 6)
    thin_gray = Side(style="thin", color="D9E2F3")
    medium_blue = Side(style="medium", color="1F4E78")
    standard_border = Border(left=thin_gray, right=thin_gray, top=thin_gray, bottom=thin_gray)
    header_border = Border(left=thin_gray, right=thin_gray, top=medium_blue, bottom=medium_blue)

    ws.sheet_view.showGridLines = False
    ws.freeze_panes = "D7"
    ws.auto_filter.ref = f"B6:AD{last_row}"
    ws.print_title_rows = "6:6"
    ws.print_area = f"B1:AD{last_row}"
    ws.sheet_properties.pageSetUpPr.fitToPage = True
    ws.page_setup.orientation = "landscape"
    ws.page_setup.paperSize = ws.PAPERSIZE_A4
    ws.page_setup.fitToWidth = 2
    ws.page_setup.fitToHeight = 0
    ws.page_margins.left = 0.25
    ws.page_margins.right = 0.25
    ws.page_margins.top = 0.5
    ws.page_margins.bottom = 0.5
    ws.page_margins.header = 0.2
    ws.page_margins.footer = 0.2
    ws.sheet_view.zoomScale = 85

    ws.row_dimensions[1].height = 8
    ws.row_dimensions[2].height = 8
    ws.row_dimensions[3].height = 30
    ws.row_dimensions[5].height = 22
    ws.row_dimensions[6].height = 42

    widths = {
        1: 4,
        2: 11,
        3: 22,
        4: 72,
        5: 11,
        6: 13,
        7: 14,
        8: 22,
        9: 18,
        10: 17,
        11: 10,
        12: 15,
        13: 16,
        14: 15,
        15: 16,
        16: 13,
        17: 12,
        18: 10,
        19: 14,
        20: 22,
        21: 14,
        22: 14,
        23: 14,
        24: 18,
        25: 20,
        26: 15,
        27: 15,
        28: 14,
        29: 42,
        30: 42,
    }
    for col_idx in range(1, 31):
        ws.column_dimensions[get_column_letter(col_idx)].width = widths.get(col_idx, 14)

    for cell in ws[6]:
        cell.font = Font(bold=True, color="FFFFFF", size=10)
        cell.fill = PatternFill("solid", fgColor="1F4E78")
        cell.alignment = Alignment(wrap_text=True, vertical="center", horizontal="center")
        cell.border = header_border

    numeric_cols = {11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22}
    center_cols = {2, 5, 6, 7, 8, 9, 10, 11, 24, 26, 27, 28}
    for row_no in range(1, last_row + 1):
        desc = normalize_space(ws.cell(row_no, 4).value)
        is_section = bool(ws.cell(row_no, 2).value) and not normalize_space(ws.cell(row_no, 5).value) and row_no >= 7
        if row_no >= 7:
            if is_section:
                ws.row_dimensions[row_no].height = 30
            elif len(desc) > 240:
                ws.row_dimensions[row_no].height = 92
            elif len(desc) > 130:
                ws.row_dimensions[row_no].height = 68
            elif len(desc) > 70:
                ws.row_dimensions[row_no].height = 48
            else:
                ws.row_dimensions[row_no].height = 31
        for col_no in range(1, 31):
            cell = ws.cell(row_no, col_no)
            cell.border = standard_border if row_no != 6 else header_border
            if row_no >= 7:
                cell.font = Font(size=10, bold=is_section)
                if is_section and 2 <= col_no <= 30:
                    cell.fill = PatternFill("solid", fgColor="E2F0D9")
                if col_no == 4:
                    cell.alignment = Alignment(wrap_text=True, vertical="top", horizontal="left")
                elif col_no in numeric_cols:
                    cell.alignment = Alignment(wrap_text=True, vertical="top", horizontal="right")
                elif col_no in center_cols:
                    cell.alignment = Alignment(wrap_text=True, vertical="top", horizontal="center")
                else:
                    cell.alignment = Alignment(wrap_text=True, vertical="top", horizontal="left")

    for row_no in range(7, last_row + 1):
        for col_no in [13, 15, 19, 20]:
            ws.cell(row_no, col_no).number_format = '#,##0.00'
        for col_no in [11, 16, 17, 18, 21, 22]:
            ws.cell(row_no, col_no).number_format = '0'


def write_grid_scm_sheet(workbook, ready_df: pd.DataFrame) -> None:
    if "SCM Cost sheet" in workbook.sheetnames:
        del workbook["SCM Cost sheet"]
    ws = workbook.create_sheet("SCM Cost sheet", 0)
    ws.cell(3, 4, "Note: Comprehensive operation & maintenance is 20% of Total contract value")
    ws.cell(5, 3, "Master file")
    ws.cell(5, 13, "=SUBTOTAL(9,M7:M300)")
    ws.cell(5, 14, "=SUBTOTAL(9,N7:N300)")
    ws.cell(5, 15, "=SUBTOTAL(9,O7:O300)")
    ws.cell(5, 18, "=SUBTOTAL(9,R7:R300)")
    for col_index, header in enumerate(GRID_SCM_HEADERS, start=1):
        cell = ws.cell(6, col_index, header)
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="1F4E78")
        cell.alignment = Alignment(wrap_text=True, vertical="center")

    def write_section(row_no: int, sr_no: str, description: str) -> int:
        ws.cell(row_no, 2, sr_no)
        if sr_no == "A":
            ws.cell(row_no, 3, description)
        else:
            ws.cell(row_no, 4, description)
        return row_no + 1

    if ready_df.empty:
        apply_grid_scm_format(ws, 6)
        return

    current_row = 7
    current_row = write_section(current_row, "A", "Cost of the Software & Hardware including 5 years Back-to-Back OEM Warranty as per TS and Installation and Configuration.")
    display_serial = 1
    inserted_sections: set[str] = set()
    service_section_written = False
    insert_grid_noc_sections = should_insert_grid_noc_sections(ready_df)
    for _, item in ready_df.iterrows():
        sr_no = normalize_space(item.get("Sr. No."))
        desc = grid_item_description(item)
        source_page = normalize_space(item.get("Source Sheet / Page")).lower()
        if insert_grid_noc_sections and sr_no in {"1.1", "1.2"} and "1" not in inserted_sections:
            current_row = write_section(current_row, "1", "Network Visibility, Management & Configuration including necessary capturing devices (if any) at both Central and all 6 site locations")
            inserted_sections.add("1")
        if insert_grid_noc_sections and sr_no.startswith("5.") and "5" not in inserted_sections:
            current_row = write_section(current_row, "5", "Hardware and software for above tools at Remote locations")
            inserted_sections.add("5")
        if insert_grid_noc_sections and sr_no.startswith("6.") and "6" not in inserted_sections:
            current_row = write_section(current_row, "6", "Hardware and storage (with necessary software) for the above tool at central NOC location")
            inserted_sections.add("6")
        if insert_grid_noc_sections and ("page 49" in source_page and sr_no in {"1", "2", "3"}) and not service_section_written:
            current_row = write_section(current_row, "B", "Comprehensive Operation and Maintenance")
            service_section_written = True

        scm_category, spoc, hw_sw = grid_scm_category_and_spoc(item)
        qty = normalize_space(item.get("Qty"))
        ws.cell(current_row, 2, display_serial)
        ws.cell(current_row, 4, desc)
        uom = normalize_uom_for_grid(item.get("UOM"))
        if "l2 resource" in desc.lower() and uom == "Month":
            uom = "Months"
        ws.cell(current_row, 5, uom)
        ws.cell(current_row, 8, scm_category)
        ws.cell(current_row, 9, hw_sw)
        ws.cell(current_row, 10, spoc)
        ws.cell(current_row, 11, qty)
        ws.cell(current_row, 13, f"=K{current_row}*L{current_row}")
        ws.cell(current_row, 15, f"=K{current_row}*N{current_row}")
        ws.cell(current_row, 20, f"=M{current_row}+O{current_row}+S{current_row}")
        key_specs = normalize_space(item.get("Key Technical Specs"))
        if not key_specs:
            key_specs = extract_key_technical_specs(item.to_dict() if hasattr(item, "to_dict") else dict(item))
        ws.cell(current_row, 29, key_specs)
        source_serial_note = f"; source serial: {sr_no}" if sr_no else ""
        ws.cell(
            current_row,
            30,
            f"Source: {normalize_space(item.get('Source File'))}, {normalize_space(item.get('Source Sheet / Page'))}{source_serial_note}",
        )
        current_row += 1
        display_serial += 1

    apply_grid_scm_format(ws, current_row - 1)


def row_from_mapping(values: list[Any], mapping: dict[int, str], source: dict[str, Any], confidence: str) -> dict[str, Any] | None:
    row = {column: "" for column in SCM_COLUMNS}
    for index, canonical in mapping.items():
        if index < len(values):
            row[canonical] = values[index]
    row.update(source)
    row["Extraction Confidence"] = confidence
    row["Evidence"] = " | ".join(normalize_space(value) for value in values if normalize_space(value))[:900]
    row = clean_row(row)
    return row if valid_boq_row(row) else None


def row_from_unmapped(values: list[Any], source: dict[str, Any], confidence: str) -> dict[str, Any] | None:
    cells = [normalize_space(value) for value in values]
    if not any(cells):
        return None
    row = {column: "" for column in SCM_COLUMNS}
    row.update(source)
    row["Extraction Confidence"] = confidence
    row["Evidence"] = " | ".join(value for value in cells if value)[:900]

    # Common table order: Sr No, description, UOM, Qty, category/cost...
    if cells and re.fullmatch(r"\d+(?:\.\d+)*\.?[A-Za-z]?", cells[0]):
        row["Sr. No."] = cells[0]
        cells_for_desc = cells[1:]
        cells_for_qty = cells[1:]
    else:
        cells_for_desc = cells
        cells_for_qty = cells

    desc_index = next((i for i, value in enumerate(cells_for_desc) if len(value) > 3 and not numberish(value)), 0)
    row["Particulars"] = cells_for_desc[desc_index] if cells_for_desc else ""

    for value in cells_for_qty:
        low = value.lower().strip(".")
        if not row["UOM"] and low in UOM_VALUES:
            row["UOM"] = value
        elif not row["Qty"] and numberish(value):
            row["Qty"] = value

    row = clean_row(row)
    return row if valid_boq_row(row) else None


def table_item_no(value: Any) -> str:
    text = normalize_space(value)
    return text if re.fullmatch(r"(?:\d+(?:\.\d+)*\.?|[A-Z])", text) else ""


def row_from_boq_table(values: list[Any], source: dict[str, Any], confidence: str) -> dict[str, Any] | None:
    cells = [normalize_space(value) for value in values]
    if not any(cells):
        return None
    sr_no = table_item_no(cells[0]) if cells else ""
    uom_index = next((idx for idx, value in enumerate(cells) if value.lower().strip(".") in UOM_VALUES), -1)
    if uom_index < 0:
        if " - table " not in normalize_space(source.get("Source Sheet / Page")).lower():
            return None
        qty_index = next((idx for idx in range(len(cells) - 1, 0, -1) if numberish(cells[idx])), -1)
        if qty_index < 0:
            return None
        qty = cells[qty_index]
        desc_cells = cells[1:qty_index] if sr_no else cells[:qty_index]
        desc_cells = [value for value in desc_cells if value and value.lower() != "none"]
        if desc_cells and table_item_no(desc_cells[0]):
            sr_no = sr_no or table_item_no(desc_cells[0])
            desc_cells = desc_cells[1:]
        uom = ""
    else:
        qty = ""
        for value in cells[uom_index + 1 :]:
            if numberish(value):
                qty = value
                break
        if not qty:
            numeric_before_uom = [value for value in cells[1:uom_index] if numberish(value)]
            if numeric_before_uom:
                qty = numeric_before_uom[-1]
        desc_cells = cells[1:uom_index] if sr_no else cells[:uom_index]
        desc_cells = [value for value in desc_cells if value and value.lower() != "none"]
        if desc_cells and table_item_no(desc_cells[0]):
            sr_no = sr_no or table_item_no(desc_cells[0])
            desc_cells = desc_cells[1:]
        while desc_cells and numberish(desc_cells[-1]):
            desc_cells = desc_cells[:-1]
        uom = cells[uom_index]
    if not qty:
        return None
    desc = normalize_space(" ".join(value for value in desc_cells if value and value.lower() != "none"))
    if len(desc) < 3:
        return None
    row = {column: "" for column in SCM_COLUMNS}
    row.update(source)
    row["Sr. No."] = sr_no
    row["Particulars"] = desc
    row["UOM"] = uom
    row["Qty"] = qty
    row["Extraction Confidence"] = confidence
    row["Evidence"] = " | ".join(value for value in cells if value and value.lower() != "none")[:900]
    row = clean_row(row)
    return row if valid_boq_row(row) else None


def continuation_text_from_boq_values(values: list[Any]) -> str:
    cells = [normalize_space(value) for value in values]
    if not any(cells):
        return ""
    if table_item_no(cells[0]):
        return ""
    if any(value.lower().strip(".") in UOM_VALUES for value in cells):
        return ""
    if any(numberish(value) for value in cells):
        return ""
    text = normalize_space(" ".join(value for value in cells if value and value.lower() != "none"))
    if len(text) < 3:
        return ""
    return text


def rows_from_boq_table(extracted: list[list[Any]], source: dict[str, Any], confidence: str) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    pending: dict[str, Any] | None = None
    mapping: dict[int, str] = {}
    for row_index, values in enumerate(extracted, start=1):
        normalized_values = [normalize_space(value) for value in values]
        score = header_score(normalized_values)
        if score >= 4:
            if pending:
                candidates.append(pending)
                pending = None
            mapping = header_mapping(normalized_values)
            continue
        row_source = dict(source)
        row_source["Source Row"] = row_index
        parsed = row_from_mapping(normalized_values, mapping, row_source, confidence) if mapping else row_from_boq_table(normalized_values, row_source, confidence)
        if parsed:
            if pending:
                candidates.append(pending)
            pending = parsed
            continue
        continuation = continuation_text_from_boq_values(normalized_values)
        if continuation and pending:
            pending["Particulars"] = normalize_space(f"{pending['Particulars']} {continuation}")
            pending["Evidence"] = normalize_space(f"{pending.get('Evidence', '')} | {continuation}")[:900]
            pending = clean_row(pending)
    if pending:
        candidates.append(pending)
    return [row for row in candidates if valid_boq_row(row)]


def expand_sources(sources: list[SourceFile]) -> tuple[list[SourceFile], list[dict[str, Any]]]:
    expanded: list[SourceFile] = []
    diagnostics: list[dict[str, Any]] = []
    for source in sources:
        suffix = Path(source.name).suffix.lower()
        if suffix == ".zip":
            try:
                with zipfile.ZipFile(io.BytesIO(source.data)) as archive:
                    for member in archive.infolist():
                        if member.is_dir():
                            continue
                        name = Path(member.filename.replace("\\", "/")).name
                        if not name:
                            continue
                        expanded.append(SourceFile(name=f"{source.name}/{name}", data=archive.read(member)))
                diagnostics.append({"Source": source.name, "Status": "Expanded zip", "Files": len(expanded)})
            except Exception as exc:
                diagnostics.append({"Source": source.name, "Status": "Zip failed", "Details": str(exc)})
        else:
            expanded.append(source)
    return expanded, diagnostics


def extract_from_excel(source: SourceFile) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rows: list[dict[str, Any]] = []
    diagnostics: list[dict[str, Any]] = []
    suffix = Path(source.name).suffix.lower()
    if suffix == ".xls":
        try:
            sheets = pd.read_excel(io.BytesIO(source.data), sheet_name=None, header=None)
        except Exception as exc:
            diagnostics.append({"Source": source.name, "Status": "XLS failed", "Details": f"Install xlrd or convert to .xlsx. {exc}"})
            return rows, diagnostics
        for sheet_name, frame in sheets.items():
            best_mapping: dict[int, str] = {}
            best_score = 0
            sheet_rows = 0
            for row_index, values in enumerate(frame.fillna("").values.tolist(), start=1):
                score = header_score(values)
                if score >= 5 and score >= best_score:
                    best_mapping = header_mapping(values)
                    best_score = score
                    continue
                source_info = {"Source File": source.name, "Source Sheet / Page": str(sheet_name), "Source Row": row_index}
                row = row_from_mapping(values, best_mapping, source_info, "High") if best_mapping else row_from_unmapped(values, source_info, "Medium")
                if row:
                    rows.append(row)
                    sheet_rows += 1
            diagnostics.append({"Source": source.name, "Sheet": sheet_name, "Status": "Parsed XLS sheet", "Rows": sheet_rows, "Best Header Score": best_score})
        return rows, diagnostics
    try:
        wb_formula = load_workbook(io.BytesIO(source.data), data_only=False, read_only=True)
        wb_values = load_workbook(io.BytesIO(source.data), data_only=True, read_only=True)
    except Exception as exc:
        diagnostics.append({"Source": source.name, "Status": "Excel failed", "Details": str(exc)})
        return rows, diagnostics

    for ws_formula, ws_values in zip(wb_formula.worksheets, wb_values.worksheets):
        best_mapping: dict[int, str] = {}
        best_score = 0
        blank_streak = 0
        sheet_rows = 0
        for row_index, (formula_row, value_row) in enumerate(
            zip(
                ws_formula.iter_rows(min_row=1, max_row=ws_formula.max_row, values_only=True),
                ws_values.iter_rows(min_row=1, max_row=ws_values.max_row, values_only=True),
            ),
            start=1,
        ):
            values = [
                value if value not in (None, "") else formula
                for formula, value in zip(formula_row, value_row)
            ]
            if not any(normalize_space(value) for value in values):
                blank_streak += 1
                if blank_streak > 10 and best_mapping:
                    best_mapping = {}
                continue
            blank_streak = 0
            score = header_score(list(values))
            if score >= 5 and score >= best_score:
                best_mapping = header_mapping(list(values))
                best_score = score
                continue
            source_info = {
                "Source File": source.name,
                "Source Sheet / Page": ws_formula.title,
                "Source Row": row_index,
            }
            row = row_from_mapping(list(values), best_mapping, source_info, "High") if best_mapping else row_from_unmapped(list(values), source_info, "Medium")
            if row:
                rows.append(row)
                sheet_rows += 1
        diagnostics.append({"Source": source.name, "Sheet": ws_formula.title, "Status": "Parsed Excel sheet", "Rows": sheet_rows, "Best Header Score": best_score})
    return rows, diagnostics


def extract_from_csv(source: SourceFile) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rows: list[dict[str, Any]] = []
    diagnostics: list[dict[str, Any]] = []
    text = source.data.decode("utf-8-sig", errors="ignore")
    reader = list(csv.reader(io.StringIO(text)))
    mapping: dict[int, str] = {}
    for row_index, values in enumerate(reader, start=1):
        score = header_score(values)
        if score >= 4:
            mapping = header_mapping(values)
            continue
        source_info = {"Source File": source.name, "Source Sheet / Page": "CSV", "Source Row": row_index}
        row = row_from_mapping(values, mapping, source_info, "High") if mapping else row_from_unmapped(values, source_info, "Medium")
        if row:
            rows.append(row)
    diagnostics.append({"Source": source.name, "Status": "Parsed CSV", "Rows": len(rows)})
    return rows, diagnostics


def pdf_candidate_pages(document: fitz.Document) -> list[int]:
    candidates: set[int] = set()
    hint_re = re.compile("|".join(re.escape(hint) for hint in BOQ_TEXT_HINTS), re.I)
    for page_index in range(document.page_count):
        try:
            text = document.load_page(page_index).get_text("text")[:5000]
        except Exception:
            continue
        if hint_re.search(text):
            candidates.update({page_index - 1, page_index, page_index + 1})
    if not candidates:
        # Fall back to first pages only; technical RFPs often put index/BOQ near the front.
        candidates.update(range(min(document.page_count, 25)))
    return [idx for idx in sorted(candidates) if 0 <= idx < document.page_count][:120]


def detect_boq_table_title(page_text: str) -> str:
    lines = [normalize_space(line) for line in page_text.splitlines()]
    for line in lines:
        match = re.search(r"\bTable\s+\d+[A-Za-z]?(?:\([A-Za-z]\))?\s*[-:]\s*(.+)", line, re.I)
        if match and any(token in line.lower() for token in ["boq", "cost", "manpower", "hardware", "financial", "requirement"]):
            return normalize_space(line)[:120]
    joined = " ".join(lines)
    match = re.search(r"\bTable\s+\d+[A-Za-z]?(?:\([A-Za-z]\))?\s*[-:]\s*([^|]{0,100}?(?:BOQ|Cost|Manpower|Hardware|Financial|Requirement)[^|]{0,80})", joined, re.I)
    return normalize_space(match.group(0))[:120] if match else ""


def extract_from_pdf_with_pdfplumber(source: SourceFile, candidate_pages: list[int]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rows: list[dict[str, Any]] = []
    diagnostics: list[dict[str, Any]] = []
    try:
        import pdfplumber
    except Exception as exc:
        diagnostics.append({"Source": source.name, "Status": "PDFPlumber skipped", "Details": f"Install pdfplumber for backup table extraction. {exc}"})
        return rows, diagnostics
    try:
        with pdfplumber.open(io.BytesIO(source.data)) as pdf:
            page_set = {idx for idx in candidate_pages if 0 <= idx < len(pdf.pages)}
            extracted_tables = 0
            for page_index in sorted(page_set):
                page = pdf.pages[page_index]
                page_number = page_index + 1
                try:
                    page_text = page.extract_text() or ""
                    tables = page.extract_tables() or []
                except Exception:
                    tables = []
                    page_text = ""
                if not tables:
                    continue
                table_title = detect_boq_table_title(page_text)
                page_has_boq_context = any(hint in page_text.lower() for hint in BOQ_TEXT_HINTS)
                for table_index, table in enumerate(tables, start=1):
                    extracted = [[normalize_space(value) for value in (table_row or [])] for table_row in table]
                    title_suffix = f" - {table_title}" if table_title else ""
                    page_label = (
                        f"Page {page_number} PDFPlumber BOQ Table {table_index}{title_suffix}"
                        if page_has_boq_context
                        else f"Page {page_number} PDFPlumber Table {table_index}{title_suffix}"
                    )
                    source_info = {
                        "Source File": source.name,
                        "Source Sheet / Page": page_label,
                        "Source Row": "",
                    }
                    structured_rows = rows_from_boq_table(extracted, source_info, "Medium")
                    if structured_rows:
                        rows.extend(structured_rows)
                        extracted_tables += 1
                        continue
                    mapping: dict[int, str] = {}
                    for row_index, values in enumerate(extracted, start=1):
                        score = header_score(values)
                        if score >= 4:
                            mapping = header_mapping(values)
                            continue
                        row_source = dict(source_info)
                        row_source["Source Row"] = row_index
                        row = (
                            row_from_mapping(values, mapping, row_source, "Medium")
                            if mapping
                            else row_from_unmapped(values, row_source, "Medium" if page_has_boq_context else "Low")
                        )
                        if row:
                            rows.append(row)
                            extracted_tables += 1
            diagnostics.append({"Source": source.name, "Status": "PDFPlumber backup parsed", "Rows": len(rows), "Tables": extracted_tables})
    except Exception as exc:
        diagnostics.append({"Source": source.name, "Status": "PDFPlumber failed", "Details": str(exc)})
    return rows, diagnostics


def extract_from_pdf(source: SourceFile) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rows: list[dict[str, Any]] = []
    diagnostics: list[dict[str, Any]] = []
    source_name_lower = source.name.lower()
    if any(hint in source_name_lower for hint in NON_BOQ_FILE_HINTS):
        diagnostics.append({"Source": source.name, "Status": "Skipped non-BOQ reference PDF", "Details": "Filename indicates reference/appendix content, not a commercial BOQ."})
        return rows, diagnostics
    try:
        document = fitz.open(stream=source.data, filetype="pdf")
    except Exception as exc:
        diagnostics.append({"Source": source.name, "Status": "PDF failed", "Details": str(exc)})
        return rows, diagnostics

    page_rows = 0
    last_boq_page_index: int | None = None
    candidate_pages = pdf_candidate_pages(document)
    for page_index in candidate_pages:
        page = document.load_page(page_index)
        page_number = page_index + 1
        page_text = page.get_text("text")[:6000]
        table_title = detect_boq_table_title(page_text)
        page_has_boq_context = any(hint in page_text.lower() for hint in BOQ_TEXT_HINTS)
        page_is_boq_continuation = last_boq_page_index is not None and page_index - last_boq_page_index == 1
        page_has_effective_boq_context = page_has_boq_context or page_is_boq_continuation
        table_found = False
        try:
            tables = page.find_tables().tables
        except Exception:
            tables = []
        for table_index, table in enumerate(tables, start=1):
            extracted = table.extract() or []
            title_suffix = f" - {table_title}" if table_title else ""
            page_label = f"Page {page_number} BOQ Table {table_index}{title_suffix}" if page_has_effective_boq_context else f"Page {page_number} Table {table_index}{title_suffix}"
            structured_source = {
                "Source File": source.name,
                "Source Sheet / Page": page_label,
                "Source Row": "",
            }
            structured_rows = rows_from_boq_table(
                extracted,
                structured_source,
                "Medium",
            )
            if len(structured_rows) >= 2:
                for row in structured_rows:
                    rows.append(row)
                    page_rows += 1
                    table_found = True
                continue
            mapping: dict[int, str] = {}
            for row_index, values in enumerate(extracted, start=1):
                values = [normalize_space(value) for value in values]
                score = header_score(values)
                if score >= 4:
                    mapping = header_mapping(values)
                    continue
                source_info = {
                    "Source File": source.name,
                    "Source Sheet / Page": page_label,
                    "Source Row": row_index,
                }
                row = (
                    row_from_mapping(values, mapping, source_info, "Medium")
                    if mapping
                    else row_from_unmapped(values, source_info, "Medium" if page_has_boq_context else "Low")
                )
                if row:
                    rows.append(row)
                    page_rows += 1
                    table_found = True
        if not table_found:
            text = page.get_text("text")
            text_rows = extract_text_lines_as_rows(text, source.name, page_number)
            if page_has_effective_boq_context:
                for row in text_rows:
                    row["Extraction Confidence"] = "Medium"
                    row["Source Sheet / Page"] = f"Page {page_number} BOQ Text"
            rows.extend(text_rows)
            page_rows += len(text_rows)
        if page_has_boq_context:
            last_boq_page_index = page_index
    diagnostics.append({"Source": source.name, "Status": "Parsed PDF", "Pages": document.page_count, "Rows": page_rows})
    backup_rows, backup_diag = extract_from_pdf_with_pdfplumber(source, candidate_pages)
    rows.extend(backup_rows)
    diagnostics.extend(backup_diag)
    return rows, diagnostics


def extract_from_docx(source: SourceFile) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rows: list[dict[str, Any]] = []
    diagnostics: list[dict[str, Any]] = []
    try:
        from docx import Document
    except Exception as exc:
        diagnostics.append({"Source": source.name, "Status": "DOCX skipped", "Details": f"Install python-docx. {exc}"})
        return rows, diagnostics
    try:
        document = Document(io.BytesIO(source.data))
    except Exception as exc:
        diagnostics.append({"Source": source.name, "Status": "DOCX failed", "Details": str(exc)})
        return rows, diagnostics
    for table_index, table in enumerate(document.tables, start=1):
        mapping: dict[int, str] = {}
        for row_index, table_row in enumerate(table.rows, start=1):
            values = [normalize_space(cell.text) for cell in table_row.cells]
            score = header_score(values)
            if score >= 4:
                mapping = header_mapping(values)
                continue
            source_info = {"Source File": source.name, "Source Sheet / Page": f"DOCX Table {table_index}", "Source Row": row_index}
            row = row_from_mapping(values, mapping, source_info, "Medium") if mapping else row_from_unmapped(values, source_info, "Low")
            if row:
                rows.append(row)
    for para_index, paragraph in enumerate(document.paragraphs, start=1):
        line = normalize_space(paragraph.text)
        if len(line) < 20:
            continue
        extracted = extract_text_lines_as_rows(line, source.name, para_index)
        for row in extracted:
            row["Source Sheet / Page"] = "DOCX Paragraph"
        rows.extend(extracted)
    diagnostics.append({"Source": source.name, "Status": "Parsed DOCX", "Rows": len(rows), "Tables": len(document.tables)})
    return rows, diagnostics


def extract_text_lines_as_rows(text: str, source_name: str, page_number: int) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    lines = [normalize_space(line) for line in text.splitlines()]
    lines = [line for line in lines if len(line) >= 12]
    for index, line in enumerate(lines):
        lower = line.lower()
        if not any(token in lower for token in [
            "supply", "sitc", "server", "switch", "firewall", "router", "ups", "rack", "license",
            "training", "support", "installation", "cable", "storage", "software", "camera", "cctv",
            "vms", "anpr", "ofc", "fiber", "fibre", "conduit", "hdpe", "pole", "junction box",
            "workstation", "video wall", "battery", "manpower",
        ]):
            continue
        context = " ".join(lines[index : min(index + 3, len(lines))])
        qty_match = re.search(r"\b(?:qty|quantity)\s*[:\-]?\s*(\d+(?:\.\d+)?)\b", context, re.I)
        if not qty_match:
            qty_match = re.search(r"\b(\d+(?:\.\d+)?)\s+(nos|no|ea|set|lot|mtr|rmt|km|users|licenses?|pairs?|appliances?|jobs?)\b", context, re.I)
        row = {column: "" for column in SCM_COLUMNS}
        row.update(
            {
                "Sr. No.": re.match(r"^\s*([\d.]+)[.)]?", line).group(1) if re.match(r"^\s*([\d.]+)[.)]?", line) else "",
                "Particulars": line,
                "Qty": qty_match.group(1) if qty_match else "",
                "UOM": qty_match.group(2) if qty_match and len(qty_match.groups()) > 1 and qty_match.group(2) else "",
                "Source File": source_name,
                "Source Sheet / Page": f"Page {page_number}",
                "Source Row": index + 1,
                "Extraction Confidence": "Low",
                "Evidence": context[:900],
            }
        )
        row = clean_row(row)
        if valid_boq_row(row):
            rows.append(row)
    return rows


def deduplicate_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    output: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str, str]] = set()
    for row in rows:
        key = (
            normalize_key(row.get("Particulars"))[:120],
            normalize_key(row.get("UOM")),
            normalize_key(row.get("Qty")),
            normalize_key(row.get("Source File")),
            normalize_key(row.get("Source Sheet / Page")),
        )
        if key in seen:
            continue
        seen.add(key)
        if not normalize_space(row.get("Sr. No.")):
            row["Sr. No."] = str(len(output) + 1)
        output.append(row)
    return output


def deduplicate_ready_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    has_revised_table_7_or_8 = any(
        ("log_corr" in normalize_space(row.get("Source File")).lower() or "rev_corr" in normalize_space(row.get("Source File")).lower())
        and any(table in normalize_space(row.get("Source Sheet / Page")).lower() for table in ["table 7", "table 8"])
        for row in rows
    )
    output: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    exact_table_seen: set[tuple[str, str, str, str]] = set()
    exact_seen_without_table: set[tuple[str, str, str]] = set()
    for row in rows:
        source_name = normalize_space(row.get("Source File")).lower()
        source_page = normalize_space(row.get("Source Sheet / Page")).lower()
        if has_revised_table_7_or_8 and "rfp nic log management" in source_name and any(table in source_page for table in ["table 7", "table 8", "table 15"]):
            continue
        original_desc = normalize_space(row.get("Particulars"))
        desc_serial_match = re.match(r"^\s*(\d+(?:\.\d+)*\.?)\s+", original_desc)
        effective_sr_no = desc_serial_match.group(1) if desc_serial_match else normalize_key(row.get("Sr. No."))
        normalized_desc = re.sub(r"^\s*\d+(?:\.\d+)*\.?\s+", "", original_desc)
        desc_terms = normalize_key(normalized_desc).split()
        table_matches = re.findall(r"table\s+\d+[a-z]?(?:\([a-z]\))?", source_page)
        table_key = table_matches[-1] if table_matches else source_page
        if table_matches:
            exact_table_key = (
                table_key,
                normalize_key(normalized_desc)[:200],
                normalize_key(row.get("Qty")),
                normalize_key(row.get("UOM")),
            )
            if exact_table_key in exact_table_seen:
                continue
            exact_table_seen.add(exact_table_key)
        if not table_matches:
            exact_key = (
                normalize_key(normalized_desc)[:160],
                normalize_key(row.get("Qty")),
                normalize_key(row.get("UOM")),
            )
            if exact_key in exact_seen_without_table:
                continue
            exact_seen_without_table.add(exact_key)
        key = (
            table_key,
            normalize_key(effective_sr_no),
            " ".join(desc_terms[:4]),
        )
        if key in seen:
            continue
        seen.add(key)
        output.append(row)
    return output


def enrich_rows_with_rag(rows: list[dict[str, Any]], sources: list[SourceFile], diagnostics: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not rows or not sources:
        return rows
    try:
        chunks = build_rag_chunks(sources)
    except Exception as exc:
        diagnostics.append({"Source": "RAG", "Status": "RAG skipped", "Details": str(exc)})
        return rows
    if not chunks:
        diagnostics.append({"Source": "RAG", "Status": "No retrievable chunks", "Rows": 0})
        return rows
    enriched: list[dict[str, Any]] = []
    evidence_rows = 0
    for row in rows:
        desc = normalize_space(row.get("Particulars"))
        query = " ".join(
            [
                desc,
                normalize_space(row.get("Category")),
                normalize_space(row.get("Sub Category")),
                normalize_space(row.get("Major Category")),
                normalize_space(row.get("Key Technical Specs")),
            ]
        )
        hits = retrieve_chunks(chunks, query, limit=2)
        if len(normalize_key(desc).split()) <= 4:
            desc_low = desc.lower()
            hits = [
                hit
                for hit in hits
                if desc_low
                and desc_low in normalize_space(hit.get("RAG Evidence")).lower()
                and "description of hardware items" not in normalize_space(hit.get("RAG Evidence")).lower()
            ]
        if hits:
            top = hits[0]
            rag_evidence_text = normalize_space(top.get("RAG Evidence"))
            evidence_rows += 1
            row["RAG Evidence"] = rag_evidence_text
            row["RAG Source"] = f"{normalize_space(top.get('RAG Source'))}, {normalize_space(top.get('RAG Locator'))}"
        enriched.append(row)
    missing = missing_item_candidates(chunks, [row.get("Particulars", "") for row in rows], limit=25)
    diagnostics.append(
        {
            "Source": "RAG",
            "Status": "RAG retrieval completed",
            "Rows": evidence_rows,
            "Chunks": len(chunks),
            "Possible Missing Candidates": len(missing),
        }
    )
    for item in missing:
        candidate_text = normalize_space(item.get("Evidence"))[:220]
        diagnostics.append(
            {
                "Source": item["Source File"],
                "Status": item["Review Type"],
                "Details": item["Evidence"],
                "Source Sheet / Page": item["Source Location"],
                "Candidate": candidate_text,
                "Evidence": item["Evidence"],
                "Source Location": item["Source Location"],
                "Similarity": item["Similarity To Extracted Rows"],
            }
        )
    return enriched


def scm_ready(row: dict[str, Any]) -> bool:
    confidence = normalize_space(row.get("Extraction Confidence")).lower()
    if confidence == "low":
        return False
    desc = normalize_space(row.get("Particulars"))
    if len(desc) < 4:
        return False
    desc_lower = desc.lower().strip(" :")
    desc_key = normalize_key(desc)
    if desc_key in {"no", "no no", "cr", "since", "since no", "bidder", "bidder no", "serial no"}:
        return False
    if desc_lower in {"name", "address", "to", "bidder s name and address", "bidder's name and address"}:
        return False
    if desc_lower in {"financial bid", "no-5"}:
        return False
    if "names of bidder" in normalize_space(row.get("Qty")).lower():
        return False
    source_blob = " ".join(
        [
            normalize_space(row.get("Source File")),
            normalize_space(row.get("Source Sheet / Page")),
            normalize_space(row.get("Schedule")),
            normalize_space(row.get("Evidence"))[:120],
        ]
    ).lower()
    source_name = normalize_space(row.get("Source File")).lower()
    source_page = normalize_space(row.get("Source Sheet / Page")).lower()
    true_commercial_source = any(
        hint in source_name
        for hint in ["boq", "price", "financial", "cost", "sor", "schedule"]
    )
    if ("technical specification" in source_name or "specifications" in source_name) and not true_commercial_source:
        return False
    if any(
        hint in source_page
        for hint in ["cover", "names of bidder", "instruction", "discount", "letter of discount", "bid form"]
    ):
        return False
    if "boq text" in source_page and not true_commercial_source:
        return False
    if any(token in source_name for token in ["corr", "corrigendum", "prebid", "query"]) and " - table " not in source_page:
        return False
    if "table 15" in source_page:
        return False
    if looks_like_non_scm_row(row):
        return False
    commercial_hint = any(
        hint in source_blob
        for hint in ["boq", "price", "schedule", "sor", "financial", "cost", "scm", "rate", "priced"]
    )
    has_shape = bool(normalize_space(row.get("Qty")) or normalize_space(row.get("UOM")) or normalize_space(row.get("Item Code")))
    return commercial_hint and has_shape and looks_like_procurement_item(row)


def extract_scm_boq_from_sources(sources: list[SourceFile]) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    expanded, diagnostics = expand_sources(sources)
    rows: list[dict[str, Any]] = []
    for source in expanded:
        suffix = Path(source.name).suffix.lower()
        lower_name = source.name.lower()
        if suffix in {".xlsx", ".xlsm", ".xls"}:
            extracted, diag = extract_from_excel(source)
        elif suffix == ".csv":
            extracted, diag = extract_from_csv(source)
        elif suffix == ".pdf":
            extracted, diag = extract_from_pdf(source)
        elif suffix == ".docx":
            extracted, diag = extract_from_docx(source)
        elif suffix == ".doc":
            extracted, diag = [], [{"Source": source.name, "Status": "Skipped legacy .doc file", "Details": "Convert to .docx or PDF for automatic extraction."}]
        else:
            extracted, diag = [], [{"Source": source.name, "Status": "Skipped unsupported file", "Details": suffix}]
        rows.extend(extracted)
        diagnostics.extend(diag)
        if not extracted and any(hint in lower_name for hint in BOQ_FILE_HINTS):
            diagnostics.append({"Source": source.name, "Status": "BOQ-like file had no extracted rows", "Details": "Review manually or convert file format."})
    final_rows = deduplicate_rows(rows)
    raw_df = pd.DataFrame(final_rows, columns=SCM_COLUMNS)
    ready_rows = deduplicate_ready_rows([row for row in final_rows if scm_ready(row)])
    ready_rows = enrich_rows_with_rag(ready_rows, expanded, diagnostics)
    ready_df = pd.DataFrame(ready_rows, columns=SCM_COLUMNS)
    return ready_df, raw_df, pd.DataFrame(diagnostics)


def source_files_from_paths(paths: list[Path]) -> list[SourceFile]:
    sources = []
    for path in paths:
        if path.exists() and path.is_file():
            sources.append(SourceFile(name=path.name, data=path.read_bytes()))
    return sources


def category_summary(df: pd.DataFrame) -> pd.DataFrame:
    if df.empty:
        return pd.DataFrame(columns=["Category", "Rows", "Total Qty"])
    rows = []
    for category, group in df.groupby(df["Category"].fillna("")):
        rows.append(
            {
                "Category": category or "Unclassified",
                "Rows": len(group),
                "Total Qty": sum(to_float(value) for value in group.get("Qty", [])),
            }
        )
    return pd.DataFrame(rows).sort_values(["Rows", "Category"], ascending=[False, True])


def source_table_key(value: Any) -> str:
    text = normalize_space(value).lower()
    matches = re.findall(r"table\s+\d+[a-z]?(?:\([a-z]\))?", text)
    if matches:
        return matches[-1]
    page_match = re.search(r"page\s+\d+", text)
    return page_match.group(0) if page_match else text[:80]


def serial_gap_review(ready_df: pd.DataFrame) -> pd.DataFrame:
    columns = ["Review Type", "Source File", "Source Location", "Issue", "Evidence", "Suggested Action"]
    if ready_df.empty:
        return pd.DataFrame(columns=columns)
    groups: dict[tuple[str, str], list[int]] = defaultdict(list)
    for _, row in ready_df.iterrows():
        sr_text = normalize_space(row.get("Sr. No."))
        if not re.fullmatch(r"\d+", sr_text):
            continue
        key = (normalize_space(row.get("Source File")), source_table_key(row.get("Source Sheet / Page")))
        groups[key].append(int(sr_text))
    review_rows: list[dict[str, Any]] = []
    for (source_file, location), serials in groups.items():
        unique_serials = sorted(set(serials))
        if len(unique_serials) < 4:
            continue
        missing = [value for value in range(unique_serials[0], unique_serials[-1] + 1) if value not in unique_serials]
        if not missing or len(missing) > 25:
            continue
        review_rows.append(
            {
                "Review Type": "Serial gap",
                "Source File": source_file,
                "Source Location": location,
                "Issue": f"Missing serial numbers: {', '.join(map(str, missing[:20]))}",
                "Evidence": f"Extracted serial range {unique_serials[0]}-{unique_serials[-1]} with {len(unique_serials)} rows.",
                "Suggested Action": "Check the source table/page for skipped merged rows or continuation rows.",
            }
        )
    return pd.DataFrame(review_rows, columns=columns)


def duplicate_review(ready_df: pd.DataFrame) -> pd.DataFrame:
    columns = ["Review Type", "Source File", "Source Location", "Item", "Issue", "Evidence", "Suggested Action"]
    if ready_df.empty:
        return pd.DataFrame(columns=columns)
    groups: dict[tuple[str, str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for _, row in ready_df.iterrows():
        desc = normalize_key(row.get("Particulars"))[:160]
        qty = normalize_key(row.get("Qty"))
        uom = normalize_key(row.get("UOM"))
        if not desc or not qty:
            continue
        key = (
            normalize_key(row.get("Source File")),
            source_table_key(row.get("Source Sheet / Page")),
            desc,
            qty,
            uom,
        )
        groups[key].append(row.to_dict())
    review_rows: list[dict[str, Any]] = []
    for (_source_key, table_key, _desc_key, _qty_key, _uom_key), group in groups.items():
        if len(group) < 2:
            continue
        first = group[0]
        review_rows.append(
            {
                "Review Type": "Duplicate candidate",
                "Source File": normalize_space(first.get("Source File")),
                "Source Location": table_key,
                "Item": normalize_space(first.get("Particulars"))[:500],
                "Issue": f"{len(group)} rows have the same item, quantity, UOM, and source table.",
                "Evidence": " | ".join(normalize_space(item.get("Sr. No.")) for item in group[:10]),
                "Suggested Action": "Keep only the intended commercial line if this is repeated by a backup extractor or merged table.",
            }
        )
    return pd.DataFrame(review_rows, columns=columns)


def scm_review_queue(
    ready_df: pd.DataFrame,
    raw_df: pd.DataFrame,
    diagnostics: pd.DataFrame,
    quality_report: dict[str, Any] | None = None,
) -> pd.DataFrame:
    columns = ["Priority", "Review Type", "Source File", "Source Location", "Item", "Issue", "Evidence", "Suggested Action"]
    rows: list[dict[str, Any]] = []
    for _, row in duplicate_review(ready_df).iterrows():
        rows.append({"Priority": "High", **{column: row.get(column, "") for column in columns if column != "Priority"}})
    for _, row in serial_gap_review(ready_df).iterrows():
        rows.append({"Priority": "High", "Item": "", **{column: row.get(column, "") for column in columns if column not in {"Priority", "Item"}}})
    if not diagnostics.empty and "Status" in diagnostics.columns:
        missing = diagnostics[diagnostics["Status"].fillna("").astype(str).str.contains("Possible missing", case=False, na=False)]
        for _, row in missing.head(80).iterrows():
            rows.append(
                {
                    "Priority": "Medium",
                    "Review Type": "Possible missing item",
                    "Source File": normalize_space(row.get("Source")),
                    "Source Location": normalize_space(row.get("Source Location") or row.get("Source Sheet / Page")),
                    "Item": normalize_space(row.get("Candidate") or row.get("Details"))[:220],
                    "Issue": "RAG found a procurement-looking item that did not become a final SCM row.",
                    "Evidence": normalize_space(row.get("Evidence") or row.get("Details"))[:900],
                    "Suggested Action": "Confirm whether this is a billable line, an eligibility clause, or a technical reference.",
                }
            )
    if quality_report and quality_report.get("Confidence") in {"Low", "Blocked"}:
        rows.insert(
            0,
            {
                "Priority": "Critical",
                "Review Type": "Extraction quality",
                "Source File": "Package",
                "Source Location": "",
                "Item": "",
                "Issue": quality_report.get("Issues", ""),
                "Evidence": f"Final rows: {quality_report.get('Final Rows', 0)}; Raw rows: {quality_report.get('Raw Candidate Rows', 0)}",
                "Suggested Action": quality_report.get("Recommended Action", ""),
            },
        )
    return pd.DataFrame(rows, columns=columns)


def scm_quality_report(ready_df: pd.DataFrame, raw_df: pd.DataFrame, diagnostics: pd.DataFrame, sources: list[SourceFile]) -> dict[str, Any]:
    source_names = [source.name.lower() for source in sources]
    has_spreadsheet_source = any(Path(name).suffix.lower() in {".xlsx", ".xlsm", ".xls", ".csv"} for name in source_names)
    has_boq_named_source = any(any(hint in name for hint in ["boq", "price", "schedule", "financial", "cost", "sor"]) for name in source_names)
    ready_rows = len(ready_df)
    raw_rows = len(raw_df)
    extraction_ratio = round((ready_rows / raw_rows) if raw_rows else 0.0, 3)

    issues: list[str] = []
    recommendations: list[str] = []
    confidence = "High"

    if ready_rows == 0:
        confidence = "Blocked"
        issues.append("No final SCM-ready BOQ rows were extracted.")
        recommendations.append("Upload the price schedule, BOQ Excel/CSV, financial bid format, or completed SCM template.")
    elif ready_rows < 8:
        confidence = "Low"
        issues.append(f"Only {ready_rows} final SCM-ready rows were extracted; this is usually too small for a complete RFP package.")
        recommendations.append("Check whether the RFP has a separate BOQ/price schedule file and upload it with the package.")
    elif ready_rows < 25 and not has_spreadsheet_source:
        confidence = "Medium"
        issues.append("Rows came mainly from PDFs; no spreadsheet BOQ/price schedule was uploaded.")
        recommendations.append("For manager-ready SCM, include BOQ/price schedule Excel/CSV when available.")

    if raw_rows and extraction_ratio < 0.15 and ready_rows < 25:
        confidence = "Low" if confidence != "Blocked" else confidence
        issues.append("Many raw candidates were rejected by SCM filters, which indicates noisy or ambiguous BOQ evidence.")
        recommendations.append("Review the Raw Extracted Rows and upload cleaner commercial schedules if present.")
    elif raw_rows >= 100 and extraction_ratio < 0.2 and confidence == "High":
        confidence = "Medium"
        issues.append("Large multi-document RFP package had many rejected raw candidates; final SCM rows are extracted from stronger BOQ evidence only.")
        recommendations.append("Review serial numbers, quantities, and source pages before using the workbook for submission.")

    duplicate_count = len(duplicate_review(ready_df))
    serial_gap_count = len(serial_gap_review(ready_df))
    if duplicate_count and confidence == "High":
        confidence = "Medium"
        issues.append(f"{duplicate_count} possible duplicate SCM line group(s) need review.")
        recommendations.append("Open the SCM Review Queue and Duplicate Review sheets before final submission.")
    if serial_gap_count:
        confidence = "Medium" if confidence == "High" else confidence
        issues.append(f"{serial_gap_count} source table(s) have serial-number gaps.")
        recommendations.append("Open the Serial Gap Review sheet and compare those rows with the source RFP tables.")

    if not has_boq_named_source and ready_rows < 25:
        confidence = "Low" if confidence != "Blocked" else confidence
        issues.append("No uploaded source filename clearly looks like BOQ/price/financial schedule.")
        recommendations.append("Add files whose names contain BOQ, price schedule, financial bid, SOR, or costing if the tender package has them.")

    if diagnostics.empty:
        diagnostic_rows = 0
    else:
        diagnostic_rows = len(diagnostics)

    if not issues:
        recommendations.append("Review extracted rows, rates, OEM, and assumptions before submitting final SCM.")

    status = "Ready for review"
    if confidence in {"Low", "Blocked"}:
        status = "Needs source review"
    elif confidence == "Medium":
        status = "Usable with caution"

    return {
        "Status": status,
        "Confidence": confidence,
        "Final Rows": ready_rows,
        "Raw Candidate Rows": raw_rows,
        "Ready/Raw Ratio": extraction_ratio,
        "Uploaded Sources": len(sources),
        "Spreadsheet Source Present": "Yes" if has_spreadsheet_source else "No",
        "BOQ/Price-Named Source Present": "Yes" if has_boq_named_source else "No",
        "Diagnostic Rows": diagnostic_rows,
        "Duplicate Review Groups": duplicate_count,
        "Serial Gap Review Groups": serial_gap_count,
        "Issues": " | ".join(dict.fromkeys(issues)) if issues else "No major extraction-risk signal detected.",
        "Recommended Action": " | ".join(dict.fromkeys(recommendations)),
    }


def profile_template_columns(template_bytes: bytes | None) -> pd.DataFrame:
    if not template_bytes:
        return pd.DataFrame([{"Template": "Default SCM family", "Columns": ", ".join(SCM_COLUMNS)}])
    rows = []
    try:
        wb = load_workbook(io.BytesIO(template_bytes), data_only=False, read_only=True)
        for ws in wb.worksheets:
            best_row = []
            best_score = 0
            for values in ws.iter_rows(min_row=1, max_row=min(40, ws.max_row), values_only=True):
                score = header_score(list(values))
                if score > best_score:
                    best_score = score
                    best_row = [normalize_space(value) for value in values if normalize_space(value)]
            if best_score:
                rows.append({"Template Sheet": ws.title, "Header Score": best_score, "Detected Columns": ", ".join(best_row[:40])})
    except Exception as exc:
        rows.append({"Template Sheet": "Error", "Header Score": 0, "Detected Columns": str(exc)})
    return pd.DataFrame(rows or [{"Template": "No BOQ-like headers detected", "Columns": ", ".join(SCM_COLUMNS)}])


def scm_boq_excel_bytes(df: pd.DataFrame, diagnostics: pd.DataFrame, template_bytes: bytes | None = None) -> bytes:
    return scm_boq_excel_bytes_with_raw(df, df, diagnostics, template_bytes)


def scm_boq_excel_bytes_with_raw(
    ready_df: pd.DataFrame,
    raw_df: pd.DataFrame,
    diagnostics: pd.DataFrame,
    template_bytes: bytes | None = None,
    quality_report: dict[str, Any] | None = None,
) -> bytes:
    output = io.BytesIO()
    rag_evidence = pd.DataFrame()
    if not ready_df.empty and {"Particulars", "RAG Evidence", "RAG Source"}.issubset(ready_df.columns):
        rag_evidence = ready_df[
            [
                "Sr. No.",
                "Particulars",
                "Key Technical Specs",
                "RAG Source",
                "RAG Evidence",
                "Source File",
                "Source Sheet / Page",
            ]
        ].copy()
        rag_evidence = rag_evidence[rag_evidence["RAG Evidence"].fillna("").astype(str).str.strip().ne("")]
    rag_missing = pd.DataFrame()
    if not diagnostics.empty and "Status" in diagnostics.columns:
        rag_missing = diagnostics[diagnostics["Status"].fillna("").astype(str).str.contains("Possible missing", case=False, na=False)].copy()
    duplicate_candidates = duplicate_review(ready_df)
    serial_gaps = serial_gap_review(ready_df)
    review_queue = scm_review_queue(ready_df, raw_df, diagnostics, quality_report)
    sheets = {
        "SCM BOQ": ready_df,
        "SCM Review Queue": review_queue,
        "Raw Extracted Rows": raw_df,
        "RAG Row Evidence": rag_evidence,
        "RAG Missing Candidates": rag_missing,
        "Duplicate Review": duplicate_candidates,
        "Serial Gap Review": serial_gaps,
        "Category Summary": category_summary(ready_df),
        "Extraction Diagnostics": diagnostics,
        "Quality Report": pd.DataFrame([quality_report]) if quality_report else pd.DataFrame(),
        "Template Profile": profile_template_columns(template_bytes),
    }
    with pd.ExcelWriter(output, engine="openpyxl") as writer:
        for name, frame in sheets.items():
            sanitize_excel_frame(frame).to_excel(writer, index=False, sheet_name=name[:31])
        workbook = writer.book
        write_grid_scm_sheet(workbook, sanitize_excel_frame(ready_df))
        for sheet in workbook.worksheets:
            if sheet.title == "SCM Cost sheet":
                continue
            sheet.freeze_panes = "A2"
            sheet.auto_filter.ref = sheet.dimensions
            sheet.sheet_view.showGridLines = False
            sheet.sheet_view.zoomScale = 90
            sheet.row_dimensions[1].height = 34
            for cell in sheet[1]:
                cell.font = Font(bold=True, color="FFFFFF")
                cell.fill = PatternFill("solid", fgColor="1F4E78")
                cell.alignment = Alignment(wrap_text=True, vertical="center")
            for col_idx, column_cells in enumerate(sheet.columns, start=1):
                width = min(55, max(12, max(len(str(cell.value or "")) for cell in column_cells[:80]) + 2))
                sheet.column_dimensions[get_column_letter(col_idx)].width = width
            for row_idx in range(2, sheet.max_row + 1):
                max_text = 0
                for cell in sheet[row_idx]:
                    cell.alignment = Alignment(wrap_text=True, vertical="top", horizontal="left")
                    max_text = max(max_text, len(normalize_space(cell.value)))
                if max_text > 300:
                    sheet.row_dimensions[row_idx].height = 90
                elif max_text > 140:
                    sheet.row_dimensions[row_idx].height = 66
                elif max_text > 70:
                    sheet.row_dimensions[row_idx].height = 42
    return output.getvalue()


def build_scm_boq_workbook(
    sources: list[SourceFile],
    template_bytes: bytes | None = None,
) -> tuple[pd.DataFrame, pd.DataFrame, bytes]:
    ready_df, raw_df, diagnostics = extract_scm_boq_from_sources(sources)
    quality = scm_quality_report(ready_df, raw_df, diagnostics, sources)
    return ready_df, diagnostics, scm_boq_excel_bytes_with_raw(ready_df, raw_df, diagnostics, template_bytes, quality)


def build_scm_boq_workbook_with_quality(
    sources: list[SourceFile],
    template_bytes: bytes | None = None,
) -> tuple[pd.DataFrame, pd.DataFrame, bytes, dict[str, Any]]:
    ready_df, raw_df, diagnostics = extract_scm_boq_from_sources(sources)
    quality = scm_quality_report(ready_df, raw_df, diagnostics, sources)
    return ready_df, diagnostics, scm_boq_excel_bytes_with_raw(ready_df, raw_df, diagnostics, template_bytes, quality), quality
