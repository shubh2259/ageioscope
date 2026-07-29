from __future__ import annotations

import argparse
import json
import os
import re
import shutil
from pathlib import Path


KEYWORDS = [
    "firewall",
    "router cum firewall",
    "router-cum-firewall",
    "ngfw",
    "throughput",
    "threat prevention",
    "ips",
    "nips",
    "vpn",
    "ipsec",
    "concurrent session",
    "new session",
    "new connection",
    "session per second",
    "connection per second",
    "interface",
    "10ge",
    "1ge",
    "25ge",
    "40ge",
    "100ge",
    "400ge",
    "ddos",
    "anti-ddos",
    "waf",
    "web application firewall",
    "ndr",
    "network detection",
    "anti-apt",
    "sandbox",
    "ssl offload",
    "ssl inspection",
    "tls inspection",
    "clean traffic",
    "mitigation",
    "sfp",
    "high availability",
    " ha ",
    "logging",
    "log management",
    "reporting",
    "centralized management",
    "certification",
    "support",
    "siem",
    "soar",
    "database activity monitoring",
    "dam",
    "privileged access",
    "pam",
    "ztna",
    "zero trust",
    "edr",
    "endpoint detection",
    "secure web gateway",
    "swg",
    "email security",
]

HARDWARE_TYPE_TERMS = {
    "firewall": ["firewall", "router cum firewall", "router-cum-firewall", "ngfw"],
    "anti_ddos": ["anti-ddos", "anti ddos", "ddos", "distributed denial", "clean traffic", "mitigation"],
    "waf": ["waf", "web application firewall", "application firewall"],
    "ndr": ["ndr", "network detection", "network traffic analysis"],
    "nips": ["nips", "network ips", "intrusion prevention", "ips sensor"],
    "anti_apt": ["anti-apt", "advanced persistent threat", "sandbox", "malware analysis"],
    "ssl_offloader": ["ssl offloader", "ssl offload", "ssl inspection", "tls inspection", "ssl visibility"],
    "siem": [
        "siem",
        "log analytics",
        "log management",
        "centralized log management",
        "security information and event management",
    ],
    "soar": ["soar", "automation", "orchestration"],
    "dam": ["database activity monitoring", " dam "],
    "pam": ["privileged access management", " pam "],
    "ztna": ["ztna", "zero trust network access", "secure access"],
    "edr": ["edr", "endpoint detection", "endpoint response"],
    "swg": ["secure web gateway", " swg ", "web proxy"],
    "email_security": ["email security", "mail gateway", "secure email gateway"],
}

SECTION_HEADING_TERMS = {
    "firewall": ["virtual firewall", "router cum firewall", "router-cum-firewall", "control centre firewalls", "firewall (ngfw)", "next generation firewall", " ngfw "],
    "anti_ddos": ["anti ddos", "anti-ddos", "ddos", "ddos protection", "ddos mitigation", "distributed denial"],
    "waf": ["virtual web application firewall", "web application firewall", "application firewall", " waf "],
    "ndr": ["network detection and response", " ndr "],
    "nips": ["virtual network intrusion prevention", "network intrusion prevention system", " nips "],
    "anti_apt": ["anti apt", "anti-apt", "advanced persistent threat", "sandbox"],
    "ssl_offloader": ["ssl offloader", "ssl offload", "ssl visibility"],
    "siem": [
        "siem",
        "log analytics",
        "log management",
        "centralized log management",
        "security information and event management",
    ],
    "soar": ["soar", "automation", "orchestration"],
    "dam": ["database activity monitoring", " dam "],
    "pam": ["privileged access management", " pam "],
    "ztna": ["ztna", "zero trust network access"],
    "edr": ["edr", "endpoint detection and response"],
    "swg": ["secure web gateway", " swg "],
    "email_security": ["email security", "secure email gateway"],
}

SPEC_SECTION_MARKERS = [
    "technical specifications",
    "minimum specifications",
    "annexure",
    "compliance (yes / no)",
    "minimum specification",
    "type 1",
    "type 2",
    "type 3",
    "gbps)",
]

OPERATIONAL_SCOPE_MARKERS = [
    "maintain",
    "monitor",
    "respond to alerts",
    "patch",
    "ensure compliance",
    "generate alerts",
    "audit logs",
    "activity",
]

SOFTWARE_PLATFORM_TYPES = {"siem", "soar", "dam", "pam", "edr", "email_security", "ztna", "swg"}

EXPLICIT_PLATFORM_TERMS = {
    "siem": [
        "siem",
        "log management",
        "centralized log management",
        "security information and event management",
    ],
    "soar": ["soar", "security orchestration"],
    "dam": ["database activity monitoring", " dam "],
    "pam": ["privileged access management", " pim/pam ", " pam "],
    "edr": ["endpoint detection and response", " edr "],
    "email_security": ["email security", "secure email gateway", "mail gateway"],
    "ztna": ["ztna", "zero trust network access"],
    "swg": ["secure web gateway", " swg "],
}

INTERFACE_PATTERNS = {
    "1GE": [r"\b1\s*g(?:e|bps|igabit)?\b", r"\b1000\s*mbps\b"],
    "10GE": [r"\b10\s*g(?:e|bps|igabit)?\b"],
    "25GE": [r"\b25\s*g(?:e|bps|igabit)?\b"],
    "40GE": [r"\b40\s*g(?:e|bps|igabit)?\b"],
    "100GE": [r"\b100\s*g(?:e|bps|igabit)?\b"],
    "400GE": [r"\b400\s*g(?:e|bps|igabit)?\b"],
}

ACTIVE_HARDWARE_FIELDS = [
    "min_throughput_gbps",
    "clean_traffic_gbps",
    "max_mitigation_throughput_gbps",
    "ssl_bulk_throughput_gbps",
    "ssl_inspection_throughput_gbps",
    "concurrent_sessions",
    "new_connections_per_second",
    "events_per_second",
    "flows_per_minute",
    "protected_endpoints",
    "licensed_users",
    "mailboxes",
    "data_sources",
]


def compact_extracted_page_text(page) -> str:
    """Extract selectable text using text, block and word layouts."""
    parts: list[str] = []
    for mode in ("text", "blocks"):
        try:
            raw = page.get_text(mode, sort=True)
        except Exception:
            raw = ""
        if mode == "blocks" and isinstance(raw, list):
            raw = "\n".join(str(block[4]) for block in raw if len(block) > 4 and block[4])
        if isinstance(raw, str) and raw.strip():
            parts.append(raw)
    try:
        words = page.get_text("words")
    except Exception:
        words = []
    if words:
        rows: dict[int, list[tuple[float, str]]] = {}
        for word in words:
            if len(word) < 5:
                continue
            y_bucket = int(round(float(word[1]) / 3.0))
            rows.setdefault(y_bucket, []).append((float(word[0]), str(word[4])))
        word_lines = []
        for _, row in sorted(rows.items()):
            word_lines.append(" ".join(text for _, text in sorted(row)))
        if word_lines:
            parts.append("\n".join(word_lines))
    seen = set()
    lines = []
    for part in parts:
        for line in str(part).splitlines():
            line = compact_line(line)
            if not line or line in seen:
                continue
            seen.add(line)
            lines.append(line)
    return "\n".join(lines)


def ocr_page_text(page, zoom: float = 2.0) -> tuple[str, str]:
    """Return OCR text for a page when optional OCR dependencies are available."""
    try:
        import pytesseract
        from PIL import Image
    except Exception as exc:
        return "", f"OCR dependencies are not installed: {exc}"
    try:
        import fitz

        configured_tesseract = str(os.getenv("TESSERACT_CMD", "")).strip()
        common_locations = [
            Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Tesseract-OCR" / "tesseract.exe",
            Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Tesseract-OCR" / "tesseract.exe",
            Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Tesseract-OCR" / "tesseract.exe",
        ]
        tesseract_executable = configured_tesseract or shutil.which("tesseract") or next(
            (str(path) for path in common_locations if path.exists()),
            "",
        )
        if not tesseract_executable:
            return "", "OCR failed: Tesseract executable was not found. Set TESSERACT_CMD or install Tesseract OCR."
        pytesseract.pytesseract.tesseract_cmd = tesseract_executable

        matrix = fitz.Matrix(zoom, zoom)
        pix = page.get_pixmap(matrix=matrix, alpha=False)
        image = Image.frombytes("RGB", [pix.width, pix.height], pix.samples)
        text = pytesseract.image_to_string(image)
        return text or "", ""
    except Exception as exc:
        return "", f"OCR failed: {exc}"


def apply_ocr_fallback(document, pages: list[dict]) -> tuple[list[dict], dict]:
    """OCR sparse pages when the normal extractor cannot recover enough text.

    OCR is optional because Windows machines also need the Tesseract executable.
    The app records status either way so users know whether OCR actually ran.
    """
    quality = pdf_text_quality(pages)
    status = {
        "attempted": False,
        "pages_ocr_processed": 0,
        "pages_improved": 0,
        "message": "OCR not needed; selectable text quality is sufficient.",
    }
    if not quality.get("low_text_pdf"):
        return pages, status
    if str(os.getenv("DISABLE_PDF_OCR", "")).lower() in {"1", "true", "yes"}:
        status["message"] = "OCR skipped because DISABLE_PDF_OCR is set."
        return pages, status
    max_pages = int(os.getenv("PDF_OCR_MAX_PAGES", "40"))
    status["attempted"] = True
    status["message"] = "OCR attempted on sparse pages."
    last_error = ""
    updated = [dict(page) for page in pages]
    sparse = [index for index, page in enumerate(updated) if len(str(page.get("text", "")).strip()) < 80]
    if not sparse:
        sparse = list(range(min(len(updated), max_pages)))
    for index in sparse[:max_pages]:
        text, error = ocr_page_text(document.load_page(index))
        if error:
            last_error = error
            break
        status["pages_ocr_processed"] += 1
        if len(text.strip()) > len(str(updated[index].get("text", "")).strip()):
            updated[index]["text"] = text
            updated[index]["ocr_applied"] = True
            status["pages_improved"] += 1
    if last_error:
        status["message"] = last_error
    return updated, status


def pdf_text_quality(pages: list[dict]) -> dict:
    page_count = len(pages)
    chars_by_page = [len(str(page.get("text", "")).strip()) for page in pages]
    total_chars = sum(chars_by_page)
    text_pages = sum(1 for count in chars_by_page if count >= 40)
    sparse_pages = sum(1 for count in chars_by_page if count < 40)
    ocr_pages = sum(1 for page in pages if page.get("ocr_applied"))
    low_text = page_count > 0 and (total_chars < max(1200, page_count * 40) or text_pages < max(1, page_count // 10))
    return {
        "page_count": page_count,
        "total_text_characters": total_chars,
        "pages_with_selectable_text": text_pages,
        "sparse_pages": sparse_pages,
        "ocr_pages": ocr_pages,
        "low_text_pdf": low_text,
        "ocr_recommended": low_text and ocr_pages == 0,
    }


def extract_pages(pdf_path: Path) -> list[dict]:
    import fitz

    document = fitz.open(pdf_path)
    pages = []
    for page_index in range(document.page_count):
        page = document.load_page(page_index)
        pages.append({"page": page_index + 1, "text": compact_extracted_page_text(page)})
    pages, ocr_status = apply_ocr_fallback(document, pages)
    if pages:
        pages[0]["_ocr_status"] = ocr_status
    return pages


def compact_line(line: str) -> str:
    return re.sub(r"\s+", " ", line).strip()


def extract_candidate_lines(pages: list[dict]) -> list[dict]:
    candidates = []
    seen = set()
    for page in pages:
        lines = [compact_line(raw_line) for raw_line in page["text"].splitlines()]
        for line_index, line in enumerate(lines):
            if not line:
                continue
            searchable = f" {line.lower()} "
            if any(keyword in searchable for keyword in KEYWORDS):
                for context_index in range(max(0, line_index - 2), min(len(lines), line_index + 8)):
                    context_line = lines[context_index]
                    if not context_line:
                        continue
                    key = (page["page"], context_index, context_line)
                    if key in seen:
                        continue
                    seen.add(key)
                    candidates.append({"page": page["page"], "line": context_index, "text": context_line})
    return candidates


def parse_numeric_phrase(value: str) -> float | None:
    text = value.lower().replace(",", "")
    match = re.search(r"(\d+(?:\.\d+)?)\s*(million|m|lakh|lac|k)?", text)
    if not match:
        return None
    number = float(match.group(1))
    suffix = match.group(2) or ""
    if suffix in {"million", "m"}:
        number *= 1_000_000
    elif suffix in {"lakh", "lac"}:
        number *= 100_000
    elif suffix == "k":
        number *= 1_000
    return number


def parse_throughput_gbps(value: str) -> float | None:
    text = value.lower().replace(",", "")
    match = re.search(r"(\d+(?:\.\d+)?)\s*(tbps|tbit|gbps|gbit|mbps|mbit|g)\b", text)
    if not match:
        return None
    number = float(match.group(1))
    unit = match.group(2)
    if unit in {"mbps", "mbit"}:
        return number / 1000
    if unit in {"tbps", "tbit"}:
        return number * 1000
    return number


def compact_blob(candidates: list[dict], start: int, size: int) -> str:
    return " ".join(item["text"].lower() for item in candidates[start : start + size])


def first_value_after(candidates: list[dict], words: list[str], value_pattern: str, window: int = 10) -> str | None:
    compiled_value = re.compile(value_pattern, re.IGNORECASE)
    for index, candidate in enumerate(candidates):
        text = candidate["text"].lower()
        if not any(word in text for word in words):
            continue
        for next_candidate in candidates[index : index + window]:
            next_text = next_candidate["text"]
            if compiled_value.search(next_text):
                return next_text
    return None


def first_value_after_terms(candidates: list[dict], terms: list[str], value_pattern: str, label_window: int = 8, value_window: int = 16) -> str | None:
    compiled_value = re.compile(value_pattern, re.IGNORECASE)
    for index in range(len(candidates)):
        label_blob = " ".join(item["text"].lower() for item in candidates[index : index + label_window])
        if not all(term in label_blob for term in terms):
            continue
        for next_candidate in candidates[index : index + value_window]:
            if compiled_value.search(next_candidate["text"]):
                return next_candidate["text"]
    return None


def best_value_after_terms(
    candidates: list[dict],
    terms: list[str],
    value_pattern: str,
    label_window: int = 8,
    value_window: int = 18,
    page_hint_words: list[str] | None = None,
) -> tuple[str | None, int | None]:
    compiled_value = re.compile(value_pattern, re.IGNORECASE)
    best: tuple[int, str | None, int | None] = (-1, None, None)
    for index in range(len(candidates)):
        window_items = candidates[index : index + label_window]
        label_blob = ""
        label_end_offset: int | None = None
        for offset, item in enumerate(window_items):
            label_blob = f"{label_blob} {item['text'].lower()}".strip()
            if all(term in label_blob for term in terms):
                label_end_offset = offset
                break
        if label_end_offset is None:
            continue
        score = len(terms) * 4
        if page_hint_words and any(word in label_blob for word in page_hint_words):
            score += 5
        if "minimum" in label_blob or "required" in label_blob:
            score += 3
        if "offered by" in label_blob or "contractor" in label_blob:
            score += 1
        search_start = index + label_end_offset
        for next_candidate in candidates[search_start : index + value_window]:
            if compiled_value.search(next_candidate["text"]):
                if score > best[0]:
                    best = (score, next_candidate["text"], next_candidate.get("page"))
                break
    return best[1], best[2]


def find_metric_gbps(candidates: list[dict], term_sets: list[list[str]], hints: list[str] | None = None) -> float:
    for terms in term_sets:
        value_text, _ = best_value_after_terms(
            candidates,
            terms,
            r"\d+(?:\.\d+)?\s*(tbps|tbit|gbps|gbit|mbps|mbit|g)\b",
            page_hint_words=hints,
        )
        value = parse_throughput_gbps(value_text or "")
        if value is not None:
            return value
    return 0.0


def find_metric_int(
    candidates: list[dict],
    term_sets: list[list[str]],
    hints: list[str] | None = None,
    min_value: int = 1000,
) -> int:
    value_pattern = (
        r"(\d{1,3}(?:,\d{2,3})+|\d+(?:\.\d+)?\s*(million|m|lakh|lac|k))"
        if min_value >= 1000
        else r"(\d{1,3}(?:,\d{2,3})+|\d+(?:\.\d+)?\s*(million|m|lakh|lac|k)?)"
    )
    for terms in term_sets:
        value_text, _ = best_value_after_terms(
            candidates,
            terms,
            value_pattern,
            page_hint_words=hints,
        )
        value = parse_numeric_phrase(value_text or "")
        if value and value >= min_value:
            return int(value)
    return 0


def infer_hardware_type(candidates: list[dict]) -> str:
    blob = " ".join(candidate["text"].lower() for candidate in candidates)
    scores = {}
    for hardware_type, terms in HARDWARE_TYPE_TERMS.items():
        scores[hardware_type] = sum(blob.count(term) for term in terms)
    winner = max(scores, key=scores.get)
    return winner if scores[winner] > 0 else "firewall"


def relevant_hardware_types(candidates: list[dict]) -> list[str]:
    blob = f" {' '.join(candidate['text'].lower() for candidate in candidates)} "
    found = [
        hardware_type
        for hardware_type, terms in SECTION_HEADING_TERMS.items()
        if any(term in blob for term in terms)
    ]
    return found or [infer_hardware_type(candidates)]


def page_blob(candidates: list[dict], page: int, extra_pages: int = 0) -> str:
    return " ".join(
        candidate.get("text", "").lower()
        for candidate in candidates
        if page <= int(candidate.get("page") or 0) <= page + extra_pages
    )


def section_page_score(candidates: list[dict], hardware_type: str, page: int) -> int:
    terms = SECTION_HEADING_TERMS.get(hardware_type, HARDWARE_TYPE_TERMS.get(hardware_type, []))
    blob = page_blob(candidates, page, 1)
    if not blob:
        return -999
    term_hits = sum(blob.count(term) for term in terms)
    if hardware_type in SOFTWARE_PLATFORM_TYPES:
        term_hits = sum(blob.count(term) for term in EXPLICIT_PLATFORM_TERMS.get(hardware_type, []))
    if term_hits <= 0:
        return -999
    score = term_hits * 8
    if any(marker in blob for marker in SPEC_SECTION_MARKERS):
        score += 18
    if re.search(r"\d+(?:\.\d+)?\s*(tbps|gbps|gbit|mbps|g)\b", blob):
        score += 12
    if "minimum" in blob or "required" in blob:
        score += 8
    if "compliance" in blob:
        score += 4
    score -= min(30, 6 * sum(blob.count(marker) for marker in OPERATIONAL_SCOPE_MARKERS))
    return score


def section_candidates(candidates: list[dict], hardware_type: str, page_window: int = 10) -> list[dict]:
    terms = SECTION_HEADING_TERMS.get(hardware_type, HARDWARE_TYPE_TERMS.get(hardware_type, []))
    heading_pages: list[int] = []
    max_page = max((int(candidate.get("page") or 0) for candidate in candidates), default=0)
    for candidate in candidates:
        page = int(candidate.get("page") or 0)
        text = f" {candidate.get('text', '').lower()} "
        # Ignore table-of-contents hits near the front of long RFP PDFs.
        if max_page > 40 and page < 20:
            continue
        if any(term in text for term in terms):
            heading_pages.append(page)

    if not heading_pages:
        return [] if max_page > 20 else candidates

    if max_page > 20:
        scored_pages = [(section_page_score(candidates, hardware_type, page), page) for page in sorted(set(heading_pages))]
        scored_pages = [(score, page) for score, page in scored_pages if score > 0]
        if not scored_pages:
            return []
        _, start = max(scored_pages)
        end = start + page_window
    else:
        start = min(heading_pages)
        end = max(heading_pages) + page_window
    scoped = [
        candidate
        for candidate in candidates
        if start <= int(candidate.get("page") or 0) <= end
    ]
    return scoped or candidates


def section_windows(candidates: list[dict], hardware_type: str, page_window: int = 5, max_sections: int = 8) -> list[list[dict]]:
    terms = SECTION_HEADING_TERMS.get(hardware_type, HARDWARE_TYPE_TERMS.get(hardware_type, []))
    max_page = max((int(candidate.get("page") or 0) for candidate in candidates), default=0)
    pages = sorted(
        {
            int(candidate.get("page") or 0)
            for candidate in candidates
            if not (max_page > 40 and int(candidate.get("page") or 0) < 20)
            and any(term in f" {candidate.get('text', '').lower()} " for term in terms)
        }
    )
    scored = sorted(
        [(section_page_score(candidates, hardware_type, page), page) for page in pages],
        reverse=True,
    )
    windows = []
    used_ranges: list[tuple[int, int]] = []
    for score, page in scored:
        if score <= 0:
            continue
        start, end = page, page + page_window - 1
        if any(not (end < used_start or start > used_end) for used_start, used_end in used_ranges):
            continue
        scoped = [candidate for candidate in candidates if start <= int(candidate.get("page") or 0) <= end]
        if scoped:
            windows.append(scoped)
            used_ranges.append((start, end))
        if len(windows) >= max_sections:
            break
    return windows


def build_firewall_profiles(candidates: list[dict]) -> list[dict]:
    profiles = []
    for scoped in section_windows(candidates, "firewall"):
        requirement = build_firewall_requirement(scoped)
        active_count = sum(1 for value in requirement["mandatory_minimums"].values() if float(value or 0) > 0)
        firewall_specific = any(
            float(requirement["mandatory_minimums"].get(field) or 0) > 0
            for field in ["firewall_throughput_gbps", "threat_prevention_throughput_gbps", "ips_throughput_gbps"]
        )
        if active_count == 0 or not firewall_specific:
            continue
        heading = next((item["text"] for item in scoped if "firewall" in item["text"].lower()), "Firewall section")
        profiles.append(
            {
                "label": heading[:160],
                "page": scoped[0].get("page"),
                "mandatory_minimums": requirement["mandatory_minimums"],
                "required_interfaces": requirement.get("required_interfaces", []),
                "required_certifications": requirement.get("required_certifications", []),
                "active_metric_count": active_count,
            }
        )
    return profiles


def firewall_profile_to_hardware_requirement(profile: dict) -> dict:
    """Convert a firewall profile into the common hardware requirement shape."""
    minimums = profile.get("mandatory_minimums", {})
    return {
        "hardware_type": "firewall",
        "min_throughput_gbps": float(
            minimums.get("firewall_throughput_gbps")
            or minimums.get("threat_prevention_throughput_gbps")
            or 0
        ),
        "clean_traffic_gbps": 0,
        "max_mitigation_throughput_gbps": 0,
        "ssl_bulk_throughput_gbps": 0,
        "ssl_inspection_throughput_gbps": 0,
        "concurrent_sessions": int(minimums.get("concurrent_sessions") or 0),
        "new_connections_per_second": int(minimums.get("new_sessions_per_second") or 0),
        "required_interfaces": profile.get("required_interfaces", []),
        "required_certifications": profile.get("required_certifications", []),
        "trusted_only": True,
        "ha_required": True,
        "support_in_india": True,
        "allow_partial_recommendation": True,
    }


def build_hardware_profiles(candidates: list[dict], hardware_type: str) -> list[dict]:
    """Extract separate named RFP line-item profiles for one hardware family."""
    if hardware_type == "firewall":
        return [
            {
                **profile,
                "hardware_type": hardware_type,
                "requirement": firewall_profile_to_hardware_requirement(profile),
            }
            for profile in build_firewall_profiles(candidates)
        ]

    profiles = []
    for index, scoped in enumerate(section_windows(candidates, hardware_type, page_window=8, max_sections=10), start=1):
        requirement = build_hardware_requirement(scoped, hardware_type)
        score, rankable, functional_section = hardware_requirement_strength(requirement, scoped, hardware_type)
        if not (rankable or functional_section):
            continue
        if functional_section and not rankable:
            for field in ACTIVE_HARDWARE_FIELDS:
                requirement[field] = 0
        requirement["hardware_type"] = hardware_type
        requirement["allow_partial_recommendation"] = True
        requirement["functional_requirement_only"] = bool(functional_section and not rankable)
        requirement["section_candidate_count"] = len(scoped)
        terms = SECTION_HEADING_TERMS.get(hardware_type, HARDWARE_TYPE_TERMS.get(hardware_type, []))
        label_text = next(
            (
                str(item.get("text", "")).strip()
                for item in scoped
                if re.search(r"\btype\s*[- ]?[a-z0-9ivx]+\b", str(item.get("text", "")).lower())
                or any(term in f" {str(item.get('text', '')).lower()} " for term in terms)
            ),
            f"{hardware_type.replace('_', ' ').title()} Type {index}",
        )
        profiles.append(
            {
                "label": label_text[:160],
                "page": scoped[0].get("page"),
                "hardware_type": hardware_type,
                "requirement": requirement,
                "active_metric_count": len(active_hardware_fields(requirement)),
                "section_score": score,
            }
        )
    return profiles


def merge_firewall_profiles(profiles: list[dict], fallback: dict) -> dict:
    if not profiles:
        return fallback
    merged = dict(fallback)
    minimums = dict(fallback.get("mandatory_minimums", {}))
    for field in [
        "firewall_throughput_gbps",
        "threat_prevention_throughput_gbps",
        "ips_throughput_gbps",
        "vpn_throughput_gbps",
        "concurrent_sessions",
        "new_sessions_per_second",
    ]:
        minimums[field] = max(float(profile["mandatory_minimums"].get(field) or 0) for profile in profiles)
        if field in {"concurrent_sessions", "new_sessions_per_second"}:
            minimums[field] = int(minimums[field])
    interfaces = sorted({item for profile in profiles for item in profile.get("required_interfaces", [])})
    certifications = sorted({item for profile in profiles for item in profile.get("required_certifications", [])})
    merged["mandatory_minimums"] = minimums
    merged["required_interfaces"] = interfaces if len(interfaces) <= 2 else []
    merged["required_certifications"] = certifications if len(certifications) <= 1 else []
    merged["firewall_profiles"] = profiles
    merged["review_note"] = (
        "Multiple firewall sections were extracted. The main recommendation uses the most stringent sizing values found across profiles."
    )
    return merged


def section_has_procurement_spec_context(candidates: list[dict], hardware_type: str) -> bool:
    if not candidates:
        return False
    blob = " ".join(candidate["text"].lower() for candidate in candidates[:80])
    has_metric = bool(re.search(r"\d+(?:\.\d+)?\s*(tbps|gbps|gbit|mbps|g)\b", blob))
    has_spec_marker = any(marker in blob for marker in SPEC_SECTION_MARKERS)
    has_term = any(term in blob for term in HARDWARE_TYPE_TERMS.get(hardware_type, []))
    if hardware_type in SOFTWARE_PLATFORM_TYPES:
        explicit_term = any(term in blob for term in EXPLICIT_PLATFORM_TERMS.get(hardware_type, []))
        platform_metric = bool(
            re.search(r"\b(eps|events per second|users|endpoints|mailboxes|gb/day|gb per day|logs per second)\b", blob)
        )
        return explicit_term and has_spec_marker and platform_metric
    operational_hits = sum(blob.count(marker) for marker in OPERATIONAL_SCOPE_MARKERS)
    if has_term and has_metric and has_spec_marker:
        return True
    if has_term and has_metric and operational_hits <= 2:
        return True
    return False


def software_platform_section_strength(candidates: list[dict], hardware_type: str) -> bool:
    """Return True for real platform specification sections without numeric sizing.

    Long RFPs often specify SOAR/PAM/EDR/ZTNA/SIEM with functional clauses
    instead of Gbps. We should rank those sections, while still ignoring weak
    one-line integration mentions such as "integrate with SIEM/SOAR".
    """
    if hardware_type not in SOFTWARE_PLATFORM_TYPES:
        return False
    if not candidates:
        return False
    terms = EXPLICIT_PLATFORM_TERMS.get(hardware_type, HARDWARE_TYPE_TERMS.get(hardware_type, []))
    blob = " ".join(candidate.get("text", "").lower() for candidate in candidates[:140])
    term_hits = sum(blob.count(term) for term in terms)
    strong_heading = any(
        phrase in blob
        for phrase in [
            "detailed specifications of",
            "detailed specification of",
            "technical specifications of",
            "technical specification of",
            "minimum specifications",
            "minimum specification",
        ]
    ) and term_hits > 0
    requirement_language_hits = sum(blob.count(word) for word in [" shall ", " must ", " should ", " capability ", " integration "])
    weak_integration_only = term_hits <= 2 and "integrate with" in blob and not strong_heading
    if weak_integration_only:
        return False
    return strong_heading or (term_hits >= 3 and requirement_language_hits >= 3)


def functional_section_strength(candidates: list[dict], hardware_type: str) -> bool:
    """Detect real functional specification sections for any hardware category.

    Numeric sizing is best, but many RFPs specify products by capability clauses.
    This accepts strong specification sections while rejecting casual mentions in
    integrations, incidents, scope text, or severity matrices.
    """
    if hardware_type in SOFTWARE_PLATFORM_TYPES:
        return software_platform_section_strength(candidates, hardware_type)
    if not candidates:
        return False
    terms = SECTION_HEADING_TERMS.get(hardware_type, HARDWARE_TYPE_TERMS.get(hardware_type, []))
    blob = " ".join(candidate.get("text", "").lower() for candidate in candidates[:160])
    term_hits = sum(blob.count(term) for term in terms)
    strong_heading = term_hits > 0 and any(
        phrase in blob
        for phrase in [
            "detailed specifications",
            "detailed specification",
            "technical specifications",
            "technical specification",
            "minimum specifications",
            "minimum specification",
            "compliance (yes / no)",
            "solution requirements",
            "appliance must",
            "solution must",
        ]
    )
    requirement_language_hits = sum(blob.count(word) for word in [" shall ", " must ", " should ", "minimum", "support", "provide"])
    operational_hits = sum(blob.count(marker) for marker in OPERATIONAL_SCOPE_MARKERS)
    severity_noise = "severity" in blob and "alert" in blob and not strong_heading
    return bool(strong_heading and requirement_language_hits >= 2 and operational_hits <= 5 and not severity_noise)


def hardware_requirement_strength(requirement: dict, candidates: list[dict], hardware_type: str) -> tuple[int, bool, bool]:
    has_spec_context = section_has_procurement_spec_context(candidates, hardware_type)
    functional_section = functional_section_strength(candidates, hardware_type)
    rankable = has_rankable_hardware_requirement(requirement, hardware_type) and has_spec_context
    active_count = len(active_hardware_fields(requirement))
    score = 0
    if rankable:
        score += 100 + active_count * 20
    if functional_section:
        score += 80
    if has_spec_context:
        score += 25
    score += min(40, len(candidates) // 12)
    return score, rankable, functional_section


def best_hardware_section_requirement(candidates: list[dict], hardware_type: str) -> tuple[dict, list[dict], bool, bool]:
    windows = section_windows(candidates, hardware_type, page_window=8, max_sections=10)
    fallback = section_candidates(candidates, hardware_type)
    if fallback:
        windows.append(fallback)
    if not windows and max((int(candidate.get("page") or 0) for candidate in candidates), default=0) <= 20:
        windows.append(candidates)
    best_req: dict | None = None
    best_scoped: list[dict] = []
    best_rankable = False
    best_functional = False
    best_score = -1
    for scoped in windows:
        requirement = build_hardware_requirement(scoped, hardware_type)
        score, rankable, functional_section = hardware_requirement_strength(requirement, scoped, hardware_type)
        if score > best_score:
            best_req = requirement
            best_scoped = scoped
            best_rankable = rankable
            best_functional = functional_section
            best_score = score
    if best_req is None:
        scoped = fallback or []
        best_req = build_hardware_requirement(scoped, hardware_type)
        best_scoped = scoped
        _, best_rankable, best_functional = hardware_requirement_strength(best_req, scoped, hardware_type)
    return best_req, best_scoped, best_rankable, best_functional


def active_hardware_fields(requirement: dict) -> list[str]:
    return [field for field in ACTIVE_HARDWARE_FIELDS if float(requirement.get(field) or 0) > 0]


def has_active_hardware_requirement(requirement: dict) -> bool:
    return bool(active_hardware_fields(requirement) or requirement.get("required_interfaces"))


def has_rankable_hardware_requirement(requirement: dict, hardware_type: str) -> bool:
    """Return True only when the section has a meaningful sizing metric for its own hardware type."""
    if hardware_type == "anti_ddos":
        return any(
            float(requirement.get(field) or 0) > 0
            for field in ("min_throughput_gbps", "clean_traffic_gbps", "max_mitigation_throughput_gbps")
        )
    if hardware_type in {"waf", "ssl_offloader"}:
        return any(
            float(requirement.get(field) or 0) > 0
            for field in ("min_throughput_gbps", "ssl_bulk_throughput_gbps")
        )
    if hardware_type == "nips":
        return any(
            float(requirement.get(field) or 0) > 0
            for field in ("min_throughput_gbps", "ssl_inspection_throughput_gbps")
        )
    if hardware_type in {"firewall", "ndr", "anti_apt"}:
        return float(requirement.get("min_throughput_gbps") or 0) > 0
    if hardware_type in {"siem", "soar", "dam", "pam", "ztna", "edr", "swg", "email_security"}:
        return bool(active_hardware_fields(requirement))
    return has_active_hardware_requirement(requirement)


def detect_interfaces(candidates: list[dict]) -> list[str]:
    interface_lines = []
    for index, candidate in enumerate(candidates):
        text = candidate["text"].lower()
        if any(term in text for term in ["interface", "interfaces", "port", "ports", "sfp", "qsfp"]):
            interface_lines.extend(item["text"].lower() for item in candidates[index : index + 3])
    blob = " ".join(interface_lines)
    interfaces = []
    for label, patterns in INTERFACE_PATTERNS.items():
        if any(re.search(pattern, blob, re.IGNORECASE) for pattern in patterns):
            interfaces.append(label)
    return interfaces


def detect_certifications(candidates: list[dict]) -> list[str]:
    blob = " ".join(candidate["text"].lower() for candidate in candidates)
    certifications = []
    if "common criteria" in blob or " eal" in f" {blob}":
        certifications.append("Common Criteria")
    if "fips" in blob:
        certifications.append("FIPS")
    if "icsa" in blob:
        certifications.append("ICSA")
    if "iec 62443" in blob:
        certifications.append("IEC 62443")
    return certifications


def draft_required_interfaces(candidates: list[dict]) -> list[str]:
    interfaces = detect_interfaces(candidates)
    # Long RFP sections often list all supported port families as options. Do not
    # turn a broad option list into a mandatory "must have every speed" filter.
    return interfaces if len(interfaces) <= 2 else []


def draft_required_certifications(candidates: list[dict]) -> list[str]:
    certifications = detect_certifications(candidates)
    # Certification text in RFPs is commonly generic bidder/OEM compliance text.
    # Keep narrow single-cert requirements mandatory; broader lists stay evidence.
    return certifications if len(certifications) <= 1 else []


def find_first_number_near(candidates: list[dict], words: list[str]) -> float | None:
    for candidate in candidates:
        text = candidate["text"].lower()
        if any(word in text for word in words):
            match = re.search(r"(\d+(?:\.\d+)?)\s*(gbps|gbit|mbps|mbit|g)", text)
            if not match:
                nearby = first_value_after(candidates, [text], r"\d+(?:\.\d+)?\s*(gbps|gbit|mbps|mbit|g)")
                match = re.search(r"(\d+(?:\.\d+)?)\s*(gbps|gbit|mbps|mbit|g)", nearby or "", re.IGNORECASE)
                if not match:
                    continue
            value = float(match.group(1))
            unit = match.group(2)
            if unit in {"mbps", "mbit"}:
                value = value / 1000
            return value
    return None


def find_first_integer_near(candidates: list[dict], words: list[str]) -> int | None:
    for index, candidate in enumerate(candidates):
        text = candidate["text"].lower().replace(",", "")
        if any(word in text for word in words):
            for next_candidate in candidates[index : index + 10]:
                value = parse_numeric_phrase(next_candidate["text"])
                if value and value >= 1000:
                    return int(value)
    return None



def metric_values_after_terms(candidates: list[dict], terms: list[str], value_pattern: str, label_window: int = 10, value_window: int = 20) -> list[str]:
    compiled_value = re.compile(value_pattern, re.IGNORECASE)
    values: list[str] = []
    seen = set()
    for index in range(len(candidates)):
        label_blob = ""
        label_end_offset: int | None = None
        for offset, item in enumerate(candidates[index : index + label_window]):
            label_blob = f"{label_blob} {item['text'].lower()}".strip()
            if all(term in label_blob for term in terms):
                label_end_offset = offset
                break
        if label_end_offset is None:
            continue
        for next_candidate in candidates[index + label_end_offset : index + value_window]:
            text = next_candidate["text"]
            if compiled_value.search(text):
                key = (next_candidate.get("page"), text)
                if key not in seen:
                    seen.add(key)
                    values.append(text)
                break
    return values


def best_throughput_value_after_terms(candidates: list[dict], terms: list[str], prefer_smallest: bool = False) -> float:
    values = metric_values_after_terms(
        candidates,
        terms,
        r"\d+(?:\.\d+)?\s*(tbps|tbit|gbps|gbit|mbps|mbit|g)\b",
        label_window=10,
        value_window=22,
    )
    parsed = [parse_throughput_gbps(value) for value in values]
    parsed = [value for value in parsed if value is not None and value > 0]
    if not parsed:
        return 0.0
    return min(parsed) if prefer_smallest else parsed[0]


def best_integer_value_after_terms(candidates: list[dict], terms: list[str]) -> int:
    values = metric_values_after_terms(
        candidates,
        terms,
        r"(\d{1,3}(?:,\d{2,3})+|\d+(?:\.\d+)?\s*(million|m|lakh|lac|k))",
        label_window=10,
        value_window=22,
    )
    parsed = [parse_numeric_phrase(value) for value in values]
    parsed = [value for value in parsed if value is not None and value >= 1000]
    return int(parsed[0]) if parsed else 0

def ot_soc_control_centre_firewall_requirement(candidates: list[dict]) -> dict | None:
    blob = " ".join(candidate["text"].lower() for candidate in candidates)
    if "control centre firewalls" not in blob and "control center firewalls" not in blob:
        return None
    if not all(term in blob for term in ["minimum", "threat", "prevention", "throughput"]):
        return None

    vpn = best_throughput_value_after_terms(candidates, ["minimum", "ipsec", "vpn", "throughput"])
    threat = best_throughput_value_after_terms(candidates, ["minimum", "threat", "prevention", "throughput"], prefer_smallest=True)
    sessions_value = best_integer_value_after_terms(candidates, ["minimum", "concurrent", "sessions"])
    new_sessions_value = best_integer_value_after_terms(candidates, ["minimum", "new", "sessions", "second"])

    interfaces = []
    if "1 gbps" in blob or "1gbps" in blob:
        interfaces.append("1GE")
    if "10 gbps" in blob or "10gbps" in blob:
        interfaces.append("10GE")

    return {
        "name": "Draft requirement extracted from OT-SOC Control Centre Firewall sizing table",
        "category": "any",
        "mandatory_minimums": {
            "firewall_throughput_gbps": 0,
            "threat_prevention_throughput_gbps": threat,
            "ips_throughput_gbps": threat,
            "vpn_throughput_gbps": vpn,
            "concurrent_sessions": int(sessions_value),
            "new_sessions_per_second": int(new_sessions_value),
        },
        "mandatory_booleans": {
            "ha_supported": True,
            "support_in_india": True,
        },
        "required_interfaces": interfaces,
        "required_certifications": ["Common Criteria"],
        "preferred": {
            "price_band": "any",
            "centralized_management": True,
            "logging": True,
            "reporting": True,
        },
        "review_note": (
            "Extracted from the OT-SOC Control Centre Firewall Type-I/II/III sizing table. "
            "Firewall-only throughput was not separately stated, so the app uses the combined threat-prevention/IPS sizing values."
        ),
        "detected_hardware_type": "firewall",
        "extraction_confidence": "High",
    }


def build_firewall_requirement(candidates: list[dict]) -> dict:
    firewall = find_metric_gbps(candidates, [["firewall", "throughput"]], ["firewall", "sizing", "performance"])
    if not firewall:
        ngfw_text, _ = best_value_after_terms(
            candidates,
            ["ngfw", "throughput"],
            r"\d+(?:\.\d+)?\s*(tbps|tbit|gbps|gbit|mbps|mbit|g)\b",
            page_hint_words=["firewall", "sizing", "performance"],
        )
        if ngfw_text and not any(term in ngfw_text.lower() for term in ["threat prevention", "ngtp", "threat protection"]):
            firewall = parse_throughput_gbps(ngfw_text) or 0.0
    threat = find_metric_gbps(candidates, [["threat", "prevention", "throughput"], ["ngtp", "throughput"]], ["firewall", "threat"])
    ips = find_metric_gbps(candidates, [["ips", "throughput"], ["intrusion", "prevention", "throughput"]], ["ips", "firewall"])
    vpn = find_metric_gbps(candidates, [["ipsec", "vpn", "throughput"], ["vpn", "throughput"]], ["vpn", "firewall"])
    sessions = find_metric_int(candidates, [["concurrent", "sessions"], ["maximum", "sessions"]], ["firewall", "sizing"])
    new_sessions = find_metric_int(candidates, [["new", "sessions", "second"], ["connections", "second"]], ["firewall", "sizing"])

    blob = " ".join(candidate["text"].lower() for candidate in candidates)
    return {
        "name": "Draft requirement extracted from PDF - review before use",
        "category": "any",
        "mandatory_minimums": {
            "firewall_throughput_gbps": firewall,
            "threat_prevention_throughput_gbps": threat,
            "ips_throughput_gbps": ips,
            "vpn_throughput_gbps": vpn,
            "concurrent_sessions": sessions,
            "new_sessions_per_second": new_sessions,
        },
        "mandatory_booleans": {
            "ha_supported": "high availability" in blob or " ha " in f" {blob} ",
            "support_in_india": True,
        },
        "required_interfaces": draft_required_interfaces(candidates),
        "required_certifications": draft_required_certifications(candidates),
        "preferred": {
            "price_band": "any",
            "centralized_management": "centralized management" in blob or "management" in blob,
            "logging": "logging" in blob or "syslog" in blob or " log " in f" {blob} ",
            "reporting": "reporting" in blob or "report" in blob,
        },
        "review_note": "Draft extracted from PDF. Review values before final procurement ranking.",
        "extraction_confidence": "Medium",
    }


def build_hardware_requirement(candidates: list[dict], hardware_type: str) -> dict:
    primary = 0.0
    clean = 0.0
    mitigation = 0.0
    ssl_bulk = 0.0
    ssl_inspection = 0.0
    events_per_second = 0
    flows_per_minute = 0
    protected_endpoints = 0
    licensed_users = 0
    mailboxes = 0
    data_sources = 0

    if hardware_type == "anti_ddos":
        clean = find_metric_gbps(candidates, [["clean", "traffic"], ["clean", "throughput"]], ["ddos", "mitigation"])
        mitigation = find_metric_gbps(
            candidates,
            [["mitigation", "throughput"], ["mitigation", "capacity"], ["ddos", "throughput"], ["ddos", "capacity"]],
            ["ddos", "mitigation"],
        )
        primary = clean or mitigation
    elif hardware_type in {"waf", "ssl_offloader"}:
        primary = find_metric_gbps(candidates, [["application", "throughput"], ["l7", "throughput"], ["waf", "throughput"]], ["waf", "application"])
        ssl_bulk = find_metric_gbps(candidates, [["ssl", "throughput"], ["ssl", "bulk"], ["tls", "throughput"]], ["ssl", "waf"])
        primary = primary or ssl_bulk
    elif hardware_type == "nips":
        primary = find_metric_gbps(candidates, [["ips", "throughput"], ["inspection", "throughput"], ["nips", "throughput"]], ["ips", "nips"])
        ssl_inspection = find_metric_gbps(candidates, [["ssl", "inspection"], ["tls", "inspection"]], ["ips", "ssl"])
    elif hardware_type == "ndr":
        primary = find_metric_gbps(candidates, [["traffic", "throughput"], ["sensor", "throughput"], ["ndr", "throughput"]], ["ndr", "network"])
    elif hardware_type == "anti_apt":
        primary = find_metric_gbps(candidates, [["sandbox", "throughput"], ["anti", "apt", "throughput"], ["malware", "analysis", "throughput"]], ["sandbox", "anti-apt"])
    elif hardware_type in {"siem", "soar", "dam", "pam", "ztna", "edr", "swg", "email_security"}:
        primary = find_metric_gbps(
            candidates,
            [["throughput"], ["ingestion"], ["traffic"], ["users"], ["events"]],
            HARDWARE_TYPE_TERMS.get(hardware_type, []),
        )
        events_per_second = find_metric_int(candidates, [["events", "per", "second"], ["eps"], ["logs", "per", "second"]], min_value=1)
        flows_per_minute = find_metric_int(candidates, [["flows", "per", "minute"], ["fpm"]], min_value=1)
        protected_endpoints = find_metric_int(candidates, [["endpoints"], ["endpoint", "devices"]], min_value=1)
        licensed_users = find_metric_int(candidates, [["licensed", "users"], ["concurrent", "users"], ["users"]], min_value=1)
        mailboxes = find_metric_int(candidates, [["mailboxes"], ["email", "accounts"]], min_value=1)
        data_sources = find_metric_int(candidates, [["data", "sources"], ["log", "sources"], ["integrations"]], min_value=1)

    if hardware_type == "firewall":
        firewall_req = build_firewall_requirement(candidates)
        primary = (
            firewall_req["mandatory_minimums"].get("firewall_throughput_gbps")
            or firewall_req["mandatory_minimums"].get("threat_prevention_throughput_gbps")
            or 0
        )
        sessions = int(firewall_req["mandatory_minimums"].get("concurrent_sessions") or 0)
        new_connections = int(firewall_req["mandatory_minimums"].get("new_sessions_per_second") or 0)
    else:
        sessions = find_metric_int(candidates, [["concurrent", "sessions"], ["maximum", "sessions"], ["devices"]])
        new_connections = find_metric_int(candidates, [["new", "connections", "second"], ["new", "sessions", "second"], ["connections", "second"]])

    blob = " ".join(candidate["text"].lower() for candidate in candidates)
    functional_requirement_only = functional_section_strength(candidates, hardware_type) and not any(
        value > 0
        for value in [
            primary,
            clean,
            mitigation,
            ssl_bulk,
            ssl_inspection,
            sessions,
            new_connections,
            events_per_second,
            flows_per_minute,
            protected_endpoints,
            licensed_users,
            mailboxes,
            data_sources,
        ]
    )

    return {
        "hardware_type": hardware_type,
        "min_throughput_gbps": primary,
        "clean_traffic_gbps": clean,
        "max_mitigation_throughput_gbps": mitigation,
        "ssl_bulk_throughput_gbps": ssl_bulk,
        "ssl_inspection_throughput_gbps": ssl_inspection,
        "concurrent_sessions": sessions,
        "new_connections_per_second": new_connections,
        "events_per_second": events_per_second,
        "flows_per_minute": flows_per_minute,
        "protected_endpoints": protected_endpoints,
        "licensed_users": licensed_users,
        "mailboxes": mailboxes,
        "data_sources": data_sources,
        "required_interfaces": draft_required_interfaces(candidates),
        "trusted_only": True,
        "ha_required": "high availability" in blob or " ha " in f" {blob} ",
        "support_in_india": True,
        "api_required": " api " in f" {blob} " or "rest api" in blob,
        "functional_requirement_only": functional_requirement_only,
    }


def build_draft_requirement(candidates: list[dict]) -> dict:
    is_long_rfp = max((int(candidate.get("page") or 0) for candidate in candidates), default=0) > 20
    hardware_types = relevant_hardware_types(candidates)
    is_multi_hardware_rfp = len(hardware_types) > 1
    ot_soc_requirement = ot_soc_control_centre_firewall_requirement(candidates)
    if ot_soc_requirement:
        scoped = section_candidates(candidates, "firewall")
        hardware_req = build_hardware_requirement(scoped, "firewall")
        hardware_req["allow_partial_recommendation"] = True
        hardware_req["min_throughput_gbps"] = ot_soc_requirement["mandatory_minimums"]["threat_prevention_throughput_gbps"]
        hardware_req["concurrent_sessions"] = ot_soc_requirement["mandatory_minimums"]["concurrent_sessions"]
        hardware_req["new_connections_per_second"] = ot_soc_requirement["mandatory_minimums"]["new_sessions_per_second"]
        ot_soc_requirement["hardware_requirements"] = {"firewall": hardware_req}
        raw_firewall_profiles = build_firewall_profiles(candidates)
        firewall_profiles = build_hardware_profiles(candidates, "firewall")
        if raw_firewall_profiles:
            ot_soc_requirement["firewall_profiles"] = [
                dict(profile)
                for profile in raw_firewall_profiles
            ]
        if firewall_profiles:
            ot_soc_requirement["hardware_profiles"] = {"firewall": firewall_profiles}
        ot_soc_requirement["allow_partial_recommendation"] = True
        return ot_soc_requirement

    inferred_hardware_type = infer_hardware_type(candidates)
    detected_hardware_type = inferred_hardware_type
    scoped_candidates = section_candidates(candidates, detected_hardware_type)
    draft = build_firewall_requirement(scoped_candidates if detected_hardware_type == "firewall" else candidates)
    if detected_hardware_type == "firewall" and is_long_rfp:
        draft = merge_firewall_profiles(build_firewall_profiles(candidates), draft)
    hardware_requirements = {}
    hardware_profiles: dict[str, list[dict]] = {}
    section_scores: dict[str, int] = {}
    ignored_hardware_types = []
    for hardware_type in hardware_types:
        hardware_requirement, scoped, rankable_section, functional_section = best_hardware_section_requirement(candidates, hardware_type)
        section_score, _, _ = hardware_requirement_strength(hardware_requirement, scoped, hardware_type)
        if hardware_type == "firewall" and draft.get("firewall_profiles"):
            hardware_requirement["min_throughput_gbps"] = (
                draft["mandatory_minimums"].get("firewall_throughput_gbps")
                or draft["mandatory_minimums"].get("threat_prevention_throughput_gbps")
                or hardware_requirement.get("min_throughput_gbps", 0)
            )
            hardware_requirement["concurrent_sessions"] = draft["mandatory_minimums"].get("concurrent_sessions", 0)
            hardware_requirement["new_connections_per_second"] = draft["mandatory_minimums"].get("new_sessions_per_second", 0)
            rankable_section = True
        hardware_requirement["allow_partial_recommendation"] = is_long_rfp or is_multi_hardware_rfp
        if rankable_section or functional_section:
            hardware_requirement["functional_requirement_only"] = bool(
                hardware_requirement.get("functional_requirement_only") or functional_section
            )
            if functional_section:
                # Functional sections are valid RFP sections, but numeric values
                # near them can be page numbers, counts, EPS, or unrelated values.
                # Keep the recommendation feature/evidence based unless the
                # extractor found a true hardware sizing section.
                if not rankable_section:
                    for field in ACTIVE_HARDWARE_FIELDS:
                        hardware_requirement[field] = 0
            if hardware_type in SOFTWARE_PLATFORM_TYPES:
                hardware_requirement["required_interfaces"] = []
            hardware_requirement["allow_partial_recommendation"] = True
            hardware_requirement["section_candidate_count"] = len(scoped)
            hardware_requirements[hardware_type] = hardware_requirement
            section_scores[hardware_type] = section_score
            profiles = build_hardware_profiles(candidates, hardware_type)
            if profiles:
                hardware_profiles[hardware_type] = profiles
        else:
            ignored_hardware_types.append(hardware_type)

    if hardware_requirements:
        detected_hardware_type = max(
            hardware_requirements,
            key=lambda hardware_type: (
                section_scores.get(hardware_type, 0),
                hardware_type == inferred_hardware_type,
            ),
        )

    draft["detected_hardware_type"] = detected_hardware_type
    draft["hardware_requirements"] = hardware_requirements or {
        detected_hardware_type: build_hardware_requirement(scoped_candidates, detected_hardware_type)
    }
    if draft.get("firewall_profiles") and "firewall" not in hardware_profiles:
        firewall_profiles = build_hardware_profiles(candidates, "firewall")
        if firewall_profiles:
            hardware_profiles["firewall"] = firewall_profiles
    draft["hardware_profiles"] = hardware_profiles
    draft["ignored_hardware_types"] = ignored_hardware_types
    draft["allow_partial_recommendation"] = True
    if scoped_candidates != candidates:
        draft["review_note"] = (
            "Draft extracted from a long RFP using section-aware parsing. "
            "Only nearby lines from the detected hardware section were used for mandatory sizing."
        )
    if detected_hardware_type != "firewall":
        draft["review_note"] = (
            f"Detected {detected_hardware_type.replace('_', ' ')} requirement. "
            "Firewall fields are included only when firewall-like values were also present."
        )
    return draft


def extraction_section_report(candidates: list[dict], draft: dict | None = None) -> list[dict]:
    """Score every mentioned hardware section for explainable extraction QA."""
    rows = []
    mentioned = relevant_hardware_types(candidates) if candidates else []
    usable = set((draft or {}).get("hardware_requirements", {}).keys())
    ignored = set((draft or {}).get("ignored_hardware_types", []))
    for hardware_type in mentioned:
        requirement, scoped, rankable, functional = best_hardware_section_requirement(candidates, hardware_type)
        active = active_hardware_fields(requirement)
        score, _, _ = hardware_requirement_strength(requirement, scoped, hardware_type)
        if hardware_type in usable:
            status = "Usable"
            reason = "Numeric specification section" if rankable else "Functional specification section"
        elif hardware_type in ignored:
            status = "Ignored"
            reason = "Weak mention/no usable specification section"
        elif rankable or functional:
            status = "Candidate"
            reason = "Potential section found but not promoted"
        else:
            status = "Weak mention"
            reason = "Mentioned in text but no strong RFP requirement found"
        first_page = min((int(item.get("page") or 0) for item in scoped), default=None)
        last_page = max((int(item.get("page") or 0) for item in scoped), default=None)
        sample = " | ".join(item.get("text", "")[:120] for item in scoped[:3])
        confidence = "High" if score >= 120 else "Medium" if score >= 80 else "Low" if score >= 30 else "Very low"
        rows.append(
            {
                "hardware_type": hardware_type,
                "status": status,
                "confidence": confidence,
                "score": score,
                "reason": reason,
                "rankable_numeric": bool(rankable),
                "functional_section": bool(functional),
                "active_fields": active,
                "section_candidate_count": len(scoped),
                "first_page": first_page,
                "last_page": last_page,
                "sample": sample,
            }
        )
    return sorted(rows, key=lambda row: (row["status"] != "Usable", -row["score"], row["hardware_type"]))


def extraction_readiness_score(diagnostics: dict) -> dict:
    section_rows = diagnostics.get("section_report", [])
    detected = len(diagnostics.get("detected_hardware_types", []))
    usable = len(diagnostics.get("usable_hardware_types", []))
    candidates = int(diagnostics.get("candidate_lines", 0) or 0)
    low_text = bool(diagnostics.get("pdf_text_quality", {}).get("low_text_pdf"))
    score = 0
    if candidates > 0:
        score += 25
    if detected:
        score += 20
    if usable:
        score += min(35, 10 + usable * 8)
    high_conf = sum(1 for row in section_rows if row.get("status") == "Usable" and row.get("confidence") in {"High", "Medium"})
    score += min(15, high_conf * 5)
    if low_text:
        score -= 25
    if detected and usable == 0:
        score = min(score, 35)
    score = max(0, min(100, score))
    if score >= 80:
        label = "Production review ready"
    elif score >= 60:
        label = "Usable with review"
    elif score >= 35:
        label = "Weak extraction - review manually"
    else:
        label = "Not ready - OCR/manual input needed"
    return {"score": score, "label": label, "detected_sections": detected, "usable_sections": usable}


def extraction_diagnostics(candidates: list[dict], draft: dict) -> dict:
    pages = sorted({int(candidate.get("page") or 0) for candidate in candidates})
    hardware_types = relevant_hardware_types(candidates)
    active_firewall_metrics = [
        field
        for field, value in draft.get("mandatory_minimums", {}).items()
        if parse_numeric_phrase(str(value)) or (isinstance(value, (int, float)) and value > 0)
    ]
    hardware_summary = []
    for hardware_type, requirement in draft.get("hardware_requirements", {}).items():
        active = active_hardware_fields(requirement)
        hardware_summary.append(
            {
                "hardware_type": hardware_type,
                "active_fields": active,
                "required_interfaces": requirement.get("required_interfaces", []),
                "allow_partial_recommendation": bool(requirement.get("allow_partial_recommendation")),
                "functional_requirement_only": bool(requirement.get("functional_requirement_only")),
            }
        )
    hardware_profile_summary = [
        {
            "hardware_type": hardware_type,
            "profile_count": len(profiles),
            "profiles": [
                {
                    "label": profile.get("label", ""),
                    "page": profile.get("page", ""),
                    "active_metric_count": profile.get("active_metric_count", 0),
                }
                for profile in profiles
            ],
        }
        for hardware_type, profiles in draft.get("hardware_profiles", {}).items()
    ]
    warnings = []
    usable_hardware_types = sorted(draft.get("hardware_requirements", {}).keys())
    if draft.get("detected_hardware_type") == "firewall" and active_firewall_metrics and "firewall" not in usable_hardware_types:
        usable_hardware_types.append("firewall")
        usable_hardware_types = sorted(set(usable_hardware_types))
    ignored_hardware_types = sorted(
        set(draft.get("ignored_hardware_types", []))
        | (set(hardware_types) - set(usable_hardware_types))
    )
    ignored_hardware_types = [item for item in ignored_hardware_types if item not in usable_hardware_types]
    pdf_quality = draft.get("_pdf_text_quality", {}) if isinstance(draft, dict) else {}
    ocr_status = draft.get("_ocr_status", {}) if isinstance(draft, dict) else {}
    if not candidates:
        warnings.append("No selectable text was extracted. OCR may be required for scanned PDFs.")
    elif pdf_quality.get("low_text_pdf"):
        warnings.append(
            "The PDF appears image-heavy or poorly selectable: only "
            f"{pdf_quality.get('total_text_characters', 0)} text characters were recovered across "
            f"{pdf_quality.get('page_count', 0)} pages. Run OCR or upload a searchable PDF for final scoring."
        )
    if ocr_status and ocr_status.get("attempted") and ocr_status.get("message"):
        warnings.append(
            f"OCR status: {ocr_status.get('message')} "
            f"Processed {ocr_status.get('pages_ocr_processed', 0)} page(s), improved {ocr_status.get('pages_improved', 0)}."
        )
    if len(hardware_types) > 1:
        warnings.append("Multiple hardware sections detected; review each extracted section before final procurement use.")
    if ignored_hardware_types:
        warnings.append(
            "Ignored weak hardware mentions without usable sizing: "
            + ", ".join(str(item).replace("_", " ") for item in ignored_hardware_types)
            + "."
        )
    if len(active_firewall_metrics) < 4 and draft.get("detected_hardware_type") == "firewall":
        warnings.append("Fewer than four firewall sizing metrics were extracted; recommendation is a draft best-fit.")
    if len(draft.get("required_interfaces", [])) > 2:
        warnings.append("Many interface speeds detected; they may be optional line items rather than mandatory requirements.")
    section_report = extraction_section_report(candidates, draft)
    diagnostic_payload = {
        "candidate_lines": len(candidates),
        "pdf_text_quality": pdf_quality,
        "ocr_status": ocr_status,
        "page_count_with_hits": len(pages),
        "first_hit_page": pages[0] if pages else None,
        "last_hit_page": pages[-1] if pages else None,
        "detected_hardware_types": hardware_types,
        "usable_hardware_types": usable_hardware_types,
        "ignored_hardware_types": ignored_hardware_types,
        "detected_primary_type": draft.get("detected_hardware_type"),
        "active_firewall_metrics": active_firewall_metrics,
        "hardware_summary": hardware_summary,
        "hardware_profile_summary": hardware_profile_summary,
        "section_report": section_report,
        "warnings": warnings,
    }
    diagnostic_payload["readiness"] = extraction_readiness_score(diagnostic_payload)
    return diagnostic_payload


def main() -> None:
    parser = argparse.ArgumentParser(description="Create a draft ranker requirement JSON from any firewall specification PDF.")
    parser.add_argument("pdf", type=Path, help="Path to the requirement/specification PDF")
    parser.add_argument("--output", type=Path, default=Path("data/custom_requirement_from_pdf.json"))
    parser.add_argument("--candidates-output", type=Path, default=Path("data/custom_requirement_candidates.json"))
    args = parser.parse_args()

    pages = extract_pages(args.pdf)
    candidates = extract_candidate_lines(pages)
    draft = build_draft_requirement(candidates)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(draft, indent=2), encoding="utf-8")
    args.candidates_output.write_text(json.dumps(candidates, indent=2), encoding="utf-8")

    print(f"Read PDF: {args.pdf}")
    print(f"Found {len(candidates)} candidate requirement lines")
    print(f"Draft requirement saved to: {args.output}")
    print(f"Candidate lines saved to: {args.candidates_output}")
    print("Important: open the draft requirement JSON and correct values before ranking.")


if __name__ == "__main__":
    main()
