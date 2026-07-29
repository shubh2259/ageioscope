from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Iterable


PDF_MAGIC = b"%PDF-"
ZIP_MAGIC = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
DEFAULT_ALLOWED_EXTENSIONS = {
    ".pdf",
    ".zip",
    ".xlsx",
    ".xlsm",
    ".xls",
    ".csv",
    ".doc",
    ".docx",
    ".json",
}


class UploadSecurityError(ValueError):
    pass


@dataclass(frozen=True)
class ValidatedUpload:
    original_name: str
    safe_name: str
    extension: str
    size_bytes: int
    sha256: str
    malware_scan: str
    data: bytes


def _env_int(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name, str(default))))
    except ValueError:
        return default


def production_mode() -> bool:
    configured_environment = os.environ.get("APP_ENV", "").strip().lower()
    hosted_on_render = bool(os.environ.get("RENDER_SERVICE_ID")) or os.environ.get("RENDER", "").strip().lower() in {"1", "true", "yes"}
    return configured_environment in {"prod", "production"} or hosted_on_render


def sanitize_filename(name: str) -> str:
    leaf = Path(str(name or "upload").replace("\\", "/")).name
    leaf = re.sub(r"[^A-Za-z0-9._ -]+", "_", leaf).strip(" .")
    return leaf[:180] or "upload"


def _validate_magic(extension: str, data: bytes) -> None:
    prefix = data[:16]
    if extension == ".pdf" and not prefix.startswith(PDF_MAGIC):
        raise UploadSecurityError("The file extension is PDF but the content is not a PDF document.")
    if extension in {".zip", ".xlsx", ".xlsm", ".docx"} and not prefix.startswith(ZIP_MAGIC):
        raise UploadSecurityError(f"The {extension} file does not contain a valid ZIP/Office package signature.")
    if extension in {".xls", ".doc"} and not prefix.startswith(OLE_MAGIC):
        raise UploadSecurityError(f"The {extension} file does not contain a valid legacy Office signature.")
    if extension in {".csv", ".json"} and b"\x00" in data[:8192]:
        raise UploadSecurityError(f"The {extension} upload contains binary content and was rejected.")


def _safe_archive_name(name: str) -> bool:
    normalized = name.replace("\\", "/")
    path = PurePosixPath(normalized)
    return not path.is_absolute() and ".." not in path.parts and not re.match(r"^[A-Za-z]:", normalized)


def _inspect_zip(data: bytes, *, depth: int = 0) -> None:
    max_entries = _env_int("UPLOAD_MAX_ARCHIVE_ENTRIES", 10_000)
    max_uncompressed = _env_int("UPLOAD_MAX_UNCOMPRESSED_MB", 1_024) * 1024 * 1024
    max_ratio = _env_int("UPLOAD_MAX_COMPRESSION_RATIO", 250)
    max_nested_depth = _env_int("UPLOAD_MAX_NESTED_ARCHIVE_DEPTH", 1)
    try:
        with zipfile.ZipFile(_bytes_reader(data)) as archive:
            entries = archive.infolist()
            if len(entries) > max_entries:
                raise UploadSecurityError(f"Archive contains {len(entries)} entries; limit is {max_entries}.")
            total_size = 0
            for entry in entries:
                if not _safe_archive_name(entry.filename):
                    raise UploadSecurityError(f"Archive path traversal was blocked: {entry.filename}")
                if entry.flag_bits & 0x1:
                    raise UploadSecurityError(f"Encrypted archive entry cannot be inspected: {entry.filename}")
                total_size += max(0, int(entry.file_size))
                if total_size > max_uncompressed:
                    raise UploadSecurityError("Archive expands beyond the configured uncompressed-size limit.")
                compressed = max(1, int(entry.compress_size))
                if entry.file_size > 10 * 1024 * 1024 and entry.file_size / compressed > max_ratio:
                    raise UploadSecurityError(f"Suspicious archive compression ratio for: {entry.filename}")
                suffix = Path(entry.filename).suffix.lower()
                if suffix in {".zip", ".xlsx", ".xlsm", ".docx"} and depth < max_nested_depth and entry.file_size <= max_uncompressed:
                    _inspect_zip(archive.read(entry), depth=depth + 1)
    except zipfile.BadZipFile as exc:
        raise UploadSecurityError("The ZIP/Office package is corrupt or truncated.") from exc


def _bytes_reader(data: bytes):
    import io

    return io.BytesIO(data)


def malware_scanner_path() -> str:
    configured = os.environ.get("CLAMSCAN_PATH", "").strip()
    return configured or shutil.which("clamscan") or shutil.which("clamdscan") or ""


def malware_scan(data: bytes, safe_name: str) -> str:
    scanner = malware_scanner_path()
    required = os.environ.get("REQUIRE_MALWARE_SCAN", "").strip().lower() in {"1", "true", "yes"}
    if not scanner:
        if required:
            raise UploadSecurityError("Malware scanning is required, but ClamAV is not available.")
        return "not_configured"
    suffix = Path(safe_name).suffix
    temp_path = ""
    try:
        with tempfile.NamedTemporaryFile(prefix="aegisscope-upload-", suffix=suffix, delete=False) as handle:
            handle.write(data)
            temp_path = handle.name
        completed = subprocess.run(
            [scanner, "--no-summary", temp_path],
            capture_output=True,
            text=True,
            timeout=_env_int("MALWARE_SCAN_TIMEOUT_SECONDS", 90),
            check=False,
        )
        if completed.returncode == 0:
            return "clean"
        if completed.returncode == 1:
            raise UploadSecurityError("Malware scanner rejected the uploaded file.")
        raise UploadSecurityError(f"Malware scanner failed closed (exit {completed.returncode}).")
    except subprocess.TimeoutExpired as exc:
        raise UploadSecurityError("Malware scan timed out; upload was rejected.") from exc
    finally:
        if temp_path:
            Path(temp_path).unlink(missing_ok=True)


def validate_upload(
    name: str,
    data: bytes,
    *,
    allowed_extensions: Iterable[str] | None = None,
    scan_malware: bool = True,
) -> ValidatedUpload:
    if not isinstance(data, (bytes, bytearray)):
        raise UploadSecurityError("Upload data must be bytes.")
    payload = bytes(data)
    safe_name = sanitize_filename(name)
    extension = Path(safe_name).suffix.lower()
    allowed = {str(item).lower() for item in (allowed_extensions or DEFAULT_ALLOWED_EXTENSIONS)}
    if extension not in allowed:
        raise UploadSecurityError(f"File type {extension or '(none)'} is not allowed for this upload.")
    if not payload:
        raise UploadSecurityError("Empty files cannot be processed.")
    max_bytes = _env_int("UPLOAD_MAX_FILE_MB", 200) * 1024 * 1024
    if len(payload) > max_bytes:
        raise UploadSecurityError(f"Upload is larger than the configured {max_bytes // (1024 * 1024)} MB limit.")
    _validate_magic(extension, payload)
    if extension in {".zip", ".xlsx", ".xlsm", ".docx"}:
        _inspect_zip(payload)
    scan_status = malware_scan(payload, safe_name) if scan_malware else "skipped"
    return ValidatedUpload(
        original_name=str(name),
        safe_name=safe_name,
        extension=extension,
        size_bytes=len(payload),
        sha256=hashlib.sha256(payload).hexdigest(),
        malware_scan=scan_status,
        data=payload,
    )


def validate_upload_package(files: Iterable[tuple[str, bytes]]) -> list[ValidatedUpload]:
    validated = [validate_upload(name, data) for name, data in files]
    total_limit = _env_int("UPLOAD_MAX_PACKAGE_MB", 1_024) * 1024 * 1024
    total = sum(item.size_bytes for item in validated)
    if total > total_limit:
        raise UploadSecurityError("The combined upload package exceeds the configured size limit.")
    hashes: set[str] = set()
    for item in validated:
        if item.sha256 in hashes:
            raise UploadSecurityError(f"Duplicate file content detected in package: {item.original_name}")
        hashes.add(item.sha256)
    return validated


def cleanup_retained_files(paths: Iterable[Path], *, retention_days: int | None = None) -> dict[str, int]:
    """Delete expired generated artifacts only when explicitly called by an operator/job."""
    import time

    days = retention_days or _env_int("ARTIFACT_RETENTION_DAYS", 30)
    cutoff = time.time() - days * 86400
    deleted = 0
    scanned = 0
    for root in paths:
        resolved_root = root.resolve()
        if not resolved_root.exists() or not resolved_root.is_dir():
            continue
        for candidate in resolved_root.rglob("*"):
            if not candidate.is_file():
                continue
            scanned += 1
            resolved = candidate.resolve()
            if resolved_root not in resolved.parents:
                continue
            if candidate.stat().st_mtime < cutoff:
                candidate.unlink(missing_ok=True)
                deleted += 1
    return {"scanned": scanned, "deleted": deleted, "retention_days": days}
