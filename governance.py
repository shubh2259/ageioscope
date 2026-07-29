from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from audit_log import write_audit_event


APP_DIR = Path(__file__).resolve().parent
GOVERNANCE_DB = APP_DIR / "audit_logs" / "governance.sqlite3"
GOVERNANCE_ARTIFACT_DIR = APP_DIR / "outputs" / "governance_artifacts"
STATUSES = {"Draft", "In Review", "Approved", "Rejected", "Superseded"}
APPROVER_ROLES = {
    "catalog_record": {"catalog_reviewer", "admin"},
    "scm_boq": {"procurement_reviewer", "admin"},
    "recommendation": {"procurement_reviewer", "admin"},
    "rfp_summary": {"procurement_reviewer", "admin"},
    "project": {"procurement_reviewer", "admin"},
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def artifact_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _artifact_path(record_id: str) -> Path:
    if not record_id or any(character not in "0123456789abcdef-" for character in record_id.lower()):
        raise ValueError("Invalid governance record identifier.")
    return GOVERNANCE_ARTIFACT_DIR / f"{record_id}.artifact"


def _persist_artifact(record_id: str, data: bytes) -> Path:
    GOVERNANCE_ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    path = _artifact_path(record_id)
    temporary = path.with_suffix(".artifact.tmp")
    temporary.write_bytes(data)
    temporary.chmod(0o600)
    temporary.replace(path)
    return path


def load_artifact_bytes(record_id: str) -> bytes:
    record = get_review_record(record_id)
    if not record:
        raise KeyError(f"Unknown governance record: {record_id}")
    path = _artifact_path(record_id)
    if not path.exists():
        raise FileNotFoundError("The stored review artifact is missing or has expired.")
    data = path.read_bytes()
    if artifact_sha256(data) != record["artifact_sha256"]:
        raise ValueError("Stored review artifact failed its SHA-256 integrity check.")
    return data


def approval_required() -> bool:
    configured = os.environ.get("REQUIRE_APPROVAL_FOR_EXPORT", "").strip().lower()
    if configured:
        return configured in {"1", "true", "yes"}
    configured_environment = os.environ.get("APP_ENV", "").strip().lower()
    hosted_on_render = bool(os.environ.get("RENDER_SERVICE_ID")) or os.environ.get("RENDER", "").strip().lower() in {"1", "true", "yes"}
    return configured_environment in {"prod", "production"} or hosted_on_render


def _connect() -> sqlite3.Connection:
    GOVERNANCE_DB.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(GOVERNANCE_DB, timeout=30)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA foreign_keys=ON")
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS review_records (
            record_id TEXT PRIMARY KEY,
            artifact_type TEXT NOT NULL,
            artifact_name TEXT NOT NULL,
            artifact_sha256 TEXT NOT NULL,
            status TEXT NOT NULL,
            created_by TEXT NOT NULL,
            created_roles TEXT NOT NULL,
            created_at TEXT NOT NULL,
            submitted_at TEXT,
            reviewed_by TEXT,
            reviewed_at TEXT,
            review_comment TEXT,
            metadata_json TEXT NOT NULL,
            version INTEGER NOT NULL DEFAULT 1
        );
        CREATE INDEX IF NOT EXISTS idx_review_records_sha
            ON review_records(artifact_type, artifact_sha256, created_by);
        CREATE TABLE IF NOT EXISTS review_events (
            event_id TEXT PRIMARY KEY,
            record_id TEXT NOT NULL,
            action TEXT NOT NULL,
            actor TEXT NOT NULL,
            roles TEXT NOT NULL,
            occurred_at TEXT NOT NULL,
            comment TEXT,
            FOREIGN KEY(record_id) REFERENCES review_records(record_id)
        );
        """
    )
    return connection


@contextmanager
def _database():
    connection = _connect()
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _row_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    result = dict(row)
    result["created_roles"] = json.loads(result.get("created_roles") or "[]")
    result["metadata"] = json.loads(result.pop("metadata_json", "{}") or "{}")
    return result


def get_review_record(record_id: str) -> dict[str, Any] | None:
    with _database() as connection:
        return _row_dict(connection.execute("SELECT * FROM review_records WHERE record_id = ?", (record_id,)).fetchone())


def register_artifact(
    artifact_type: str,
    artifact_name: str,
    data: bytes,
    *,
    actor: str,
    roles: Iterable[str] = (),
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    digest = artifact_sha256(data)
    role_list = sorted({str(role) for role in roles})
    with _database() as connection:
        existing = connection.execute(
            """SELECT * FROM review_records
               WHERE artifact_type = ? AND artifact_sha256 = ? AND created_by = ?
               ORDER BY created_at DESC LIMIT 1""",
            (artifact_type, digest, actor),
        ).fetchone()
        if existing and existing["status"] != "Superseded":
            existing_record = _row_dict(existing) or {}
            existing_path = _artifact_path(existing_record["record_id"])
            if not existing_path.exists():
                _persist_artifact(existing_record["record_id"], data)
            return existing_record
        record_id = str(uuid.uuid4())
        now = utc_now()
        connection.execute(
            """INSERT INTO review_records
               (record_id, artifact_type, artifact_name, artifact_sha256, status, created_by,
                created_roles, created_at, metadata_json)
               VALUES (?, ?, ?, ?, 'Draft', ?, ?, ?, ?)""",
            (record_id, artifact_type, artifact_name, digest, actor, json.dumps(role_list), now, json.dumps(metadata or {}, default=str)),
        )
        connection.execute(
            "INSERT INTO review_events VALUES (?, ?, 'created', ?, ?, ?, ?)",
            (str(uuid.uuid4()), record_id, actor, json.dumps(role_list), now, "Artifact registered"),
        )
        _persist_artifact(record_id, data)
    write_audit_event("governance_artifact_registered", {"record_id": record_id, "artifact_type": artifact_type, "sha256": digest})
    return get_review_record(record_id) or {}


def _transition(
    record_id: str,
    target: str,
    *,
    actor: str,
    roles: Iterable[str],
    comment: str = "",
) -> dict[str, Any]:
    if target not in STATUSES:
        raise ValueError(f"Unsupported governance status: {target}")
    role_set = {str(role) for role in roles}
    with _database() as connection:
        row = connection.execute("SELECT * FROM review_records WHERE record_id = ?", (record_id,)).fetchone()
        if not row:
            raise KeyError(f"Unknown governance record: {record_id}")
        current = row["status"]
        allowed = {
            "Draft": {"In Review", "Superseded"},
            "In Review": {"Approved", "Rejected", "Superseded"},
            "Rejected": {"In Review", "Superseded"},
            "Approved": {"Superseded"},
            "Superseded": set(),
        }
        if target not in allowed[current]:
            raise ValueError(f"Cannot move governance record from {current} to {target}.")
        if target in {"Approved", "Rejected"}:
            required_roles = APPROVER_ROLES.get(row["artifact_type"], {"admin"})
            if not role_set.intersection(required_roles):
                raise PermissionError(f"Approval requires one of these roles: {', '.join(sorted(required_roles))}.")
            dual_required = os.environ.get("REQUIRE_DUAL_APPROVAL", "1" if approval_required() else "0").lower() in {"1", "true", "yes"}
            if dual_required and actor == row["created_by"]:
                raise PermissionError("Separation of duties requires a different reviewer to approve this artifact.")
        now = utc_now()
        submitted_at = now if target == "In Review" else row["submitted_at"]
        reviewed_by = actor if target in {"Approved", "Rejected"} else row["reviewed_by"]
        reviewed_at = now if target in {"Approved", "Rejected"} else row["reviewed_at"]
        connection.execute(
            """UPDATE review_records
               SET status = ?, submitted_at = ?, reviewed_by = ?, reviewed_at = ?, review_comment = ?, version = version + 1
               WHERE record_id = ?""",
            (target, submitted_at, reviewed_by, reviewed_at, comment, record_id),
        )
        connection.execute(
            "INSERT INTO review_events VALUES (?, ?, ?, ?, ?, ?, ?)",
            (str(uuid.uuid4()), record_id, target.lower().replace(" ", "_"), actor, json.dumps(sorted(role_set)), now, comment),
        )
    write_audit_event("governance_status_changed", {"record_id": record_id, "from": current, "to": target, "comment": comment})
    return get_review_record(record_id) or {}


def submit_for_review(record_id: str, *, actor: str, roles: Iterable[str], comment: str = "") -> dict[str, Any]:
    return _transition(record_id, "In Review", actor=actor, roles=roles, comment=comment)


def approve_record(record_id: str, *, actor: str, roles: Iterable[str], comment: str = "") -> dict[str, Any]:
    return _transition(record_id, "Approved", actor=actor, roles=roles, comment=comment)


def reject_record(record_id: str, *, actor: str, roles: Iterable[str], comment: str = "") -> dict[str, Any]:
    return _transition(record_id, "Rejected", actor=actor, roles=roles, comment=comment)


def release_allowed(record_id: str | None, data: bytes | None = None) -> tuple[bool, str]:
    if not approval_required():
        return True, "Approval gating is disabled outside production."
    if not record_id:
        return False, "Artifact has not been registered for approval."
    record = get_review_record(record_id)
    if not record:
        return False, "Approval record was not found."
    if record["status"] != "Approved":
        return False, f"Artifact status is {record['status']}; Approved is required."
    try:
        stored_data = load_artifact_bytes(record_id)
    except (FileNotFoundError, ValueError) as exc:
        return False, str(exc)
    if artifact_sha256(stored_data) != record["artifact_sha256"]:
        return False, "Stored review artifact does not match its approved SHA-256."
    if data is not None and artifact_sha256(data) != record["artifact_sha256"]:
        return False, "Artifact bytes changed after review; generate and approve a new version."
    return True, "Artifact is approved and its SHA-256 matches the reviewed version."


def list_review_records(limit: int = 200) -> list[dict[str, Any]]:
    with _database() as connection:
        rows = connection.execute("SELECT * FROM review_records ORDER BY created_at DESC LIMIT ?", (max(1, limit),)).fetchall()
    return [_row_dict(row) or {} for row in rows]
