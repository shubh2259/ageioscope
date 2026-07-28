from __future__ import annotations

import hashlib
import json
import os
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


AUDIT_DIR = Path(__file__).resolve().parent / "audit_logs"
AUDIT_PATH = AUDIT_DIR / "audit_log.jsonl"
AUDIT_LOCK_PATH = AUDIT_DIR / "audit_log.lock"
GENESIS_HASH = "0" * 64
_THREAD_LOCK = threading.Lock()


def _canonical(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode("utf-8")


def _hash_payload(payload: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(payload)).hexdigest()


@contextmanager
def _file_lock() -> Iterator[None]:
    AUDIT_DIR.mkdir(parents=True, exist_ok=True)
    with AUDIT_LOCK_PATH.open("a+b") as lock_file:
        lock_file.seek(0, os.SEEK_END)
        if lock_file.tell() == 0:
            lock_file.write(b"0")
            lock_file.flush()
        lock_file.seek(0)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(lock_file.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                lock_file.seek(0)
                msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def _actor_context(user: str | None) -> tuple[str, list[str], str]:
    if user:
        return user, [], "explicit"
    try:
        from auth import current_identity

        identity = current_identity()
        return identity.username, list(identity.roles), identity.auth_method
    except Exception:
        return "system", [], "system"


def _last_chain_hash() -> str:
    if not AUDIT_PATH.exists():
        return GENESIS_HASH
    for line in reversed(AUDIT_PATH.read_text(encoding="utf-8", errors="replace").splitlines()):
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if event.get("event_hash"):
            return str(event["event_hash"])
    return GENESIS_HASH


def write_audit_event(action: str, detail: dict[str, Any] | None = None, user: str | None = None) -> Path:
    actor, roles, auth_method = _actor_context(user)
    AUDIT_DIR.mkdir(parents=True, exist_ok=True)
    with _THREAD_LOCK, _file_lock():
        payload = {
            "schema_version": 2,
            "event_id": str(uuid.uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "actor": actor,
            "roles": roles,
            "auth_method": auth_method,
            "action": str(action),
            "detail": detail or {},
            "previous_hash": _last_chain_hash(),
        }
        payload["event_hash"] = _hash_payload(payload)
        with AUDIT_PATH.open("a", encoding="utf-8", newline="\n") as file:
            file.write(json.dumps(payload, ensure_ascii=True, default=str) + "\n")
            file.flush()
            os.fsync(file.fileno())
    return AUDIT_PATH


def read_audit_events(limit: int = 200) -> list[dict[str, Any]]:
    if not AUDIT_PATH.exists():
        return []
    lines = AUDIT_PATH.read_text(encoding="utf-8", errors="replace").splitlines()[-max(1, limit):]
    events = []
    for line in lines:
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            events.append({"action": "corrupt_audit_line", "detail": {"line_sha256": hashlib.sha256(line.encode()).hexdigest()}})
    return events


def verify_audit_chain(path: Path | None = None) -> dict[str, Any]:
    target = path or AUDIT_PATH
    if not target.exists():
        return {"valid": True, "events": 0, "chained_events": 0, "legacy_events": 0, "errors": []}
    previous = GENESIS_HASH
    errors: list[str] = []
    chained = 0
    legacy = 0
    chain_started = False
    for line_number, line in enumerate(target.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            errors.append(f"Line {line_number}: invalid JSON")
            continue
        if not event.get("event_hash"):
            legacy += 1
            if chain_started:
                errors.append(f"Line {line_number}: unchained event appears after hash-chain activation")
            continue
        chained += 1
        chain_started = True
        claimed = str(event.get("event_hash"))
        hash_input = dict(event)
        hash_input.pop("event_hash", None)
        if str(event.get("previous_hash")) != previous:
            errors.append(f"Line {line_number}: previous hash mismatch")
        if _hash_payload(hash_input) != claimed:
            errors.append(f"Line {line_number}: event hash mismatch")
        previous = claimed
    total = chained + legacy + sum(1 for error in errors if "invalid JSON" in error)
    return {"valid": not errors, "events": total, "chained_events": chained, "legacy_events": legacy, "errors": errors}
