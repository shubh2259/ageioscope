
from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from catalog_trust import canonical_official_url, trusted_catalog_record

APP_DIR = Path(__file__).resolve().parent
DB_PATH = APP_DIR / "product_databases" / "catalog_index.sqlite3"
PRODUCTS_PATH = APP_DIR / "data" / "products_seed.json"
OFFICIAL_PRODUCTS_PATH = APP_DIR / "data" / "official_open_products.json"
HARDWARE_PATH = APP_DIR / "data" / "security_hardware_catalog.json"
SQLITE_BUSY_TIMEOUT_MS = 60_000
_CATALOG_WRITE_LOCK = threading.RLock()

def load_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def normalize(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip().lower()


def trusted_record(row: dict[str, Any]) -> bool:
    return trusted_catalog_record(row)


def canonicalize_record(row: dict[str, Any]) -> dict[str, Any]:
    source_url = str(row.get("source_url") or "").strip()
    canonical_url = canonical_official_url(source_url)
    if canonical_url == source_url:
        return row
    updated = dict(row)
    updated["source_url"] = canonical_url
    updated["source_url_migrated_from"] = source_url
    return updated


def firewall_products() -> list[dict[str, Any]]:
    rows = []
    seen = set()
    for catalog in (load_json(PRODUCTS_PATH, []), load_json(OFFICIAL_PRODUCTS_PATH, [])):
        for row in catalog:
            key = (normalize(row.get("manufacturer")), normalize(row.get("model")))
            if key in seen:
                continue
            rows.append(canonicalize_record(row))
            seen.add(key)
    return rows


def hardware_products() -> list[dict[str, Any]]:
    return [canonicalize_record(row) for row in load_json(HARDWARE_PATH, [])]


def primary_value(kind: str, row: dict[str, Any]) -> float:
    fields = ["primary_throughput_gbps"] if kind == "hardware" else [
        "firewall_throughput_gbps",
        "threat_prevention_throughput_gbps",
        "ips_throughput_gbps",
    ]
    values = []
    for field in fields:
        try:
            values.append(float(row.get(field) or 0))
        except (TypeError, ValueError):
            values.append(0.0)
    return max(values or [0.0])


def row_search_text(kind: str, row: dict[str, Any]) -> str:
    parts = [kind, row.get("manufacturer"), row.get("model"), row.get("hardware_type"), row.get("category"), row.get("deployment_mode"), row.get("source_url"), row.get("evidence"), row.get("notes")]
    return " ".join(str(part or "") for part in parts)


def connect(path: Path | None = None) -> sqlite3.Connection:
    path = Path(path or DB_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=SQLITE_BUSY_TIMEOUT_MS / 1000)
    conn.row_factory = sqlite3.Row
    conn.execute(f"PRAGMA busy_timeout = {SQLITE_BUSY_TIMEOUT_MS}")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    with _CATALOG_WRITE_LOCK:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS catalog_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                hardware_type TEXT,
                manufacturer TEXT NOT NULL,
                model TEXT NOT NULL,
                trusted INTEGER NOT NULL,
                review_status TEXT,
                extraction_confidence TEXT,
                source_url TEXT,
                primary_value REAL NOT NULL,
                row_json TEXT NOT NULL,
                search_text TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_catalog_kind_type ON catalog_records(kind, hardware_type)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_catalog_trusted ON catalog_records(trusted)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_catalog_vendor_model ON catalog_records(manufacturer, model)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_catalog_primary ON catalog_records(primary_value)")
        try:
            conn.execute("CREATE VIRTUAL TABLE IF NOT EXISTS catalog_fts USING fts5(manufacturer, model, search_text, content='catalog_records', content_rowid='id')")
        except sqlite3.OperationalError as exc:
            if "fts5" not in str(exc).lower():
                raise
        conn.commit()


def rebuild_catalog_index() -> dict[str, Any]:
    started = time.time()
    with _CATALOG_WRITE_LOCK:
        conn = connect()
        try:
            init_db(conn)
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM catalog_records")
            try:
                conn.execute("DELETE FROM catalog_fts")
            except sqlite3.OperationalError as exc:
                if "no such table" not in str(exc).lower():
                    raise
            inserted = 0
            for kind, rows in (("firewall", firewall_products()), ("hardware", hardware_products())):
                for row in rows:
                    record = (
                        kind,
                        row.get("hardware_type") if kind == "hardware" else "firewall",
                        str(row.get("manufacturer") or "Unknown"),
                        str(row.get("model") or "Unknown"),
                        1 if trusted_record(row) else 0,
                        str(row.get("review_status") or ""),
                        str(row.get("extraction_confidence") or ""),
                        str(row.get("source_url") or ""),
                        primary_value(kind, row),
                        json.dumps(row, ensure_ascii=False),
                        row_search_text(kind, row),
                        int(time.time()),
                    )
                    cur = conn.execute(
                        """
                        INSERT INTO catalog_records
                        (kind, hardware_type, manufacturer, model, trusted, review_status, extraction_confidence, source_url, primary_value, row_json, search_text, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        record,
                    )
                    try:
                        conn.execute(
                            "INSERT INTO catalog_fts(rowid, manufacturer, model, search_text) VALUES (?, ?, ?, ?)",
                            (cur.lastrowid, record[2], record[3], record[10]),
                        )
                    except sqlite3.OperationalError as exc:
                        if "no such table" not in str(exc).lower():
                            raise
                    inserted += 1
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
    return {"rows_indexed": inserted, "seconds": round(time.time() - started, 2), "db_path": str(DB_PATH)}


def catalog_counts() -> dict[str, Any]:
    conn = connect()
    init_db(conn)
    rows = [dict(row) for row in conn.execute("SELECT kind, hardware_type, trusted, COUNT(*) AS count FROM catalog_records GROUP BY kind, hardware_type, trusted")]
    conn.close()
    return {"rows": rows, "db_path": str(DB_PATH)}




def ensure_catalog_index() -> dict[str, Any]:
    with _CATALOG_WRITE_LOCK:
        conn = connect()
        try:
            init_db(conn)
            count = conn.execute("SELECT COUNT(*) FROM catalog_records").fetchone()[0]
        finally:
            conn.close()
        if count == 0:
            return rebuild_catalog_index()
        return {"rows_indexed": count, "db_path": str(DB_PATH), "reused": True}


def load_catalog_rows(
    *,
    kind: str,
    hardware_type: str = "",
    trust_view: str = "Trusted only",
    limit: int = 0,
) -> list[dict[str, Any]]:
    ensure_catalog_index()
    conn = connect()
    init_db(conn)
    clauses = ["kind = ?"]
    params: list[Any] = [kind]
    if hardware_type and hardware_type != "All":
        clauses.append("hardware_type = ?")
        params.append(hardware_type)
    if trust_view == "Trusted only":
        clauses.append("trusted = 1")
    elif trust_view == "Research / needs review":
        clauses.append("trusted = 0")
    where = " AND ".join(clauses)
    sql = f"SELECT row_json FROM catalog_records WHERE {where} ORDER BY trusted DESC, primary_value DESC, manufacturer, model"
    if limit and limit > 0:
        sql += " LIMIT ?"
        params.append(int(limit))
    rows = [json.loads(row["row_json"]) for row in conn.execute(sql, params)]
    conn.close()
    return rows


def search_catalog_records(
    *,
    kind: str = "hardware",
    hardware_type: str = "",
    query: str = "",
    trust_view: str = "All rows",
    page: int = 1,
    page_size: int = 100,
) -> dict[str, Any]:
    conn = connect()
    init_db(conn)
    clauses = ["kind = ?"]
    params: list[Any] = [kind]
    if hardware_type and hardware_type != "All":
        clauses.append("hardware_type = ?")
        params.append(hardware_type)
    if trust_view == "Trusted only":
        clauses.append("trusted = 1")
    elif trust_view == "Research / needs review":
        clauses.append("trusted = 0")
    if query.strip():
        terms = [term for term in re.split(r"\s+", query.strip()) if term]
        for term in terms:
            clauses.append("search_text LIKE ?")
            params.append(f"%{term}%")
    where = " AND ".join(clauses)
    total = conn.execute(f"SELECT COUNT(*) FROM catalog_records WHERE {where}", params).fetchone()[0]
    page_size = max(10, min(int(page_size), 500))
    max_page = max(1, (total + page_size - 1) // page_size)
    page = max(1, min(int(page), max_page))
    offset = (page - 1) * page_size
    rows = [dict(row) for row in conn.execute(
        f"""
        SELECT id, kind, hardware_type, manufacturer, model, trusted, review_status,
               extraction_confidence, source_url, primary_value
        FROM catalog_records
        WHERE {where}
        ORDER BY trusted DESC, primary_value DESC, manufacturer, model
        LIMIT ? OFFSET ?
        """,
        params + [page_size, offset],
    )]
    conn.close()
    return {"rows": rows, "total": total, "page": page, "page_size": page_size, "max_page": max_page}


def record_by_id(record_id: int) -> dict[str, Any] | None:
    conn = connect()
    init_db(conn)
    row = conn.execute("SELECT * FROM catalog_records WHERE id = ?", (record_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def promote_record_to_verified_catalog(record_id: int, *, primary_value_gbps: float, reviewer_notes: str = "") -> dict[str, Any]:
    record = record_by_id(record_id)
    if not record:
        return {"promoted": False, "reason": "Record id not found."}
    row = json.loads(record["row_json"])
    row["review_status"] = "Reviewed"
    row["extraction_confidence"] = "Medium"
    row["verification_status"] = "Official source reviewed"
    row["evidence"] = (str(row.get("evidence") or "") + " Manual verification completed in SQLite workflow. " + reviewer_notes).replace("Vendor confirmation required.", "")
    if record["kind"] == "hardware":
        row["primary_throughput_gbps"] = primary_value_gbps
        rows = hardware_products()
        key = (normalize(row.get("manufacturer")), normalize(row.get("model")), normalize(row.get("hardware_type")))
        rows = [item for item in rows if (normalize(item.get("manufacturer")), normalize(item.get("model")), normalize(item.get("hardware_type"))) != key]
        rows.append(row)
        write_json(HARDWARE_PATH, rows)
        target = str(HARDWARE_PATH)
    else:
        row["firewall_throughput_gbps"] = primary_value_gbps
        row["threat_prevention_throughput_gbps"] = max(float(row.get("threat_prevention_throughput_gbps") or 0), primary_value_gbps)
        rows = load_json(OFFICIAL_PRODUCTS_PATH, [])
        key = (normalize(row.get("manufacturer")), normalize(row.get("model")))
        rows = [item for item in rows if (normalize(item.get("manufacturer")), normalize(item.get("model"))) != key]
        rows.append(row)
        write_json(OFFICIAL_PRODUCTS_PATH, rows)
        target = str(OFFICIAL_PRODUCTS_PATH)
    rebuild_catalog_index()
    return {"promoted": True, "target_path": target, "row": row}
