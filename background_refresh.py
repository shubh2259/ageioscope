
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

APP_DIR = Path(__file__).resolve().parent
OUTPUT_DIR = APP_DIR / "outputs"
BACKGROUND_STATUS_PATH = OUTPUT_DIR / "background_refresh_status.json"


def write_status(payload: dict[str, Any]) -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    BACKGROUND_STATUS_PATH.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def read_background_status() -> dict[str, Any]:
    if not BACKGROUND_STATUS_PATH.exists():
        return {"status": "not_started"}
    return json.loads(BACKGROUND_STATUS_PATH.read_text(encoding="utf-8"))


def start_background_refresh(limit: int = 25) -> dict[str, Any]:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    log_path = OUTPUT_DIR / "background_catalog_refresh.log"
    cmd = [sys.executable, "catalog_refresh.py", "--limit", str(int(limit))]
    with log_path.open("a", encoding="utf-8") as log:
        proc = subprocess.Popen(cmd, cwd=str(APP_DIR), stdout=log, stderr=log, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    payload = {"status": "running", "pid": proc.pid, "started_at_epoch": int(time.time()), "limit": int(limit), "log_path": str(log_path)}
    write_status(payload)
    return payload
