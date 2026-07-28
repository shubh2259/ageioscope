from __future__ import annotations

import argparse
import json
from pathlib import Path

from audit_log import write_audit_event
from security_controls import cleanup_retained_files


APP_DIR = Path(__file__).resolve().parent


def main() -> None:
    parser = argparse.ArgumentParser(description="Delete expired AegisScope generated artifacts.")
    parser.add_argument("--days", type=int, default=None, help="Override ARTIFACT_RETENTION_DAYS for this run.")
    args = parser.parse_args()
    result = cleanup_retained_files(
        [APP_DIR / "outputs", APP_DIR / "extracted_text"],
        retention_days=args.days,
    )
    write_audit_event("artifact_retention_cleanup", result, user="retention-job")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
