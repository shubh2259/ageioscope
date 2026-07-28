from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import catalog_sqlite


def test_concurrent_catalog_initialization_does_not_lock() -> None:
    firewall_row = {
        "manufacturer": "Concurrency Test",
        "model": "FW-1",
        "hardware_type": "firewall",
        "firewall_throughput_gbps": 1,
    }
    hardware_row = {
        "manufacturer": "Concurrency Test",
        "model": "WAF-1",
        "hardware_type": "waf",
        "primary_throughput_gbps": 1,
    }

    with TemporaryDirectory() as temp_dir:
        database_path = Path(temp_dir) / "catalog.sqlite3"
        barrier = threading.Barrier(8)

        def load_rows() -> list[dict]:
            barrier.wait(timeout=10)
            return catalog_sqlite.load_catalog_rows(kind="firewall", trust_view="All rows")

        with (
            patch.object(catalog_sqlite, "DB_PATH", database_path),
            patch.object(catalog_sqlite, "firewall_products", return_value=[firewall_row]),
            patch.object(catalog_sqlite, "hardware_products", return_value=[hardware_row]),
        ):
            with ThreadPoolExecutor(max_workers=8) as executor:
                results = list(executor.map(lambda _: load_rows(), range(8)))

        assert all(len(rows) == 1 for rows in results)
        assert all(rows[0]["model"] == "FW-1" for rows in results)
