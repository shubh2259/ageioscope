from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from deployment_checks import deployment_check_rows, deployment_summary


CATALOG_COUNTS = {
    "rows": [
        {"kind": "firewall", "hardware_type": "firewall", "trusted": 1, "count": 30},
        {"kind": "firewall", "hardware_type": "firewall", "trusted": 0, "count": 70},
        {"kind": "hardware", "hardware_type": "waf", "trusted": 1, "count": 3},
        {"kind": "hardware", "hardware_type": "waf", "trusted": 0, "count": 97},
    ]
}


class DeploymentCheckTests(unittest.TestCase):
    @patch.dict(
        os.environ,
        {
            "TRUST_PROXY_AUTH": "1",
            "PROXY_AUTH_SECRET": "company-proxy-secret-with-at-least-32-characters",
            "MIN_TRUSTED_PRODUCTS_PER_CATEGORY": "25",
        },
        clear=True,
    )
    @patch("deployment_checks.ensure_catalog_index", return_value={"rows_indexed": 200})
    @patch("deployment_checks.catalog_counts", return_value=CATALOG_COUNTS)
    @patch("deployment_checks.find_tesseract_executable", return_value="tesseract")
    def test_company_identity_satisfies_authentication_without_shared_password(self, _which, _counts, _ensure):
        rows = deployment_check_rows(strict=True)
        statuses = {row["Area"]: row["Status"] for row in rows}

        self.assertEqual(statuses["Authentication"], "PASS")
        self.assertEqual(statuses["Company identity and RBAC"], "PASS")

    @patch.dict(os.environ, {"APP_PASSWORD": "a-strong-release-password", "MIN_TRUSTED_PRODUCTS_PER_CATEGORY": "25"}, clear=False)
    @patch("deployment_checks.ensure_catalog_index", return_value={"rows_indexed": 200})
    @patch("deployment_checks.catalog_counts", return_value=CATALOG_COUNTS)
    @patch("deployment_checks.find_tesseract_executable", return_value="")
    def test_strict_mode_blocks_missing_ocr_and_shallow_catalog(self, _which, _counts, _ensure):
        rows = deployment_check_rows(strict=True)
        statuses = {row["Area"]: row["Status"] for row in rows}

        self.assertEqual(statuses["OCR engine executable"], "FAIL")
        self.assertEqual(statuses["Trusted catalog depth"], "FAIL")
        self.assertEqual(deployment_summary(rows)["status"], "BLOCKED")

    @patch.dict(os.environ, {"APP_PASSWORD": "a-strong-release-password", "MIN_TRUSTED_PRODUCTS_PER_CATEGORY": "25"}, clear=False)
    @patch("deployment_checks.ensure_catalog_index", return_value={"rows_indexed": 200})
    @patch("deployment_checks.catalog_counts", return_value=CATALOG_COUNTS)
    @patch("deployment_checks.find_tesseract_executable", return_value="")
    def test_standard_mode_reports_release_risks_as_warnings(self, _which, _counts, _ensure):
        rows = deployment_check_rows(strict=False)
        statuses = {row["Area"]: row["Status"] for row in rows}

        self.assertEqual(statuses["OCR engine executable"], "WARN")
        self.assertEqual(statuses["Trusted catalog depth"], "WARN")


if __name__ == "__main__":
    unittest.main()
