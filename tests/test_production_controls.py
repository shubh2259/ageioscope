from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import pandas as pd
from openpyxl import load_workbook

import audit_log
import governance
from auth import proxy_identity_from_headers
from catalog_io import excel_bytes
from ranker import build_html_report
from security_hardware_ranker import build_hardware_html_report
from security_controls import UploadSecurityError, validate_upload


class UploadSecurityTests(unittest.TestCase):
    def test_valid_pdf_is_hashed(self):
        upload = validate_upload("rfp.pdf", b"%PDF-1.4\n%%EOF", allowed_extensions=(".pdf",), scan_malware=False)
        self.assertEqual(upload.extension, ".pdf")
        self.assertEqual(len(upload.sha256), 64)

    def test_fake_pdf_is_rejected(self):
        with self.assertRaises(UploadSecurityError):
            validate_upload("rfp.pdf", b"not a pdf", allowed_extensions=(".pdf",), scan_malware=False)

    def test_zip_path_traversal_is_rejected(self):
        payload = io.BytesIO()
        with zipfile.ZipFile(payload, "w") as archive:
            archive.writestr("../outside.txt", "blocked")
        with self.assertRaises(UploadSecurityError):
            validate_upload("rfp.zip", payload.getvalue(), allowed_extensions=(".zip",), scan_malware=False)


class GovernanceTests(unittest.TestCase):
    def test_two_person_approval_and_hash_binding(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            governance, "GOVERNANCE_DB", Path(directory) / "governance.sqlite3"
        ), patch.object(
            governance, "GOVERNANCE_ARTIFACT_DIR", Path(directory) / "artifacts"
        ), patch.object(governance, "write_audit_event"), patch.dict(
            os.environ,
            {"APP_ENV": "production", "REQUIRE_APPROVAL_FOR_EXPORT": "1", "REQUIRE_DUAL_APPROVAL": "1"},
            clear=False,
        ):
            data = b"approved artifact bytes"
            record = governance.register_artifact(
                "scm_boq", "result.xlsx", data, actor="analyst@example.com", roles=("analyst",)
            )
            governance.submit_for_review(record["record_id"], actor="analyst@example.com", roles=("analyst",))
            with self.assertRaises(PermissionError):
                governance.approve_record(
                    record["record_id"], actor="analyst@example.com", roles=("procurement_reviewer",)
                )
            approved = governance.approve_record(
                record["record_id"], actor="reviewer@example.com", roles=("procurement_reviewer",), comment="Checked"
            )
            self.assertEqual(approved["status"], "Approved")
            self.assertEqual(governance.load_artifact_bytes(record["record_id"]), data)
            self.assertTrue(governance.release_allowed(record["record_id"], data)[0])
            self.assertFalse(governance.release_allowed(record["record_id"], data + b"changed")[0])


class AuditChainTests(unittest.TestCase):
    def test_tampering_breaks_hash_chain(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
            audit_log, "AUDIT_DIR", Path(directory)
        ), patch.object(audit_log, "AUDIT_PATH", Path(directory) / "audit.jsonl"), patch.object(
            audit_log, "AUDIT_LOCK_PATH", Path(directory) / "audit.lock"
        ):
            audit_log.write_audit_event("first", {"value": 1}, user="tester")
            audit_log.write_audit_event("second", {"value": 2}, user="tester")
            self.assertTrue(audit_log.verify_audit_chain()["valid"])
            lines = audit_log.AUDIT_PATH.read_text(encoding="utf-8").splitlines()
            event = json.loads(lines[0])
            event["detail"]["value"] = 999
            lines[0] = json.dumps(event)
            audit_log.AUDIT_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
            self.assertFalse(audit_log.verify_audit_chain()["valid"])


class IdentityAndExcelTests(unittest.TestCase):
    def test_proxy_headers_require_shared_proxy_secret(self):
        headers = {
            "X-Aegis-Proxy-Secret": "correct-secret-value-with-32-characters",
            "X-Authenticated-User": "reviewer@example.com",
            "X-Authenticated-Roles": "procurement_reviewer,auditor",
        }
        with patch.dict(
            os.environ,
            {"TRUST_PROXY_AUTH": "1", "PROXY_AUTH_SECRET": "correct-secret-value-with-32-characters"},
            clear=False,
        ):
            identity = proxy_identity_from_headers(headers)
            self.assertIsNotNone(identity)
            self.assertIn("procurement_reviewer", identity.roles)
            self.assertIsNone(proxy_identity_from_headers({**headers, "X-Aegis-Proxy-Secret": "wrong"}))

    def test_excel_export_neutralizes_formula_injection(self):
        data = excel_bytes({"SCM": pd.DataFrame([{"Particulars": "=HYPERLINK(\"https://bad\")"}])})
        workbook = load_workbook(io.BytesIO(data), data_only=False)
        value = workbook["SCM"]["A2"].value
        self.assertTrue(str(value).startswith("'="))

    def test_html_reports_escape_catalog_markup(self):
        malicious = "<script>alert(1)</script>"
        recommendation = {
            "recommended_manufacturer": malicious,
            "recommended_model": malicious,
            "manufacturer_score": 90,
            "confidence": "High",
            "warnings": [malicious],
            "explanation": [malicious],
            "manufacturer_rankings": [
                {
                    "manufacturer": malicious,
                    "score": 90,
                    "fit_band": "Excellent fit",
                    "best_model": malicious,
                    "confidence": "High",
                }
            ],
            "product_rankings": [
                {
                    "manufacturer": malicious,
                    "model": malicious,
                    "score": 90,
                    "fit_band": "Excellent fit",
                    "eligible": True,
                    "primary_throughput_gbps": 10,
                }
            ],
        }
        firewall_html = build_html_report({"mandatory_minimums": {}}, recommendation)
        hardware_html = build_hardware_html_report({"hardware_type": "waf"}, recommendation)
        self.assertNotIn(malicious, firewall_html)
        self.assertNotIn(malicious, hardware_html)
        self.assertIn("&lt;script&gt;", firewall_html)
        self.assertIn("&lt;script&gt;", hardware_html)


if __name__ == "__main__":
    unittest.main()
