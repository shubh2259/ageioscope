import io
import unittest

import pandas as pd
from openpyxl import load_workbook

from scm_boq_builder import (
    GRID_SCM_HEADERS,
    SourceFile,
    deduplicate_ready_rows,
    infer_category,
    normalize_space,
    scm_boq_excel_bytes_with_raw,
    scm_quality_report,
    scm_review_queue,
    scm_ready,
)
from rfp_summary_pdf import build_rfp_summary_pdf_bytes


class ScmBoqBuilderTests(unittest.TestCase):
    def test_normalize_space_treats_pandas_missing_values_as_empty(self):
        self.assertEqual(normalize_space(float("nan")), "")
        self.assertEqual(normalize_space(pd.NA), "")

    def test_grid_scm_cost_sheet_is_standard_first_sheet(self):
        ready = pd.DataFrame(
            [
                {
                    "Sr. No.": "1.2",
                    "Schedule": "",
                    "Item Code": "",
                    "Particulars": "Network Device Configuration Manager (NCM)",
                    "UOM": "Lot",
                    "Qty": "1",
                    "Category": "",
                    "Sub Category": "",
                    "Major Category": "",
                    "SCM SPOC": "",
                    "Technical SPOC": "",
                    "Make": "",
                    "Model": "",
                    "Supply Unit Cost": "",
                    "Service Unit Cost": "",
                    "Total Cost": "",
                    "Source File": "sample.pdf",
                    "Source Sheet / Page": "Page 48 BOQ Table 1",
                    "Source Row": "8",
                    "Extraction Confidence": "Medium",
                    "Evidence": "1.2 | Network Device Configuration Manager (NCM) | Lot | 1",
                    "Remarks": "",
                }
            ]
        )

        workbook = scm_boq_excel_bytes_with_raw(ready, ready, pd.DataFrame())
        excel = pd.ExcelFile(io.BytesIO(workbook))

        self.assertEqual(excel.sheet_names[0], "SCM Cost sheet")
        header = pd.read_excel(io.BytesIO(workbook), sheet_name="SCM Cost sheet", header=None, nrows=6).iloc[5].fillna("").tolist()
        self.assertEqual(header[: len(GRID_SCM_HEADERS)], GRID_SCM_HEADERS)

        grid = pd.read_excel(io.BytesIO(workbook), sheet_name="SCM Cost sheet", header=None)
        self.assertIn("Network Device Configuration Manager (NCM)", grid.fillna("").astype(str).to_string())
        self.assertIn("Cybersecurity", grid.fillna("").astype(str).to_string())
        self.assertIn("Praneet", grid.fillna("").astype(str).to_string())

    def test_grid_scm_uses_sequential_serials_and_preserves_source_serial(self):
        ready = pd.DataFrame(
            [
                {
                    "Sr. No.": "92",
                    "Particulars": "Server Type 1",
                    "UOM": "Nos",
                    "Qty": "57",
                    "Category": "Server",
                    "Source File": "corrigendum.pdf",
                    "Source Sheet / Page": "Page 29 Table 8",
                },
                {
                    "Sr. No.": "141",
                    "Particulars": "Access Switches for GPU",
                    "UOM": "Nos",
                    "Qty": "4",
                    "Category": "Switch",
                    "Source File": "corrigendum.pdf",
                    "Source Sheet / Page": "Page 29 Table 8",
                },
            ]
        )

        workbook = scm_boq_excel_bytes_with_raw(ready, ready, pd.DataFrame())
        ws = load_workbook(io.BytesIO(workbook), data_only=False)["SCM Cost sheet"]

        self.assertEqual(ws["B8"].value, 1)
        self.assertEqual(ws["B9"].value, 2)
        self.assertIn("source serial: 92", ws["AD8"].value)
        self.assertIn("source serial: 141", ws["AD9"].value)

    def test_duplicate_extractors_do_not_repeat_the_same_table_row(self):
        base = {
            "Sr. No.": "92",
            "Particulars": "Server Type 1",
            "UOM": "Nos",
            "Qty": "57",
            "Source Sheet / Page": "Page 29 BOQ Table 1 - Table 8",
        }
        rows = [
            {**base, "Source File": "4. revised_corrigendum.pdf"},
            {**base, "Sr. No.": "141", "Source File": "4. revised_corrigendum.pdf", "Source Sheet / Page": "Page 29 PDFPlumber BOQ Table 1 - Table 8"},
            {**base, "Sr. No.": "177", "Source File": "6. final_corrigendum.pdf", "Source Sheet / Page": "Page 31 BOQ Table 1 - Table 8"},
        ]

        deduplicated = deduplicate_ready_rows(rows)

        self.assertEqual(len(deduplicated), 1)

    def test_category_inference_prefers_product_type_over_context_word(self):
        self.assertEqual(infer_category("Access Switches for Servers"), "Switch")
        self.assertEqual(infer_category("Network Firewalls Type-1"), "Firewall")
        self.assertEqual(infer_category("Web Application Firewalls"), "Web Application Firewall")
        self.assertEqual(infer_category("Server Administrator"), "Professional Services")

    def test_scm_ready_rejects_table_noise(self):
        row = {
            "Particulars": "No. No.",
            "Qty": "3",
            "UOM": "No.",
            "Source File": "RFP.pdf",
            "Source Sheet / Page": "Page 58 BOQ Table 1",
            "Extraction Confidence": "Medium",
            "Evidence": "No. | Bidder | DCO",
        }

        self.assertFalse(scm_ready(row))

    def test_rag_missing_candidate_populates_review_evidence(self):
        diagnostics = pd.DataFrame(
            [
                {
                    "Source": "rfp.pdf",
                    "Status": "Possible missing BOQ/spec item",
                    "Candidate": "Supply of two network packet brokers with 100 Gbps capacity",
                    "Evidence": "BOQ: Supply of two network packet brokers with 100 Gbps capacity",
                    "Source Location": "Page 44 Chunk 2",
                }
            ]
        )

        queue = scm_review_queue(pd.DataFrame(), pd.DataFrame(), diagnostics)

        self.assertEqual(queue.iloc[0]["Source Location"], "Page 44 Chunk 2")
        self.assertIn("packet brokers", queue.iloc[0]["Item"])
        self.assertIn("100 Gbps", queue.iloc[0]["Evidence"])

    def test_grid_scm_sheet_has_print_friendly_formatting(self):
        long_description = (
            "1. Other Hardware and software components required to collect and store data from OT network "
            "through unidirectional gateway. 2. Other Hardware and software components required to collect "
            "and store data from IT network for monitoring and retention."
        )
        ready = pd.DataFrame(
            [
                {
                    "Sr. No.": "5.4",
                    "Particulars": long_description,
                    "UOM": "Lot",
                    "Qty": "16",
                    "Category": "Server",
                    "Source File": "sample.pdf",
                    "Source Sheet / Page": "Page 48 BOQ Table 1",
                }
            ]
        )

        workbook = scm_boq_excel_bytes_with_raw(ready, ready, pd.DataFrame())
        ws = load_workbook(io.BytesIO(workbook))["SCM Cost sheet"]

        self.assertEqual(ws.page_setup.orientation, "landscape")
        self.assertEqual(ws.page_setup.fitToWidth, 2)
        self.assertEqual(ws.page_setup.fitToHeight, 0)
        self.assertEqual(ws.print_title_rows, "$6:$6")
        self.assertTrue(str(ws.print_area).startswith("'SCM Cost sheet'!$B$1:$AD$"))
        self.assertEqual(ws.freeze_panes, "D7")
        description_row = next(
            row[0].row
            for row in ws.iter_rows(min_col=4, max_col=4)
            if row[0].value and "Other Hardware and software components" in str(row[0].value)
        )
        self.assertGreaterEqual(ws.row_dimensions[description_row].height, 48)
        self.assertFalse(ws.sheet_view.showGridLines)

    def test_key_technical_specs_are_cost_driving_only(self):
        ready = pd.DataFrame(
            [
                {
                    "Sr. No.": "1",
                    "Particulars": "External Firewall",
                    "UOM": "Nos",
                    "Qty": "2",
                    "Category": "Security Solution",
                    "Evidence": (
                        "External Firewall | Must provide minimum 10 Gbps throughput, 100000 concurrent sessions, "
                        "8x1G copper ports and 4x10G SFP+ ports. General compliance as per RFP."
                    ),
                }
            ]
        )

        workbook = scm_boq_excel_bytes_with_raw(ready, ready, pd.DataFrame())
        ws = load_workbook(io.BytesIO(workbook))["SCM Cost sheet"]
        header_values = [cell.value for cell in ws[6]]
        self.assertIn("Key Technical Specs", header_values)
        specs = next(
            row[0].value
            for row in ws.iter_rows(min_col=29, max_col=29)
            if row[0].value and "10 Gbps" in str(row[0].value)
        )
        self.assertIn("100000 concurrent sessions", specs)
        self.assertNotIn("General compliance", specs)

    def test_quality_report_blocks_empty_output(self):
        quality = scm_quality_report(pd.DataFrame(), pd.DataFrame(), pd.DataFrame(), [SourceFile("rfp.pdf", b"")])

        self.assertEqual(quality["Confidence"], "Blocked")
        self.assertEqual(quality["Status"], "Needs source review")
        self.assertIn("No final SCM-ready", quality["Issues"])

    def test_quality_report_warns_for_small_pdf_only_output(self):
        ready = pd.DataFrame([{"Particulars": "Firewall", "Qty": "1"}])
        raw = pd.DataFrame([{"Particulars": f"Candidate {index}"} for index in range(20)])

        quality = scm_quality_report(ready, raw, pd.DataFrame(), [SourceFile("rfp.pdf", b"")])

        self.assertEqual(quality["Confidence"], "Low")
        self.assertEqual(quality["Spreadsheet Source Present"], "No")
        self.assertIn("price schedule", quality["Recommended Action"].lower())

    def test_rfp_summary_pdf_is_generated(self):
        workbook_pdf = build_rfp_summary_pdf_bytes(
            [SourceFile("sample_rfp.txt", b"")],
            ready_df=pd.DataFrame([{"Sr. No.": "1", "Particulars": "Firewall", "Qty": "2", "UOM": "Nos"}]),
            quality_report={"Status": "Ready", "Confidence": "High", "Final Rows": 1, "Raw Candidate Rows": 1},
        )

        self.assertTrue(workbook_pdf.startswith(b"%PDF"))
        self.assertGreater(len(workbook_pdf), 1000)


if __name__ == "__main__":
    unittest.main()
