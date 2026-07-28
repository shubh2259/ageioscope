from __future__ import annotations

import unittest

from scm_rag import RagChunk, missing_item_candidates, tokens


class ScmRagTests(unittest.TestCase):
    def test_missing_candidates_reject_procurement_policy_text(self):
        text = (
            "Purchase preference to Micro and Small Enterprises under the Public Procurement Policy. "
            "The bidder shall submit financial statements and completion certificates."
        )
        chunks = [RagChunk("bid.pdf", "Page 4", text, tokens(text))]

        self.assertEqual(missing_item_candidates(chunks, []), [])

    def test_missing_candidates_keep_sized_hardware_line(self):
        text = "BOQ item: Supply of 2 network packet broker appliances with minimum 100 Gbps throughput."
        chunks = [RagChunk("rfp.pdf", "Page 44", text, tokens(text))]

        candidates = missing_item_candidates(chunks, [])

        self.assertEqual(len(candidates), 1)
        self.assertIn("packet broker", candidates[0]["Evidence"].lower())

    def test_missing_candidates_reject_spec_metrics_without_billable_quantity(self):
        text = "Power Supply maximum power usage per server will be less than 6KW and each switch should have 48 ports."
        chunks = [RagChunk("rfp.pdf", "Page 44", text, tokens(text))]

        self.assertEqual(missing_item_candidates(chunks, []), [])

    def test_missing_candidates_keep_structured_boq_row_without_written_uom(self):
        text = "BOQ | S. No. | Description | Quantity | 12 | Network Firewalls Type-1 | 6"
        chunks = [RagChunk("rfp.pdf", "Page 28", text, tokens(text))]

        candidates = missing_item_candidates(chunks, [])

        self.assertEqual(len(candidates), 1)
        self.assertIn("firewalls", candidates[0]["Evidence"].lower())

    def test_missing_candidates_reject_page_wide_blocks(self):
        text = "BOQ supply server quantity 5 " + ("technical specification details " * 30)
        chunks = [RagChunk("rfp.pdf", "Page 44", text, tokens(text))]

        self.assertEqual(missing_item_candidates(chunks, []), [])


if __name__ == "__main__":
    unittest.main()
