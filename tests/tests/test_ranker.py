from __future__ import annotations

import json
import unittest
from pathlib import Path

from catalog_io import excel_bytes, products_to_dataframe
from compliance import compliance_matrix
from ranker import build_recommendation, product_failures
from report_pdf import build_pdf_report


PROJECT_DIR = Path(__file__).resolve().parents[1]


def load_json(name: str):
    with (PROJECT_DIR / "data" / name).open("r", encoding="utf-8") as file:
        return json.load(file)


class RankerTests(unittest.TestCase):
    def test_default_recommendation_has_eligible_winner(self) -> None:
        recommendation = build_recommendation(
            load_json("nic_test_requirement.json"),
            load_json("products_seed.json"),
        )

        self.assertEqual("Palo Alto Networks", recommendation["recommended_manufacturer"])
        self.assertEqual("PA-1410", recommendation["recommended_model"])
        self.assertGreater(recommendation["eligible_product_count"], 0)
        self.assertIn(recommendation["confidence"], {"High", "Medium", "Low", "Very low"})

    def test_optional_false_boolean_does_not_reject_true_capability(self) -> None:
        requirement = {
            "category": "any",
            "mandatory_minimums": {},
            "mandatory_booleans": {"ha_supported": False},
            "required_interfaces": [],
            "required_certifications": [],
        }
        product = {"category": "midrange", "ha_supported": True}

        self.assertEqual([], product_failures(requirement, product))

    def test_missing_required_interface_fails_product(self) -> None:
        requirement = {
            "category": "any",
            "mandatory_minimums": {},
            "mandatory_booleans": {},
            "required_interfaces": ["10GE"],
            "required_certifications": [],
        }
        product = {"category": "midrange", "interfaces": ["1GE"]}

        self.assertIn("Required interfaces are missing: 10ge", product_failures(requirement, product))

    def test_scoring_profile_is_recorded(self) -> None:
        requirement = load_json("nic_test_requirement.json")
        requirement["scoring_profile"] = "performance"
        recommendation = build_recommendation(requirement, load_json("products_seed.json"))

        self.assertEqual("performance", recommendation["product_rankings"][0]["scoring_profile"])

    def test_pdf_report_can_be_generated(self) -> None:
        recommendation = build_recommendation(
            load_json("nic_test_requirement.json"),
            load_json("products_seed.json"),
        )
        output = PROJECT_DIR / "outputs" / "test_firewall_report.pdf"
        build_pdf_report(output, load_json("nic_test_requirement.json"), recommendation)

        self.assertTrue(output.exists())
        self.assertGreater(output.stat().st_size, 1000)

    def test_compliance_matrix_is_generated(self) -> None:
        requirement = load_json("nic_test_requirement.json")
        recommendation = build_recommendation(requirement, load_json("products_seed.json"))
        matrix = compliance_matrix(requirement, recommendation["product_rankings"][:2])

        self.assertIn("Requirement", matrix.columns)
        self.assertGreater(len(matrix), 0)

    def test_excel_export_is_generated(self) -> None:
        products = load_json("products_seed.json")
        workbook = excel_bytes({"Products": products_to_dataframe(products)})

        self.assertGreater(len(workbook), 1000)


if __name__ == "__main__":
    unittest.main()
