from __future__ import annotations

import json
import unittest
from pathlib import Path

from catalog_io import catalog_template_dataframe, excel_bytes, products_to_dataframe
from catalog_sqlite import catalog_counts, load_catalog_rows, rebuild_catalog_index, search_catalog_records
from background_refresh import read_background_status
from charts import manufacturer_score_chart_data, product_score_chart_data
from compliance import compliance_matrix
from dataset_readiness import dataset_readiness, is_verified, product_issue_rows, readiness_summary_rows
from datasheet_table_extractor import extract_products_from_pdf
from extract_requirement_pdf import build_draft_requirement, extraction_diagnostics, extract_candidate_lines, extract_pages
from procurement_suite import (
    build_bundle_recommendations,
    build_firewall_type_recommendations,
    build_full_hardware_compliance,
    full_hardware_vendor_response_workbook,
    hardware_vendor_response_template,
)
from ranker import build_recommendation, is_product_trusted, product_failures, score_product
from report_pdf import build_pdf_report
from security_hardware_ranker import (
    HARDWARE_TYPES,
    RFP_PRESETS,
    build_hardware_recommendation,
    build_hardware_html_report,
    build_hardware_markdown_report,
    hardware_catalog_summary_rows,
    hardware_gap_rows,
    hardware_product_rows,
    is_hardware_trusted,
)
from source_registry import source_registry_rows
from audit_log import read_audit_events, write_audit_event
from vendor_response import vendor_response_template


PROJECT_DIR = Path(__file__).resolve().parents[1]


def load_json(name: str):
    with (PROJECT_DIR / "data" / name).open("r", encoding="utf-8") as file:
        return json.load(file)


class RankerTests(unittest.TestCase):
    def test_default_recommendation_has_eligible_winner(self) -> None:
        requirement = load_json("nic_test_requirement.json")
        requirement["trusted_only"] = False
        recommendation = build_recommendation(
            requirement,
            load_json("products_seed.json"),
        )

        self.assertIsNotNone(recommendation["recommended_manufacturer"])
        self.assertIsNotNone(recommendation["recommended_model"])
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
        requirement["trusted_only"] = False
        recommendation = build_recommendation(requirement, load_json("products_seed.json"))

        self.assertEqual("performance", recommendation["product_rankings"][0]["scoring_profile"])

    def test_pdf_report_can_be_generated(self) -> None:
        requirement = load_json("nic_test_requirement.json")
        requirement["trusted_only"] = False
        recommendation = build_recommendation(
            requirement,
            load_json("products_seed.json"),
        )
        output = PROJECT_DIR / "outputs" / "test_firewall_report.pdf"
        build_pdf_report(output, requirement, recommendation)

        self.assertTrue(output.exists())
        self.assertGreater(output.stat().st_size, 1000)

    def test_compliance_matrix_is_generated(self) -> None:
        requirement = load_json("nic_test_requirement.json")
        requirement["trusted_only"] = False
        recommendation = build_recommendation(requirement, load_json("products_seed.json"))
        matrix = compliance_matrix(requirement, recommendation["product_rankings"][:2])

        self.assertIn("Requirement", matrix.columns)
        self.assertGreater(len(matrix), 0)

    def test_excel_export_is_generated(self) -> None:
        products = load_json("products_seed.json")
        workbook = excel_bytes({"Products": products_to_dataframe(products)})

        self.assertGreater(len(workbook), 1000)

    def test_zero_performance_requirements_are_neutral_not_perfect(self) -> None:
        requirement = load_json("nic_test_requirement.json")
        requirement["trusted_only"] = False
        for key in requirement["mandatory_minimums"]:
            requirement["mandatory_minimums"][key] = 0
        recommendation = build_recommendation(requirement, load_json("products_seed.json"))

        self.assertIsNone(recommendation["recommended_manufacturer"])
        self.assertIsNone(recommendation["recommended_model"])
        self.assertFalse(recommendation["recommendation_ready"])
        self.assertEqual(0, recommendation["manufacturer_score"])
        self.assertEqual("Very low", recommendation["confidence"])
        self.assertIn("only 0 of 6 technical sizing requirements are active", recommendation["explanation"][0])
        top_breakdown = recommendation["product_rankings"][0]["score_breakdown"]
        self.assertEqual(50.0, top_breakdown["performance"])

    def test_three_active_specs_do_not_recommend_vendor(self) -> None:
        requirement = load_json("nic_test_requirement.json")
        requirement["trusted_only"] = False
        active = {
            "firewall_throughput_gbps",
            "threat_prevention_throughput_gbps",
            "ips_throughput_gbps",
        }
        for key in requirement["mandatory_minimums"]:
            if key not in active:
                requirement["mandatory_minimums"][key] = 0

        recommendation = build_recommendation(requirement, load_json("products_seed.json"))

        self.assertIsNone(recommendation["recommended_manufacturer"])
        self.assertFalse(recommendation["recommendation_ready"])
        self.assertIn("only 3 of 6 technical sizing requirements are active", recommendation["explanation"][0])

    def test_four_active_specs_can_recommend_vendor(self) -> None:
        requirement = load_json("nic_test_requirement.json")
        requirement["trusted_only"] = False
        active = {
            "firewall_throughput_gbps",
            "threat_prevention_throughput_gbps",
            "ips_throughput_gbps",
            "vpn_throughput_gbps",
        }
        for key in requirement["mandatory_minimums"]:
            if key not in active:
                requirement["mandatory_minimums"][key] = 0

        recommendation = build_recommendation(requirement, load_json("products_seed.json"))

        self.assertIsNotNone(recommendation["recommended_manufacturer"])
        self.assertTrue(recommendation["recommendation_ready"])

    def test_catalog_template_contains_required_columns(self) -> None:
        template = catalog_template_dataframe()

        self.assertIn("manufacturer", template.columns)
        self.assertIn("verification_status", template.columns)
        self.assertIn("review_status", template.columns)
        self.assertIn("source_page", template.columns)
        self.assertIn("extraction_confidence", template.columns)
        self.assertIn("evidence", template.columns)

    def test_vendor_response_template_is_generated(self) -> None:
        template = vendor_response_template(load_json("nic_test_requirement.json"))

        self.assertIn("Requirement", template.columns)
        self.assertIn("Compliant (Yes/No)", template.columns)
        self.assertGreater(len(template), 0)

    def test_chart_data_is_generated(self) -> None:
        requirement = load_json("nic_test_requirement.json")
        requirement["trusted_only"] = False
        recommendation = build_recommendation(
            requirement,
            load_json("products_seed.json"),
        )

        self.assertGreater(len(manufacturer_score_chart_data(recommendation["manufacturer_rankings"])), 0)
        self.assertGreater(len(product_score_chart_data(recommendation["product_rankings"])), 0)

    def test_table_extractor_reads_fortinet_matrix_when_available(self) -> None:
        pdf = Path(r"C:\Users\hp\Downloads\Fortinet_Product_Matrix.pdf")
        if not pdf.exists():
            self.skipTest("Fortinet product matrix PDF not available on this machine.")

        products = extract_products_from_pdf(pdf, "Fortinet", "midrange")

        self.assertGreaterEqual(len(products), 20)
        self.assertGreater(products[0]["firewall_throughput_gbps"], 0)
        self.assertGreater(products[0]["new_sessions_per_second"], 0)

    def test_ot_soc_requirement_pdf_extracts_control_centre_firewall_sizing(self) -> None:
        pdf = Path(r"C:\Users\hp\Downloads\OT SOC TS.pdf")
        if not pdf.exists():
            self.skipTest("OT SOC TS PDF not available on this machine.")

        candidates = extract_candidate_lines(extract_pages(pdf))
        requirement = build_draft_requirement(candidates)
        minimums = requirement["mandatory_minimums"]

        self.assertEqual(3.5, minimums["threat_prevention_throughput_gbps"])
        self.assertEqual(3.5, minimums["ips_throughput_gbps"])
        self.assertEqual(10, minimums["vpn_throughput_gbps"])
        self.assertEqual(2_000_000, minimums["concurrent_sessions"])
        self.assertEqual(250_000, minimums["new_sessions_per_second"])
        self.assertIn("10GE", requirement["required_interfaces"])

        hardware_req = requirement["hardware_requirements"]["firewall"]
        self.assertEqual(250_000, hardware_req["new_connections_per_second"])

    def test_requirement_extractor_handles_split_firewall_table_labels(self) -> None:
        lines = [
            "Control Centre Firewall sizing",
            "Minimum",
            "Threat",
            "Prevention",
            "Throughput with Firewall, AVC, IPS, VPN and logging",
            "3.5 Gbps",
            "Minimum IPSEC VPN throughput",
            "10 Gbps",
            "Minimum number of concurrent",
            "sessions with IPS/VPN enabled",
            "2 million",
            "Minimum new sessions per second",
            "250,000",
            "Interface ports 1 Gbps CU: 6 and 10 Gbps FO: 8",
            "Common Criteria Certification for minimum EAL4+ level",
        ]
        candidates = [{"page": 1, "line": index, "text": text} for index, text in enumerate(lines)]
        requirement = build_draft_requirement(candidates)
        minimums = requirement["mandatory_minimums"]

        self.assertEqual(3.5, minimums["threat_prevention_throughput_gbps"])
        self.assertEqual(10, minimums["vpn_throughput_gbps"])
        self.assertEqual(2_000_000, minimums["concurrent_sessions"])
        self.assertEqual(250_000, minimums["new_sessions_per_second"])
        self.assertIn("Common Criteria", requirement["required_certifications"])

    def test_requirement_extractor_detects_waf_hardware_requirements(self) -> None:
        lines = [
            "Web Application Firewall requirement",
            "Minimum WAF throughput",
            "90 Gbps",
            "SSL inspection throughput",
            "40 Gbps",
            "Concurrent sessions",
            "5 million",
            "Required interfaces",
            "40GE and 100GE",
            "High Availability is required",
            "REST API integration required",
        ]
        candidates = [{"page": 1, "line": index, "text": text} for index, text in enumerate(lines)]
        requirement = build_draft_requirement(candidates)
        hardware_req = requirement["hardware_requirements"]["waf"]

        self.assertEqual("waf", requirement["detected_hardware_type"])
        self.assertEqual(90, hardware_req["min_throughput_gbps"])
        self.assertEqual(40, hardware_req["ssl_bulk_throughput_gbps"])
        self.assertEqual(5_000_000, hardware_req["concurrent_sessions"])
        self.assertIn("100GE", hardware_req["required_interfaces"])
        self.assertTrue(hardware_req["api_required"])

    def test_requirement_extractor_detects_anti_ddos_clean_traffic(self) -> None:
        lines = [
            "Anti-DDoS appliance sizing",
            "Clean traffic throughput",
            "150 Gbps",
            "Maximum mitigation throughput",
            "400 Gbps",
            "Interfaces 40GE, 100GE",
            "High availability required",
        ]
        candidates = [{"page": 1, "line": index, "text": text} for index, text in enumerate(lines)]
        requirement = build_draft_requirement(candidates)
        hardware_req = requirement["hardware_requirements"]["anti_ddos"]

        self.assertEqual("anti_ddos", requirement["detected_hardware_type"])
        self.assertEqual(150, hardware_req["clean_traffic_gbps"])
        self.assertEqual(400, hardware_req["max_mitigation_throughput_gbps"])
        self.assertEqual(150, hardware_req["min_throughput_gbps"])
        self.assertIn("40GE", hardware_req["required_interfaces"])

    def test_requirement_extractor_detects_anti_ddos_mitigation_capacity(self) -> None:
        lines = [
            "Annexure: Technical Specification for DDoS Mitigation Solution",
            "The proposed DDoS mitigation system shall support 50 Gbps each mitigation capacity",
            "The system should be upgradeable to 100 Gbps",
            "Required interfaces include 8 x 100G ports",
        ]
        candidates = [{"page": 14, "line": index, "text": text} for index, text in enumerate(lines)]
        requirement = build_draft_requirement(candidates)
        hardware_req = requirement["hardware_requirements"]["anti_ddos"]

        self.assertEqual("anti_ddos", requirement["detected_hardware_type"])
        self.assertEqual(50, hardware_req["max_mitigation_throughput_gbps"])
        self.assertEqual(50, hardware_req["min_throughput_gbps"])
        self.assertIn("100GE", hardware_req["required_interfaces"])

    def test_firewall_pdf_sections_do_not_create_anti_apt_from_sessions(self) -> None:
        candidates = [
            {"page": 11, "line": 1, "text": "Next Generation Firewall technical specifications"},
            {"page": 12, "line": 1, "text": "Threat Prevention throughput minimum of 300 Gbps"},
            {"page": 12, "line": 2, "text": "400 million concurrent sessions and 2 million new sessions per second"},
            {"page": 12, "line": 3, "text": "The firewall shall support sandbox integration for malware analysis."},
        ]
        requirement = build_draft_requirement(candidates)

        self.assertIn("firewall", requirement["hardware_requirements"])
        self.assertNotIn("anti_apt", requirement["hardware_requirements"])

    def test_requirement_changes_affect_scores(self) -> None:
        products = load_json("products_seed.json")
        low_req = load_json("nic_test_requirement.json")
        high_req = load_json("nic_test_requirement.json")
        low_req["trusted_only"] = False
        high_req["trusted_only"] = False
        high_req["mandatory_minimums"]["firewall_throughput_gbps"] = 25
        high_req["mandatory_minimums"]["threat_prevention_throughput_gbps"] = 4

        low = build_recommendation(low_req, products)
        high = build_recommendation(high_req, products)

        self.assertNotEqual(
            low["product_rankings"][0]["score_breakdown"]["performance"],
            high["product_rankings"][0]["score_breakdown"]["performance"],
        )

    def test_recommendation_includes_differentiators(self) -> None:
        requirement = load_json("nic_test_requirement.json")
        requirement["trusted_only"] = False
        recommendation = build_recommendation(requirement, load_json("products_seed.json"))

        self.assertGreater(len(recommendation["differentiators"]), 0)
        self.assertGreater(len(recommendation["sensitivity_notes"]), 0)

    def test_recommendation_exposes_closest_when_no_product_is_compliant(self) -> None:
        requirement = load_json("nic_test_requirement.json")
        requirement["trusted_only"] = True
        requirement["mandatory_minimums"]["threat_prevention_throughput_gbps"] = 300
        requirement["mandatory_minimums"]["concurrent_sessions"] = 400_000_000
        requirement["mandatory_minimums"]["new_sessions_per_second"] = 2_000_000

        recommendation = build_recommendation(requirement, load_json("products_seed.json"))

        self.assertFalse(recommendation["recommendation_ready"])
        self.assertIsNone(recommendation["recommended_model"])
        self.assertTrue(recommendation["closest_model"])
        self.assertGreater(recommendation["closest_score"], 0)
        self.assertGreater(len(recommendation["closest_failures"]), 0)

    def test_score_includes_data_quality_and_margin(self) -> None:
        requirement = load_json("nic_test_requirement.json")
        product = load_json("products_seed.json")[1]

        result = score_product(requirement, product)

        self.assertIn("data_quality", result["score_breakdown"])
        self.assertIn("headroom", result["score_breakdown"])
        self.assertGreater(result["score_breakdown"]["data_quality"], 0)
        self.assertGreater(result["active_metric_count"], 0)
        self.assertIsNotNone(result["match_margin_percent"])

    def test_missing_active_metric_reduces_data_quality(self) -> None:
        requirement = load_json("nic_test_requirement.json")
        complete = dict(load_json("products_seed.json")[1])
        incomplete = dict(complete)
        incomplete["threat_prevention_throughput_gbps"] = 0

        complete_score = score_product(requirement, complete)
        incomplete_score = score_product(requirement, incomplete)

        self.assertLess(incomplete_score["score_breakdown"]["data_quality"], complete_score["score_breakdown"]["data_quality"])
        self.assertFalse(incomplete_score["eligible"])

    def test_empty_catalog_warns_user(self) -> None:
        recommendation = build_recommendation(load_json("nic_test_requirement.json"), [])

        self.assertEqual(0, recommendation["products_tested"])
        self.assertIn("No products are loaded", recommendation["warnings"][0])

    def test_trusted_only_excludes_reviewed_firewalls_without_numeric_specs(self) -> None:
        recommendation = build_recommendation(load_json("nic_test_requirement.json"), load_json("products_seed.json"))

        self.assertGreater(recommendation["products_tested"], 0)
        self.assertEqual(7, recommendation["excluded_by_trust_count"])
        self.assertIsNotNone(recommendation["recommended_manufacturer"])

    def test_research_mode_includes_untrusted_products(self) -> None:
        requirement = load_json("nic_test_requirement.json")
        requirement["trusted_only"] = False
        recommendation = build_recommendation(requirement, load_json("products_seed.json"))

        self.assertGreater(recommendation["products_tested"], 0)
        self.assertEqual(0, recommendation["excluded_by_trust_count"])
        self.assertIsNotNone(recommendation["recommended_manufacturer"])

    def test_official_fortinet_datasheet_rows_are_loaded(self) -> None:
        products = load_json("products_seed.json")
        fortinet_rows = [
            product
            for product in products
            if product.get("manufacturer") == "Fortinet"
            and product.get("source_file", "").startswith("fortigate-")
            and product.get("deployment_type") != "virtual_cloud"
        ]

        self.assertGreaterEqual(len(fortinet_rows), 30)
        self.assertTrue(any(product["model"] == "FortiGate 400F" for product in fortinet_rows))
        self.assertTrue(any(product["model"] == "FortiGate 7121F" for product in fortinet_rows))
        self.assertTrue(all(product.get("review_status") == "Reviewed" for product in fortinet_rows))
        self.assertTrue(all(product.get("verification_status") == "Official source reviewed" for product in fortinet_rows))
        self.assertTrue(all(product.get("firewall_throughput_gbps", 0) > 0 for product in fortinet_rows))

    def test_fortigate_vm_cloud_firewalls_are_loaded_without_fake_throughput(self) -> None:
        products = load_json("products_seed.json")
        vm_rows = [product for product in products if product.get("deployment_type") == "virtual_cloud"]

        self.assertEqual(7, len(vm_rows))
        self.assertTrue(any(product["model"] == "FortiGate-VM32-S" for product in vm_rows))
        self.assertTrue(all(product["category"] == "cloud" for product in vm_rows))
        self.assertTrue(all(product["verification_status"] == "Official source reviewed" for product in vm_rows))
        self.assertTrue(all(product["firewall_throughput_gbps"] == 0 for product in vm_rows))
        self.assertTrue(all("vcpu_support" in product for product in vm_rows))

    def test_official_palo_alto_datasheet_rows_are_loaded(self) -> None:
        products = load_json("products_seed.json")
        palo_alto_rows = [
            product
            for product in products
            if product.get("manufacturer") == "Palo Alto Networks"
            and product.get("source_file", "").startswith("pa-")
        ]

        self.assertGreaterEqual(len(palo_alto_rows), 29)
        self.assertTrue(any(product["model"] == "PA-410" for product in palo_alto_rows))
        self.assertTrue(any(product["model"] == "PA-415-5G" for product in palo_alto_rows))
        self.assertTrue(any(product["model"] == "PA-560" for product in palo_alto_rows))
        self.assertTrue(any(product["model"] == "PA-7500" for product in palo_alto_rows))
        self.assertTrue(all(product.get("review_status") == "Reviewed" for product in palo_alto_rows))
        self.assertTrue(all(product.get("verification_status") == "Official source reviewed" for product in palo_alto_rows))
        self.assertTrue(all(product.get("firewall_throughput_gbps", 0) > 0 for product in palo_alto_rows))
        self.assertGreater(next(product for product in palo_alto_rows if product["model"] == "PA-7500")["concurrent_sessions"], 400_000_000)

    def test_uploaded_vendor_pdf_rows_are_merged_without_duplicates(self) -> None:
        products = load_json("products_seed.json")
        keys = {(product["manufacturer"].lower(), product["model"].lower()) for product in products}
        check_point_rows = [
            product
            for product in products
            if product.get("manufacturer") == "Check Point"
            and product.get("source_file") == "check-point-appliance-comparison-chart (1).pdf"
        ]
        fortinet_rows = [
            product
            for product in products
            if product.get("manufacturer") == "Fortinet"
            and product.get("source_file") == "Fortinet_Product_Matrix (1).pdf"
        ]

        self.assertEqual(len(products), len(keys))
        self.assertGreaterEqual(len(check_point_rows), 25)
        self.assertGreaterEqual(len(fortinet_rows), 10)
        self.assertTrue(any(product["model"] == "Quantum 29200" for product in check_point_rows))
        self.assertTrue(any(product["model"] == "FortiGate 90G" for product in fortinet_rows))

        quantum_3970 = next(product for product in check_point_rows if product["model"] == "Quantum 3970")
        self.assertEqual(20, quantum_3970["firewall_throughput_gbps"])
        self.assertEqual(2_750_000, quantum_3970["concurrent_sessions"])

    def test_long_rfp_pdf_draft_does_not_make_global_interfaces_mandatory(self) -> None:
        candidates = [
            {"page": 4, "line": 1, "text": "Virtual firewall (2 Gbps)"},
            {"page": 4, "line": 2, "text": "Virtual web application firewall (2 Gbps)"},
            {"page": 230, "line": 1, "text": "9.10. Virtual Firewall (2 Gbps)"},
            {"page": 231, "line": 1, "text": "Firewall throughput 25 Gbps"},
            {"page": 231, "line": 2, "text": "Threat prevention throughput 30 Gbps"},
            {"page": 231, "line": 3, "text": "IPS throughput 1 Gbps"},
            {"page": 231, "line": 4, "text": "Interfaces may support 1GE, 10GE, 25GE, 40GE, 100GE"},
            {"page": 231, "line": 5, "text": "Certifications may include Common Criteria, FIPS and ICSA"},
            {"page": 181, "line": 1, "text": "9.5 Virtual Web Application Firewall WAF throughput 20 Gbps"},
            {"page": 181, "line": 2, "text": "SSL throughput 10 Gbps"},
        ]

        draft = build_draft_requirement(candidates)
        recommendation = build_recommendation(draft, load_json("products_seed.json"))

        self.assertTrue(draft["allow_partial_recommendation"])
        self.assertEqual([], draft["required_interfaces"])
        self.assertEqual([], draft["required_certifications"])
        self.assertIn("waf", draft["hardware_requirements"])
        self.assertTrue(recommendation["recommendation_ready"])
        self.assertIsNotNone(recommendation["recommended_model"])

    def test_india_vendor_zip_official_link_rows_are_loaded(self) -> None:
        products = load_json("products_seed.json")
        hardware = load_json("security_hardware_catalog.json")
        product_keys = {(product["manufacturer"].lower(), product["model"].lower()) for product in products}
        hardware_keys = {(product["manufacturer"].lower(), product["model"].lower()) for product in hardware}
        india_rows = [
            product
            for product in products
            if product.get("source_file") == "India_Firewall_WAF_AntiDDoS_Vendor_Datasheet_PDFs.zip"
        ]
        india_hardware_rows = [
            product
            for product in hardware
            if product.get("source_file") == "India_Firewall_WAF_AntiDDoS_Vendor_Datasheet_PDFs.zip"
        ]

        self.assertEqual(len(products), len(product_keys))
        self.assertEqual(len(hardware), len(hardware_keys))
        self.assertGreaterEqual(len(india_rows), 14)
        self.assertGreaterEqual(len(india_hardware_rows), 2)
        self.assertTrue(any(product["model"] == "XGS 8500" for product in india_rows))
        self.assertTrue(any(product["model"] == "NSa 6800" for product in india_rows))
        self.assertTrue(any(product["model"] == "Firebox M5600" for product in india_rows))
        self.assertTrue(any(product["model"] == "SRX4600" for product in india_rows))
        self.assertTrue(any(product["model"] == "CloudGen Firewall F600D.C10" for product in india_rows))
        self.assertTrue(any(product["model"] == "BIG-IP r12800-DS Advanced WAF" for product in india_hardware_rows))
        self.assertTrue(any(product["model"] == "BIG-IP r12900-DS DDoS platform" for product in india_hardware_rows))
        self.assertTrue(all(product.get("verification_status") == "Official source reviewed" for product in india_rows))
        self.assertTrue(all(product.get("source_url", "").startswith("https://") for product in india_rows))

    def test_dataset_readiness_scores_reviewed_seed_data(self) -> None:
        products = load_json("products_seed.json")
        readiness = dataset_readiness(products)

        self.assertIn(readiness["status"], {"Prototype only", "Demo ready", "Pilot ready", "Production ready"})
        self.assertGreater(readiness["verified_count"], 0)
        self.assertGreater(len(readiness_summary_rows(readiness)), 0)

    def test_verified_product_counts_toward_readiness(self) -> None:
        product = dict(load_json("products_seed.json")[1])
        product["verification_status"] = "Official source verified"
        product["evidence"] = "Page 3, official datasheet product specification table."
        product["source_url"] = "https://vendor.example/datasheet"

        self.assertTrue(is_verified(product))

    def test_low_confidence_draft_is_not_trusted(self) -> None:
        product = load_json("official_open_products.json")[-1]

        self.assertFalse(is_product_trusted(product))

    def test_no_final_recommendation_when_no_trusted_product_is_eligible(self) -> None:
        recommendation = build_recommendation(load_json("nic_test_requirement.json"), load_json("official_open_products.json"))

        if recommendation["eligible_product_count"] == 0:
            self.assertIsNone(recommendation["recommended_manufacturer"])
            self.assertFalse(recommendation["recommendation_ready"])
            self.assertIn("no trusted product meets all mandatory requirements", recommendation["explanation"][0])

    def test_source_registry_is_available(self) -> None:
        rows = source_registry_rows()

        self.assertGreaterEqual(len(rows), 15)
        self.assertIn("Official source", rows[0])
        vendors = {row["Vendor"] for row in rows}
        self.assertIn("NetXGATE", vendors)
        self.assertIn("AnexGate", vendors)

    def test_official_open_products_are_rankable(self) -> None:
        products = load_json("official_open_products.json")
        recommendation = build_recommendation(load_json("nic_test_requirement.json"), products)

        self.assertGreaterEqual(len(products), 5)
        self.assertGreater(recommendation["products_tested"], 0)
        self.assertTrue(any(product["manufacturer"] == "NetXGATE" for product in products))

    def test_audit_log_records_event(self) -> None:
        write_audit_event("unit_test_event", {"ok": True}, user="test")
        events = read_audit_events(limit=5)

        self.assertTrue(any(event["action"] == "unit_test_event" for event in events))

    def test_security_hardware_catalog_covers_rfp_categories(self) -> None:
        products = load_json("security_hardware_catalog.json")
        covered = {product["hardware_type"] for product in products}

        self.assertEqual(set(HARDWARE_TYPES) - {"firewall"}, covered)
        self.assertGreaterEqual(len(products), 20)

    def test_hardware_scoring_prefers_right_sized_waf_for_small_requirements(self) -> None:
        products = load_json("security_hardware_catalog.json")
        small_req = {
            "hardware_type": "waf",
            "min_throughput_gbps": 10,
            "trusted_only": True,
            "ha_required": True,
            "support_in_india": True,
            "required_interfaces": [],
        }
        large_req = dict(small_req)
        large_req["min_throughput_gbps"] = 150

        small = build_hardware_recommendation(small_req, products)
        large = build_hardware_recommendation(large_req, products)

        self.assertTrue(small["recommendation_ready"])
        self.assertTrue(large["recommendation_ready"])
        self.assertNotEqual(small["recommended_model"], large["recommended_model"])

    def test_hardware_scoring_changes_antiddos_with_capacity(self) -> None:
        products = load_json("security_hardware_catalog.json")
        low_req = {
            "hardware_type": "anti_ddos",
            "min_throughput_gbps": 20,
            "max_mitigation_throughput_gbps": 20,
            "trusted_only": True,
            "ha_required": False,
            "support_in_india": True,
            "required_interfaces": [],
        }
        high_req = dict(low_req)
        high_req["min_throughput_gbps"] = 200
        high_req["max_mitigation_throughput_gbps"] = 200

        low = build_hardware_recommendation(low_req, products)
        high = build_hardware_recommendation(high_req, products)

        self.assertTrue(low["recommendation_ready"])
        self.assertTrue(high["recommendation_ready"])
        self.assertNotEqual(low["recommended_model"], high["recommended_model"])

    def test_anti_ddos_hardware_recommends_trusted_eligible_vendor(self) -> None:
        requirement = {
            "hardware_type": "anti_ddos",
            "min_throughput_gbps": 150,
            "required_interfaces": [],
            "trusted_only": True,
            "ha_required": True,
            "support_in_india": True,
        }
        recommendation = build_hardware_recommendation(requirement, load_json("security_hardware_catalog.json"))

        self.assertTrue(recommendation["recommendation_ready"])
        self.assertGreater(recommendation["eligible_product_count"], 0)
        top = recommendation["product_rankings"][0]
        self.assertTrue(top["eligible"])
        self.assertTrue(top["trusted_for_recommendation"])
        self.assertEqual(recommendation["recommended_model"], top["model"])

    def test_hardware_without_active_sizing_does_not_recommend_default_vendor(self) -> None:
        requirement = {
            "hardware_type": "waf",
            "min_throughput_gbps": 0,
            "required_interfaces": [],
            "trusted_only": True,
            "ha_required": True,
            "support_in_india": True,
            "requirement_source_missing": True,
        }
        recommendation = build_hardware_recommendation(requirement, load_json("security_hardware_catalog.json"))

        self.assertFalse(recommendation["recommendation_ready"])
        self.assertIsNone(recommendation["recommended_manufacturer"])
        self.assertEqual(0, recommendation["manufacturer_score"])
        self.assertIn("No Web Application Firewall section was extracted", recommendation["warnings"][0])

    def test_anti_apt_does_not_declare_winner_from_one_vendor(self) -> None:
        requirement = {
            "hardware_type": "anti_apt",
            "min_throughput_gbps": 20,
            "required_interfaces": [],
            "trusted_only": True,
            "ha_required": True,
            "support_in_india": True,
        }
        recommendation = build_hardware_recommendation(requirement, load_json("security_hardware_catalog.json"))

        self.assertFalse(recommendation["recommendation_ready"])
        self.assertFalse(recommendation["comparison_ready"])
        self.assertEqual("Trend Micro", recommendation["closest_manufacturer"])
        self.assertTrue(recommendation["product_rankings"][0]["trusted_for_recommendation"])
        self.assertGreaterEqual(recommendation["product_rankings"][0]["primary_throughput_gbps"], 20)

    def test_hardware_trust_blocks_vendor_confirmation_rows(self) -> None:
        products = load_json("security_hardware_catalog.json")
        anti_apt = next(product for product in products if product["hardware_type"] == "anti_apt")

        self.assertFalse(is_hardware_trusted(anti_apt))

    def test_hardware_product_rows_are_exportable(self) -> None:
        requirement = {
            "hardware_type": "ndr",
            "min_throughput_gbps": 25,
            "required_interfaces": [],
            "trusted_only": True,
            "ha_required": True,
            "support_in_india": True,
        }
        recommendation = build_hardware_recommendation(requirement, load_json("security_hardware_catalog.json"))
        rows = hardware_product_rows(recommendation["product_rankings"])

        self.assertGreater(len(rows), 0)
        self.assertIn("Source", rows[0])

    def test_hardware_score_has_firewall_grade_breakdown(self) -> None:
        requirement = {
            "hardware_type": "nips",
            "min_throughput_gbps": 40,
            "ssl_inspection_throughput_gbps": 8,
            "concurrent_sessions": 100000000,
            "new_connections_per_second": 500000,
            "required_interfaces": [],
            "trusted_only": True,
            "ha_required": True,
            "support_in_india": True,
        }
        recommendation = build_hardware_recommendation(requirement, load_json("security_hardware_catalog.json"))
        top = recommendation["product_rankings"][0]

        self.assertTrue(recommendation["recommendation_ready"])
        self.assertIn("headroom", top["score_breakdown"])
        self.assertIn("data_quality", top["score_breakdown"])
        self.assertGreaterEqual(len(top["performance_details"]), 4)

    def test_hardware_readiness_and_gap_rows_are_generated(self) -> None:
        products = load_json("security_hardware_catalog.json")
        requirement = {
            "hardware_type": "ssl_offloader",
            "min_throughput_gbps": 90,
            "trusted_only": True,
            "ha_required": True,
            "support_in_india": True,
            "required_interfaces": [],
        }

        summary = hardware_catalog_summary_rows(products)
        gaps = hardware_gap_rows(requirement, products)

        self.assertGreaterEqual(len(summary), 6)
        self.assertIn("Readiness", summary[0])
        self.assertGreaterEqual(len(gaps), 1)
        self.assertIn("What to fix", gaps[0])

    def test_hardware_reports_are_generated(self) -> None:
        products = load_json("security_hardware_catalog.json")
        requirement = {
            "hardware_type": "anti_ddos",
            "min_throughput_gbps": 150,
            "trusted_only": True,
            "ha_required": True,
            "support_in_india": True,
            "required_interfaces": [],
        }
        recommendation = build_hardware_recommendation(requirement, products)

        markdown = build_hardware_markdown_report(requirement, recommendation)
        html = build_hardware_html_report(requirement, recommendation)

        self.assertIn("Anti-DDoS Recommendation Report", markdown)
        self.assertIn("<html>", html)
        self.assertIn("Product Ranking", html)

    def test_generic_pdf_report_can_be_generated_for_hardware(self) -> None:
        products = load_json("security_hardware_catalog.json")
        requirement = {
            "hardware_type": "waf",
            "min_throughput_gbps": 90,
            "trusted_only": True,
            "ha_required": True,
            "support_in_india": True,
            "required_interfaces": [],
        }
        recommendation = build_hardware_recommendation(requirement, products)
        output = PROJECT_DIR / "outputs" / "test_hardware_report.pdf"
        build_pdf_report(
            output,
            requirement,
            recommendation,
            report_title="WAF Recommendation",
            report_subtitle="Hardware recommendation test report",
        )

        self.assertTrue(output.exists())
        self.assertGreater(output.stat().st_size, 1000)

    def test_rfp_presets_include_multiple_nips_and_ssl_sizes(self) -> None:
        self.assertGreaterEqual(len(RFP_PRESETS["nips"]), 3)
        self.assertGreaterEqual(len(RFP_PRESETS["ssl_offloader"]), 2)

    def test_full_rfp_bundle_recommendation_is_generated(self) -> None:
        products = load_json("security_hardware_catalog.json")
        rows = build_bundle_recommendations(products)
        compliance = build_full_hardware_compliance(products)

        self.assertGreaterEqual(len(rows), 8)
        self.assertIn("Line Item", rows[0])
        self.assertIn("Ready", rows[0])
        self.assertGreater(len(compliance), 0)
        self.assertIn("Compliant", compliance.columns)

    def test_firewall_type_recommendations_are_generated(self) -> None:
        rows = build_firewall_type_recommendations(load_json("products_seed.json"))

        self.assertGreaterEqual(len(rows), 4)
        self.assertIn("Type-1 Branch Firewall", {row["Line Item"] for row in rows})
        self.assertTrue(any(row["Recommended Model"] != "No model" for row in rows))

    def test_extraction_diagnostics_reports_multi_hardware_pdf(self) -> None:
        candidates = [
            {"page": 1, "line": 1, "text": "Technical Requirements - Firewall (NGFW)"},
            {"page": 2, "line": 1, "text": "Firewall throughput 10 Gbps"},
            {"page": 3, "line": 1, "text": "Technical Requirements - Web Application Firewall (WAF)"},
            {"page": 4, "line": 1, "text": "WAF throughput 20 Gbps"},
        ]
        draft = build_draft_requirement(candidates)
        diagnostics = extraction_diagnostics(candidates, draft)

        self.assertIn("firewall", diagnostics["detected_hardware_types"])
        self.assertIn("waf", diagnostics["detected_hardware_types"])
        self.assertGreaterEqual(diagnostics["candidate_lines"], 4)

    def test_long_pdf_weak_hardware_mentions_are_not_rankable_sections(self) -> None:
        candidates = [
            {"page": 30, "line": 1, "text": "Firewall (NGFW) technical requirement"},
            {"page": 31, "line": 1, "text": "Threat prevention throughput minimum 8 Gbps"},
            {"page": 31, "line": 2, "text": "Concurrent sessions minimum 2 million"},
            {"page": 40, "line": 1, "text": "The bidder may integrate with SIEM, SOAR, WAF and EDR tools."},
            {"page": 40, "line": 2, "text": "No separate appliance sizing is provided for these integrations."},
        ]
        draft = build_draft_requirement(candidates)
        diagnostics = extraction_diagnostics(candidates, draft)

        self.assertIn("firewall", draft["hardware_requirements"])
        self.assertNotIn("waf", draft["hardware_requirements"])
        self.assertNotIn("siem", draft["hardware_requirements"])
        self.assertIn("waf", diagnostics["ignored_hardware_types"])
        self.assertIn("usable_hardware_types", diagnostics)

    def test_operational_scope_mentions_do_not_become_hardware_requirements(self) -> None:
        candidates = [
            {"page": 45, "line": 1, "text": "Scope of work - maintain and monitor virtual WAF policies."},
            {"page": 45, "line": 2, "text": "Ensure database monitoring solutions are updated and integrated with SIEM."},
            {"page": 45, "line": 3, "text": "Respond to alerts and generate audit logs for compliance."},
            {"page": 90, "line": 1, "text": "Annexure 9: Technical Specifications of Hardware"},
            {"page": 91, "line": 1, "text": "Type 1 Firewall (30 Gbps)"},
            {"page": 91, "line": 2, "text": "Minimum Specifications Compliance (Yes / No)"},
            {"page": 92, "line": 1, "text": "Firewall throughput minimum 30 Gbps"},
        ]
        draft = build_draft_requirement(candidates)
        diagnostics = extraction_diagnostics(candidates, draft)

        self.assertIn("firewall", draft["hardware_requirements"])
        self.assertNotIn("waf", draft["hardware_requirements"])
        self.assertNotIn("siem", draft["hardware_requirements"])
        self.assertIn("waf", diagnostics["ignored_hardware_types"])

    def test_software_platform_mentions_do_not_borrow_firewall_gbps(self) -> None:
        candidates = [
            {"page": 90, "line": 1, "text": "Annexure 9: Technical Specifications of Hardware"},
            {"page": 91, "line": 1, "text": "Type 1 Firewall (30 Gbps)"},
            {"page": 91, "line": 2, "text": "The firewall should integrate with SOAR, SIEM and PAM platforms."},
            {"page": 92, "line": 1, "text": "Firewall throughput minimum 30 Gbps"},
        ]
        draft = build_draft_requirement(candidates)
        diagnostics = extraction_diagnostics(candidates, draft)

        self.assertIn("firewall", diagnostics["usable_hardware_types"])
        self.assertNotIn("soar", draft["hardware_requirements"])
        self.assertIn("soar", diagnostics["ignored_hardware_types"])




    def test_extraction_diagnostics_include_section_report_and_readiness(self) -> None:
        candidates = [
            {"page": 1, "line": 1, "text": "Detailed Specifications of Web Application Firewall"},
            {"page": 1, "line": 2, "text": "The WAF solution must provide OWASP Top 10 protection."},
            {"page": 1, "line": 3, "text": "The WAF should support logging and reporting."},
        ]
        draft = build_draft_requirement(candidates)
        diagnostics = extraction_diagnostics(candidates, draft)

        self.assertIn("section_report", diagnostics)
        self.assertIn("readiness", diagnostics)
        self.assertGreaterEqual(diagnostics["readiness"]["score"], 0)
        self.assertTrue(any(row["hardware_type"] == "waf" for row in diagnostics["section_report"]))

    def test_functional_waf_section_is_rankable_without_gbps(self) -> None:
        candidates = [
            {"page": 30, "line": 1, "text": "Detailed Specifications of Web Application Firewall"},
            {"page": 30, "line": 2, "text": "The WAF solution must provide OWASP Top 10 protection."},
            {"page": 30, "line": 3, "text": "The WAF should support API security, bot protection, logging and reporting."},
            {"page": 30, "line": 4, "text": "Minimum Specifications Compliance (Yes / No)"},
        ]
        draft = build_draft_requirement(candidates)
        diagnostics = extraction_diagnostics(candidates, draft)

        self.assertIn("waf", draft["hardware_requirements"])
        self.assertTrue(draft["hardware_requirements"]["waf"].get("functional_requirement_only"))
        self.assertIn("waf", diagnostics["usable_hardware_types"])

    def test_weak_waf_incident_mention_still_ignored(self) -> None:
        candidates = [
            {"page": 110, "line": 1, "text": "WAF abnormal number of high severity incidents should be reported."},
            {"page": 110, "line": 2, "text": "SOC team shall monitor alerts and respond to activity."},
            {"page": 111, "line": 1, "text": "Firewall technical specification"},
            {"page": 111, "line": 2, "text": "Firewall throughput minimum 10 Gbps"},
        ]
        draft = build_draft_requirement(candidates)
        diagnostics = extraction_diagnostics(candidates, draft)

        self.assertIn("firewall", draft["hardware_requirements"])
        self.assertNotIn("waf", draft["hardware_requirements"])
        self.assertIn("waf", diagnostics["ignored_hardware_types"])

    def test_detailed_soar_section_is_rankable_without_gbps(self) -> None:
        candidates = [
            {"page": 67, "line": 1, "text": "12. Detailed specifications of SOAR"},
            {"page": 67, "line": 2, "text": "SOAR (Security Orchestration, Automated and Response)"},
            {"page": 67, "line": 3, "text": "SOAR should be able to integrate bi-directionally with SIEM and firewall."},
            {"page": 67, "line": 4, "text": "SOAR platform must have out-of-box or ready integration playbooks."},
            {"page": 68, "line": 1, "text": "The SOAR capability should include running of custom playbooks."},
        ]
        draft = build_draft_requirement(candidates)
        diagnostics = extraction_diagnostics(candidates, draft)

        self.assertIn("soar", draft["hardware_requirements"])
        self.assertTrue(draft["hardware_requirements"]["soar"].get("functional_requirement_only"))
        self.assertIn("soar", diagnostics["usable_hardware_types"])

    def test_platform_capacity_metrics_are_extracted_for_siem(self) -> None:
        candidates = [
            {"page": 40, "line": 1, "text": "Detailed technical specifications for SIEM"},
            {"page": 40, "line": 2, "text": "The SIEM shall sustain at least 50,000 events per second (EPS)."},
            {"page": 40, "line": 3, "text": "The platform shall process 3,000,000 flows per minute (FPM)."},
            {"page": 40, "line": 4, "text": "It shall integrate at least 250 log data sources."},
        ]

        draft = build_draft_requirement(candidates)
        requirement = draft["hardware_requirements"]["siem"]

        self.assertEqual(50000, requirement["events_per_second"])
        self.assertEqual(3000000, requirement["flows_per_minute"])
        self.assertEqual(250, requirement["data_sources"])
        self.assertFalse(requirement["functional_requirement_only"])

    def test_log_management_rfp_selects_siem_instead_of_firewall_integration(self) -> None:
        candidates = [
            {"page": 30, "line": 1, "text": "Detailed Technical Specifications of Centralized Log Management Solution"},
            {"page": 30, "line": 2, "text": "The log management platform shall collect and correlate security events."},
            {"page": 30, "line": 3, "text": "The solution must sustain at least 50,000 events per second (EPS)."},
            {"page": 30, "line": 4, "text": "It shall support 250 log data sources."},
            {"page": 31, "line": 1, "text": "The platform should integrate with existing firewall devices."},
        ]

        draft = build_draft_requirement(candidates)

        self.assertEqual("siem", draft["detected_hardware_type"])
        self.assertIn("siem", draft["hardware_requirements"])
        self.assertNotIn("firewall", draft["hardware_requirements"])
        self.assertEqual(50000, draft["hardware_requirements"]["siem"]["events_per_second"])

    def test_multiple_firewall_profiles_use_strictest_sizing(self) -> None:
        candidates = [
            {"page": 84, "line": 1, "text": "Annexure 9: Technical Specifications of Hardware"},
            {"page": 84, "line": 2, "text": "8.1. Type 1 Firewall (30 Gbps)"},
            {"page": 85, "line": 1, "text": "Performance Parameter"},
            {"page": 85, "line": 2, "text": "minimum 30 Gbps NGFW real world throughput"},
            {"page": 85, "line": 3, "text": "minimum 20 Gbps NGTP real world throughput"},
            {"page": 89, "line": 1, "text": "8.2. Type 2 Firewall (100 Gbps)"},
            {"page": 91, "line": 1, "text": "minimum 100 Gbps NGFW real world throughput"},
            {"page": 91, "line": 2, "text": "minimum 80 Gbps NGTP real world throughput"},
            {"page": 95, "line": 1, "text": "8.3. Type 3 Perimeter Firewall (150 Gbps)"},
            {"page": 96, "line": 1, "text": "minimum 150 Gbps NGFW real world throughput"},
            {"page": 96, "line": 2, "text": "minimum 100 Gbps NGTP real world throughput"},
        ]
        draft = build_draft_requirement(candidates)

        self.assertGreaterEqual(len(draft.get("firewall_profiles", [])), 3)
        self.assertEqual(150, draft["mandatory_minimums"]["firewall_throughput_gbps"])
        self.assertEqual(100, draft["mandatory_minimums"]["threat_prevention_throughput_gbps"])

    def test_multiple_profiles_are_preserved_for_non_firewall_hardware(self) -> None:
        candidates = [
            {"page": 40, "line": 1, "text": "Technical Specifications: Type 1 Web Application Firewall"},
            {"page": 41, "line": 1, "text": "Minimum WAF throughput 10 Gbps"},
            {"page": 41, "line": 2, "text": "Minimum SSL throughput 5 Gbps"},
            {"page": 50, "line": 1, "text": "Technical Specifications: Type 2 Web Application Firewall"},
            {"page": 51, "line": 1, "text": "Minimum WAF throughput 50 Gbps"},
            {"page": 51, "line": 2, "text": "Minimum SSL throughput 25 Gbps"},
        ]

        draft = build_draft_requirement(candidates)

        self.assertIn("waf", draft["hardware_profiles"])
        profiles = draft["hardware_profiles"]["waf"]
        self.assertGreaterEqual(len(profiles), 2)
        self.assertEqual(
            [10, 50],
            sorted(profile["requirement"]["min_throughput_gbps"] for profile in profiles),
        )

    def test_real_waf_spec_section_remains_usable(self) -> None:
        candidates = [
            {"page": 10, "line": 1, "text": "Annexure: Technical Specifications of Hardware"},
            {"page": 11, "line": 1, "text": "Virtual Web Application Firewall (Virtual WAF)"},
            {"page": 11, "line": 2, "text": "Minimum Specifications Compliance (Yes / No)"},
            {"page": 12, "line": 1, "text": "WAF throughput minimum 20 Gbps"},
            {"page": 12, "line": 2, "text": "SSL throughput minimum 10 Gbps"},
        ]
        draft = build_draft_requirement(candidates)

        self.assertIn("waf", draft["hardware_requirements"])
        self.assertEqual(20, draft["hardware_requirements"]["waf"]["min_throughput_gbps"])

    def test_extended_hardware_taxonomy_has_source_backed_platform_rows(self) -> None:
        products = load_json("security_hardware_catalog.json")
        covered = {product["hardware_type"] for product in products}

        for hardware_type in {"siem", "soar", "dam", "pam", "ztna", "edr", "swg", "email_security"}:
            self.assertIn(hardware_type, HARDWARE_TYPES)
            self.assertIn(hardware_type, covered)

    def test_hardware_vendor_response_workbook_is_generated(self) -> None:
        products = load_json("security_hardware_catalog.json")
        template = hardware_vendor_response_template(
            {
                "line_item": "WAF - 90 Gbps",
                "hardware_type": "waf",
                "min_throughput_gbps": 90,
                "ha_required": True,
                "support_in_india": True,
                "required_interfaces": ["100GE"],
            }
        )
        workbook = full_hardware_vendor_response_workbook(products)

        self.assertIn("Requirement", template.columns)
        self.assertIn("Bundle Recommendation", workbook)
        self.assertIn("Full Compliance", workbook)

    def test_multi_hardware_pdf_requirements_can_all_be_ranked(self) -> None:
        firewall_products = load_json("products_seed.json")
        hardware_products = load_json("security_hardware_catalog.json")
        draft = {
            "mandatory_minimums": {
                "firewall_throughput_gbps": 10,
                "threat_prevention_throughput_gbps": 4,
                "ips_throughput_gbps": 4,
                "vpn_throughput_gbps": 1,
                "concurrent_sessions": 1_000_000,
                "new_sessions_per_second": 50_000,
            },
            "mandatory_booleans": {"ha_supported": True, "support_in_india": True},
            "required_interfaces": [],
            "required_certifications": [],
            "preferred": {"price_band": "any", "centralized_management": True, "logging": True, "reporting": True},
            "trusted_only": True,
            "allow_partial_recommendation": True,
            "hardware_requirements": {
                "firewall": {"hardware_type": "firewall", "min_throughput_gbps": 4},
                "anti_ddos": {"hardware_type": "anti_ddos", "min_throughput_gbps": 40, "max_mitigation_throughput_gbps": 40, "trusted_only": True, "support_in_india": True},
                "waf": {"hardware_type": "waf", "min_throughput_gbps": 10, "trusted_only": True, "support_in_india": True},
            },
        }

        rows = []
        for hardware_type, requirement in draft["hardware_requirements"].items():
            if hardware_type == "firewall":
                rec = build_recommendation(draft, firewall_products)
            else:
                rec = build_hardware_recommendation(requirement, hardware_products)
            rows.append((hardware_type, rec["products_tested"]))

        self.assertEqual({"firewall", "anti_ddos", "waf"}, {row[0] for row in rows})
        self.assertTrue(all(row[1] > 0 for row in rows))

    def test_sqlite_catalog_index_searches_large_catalog_with_pagination(self) -> None:
        result = rebuild_catalog_index()
        page = search_catalog_records(
            kind="hardware",
            hardware_type="waf",
            query="FortiWeb",
            trust_view="All rows",
            page=1,
            page_size=25,
        )

        self.assertGreaterEqual(result["rows_indexed"], 1000)
        self.assertGreater(page["total"], 0)
        self.assertLessEqual(len(page["rows"]), 25)
        self.assertTrue(any("FortiWeb" in row["model"] for row in page["rows"]))

    def test_sqlite_catalog_counts_keep_research_rows_out_of_trusted_view(self) -> None:
        rebuild_catalog_index()
        counts = catalog_counts()["rows"]
        trusted_hardware = sum(row["count"] for row in counts if row["kind"] == "hardware" and row["trusted"] == 1)
        research_hardware = sum(row["count"] for row in counts if row["kind"] == "hardware" and row["trusted"] == 0)

        self.assertGreater(research_hardware, trusted_hardware)
        self.assertGreaterEqual(research_hardware, 1000)

    def test_sqlite_catalog_backend_loads_trusted_and_full_rows(self) -> None:
        rebuild_catalog_index()
        trusted_firewall = load_catalog_rows(kind="firewall", trust_view="Trusted only")
        all_firewall = load_catalog_rows(kind="firewall", trust_view="All rows")
        trusted_hardware = load_catalog_rows(kind="hardware", trust_view="Trusted only")
        all_hardware = load_catalog_rows(kind="hardware", trust_view="All rows")

        self.assertGreater(len(trusted_firewall), 0)
        self.assertGreater(len(trusted_hardware), 0)
        self.assertGreater(len(all_firewall), len(trusted_firewall))
        self.assertGreater(len(all_hardware), len(trusted_hardware))

    def test_background_refresh_status_has_default_state(self) -> None:
        status = read_background_status()

        self.assertIn("status", status)

    def test_pdf_text_quality_flags_sparse_scanned_like_pdf(self) -> None:
        from extract_requirement_pdf import pdf_text_quality

        pages = [{"page": index + 1, "text": ""} for index in range(30)]
        quality = pdf_text_quality(pages)

        self.assertTrue(quality["low_text_pdf"])
        self.assertTrue(quality["ocr_recommended"])

    def test_explainable_gap_rows_are_generated_for_top_product(self) -> None:
        from advanced_decision import explainable_requirement_rows, gap_analysis, cost_optimization_rows

        products = load_json("products_seed.json")
        requirement = load_json("nic_test_requirement.json")
        requirement["trusted_only"] = False
        recommendation = build_recommendation(requirement, products)
        top = recommendation["product_rankings"][0]

        rows = explainable_requirement_rows(top)
        gap = gap_analysis(top)
        cost_rows = cost_optimization_rows(recommendation["product_rankings"])

        self.assertTrue(rows)
        self.assertIn("Requirement", rows[0])
        self.assertGreater(gap["coverage_percent"], 0)
        self.assertEqual({"Budget", "Best performance", "Best value"}, {row["Option"] for row in cost_rows})

    def test_clause_wise_compliance_maps_rfp_lines_to_top_product(self) -> None:
        from rfp_compliance import clause_compliance_rows, clause_summary

        products = load_json("products_seed.json")
        requirement = load_json("nic_test_requirement.json")
        requirement["trusted_only"] = False
        recommendation = build_recommendation(requirement, products)
        top = recommendation["product_rankings"][0]
        candidates = [
            {"page": 1, "line": 1, "text": "Firewall throughput shall be minimum 10 Gbps"},
            {"page": 1, "line": 2, "text": "The appliance shall support high availability"},
            {"page": 1, "line": 3, "text": "Vendor shall provide implementation methodology"},
        ]

        rows = clause_compliance_rows(candidates, top)
        summary = clause_summary(rows)

        self.assertEqual(3, len(rows))
        self.assertIn("Met", {row["Status"] for row in rows})
        self.assertEqual(3, summary["total"])

    def test_pdf_text_quality_reports_ocr_pages(self) -> None:
        from extract_requirement_pdf import pdf_text_quality

        quality = pdf_text_quality([
            {"page": 1, "text": "short", "ocr_applied": True},
            {"page": 2, "text": "x" * 100},
        ])

        self.assertEqual(1, quality["ocr_pages"])

    def test_tco_engine_creates_decision_options(self) -> None:
        from tco_engine import tco_decision_rows, tco_rows

        products = load_json("products_seed.json")
        requirement = load_json("nic_test_requirement.json")
        requirement["trusted_only"] = False
        recommendation = build_recommendation(requirement, products)

        rows = tco_rows(recommendation["product_rankings"])
        decisions = tco_decision_rows(recommendation["product_rankings"])

        self.assertGreater(len(rows), 0)
        self.assertEqual({"Lowest TCO", "Best performance", "Best value"}, {row["Option"] for row in decisions})

    def test_vendor_response_matcher_maps_filled_response_to_clauses(self) -> None:
        import pandas as pd
        from vendor_response_matcher import match_vendor_response, vendor_match_summary

        clauses = [
            {"Page": 1, "Clause": "Firewall throughput shall be minimum 10 Gbps", "Priority": "High", "Status": "Met"},
            {"Page": 1, "Clause": "The appliance shall support high availability", "Priority": "High", "Status": "Met"},
        ]
        response = pd.DataFrame(
            [
                {"Requirement": "Firewall throughput minimum 10 Gbps", "Offered Value": "30 Gbps", "Compliant (Yes/No)": "Yes", "Offered Model": "X"},
                {"Requirement": "Appliance supports high availability", "Offered Value": "Yes", "Compliant (Yes/No)": "Yes", "Offered Model": "X"},
            ]
        )

        matched = match_vendor_response(response, clauses)
        summary = vendor_match_summary(matched)

        self.assertEqual(2, summary["matched"])
        self.assertEqual(2, summary["vendor_yes"])

    def test_dynamic_bundle_optimizer_uses_detected_hardware_requirements(self) -> None:
        from bundle_optimizer import bundle_summary, optimize_bundle
        from demo_mode import demo_requirement

        products = load_json("security_hardware_catalog.json")
        rows = optimize_bundle(demo_requirement()["hardware_requirements"], products, trusted_only=True)
        summary = bundle_summary(rows)

        self.assertGreaterEqual(summary["items"], 2)
        self.assertIn("Estimated TCO lakh", rows[0])


if __name__ == "__main__":
    unittest.main()
