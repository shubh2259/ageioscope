from __future__ import annotations

from catalog_trust import (
    canonical_official_url,
    catalog_trust_issues,
    evidence_grade,
    is_approved_official_url,
    trusted_catalog_record,
)
from security_hardware_ranker import HARDWARE_SCORE_WEIGHTS, build_hardware_recommendation, score_hardware_product


def trusted_hardware() -> dict:
    return {
        "manufacturer": "Fortinet",
        "model": "FortiDDoS 2000F",
        "hardware_type": "anti_ddos",
        "primary_throughput_gbps": 400,
        "max_mitigation_throughput_gbps": 800,
        "ha_supported": True,
        "support_in_india": True,
        "centralized_management": True,
        "logging_reporting": True,
        "api_available": True,
        "interfaces": ["100GE"],
        "review_status": "Reviewed",
        "extraction_confidence": "High",
        "verification_status": "Official source reviewed",
        "source_url": "https://www.fortinet.com/products/ddos/fortiddos",
        "evidence": "Official Fortinet product page reviewed for this exact model and capability.",
    }


def test_official_source_domain_matching_rejects_lookalike_domains() -> None:
    assert is_approved_official_url("https://www.fortinet.com/products")
    assert not is_approved_official_url("https://fortinet.com.attacker.example/products")
    assert not is_approved_official_url("not-a-url")


def test_stale_official_source_is_migrated_to_current_reviewed_url() -> None:
    stale = "https://www.netskope.com/products/next-gen-secure-web-gateway"
    assert canonical_official_url(stale) == "https://www.netskope.com/products/next-gen-swg"


def test_shared_trust_policy_requires_approved_official_url() -> None:
    product = trusted_hardware()
    assert trusted_catalog_record(product)
    assert catalog_trust_issues(product) == []

    product["source_url"] = "https://example.com/copied-datasheet"
    assert not trusted_catalog_record(product)
    assert any("not approved" in issue for issue in catalog_trust_issues(product))
    assert evidence_grade(product) == "D"


def test_firewall_without_numeric_specs_is_not_trusted_for_ranking() -> None:
    product = trusted_hardware()
    product.pop("hardware_type")
    product["firewall_throughput_gbps"] = 0
    product["threat_prevention_throughput_gbps"] = 0

    assert not trusted_catalog_record(product)
    assert any("No numeric firewall" in issue for issue in catalog_trust_issues(product))


def test_hardware_score_weights_are_normalized_and_score_is_bounded() -> None:
    assert abs(sum(HARDWARE_SCORE_WEIGHTS.values()) - 1.0) < 1e-9
    result = score_hardware_product(
        {
            "hardware_type": "anti_ddos",
            "min_throughput_gbps": 100,
            "max_mitigation_throughput_gbps": 200,
            "support_in_india": True,
            "ha_required": True,
        },
        trusted_hardware(),
    )
    assert 0 <= result["score"] <= 100


def test_platform_capacity_changes_siem_winner() -> None:
    small = trusted_hardware()
    small.update({"manufacturer": "IBM", "model": "QRadar Small", "hardware_type": "siem", "events_per_second": 10_000})
    small["source_url"] = "https://www.ibm.com/products/qradar-siem"
    large = dict(small)
    large.update({"manufacturer": "Splunk", "model": "Enterprise Security Large", "events_per_second": 100_000})
    large["source_url"] = "https://www.splunk.com/en_us/products/enterprise-security.html"

    recommendation = build_hardware_recommendation(
        {
            "hardware_type": "siem",
            "events_per_second": 50_000,
            "trusted_only": True,
            "support_in_india": True,
            "ha_required": True,
        },
        [small, large],
    )

    assert recommendation["recommendation_ready"]
    assert recommendation["recommended_model"] == "Enterprise Security Large"


def test_unsized_platform_returns_shortlist_not_final_winner() -> None:
    ibm = trusted_hardware()
    ibm.update({"manufacturer": "IBM", "model": "QRadar", "hardware_type": "siem"})
    ibm["source_url"] = "https://www.ibm.com/products/qradar-siem"
    splunk = dict(ibm)
    splunk.update({"manufacturer": "Splunk", "model": "Enterprise Security"})
    splunk["source_url"] = "https://www.splunk.com/en_us/products/enterprise-security.html"

    recommendation = build_hardware_recommendation(
        {
            "hardware_type": "siem",
            "functional_requirement_only": True,
            "trusted_only": True,
            "support_in_india": True,
            "ha_required": True,
        },
        [ibm, splunk],
    )

    assert not recommendation["recommendation_ready"]
    assert recommendation["platform_sizing_required"]
    assert recommendation["closest_model"] in {"QRadar", "Enterprise Security"}


def test_single_vendor_catalog_is_not_declared_best_by_default() -> None:
    recommendation = build_hardware_recommendation(
        {
            "hardware_type": "anti_ddos",
            "min_throughput_gbps": 100,
            "trusted_only": True,
            "support_in_india": True,
            "ha_required": True,
        },
        [trusted_hardware()],
    )

    assert not recommendation["recommendation_ready"]
    assert not recommendation["comparison_ready"]
    assert recommendation["closest_model"] == "FortiDDoS 2000F"
