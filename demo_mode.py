from __future__ import annotations

from typing import Any


def demo_requirement() -> dict[str, Any]:
    return {
        "name": "Demo RFP - Security Hardware Modernization",
        "category": "any",
        "mandatory_minimums": {
            "firewall_throughput_gbps": 40,
            "threat_prevention_throughput_gbps": 15,
            "ips_throughput_gbps": 20,
            "vpn_throughput_gbps": 8,
            "concurrent_sessions": 10_000_000,
            "new_sessions_per_second": 150_000,
        },
        "mandatory_booleans": {"ha_supported": True, "support_in_india": True},
        "required_interfaces": ["10GE", "100GE"],
        "required_certifications": [],
        "preferred": {"price_band": "any", "centralized_management": True, "logging": True, "reporting": True},
        "trusted_only": True,
        "allow_partial_recommendation": True,
        "hardware_requirements": {
            "firewall": {"hardware_type": "firewall", "min_throughput_gbps": 40, "concurrent_sessions": 10_000_000, "new_connections_per_second": 150_000, "support_in_india": True, "ha_required": True},
            "waf": {"hardware_type": "waf", "min_throughput_gbps": 20, "ssl_bulk_throughput_gbps": 10, "support_in_india": True, "ha_required": True},
            "anti_ddos": {"hardware_type": "anti_ddos", "min_throughput_gbps": 80, "max_mitigation_throughput_gbps": 80, "support_in_india": True, "ha_required": True},
            "siem": {"hardware_type": "siem", "min_throughput_gbps": 2, "support_in_india": True, "ha_required": True},
        },
    }


def demo_candidates() -> list[dict[str, Any]]:
    lines = [
        "Firewall shall provide minimum 40 Gbps firewall throughput and high availability.",
        "Threat prevention throughput shall be minimum 15 Gbps with IPS throughput 20 Gbps.",
        "The solution shall include Web Application Firewall with minimum 20 Gbps throughput.",
        "The solution shall include Anti-DDoS mitigation capacity of minimum 80 Gbps.",
        "SIEM shall support centralized logging, reporting and security event correlation.",
        "All OEM products must have India support and provide datasheet evidence.",
    ]
    return [{"page": 1, "line": index + 1, "text": line} for index, line in enumerate(lines)]
