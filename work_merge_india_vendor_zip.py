from __future__ import annotations

import json
from pathlib import Path
from typing import Any


PRODUCTS_PATH = Path("data") / "products_seed.json"
HARDWARE_PATH = Path("data") / "security_hardware_catalog.json"

INDIA_ZIP_SOURCE = "India_Firewall_WAF_AntiDDoS_Vendor_Datasheet_PDFs.zip"


def key(row: dict[str, Any]) -> tuple[str, str]:
    return (str(row.get("manufacturer", "")).strip().lower(), str(row.get("model", "")).strip().lower())


def category_for(firewall_gbps: float) -> str:
    if firewall_gbps >= 100:
        return "datacenter"
    if firewall_gbps >= 20:
        return "midrange"
    return "branch"


def firewall_row(
    manufacturer: str,
    model: str,
    source_url: str,
    firewall: float,
    threat: float,
    ips: float,
    vpn: float,
    sessions: int,
    new_sessions: int,
    interfaces: list[str],
    evidence: str,
    certifications: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "manufacturer": manufacturer,
        "model": model,
        "category": category_for(firewall),
        "source_file": INDIA_ZIP_SOURCE,
        "source_url": source_url,
        "firewall_throughput_gbps": firewall,
        "threat_prevention_throughput_gbps": threat,
        "ips_throughput_gbps": ips,
        "vpn_throughput_gbps": vpn,
        "concurrent_sessions": sessions,
        "new_sessions_per_second": new_sessions,
        "interfaces": interfaces,
        "ha_supported": True,
        "support_in_india": True,
        "centralized_management": True,
        "logging": True,
        "reporting": True,
        "certifications": certifications or [],
        "price_band": "very high" if firewall >= 100 else "high" if firewall >= 20 else "medium",
        "verification_status": "Official source reviewed",
        "review_status": "Reviewed",
        "source_page": "",
        "source_table": "Official linked product specification",
        "extraction_confidence": "High",
        "evidence": evidence,
    }


def hardware_row(
    manufacturer: str,
    model: str,
    hardware_type: str,
    primary_metric: str,
    primary_throughput_gbps: float,
    source_url: str,
    evidence: str,
    interfaces: list[str],
    clean_traffic_gbps: float = 0,
    max_mitigation_throughput_gbps: float = 0,
    ssl_bulk_throughput_gbps: float = 0,
    ssl_inspection_throughput_gbps: float = 0,
    concurrent_sessions: int = 0,
    new_connections_per_second: int = 0,
) -> dict[str, Any]:
    return {
        "manufacturer": manufacturer,
        "model": model,
        "hardware_type": hardware_type,
        "primary_metric": primary_metric,
        "primary_throughput_gbps": primary_throughput_gbps,
        "clean_traffic_gbps": clean_traffic_gbps,
        "max_mitigation_throughput_gbps": max_mitigation_throughput_gbps,
        "ssl_bulk_throughput_gbps": ssl_bulk_throughput_gbps,
        "ssl_inspection_throughput_gbps": ssl_inspection_throughput_gbps,
        "concurrent_sessions": concurrent_sessions,
        "new_connections_per_second": new_connections_per_second,
        "interfaces": interfaces,
        "deployment_mode": "India-available hardware/platform from official vendor source",
        "ha_supported": True,
        "support_in_india": True,
        "centralized_management": True,
        "logging_reporting": True,
        "api_available": True,
        "source_file": INDIA_ZIP_SOURCE,
        "source_url": source_url,
        "verification_status": "Official source reviewed",
        "review_status": "Reviewed",
        "extraction_confidence": "High",
        "evidence": evidence,
        "notes": "Added from official links supplied in the India vendor datasheet ZIP.",
    }


def official_firewall_rows() -> list[dict[str, Any]]:
    rows = [
        # Sophos official XGS pages/blog publish these performance values.
        firewall_row("Sophos", "XGS 3300", "https://www.sophos.com/en-us/products/next-gen-firewall/xgs-1u-distributed-edge-firewalls", 58, 10, 14, 31.1, 0, 0, ["1GE", "10GE"], "Official Sophos XGS 1U page lists XGS 3300: firewall 58 Gbps, IPS 14 Gbps, IPsec VPN 31.1 Gbps, NGFW 12.5 Gbps and threat protection 10 Gbps."),
        firewall_row("Sophos", "XGS 4300", "https://www.sophos.com/en-us/products/next-gen-firewall/xgs-1u-distributed-edge-firewalls", 75, 25.2, 29.5, 62.5, 0, 0, ["1GE", "10GE"], "Official Sophos XGS 1U page lists XGS 4300: firewall 75 Gbps, IPS 29.5 Gbps, IPsec VPN 62.5 Gbps, NGFW 23 Gbps and threat protection 25.2 Gbps."),
        firewall_row("Sophos", "XGS 7500", "https://www.sophos.com/en-us/blog/firewall-performance-for-the-campus-edge-with-the-new-xgs-7500-and-xgs-8500", 160, 26, 71.5, 117, 0, 0, ["10GE", "25GE", "40GE", "100GE"], "Sophos official blog with datasheet numbers lists XGS 7500: firewall 160 Gbps, IPsec VPN 117 Gbps, IPS 71.5 Gbps, NGFW 58 Gbps, threat protection 26 Gbps and SSL/TLS inspection 19.5 Gbps."),
        firewall_row("Sophos", "XGS 8500", "https://www.sophos.com/en-us/blog/firewall-performance-for-the-campus-edge-with-the-new-xgs-7500-and-xgs-8500", 190, 34, 93, 141, 0, 0, ["10GE", "25GE", "40GE", "100GE"], "Sophos official blog with datasheet numbers lists XGS 8500: firewall 190 Gbps, IPsec VPN 141 Gbps, IPS 93 Gbps, NGFW 76 Gbps, threat protection 34 Gbps and SSL/TLS inspection 24 Gbps."),
        # SonicWall official product pages publish these values.
        firewall_row("SonicWall", "NSa 2800", "https://www.sonicwall.com/products/firewalls/mid-range", 8, 6, 7, 5.5, 2_000_000, 0, ["1GE", "10GE"], "Official SonicWall NSa page lists NSa 2800: firewall inspection 8 Gbps, IPS 7 Gbps, threat prevention 6 Gbps, VPN 5.5 Gbps and 2M maximum SPI connections.", ["ICSA", "FIPS", "Common Criteria"]),
        firewall_row("SonicWall", "NSa 4800", "https://www.sonicwall.com/products/firewalls/mid-range", 20, 13, 13, 11, 6_000_000, 0, ["1GE", "10GE"], "Official SonicWall NSa page lists NSa 4800: firewall inspection 20 Gbps, IPS 13 Gbps, threat prevention 13 Gbps, VPN 11 Gbps and 6M maximum SPI connections.", ["ICSA", "FIPS", "Common Criteria"]),
        firewall_row("SonicWall", "NSa 6800", "https://www.sonicwall.com/products/firewalls/mid-range", 55, 40, 40, 27, 20_000_000, 0, ["1GE", "10GE"], "Official SonicWall NSa page lists NSa 6800: firewall inspection 55 Gbps, IPS 40 Gbps, threat prevention 40 Gbps, VPN 27 Gbps and 20M maximum SPI connections.", ["ICSA", "FIPS", "Common Criteria"]),
        firewall_row("SonicWall", "NSsp 12800", "https://www.sonicwall.com/es-mx/products/firewalls/high-end", 120.3, 67.5, 73, 47, 80_000_000, 0, ["10GE", "40GE", "100GE"], "Official SonicWall NSsp high-end page lists NSsp 12800: firewall inspection 120.3 Gbps, IPS 73 Gbps, threat prevention 67.5 Gbps, VPN 47 Gbps and 80M maximum connections.", ["ICSA", "FIPS", "Common Criteria"]),
        # WatchGuard official comparison pages publish these values.
        firewall_row("WatchGuard", "Firebox M670", "https://www.watchguard.com/wgrd-products/appliances-compare/15031/4206/4207", 34, 4.2, 5.6, 7.6, 0, 0, ["1GE", "10GE"], "Official WatchGuard comparison page lists Firebox M670: firewall 34 Gbps, UTM 4.2 Gbps, IPS 5.6 Gbps, VPN 7.6 Gbps and HTTPS full scan 1.5 Gbps."),
        firewall_row("WatchGuard", "Firebox M4600", "https://www.watchguard.com/wgrd-products/appliances-compare/15031/4206/4207", 40, 3.5, 3.5, 10, 0, 0, ["1GE", "10GE"], "Official WatchGuard comparison page lists Firebox M4600: firewall 40 Gbps, UTM 3.5 Gbps, IPS 3.5 Gbps, VPN 10 Gbps and HTTPS full scan 2.3 Gbps."),
        firewall_row("WatchGuard", "Firebox M5600", "https://www.watchguard.com/wgrd-products/appliances-compare/15031/4206/4207", 60, 6.3, 6.4, 10, 0, 0, ["1GE", "10GE"], "Official WatchGuard comparison page lists Firebox M5600: firewall 60 Gbps, UTM 6.3 Gbps, IPS 6.4 Gbps, VPN 10 Gbps and HTTPS full scan 2.5 Gbps."),
        # Juniper/HPE official SRX pages publish these values.
        firewall_row("Juniper", "SRX4600", "https://www.juniper.net/us/en/products/security/srx-series/srx4600-firewall-datasheet.html", 400, 90, 92, 44, 60_000_000, 570_000, ["1GE", "10GE", "40GE", "100GE"], "Official HPE Juniper SRX4600 datasheet lists firewall IMIX/1518B throughput 400 Gbps, application security 92/41 Gbps, NGFW 90/21 Gbps, IPsec VPN IMIX 44 Gbps, 570K CPS and 60M sessions."),
        firewall_row("Juniper", "SRX550M", "https://www.juniper.net/us/en/products/security/srx-series/srx550m-firewall-datasheet.html", 7, 0.8, 0.8, 1, 0, 0, ["1GE", "10GE"], "Official HPE Juniper SRX550M datasheet lists firewall large-packet performance 7 Gbps, IPsec VPN 1.0 Gbps and IPS 800 Mbps."),
        # Barracuda official CloudGen material publishes these values.
        firewall_row("Barracuda", "CloudGen Firewall F600D.C10", "https://assets.barracuda.com/assets/docs/dms/OV_CloudGen-Firewall_US.pdf", 15, 4, 4.8, 3.8, 2_100_000, 115_000, ["1GE"], "Official Barracuda CloudGen product overview lists F600D.C10: firewall 15 Gbps, SD-WAN VPN 3.8 Gbps, IPS 4.8 Gbps, NGFW 4.2 Gbps, threat protection 4.0 Gbps, 2.1M sessions and 115K new sessions/s."),
    ]
    return rows


def official_hardware_rows() -> list[dict[str, Any]]:
    return [
        hardware_row("F5", "BIG-IP r12800-DS Advanced WAF", "waf", "L4/L7 application throughput", 195, "https://www.f5.com/content/dam/f5/corp/global/pdf/data-sheet/f5-application-delivery-controller-system-rseries-data-sheet.pdf", "Official F5 rSeries datasheet lists r12800-DS throughput at 195 Gbps L4/L7, 100 Gbps bulk encryption and 399M maximum L4 concurrent connections.", ["10GE", "25GE", "40GE", "100GE"], ssl_bulk_throughput_gbps=100, concurrent_sessions=399_000_000),
        hardware_row("F5", "BIG-IP r12900-DS DDoS platform", "anti_ddos", "L4/L7 throughput with hardware SYN-cookie protection", 195, "https://www.f5.com/content/dam/f5/corp/global/pdf/data-sheet/f5-application-delivery-controller-system-rseries-data-sheet.pdf", "Official F5 rSeries datasheet lists r12900-DS at 195 Gbps L4/L7 throughput and 170M hardware DDoS SYN cookies per second.", ["10GE", "25GE", "40GE", "100GE"], clean_traffic_gbps=195, max_mitigation_throughput_gbps=195, new_connections_per_second=170_000_000),
    ]


def merge_catalog(path: Path, new_rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    existing = json.loads(path.read_text(encoding="utf-8"))
    existing_keys = {key(row) for row in existing}
    added = [row for row in new_rows if key(row) not in existing_keys]
    merged = existing + added
    merged.sort(key=lambda row: (row.get("manufacturer", ""), row.get("model", "")))
    path.write_text(json.dumps(merged, indent=2), encoding="utf-8")
    return merged, added


def main() -> None:
    firewall_merged, firewall_added = merge_catalog(PRODUCTS_PATH, official_firewall_rows())
    hardware_merged, hardware_added = merge_catalog(HARDWARE_PATH, official_hardware_rows())

    Path("outputs").mkdir(exist_ok=True)
    Path("outputs/india_vendor_firewall_added.json").write_text(json.dumps(firewall_added, indent=2), encoding="utf-8")
    Path("outputs/india_vendor_hardware_added.json").write_text(json.dumps(hardware_added, indent=2), encoding="utf-8")
    print(f"Firewall rows added: {len(firewall_added)}")
    for row in firewall_added:
        print(f"- {row['manufacturer']} {row['model']}")
    print(f"Hardware rows added: {len(hardware_added)}")
    for row in hardware_added:
        print(f"- {row['manufacturer']} {row['model']} ({row['hardware_type']})")
    print(f"Firewall catalog total: {len(firewall_merged)}")
    print(f"Hardware catalog total: {len(hardware_merged)}")


if __name__ == "__main__":
    main()
