from __future__ import annotations

import json
from pathlib import Path


VM_MODELS = [
    ("FortiGate-VM01-S", "1 / 1", "32 GB / 2 TB", 10000, "2 / 10"),
    ("FortiGate-VM02-S", "1 / 2", "32 GB / 2 TB", 10000, "2 / 25"),
    ("FortiGate-VM04-S", "1 / 4", "32 GB / 2 TB", 10000, "2 / 50"),
    ("FortiGate-VM08-S", "1 / 8", "32 GB / 2 TB", 200000, "2 / 500"),
    ("FortiGate-VM16-S", "1 / 16", "32 GB / 2 TB", 200000, "2 / 500"),
    ("FortiGate-VM32-S", "1 / 32", "32 GB / 2 TB", 200000, "2 / 500"),
    ("FortiGate-VMUL-S", "1 / unlimited", "32 GB / 2 TB", 200000, "2 / 500"),
]


def vm_rows() -> list[dict]:
    rows = []
    source_file = "fortigate-vm.pdf"
    source_url = "https://www.fortinet.com/content/dam/fortinet/assets/data-sheets/fortigate-vm.pdf"
    for model, vcpu, storage, policies, vdoms in VM_MODELS:
        rows.append(
            {
                "manufacturer": "Fortinet",
                "model": model,
                "category": "cloud",
                "deployment_type": "virtual_cloud",
                "source_file": source_file,
                "source_url": source_url,
                "firewall_throughput_gbps": 0,
                "threat_prevention_throughput_gbps": 0,
                "ips_throughput_gbps": 0,
                "vpn_throughput_gbps": 0,
                "concurrent_sessions": 0,
                "new_sessions_per_second": 0,
                "interfaces": ["Virtual NIC"],
                "ha_supported": True,
                "support_in_india": True,
                "centralized_management": True,
                "logging": True,
                "reporting": True,
                "certifications": [],
                "price_band": "medium",
                "evidence": (
                    "Official Fortinet FortiGate Virtual Appliances datasheet reviewed. "
                    f"Specifications page lists {model} with vCPU support {vcpu}, storage support {storage}, "
                    f"firewall policies {policies}, and virtual domains {vdoms}. "
                    "The reviewed public table does not provide directly comparable firewall/IPS/threat throughput values, "
                    "so performance metrics are left at 0 until cloud benchmark values or OEM sizing are added."
                ),
                "verification_status": "Official source reviewed",
                "review_status": "Reviewed",
                "source_page": "7",
                "source_table": "Technical Specifications",
                "extraction_confidence": "Medium",
                "vcpu_support": vcpu,
                "storage_support": storage,
                "firewall_policies": policies,
                "virtual_domains": vdoms,
            }
        )
    return rows


def merge_products(existing: list[dict], new_rows: list[dict]) -> list[dict]:
    merged = {
        (str(product.get("manufacturer", "")).lower(), str(product.get("model", "")).lower()): product
        for product in existing
    }
    for product in new_rows:
        merged[(product["manufacturer"].lower(), product["model"].lower())] = product
    return list(merged.values())


def main() -> None:
    rows = vm_rows()
    Path("outputs").mkdir(exist_ok=True)
    Path("outputs/fortigate_vm_products.json").write_text(json.dumps(rows, indent=2), encoding="utf-8")
    products_path = Path("data/products_seed.json")
    existing = json.loads(products_path.read_text(encoding="utf-8"))
    merged = merge_products(existing, rows)
    products_path.write_text(json.dumps(merged, indent=2), encoding="utf-8")
    print(f"vm_rows={len(rows)} merged_total={len(merged)}")


if __name__ == "__main__":
    main()
