from __future__ import annotations

from typing import Any

import pandas as pd

from ranker import PERFORMANCE_FIELDS, missing_required, number, product_failures


def compliance_matrix(requirement: dict[str, Any], product_results: list[dict[str, Any]]) -> pd.DataFrame:
    rows = []

    for field, label in PERFORMANCE_FIELDS.items():
        required = number(requirement.get("mandatory_minimums", {}).get(field))
        if required <= 0:
            continue
        row = {"Requirement": label, "Required": required}
        for item in product_results:
            value = number(item["product"].get(field))
            status = "Compliant" if value >= required else "Not compliant"
            row[f"{item['manufacturer']} {item['model']}"] = f"{status} ({value:g})"
        rows.append(row)

    for field, required in requirement.get("mandatory_booleans", {}).items():
        if not required:
            continue
        row = {"Requirement": field.replace("_", " ").title(), "Required": "Yes"}
        for item in product_results:
            value = bool(item["product"].get(field))
            row[f"{item['manufacturer']} {item['model']}"] = "Compliant" if value else "Not compliant"
        rows.append(row)

    if requirement.get("required_interfaces"):
        row = {"Requirement": "Required interfaces", "Required": ", ".join(requirement["required_interfaces"])}
        for item in product_results:
            missing = missing_required(item["product"].get("interfaces"), requirement["required_interfaces"])
            row[f"{item['manufacturer']} {item['model']}"] = "Compliant" if not missing else "Missing " + ", ".join(missing)
        rows.append(row)

    if requirement.get("required_certifications"):
        row = {"Requirement": "Required certifications", "Required": ", ".join(requirement["required_certifications"])}
        for item in product_results:
            missing = missing_required(item["product"].get("certifications"), requirement["required_certifications"])
            row[f"{item['manufacturer']} {item['model']}"] = "Compliant" if not missing else "Missing " + ", ".join(missing)
        rows.append(row)

    row = {"Requirement": "Overall eligibility", "Required": "All mandatory checks"}
    for item in product_results:
        failures = product_failures(requirement, item["product"])
        row[f"{item['manufacturer']} {item['model']}"] = "Eligible" if not failures else "Not eligible: " + "; ".join(failures[:3])
    rows.append(row)

    return pd.DataFrame(rows).astype(str)
