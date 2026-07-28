from __future__ import annotations

import pandas as pd

from ranker import PERFORMANCE_FIELDS


def vendor_response_template(requirement: dict) -> pd.DataFrame:
    rows = []
    for field, label in PERFORMANCE_FIELDS.items():
        required = requirement.get("mandatory_minimums", {}).get(field, 0)
        if required:
            rows.append(
                {
                    "Requirement": label,
                    "Required Value": required,
                    "Offered Value": "",
                    "Compliant (Yes/No)": "",
                    "Offered Model": "",
                    "Vendor Remarks": "",
                    "Evidence Page/URL": "",
                }
            )

    for field, required in requirement.get("mandatory_booleans", {}).items():
        if required:
            rows.append(
                {
                    "Requirement": field.replace("_", " ").title(),
                    "Required Value": "Yes",
                    "Offered Value": "",
                    "Compliant (Yes/No)": "",
                    "Offered Model": "",
                    "Vendor Remarks": "",
                    "Evidence Page/URL": "",
                }
            )

    if requirement.get("required_interfaces"):
        rows.append(
            {
                "Requirement": "Required interfaces",
                "Required Value": ", ".join(requirement["required_interfaces"]),
                "Offered Value": "",
                "Compliant (Yes/No)": "",
                "Offered Model": "",
                "Vendor Remarks": "",
                "Evidence Page/URL": "",
            }
        )

    if requirement.get("required_certifications"):
        rows.append(
            {
                "Requirement": "Required certifications",
                "Required Value": ", ".join(requirement["required_certifications"]),
                "Offered Value": "",
                "Compliant (Yes/No)": "",
                "Offered Model": "",
                "Vendor Remarks": "",
                "Evidence Page/URL": "",
            }
        )

    return pd.DataFrame(rows)
