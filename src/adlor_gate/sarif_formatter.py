"""SARIF 2.1 (Static Analysis Results Interchange Format) Formatter for Adlor Gate.

Compliant with OASIS SARIF v2.1.0 specification for GitHub Code Scanning and Azure DevOps.
"""

import json
from typing import List, Union
from adlor_gate.ast_scanner import ASTScanReport, ASTViolation
from adlor_gate.ts_scanner import TSScanReport, TSViolation

SARIF_SEVERITY_MAP = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}


def convert_violations_to_sarif(
    violations: List[Union[ASTViolation, TSViolation]],
    tool_version: str = "0.1.0",
) -> dict:
    """Convert scan violations into SARIF 2.1.0 JSON dictionary."""
    rules_dict = {}
    results = []

    for v in violations:
        # Register rule definition if not yet seen
        if v.rule_id not in rules_dict:
            rules_dict[v.rule_id] = {
                "id": v.rule_id,
                "name": v.rule_id.replace("_", " ").title(),
                "shortDescription": {
                    "text": v.message,
                },
                "fullDescription": {
                    "text": f"{v.message} Remediation: {v.remediation}",
                },
                "help": {
                    "text": f"Remediation: {v.remediation}\nStandards: {v.mitre_atlas_ref} · {v.owasp_genai_ref}",
                    "markdown": f"### Remediation\n{v.remediation}\n\n### Applicable Standards\n- **MITRE ATLAS**: `{v.mitre_atlas_ref}`\n- **OWASP / CWE**: `{v.owasp_genai_ref}`",
                },
                "properties": {
                    "security-severity": "9.0" if v.severity == "CRITICAL" else ("7.0" if v.severity == "HIGH" else "4.0"),
                    "tags": ["security", "ai-governance", "adlor-gate"],
                },
            }

        # Format relative URI cleanly
        file_uri = v.file_path.replace("\\", "/")

        results.append({
            "ruleId": v.rule_id,
            "level": SARIF_SEVERITY_MAP.get(v.severity, "warning"),
            "message": {
                "text": f"[{v.severity}] {v.message} ({v.mitre_atlas_ref})",
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": file_uri,
                            "uriBaseId": "%SRCROOT%",
                        },
                        "region": {
                            "startLine": max(1, v.line_number),
                            "startColumn": max(1, v.column_offset + 1),
                            "snippet": {
                                "text": v.code_snippet or "",
                            },
                        },
                    },
                },
            ],
        })

    sarif_doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "adlor-gate",
                        "organization": "Adlor Labs",
                        "version": tool_version,
                        "informationUri": "https://adlor-lab-platform.vercel.app",
                        "rules": list(rules_dict.values()),
                    },
                },
                "results": results,
            },
        ],
    }

    return sarif_doc


def format_sarif_report(
    report: Union[ASTScanReport, TSScanReport],
    tool_version: str = "0.1.0",
) -> str:
    """Format report violations as a formatted SARIF JSON string."""
    sarif_dict = convert_violations_to_sarif(report.violations, tool_version)
    return json.dumps(sarif_dict, indent=2)
