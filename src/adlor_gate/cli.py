"""Adlor Gate CLI - Open-Source AST Code Security & Policy Interceptor."""

import sys
import json
import argparse
from typing import List, Union

# Ensure safe output on Windows cp1252 terminal
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from adlor_gate.ast_scanner import ASTPolicyScanner, ASTScanReport
from adlor_gate.ts_scanner import TSPolicyScanner, TSScanReport
from adlor_gate.sarif_formatter import format_sarif_report, convert_violations_to_sarif


def print_banner():
    print("""
  ╔══════════════════════════════════════════════════════════════╗
  ║  [Adlor Gate] — AI Code AST & Policy Interceptor           ║
  ║  Python AST · TypeScript / JavaScript · Secrets · SARIF     ║
  ║  MITRE ATLAS (AML.T0054) | OWASP GenAI | ISO/IEC 42001 (A.8.4)║
  ╚══════════════════════════════════════════════════════════════╝
    """)


def main():
    parser = argparse.ArgumentParser(
        prog="adlor-gate",
        description="Real-time AST Code Policy Interceptor for AI-generated code."
    )
    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # scan subcommand
    scan_parser = subparsers.add_parser("scan", help="Scan a directory or file for AST policy violations.")
    scan_parser.add_argument("path", default=".", nargs="?", help="Path to file or directory to scan.")
    scan_parser.add_argument("--format", choices=["table", "json", "sarif"], default="table", help="Output format.")
    scan_parser.add_argument("--lang", choices=["auto", "python", "typescript", "all"], default="auto", help="Target programming language.")
    scan_parser.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], default="high", help="Exit code 1 severity threshold.")

    # init subcommand
    init_parser = subparsers.add_parser("init", help="Create default .adlor-gate.yaml configuration file.")

    args = parser.parse_args()

    if args.command == "init":
        default_config = """# Adlor Gate Enterprise Policy Configuration
version: "1.0"
policy_name: "enterprise-engineering-guardrails"
compliance_standards:
  - "ISO/IEC 42001:2023 (A.8.4)"
  - "NIST AI RMF 1.0 (MEASURE.2.7)"
  - "OWASP Top 10 for LLMs (LLM02)"

banned_ast_calls:
  - "eval"
  - "exec"
  - "os.system"
  - "pickle.loads"
  - "child_process.exec"
  - "new Function"

fail_on_severity: "HIGH"
"""
        with open(".adlor-gate.yaml", "w", encoding="utf-8") as f:
            f.write(default_config)
        print("[+] Created .adlor-gate.yaml in current directory.")
        sys.exit(0)

    # Default to scanning
    path = getattr(args, "path", ".")
    lang = getattr(args, "lang", "auto")
    out_format = getattr(args, "format", "table")

    all_violations = []
    files_scanned = 0

    if lang in ("python", "auto", "all"):
        py_report = ASTPolicyScanner.scan_path(path)
        all_violations.extend(py_report.violations)
        files_scanned += py_report.files_scanned

    if lang in ("typescript", "auto", "all"):
        ts_report = TSPolicyScanner.scan_path(path)
        all_violations.extend(ts_report.violations)
        files_scanned += ts_report.files_scanned

    critical_count = sum(1 for v in all_violations if v.severity == "CRITICAL")
    high_count = sum(1 for v in all_violations if v.severity == "HIGH")
    medium_count = sum(1 for v in all_violations if v.severity == "MEDIUM")
    low_count = sum(1 for v in all_violations if v.severity == "LOW")

    penalty = (critical_count * 25) + (high_count * 15) + (medium_count * 5) + (low_count * 1)
    compliance_score = max(0, 100 - penalty)

    if out_format == "sarif":
        sarif_doc = convert_violations_to_sarif(all_violations)
        print(json.dumps(sarif_doc, indent=2))
    elif out_format == "json":
        summary = {
            "files_scanned": files_scanned,
            "total_violations": len(all_violations),
            "critical_count": critical_count,
            "high_count": high_count,
            "medium_count": medium_count,
            "low_count": low_count,
            "compliance_score": compliance_score,
            "violations": [v.model_dump() for v in all_violations],
        }
        print(json.dumps(summary, indent=2))
    else:
        print_banner()
        print(f"  Files Scanned:    {files_scanned}")
        print(f"  Compliance Score: {compliance_score} / 100")
        print(f"  Violations:       {critical_count} Critical | {high_count} High | {medium_count} Medium | {low_count} Low\n")

        if not all_violations:
            print("  [+] All AST policies passed. Zero banned primitives detected.\n")
            sys.exit(0)

        for i, v in enumerate(all_violations, start=1):
            print(f"  {i}. [{v.severity}] {v.rule_id} ({v.file_path}:{v.line_number}:{v.column_offset})")
            print(f"     Message:    {v.message}")
            if v.code_snippet:
                print(f"     Snippet:    {v.code_snippet}")
            print(f"     Remedy:     {v.remediation}")
            print(f"     Standards:  {v.mitre_atlas_ref} | {v.owasp_genai_ref}\n")

    # Determine exit code based on fail-on threshold
    fail_on = getattr(args, "fail_on", "high")
    has_failed = False
    if fail_on == "critical" and critical_count > 0:
        has_failed = True
    elif fail_on == "high" and (critical_count > 0 or high_count > 0):
        has_failed = True
    elif fail_on == "medium" and (critical_count > 0 or high_count > 0 or medium_count > 0):
        has_failed = True
    elif fail_on == "low" and len(all_violations) > 0:
        has_failed = True

    if has_failed:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
