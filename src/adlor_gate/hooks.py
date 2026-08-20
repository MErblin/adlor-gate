"""Pre-commit hook entrypoint for Adlor Gate."""

import sys
from adlor_gate.ast_scanner import ASTPolicyScanner
from adlor_gate.ts_scanner import TSPolicyScanner


def pre_commit_entry() -> int:
    """Pre-commit hook entrypoint scanning staged files passed as arguments."""
    files = sys.argv[1:]
    if not files:
        return 0

    has_violation = False
    py_files = [f for f in files if f.endswith(".py")]
    ts_files = [f for f in files if any(f.endswith(ext) for ext in [".ts", ".tsx", ".js", ".jsx"])]

    for pf in py_files:
        violations = ASTPolicyScanner.scan_file(pf)
        for v in violations:
            if v.severity in ("CRITICAL", "HIGH"):
                print(f"[adlor-gate] [{v.severity}] {v.rule_id} in {v.file_path}:{v.line_number}: {v.message}")
                has_violation = True

    for tf in ts_files:
        violations = TSPolicyScanner.scan_file(tf)
        for v in violations:
            if v.severity in ("CRITICAL", "HIGH"):
                print(f"[adlor-gate] [{v.severity}] {v.rule_id} in {v.file_path}:{v.line_number}: {v.message}")
                has_violation = True

    if has_violation:
        print("\n❌ [adlor-gate] Commit blocked due to CRITICAL/HIGH AI security violations.")
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(pre_commit_entry())
