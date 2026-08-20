import pytest
from adlor_gate.ast_scanner import ASTPolicyScanner

def test_clean_code_passes():
    code = """
def calculate_area(length: float, width: float) -> float:
    return length * width
"""
    report = ASTPolicyScanner.scan_code_string(code)
    assert report.compliance_score == 100
    assert len(report.violations) == 0

def test_eval_violation_caught():
    code = """
def execute_dynamic(user_input: str):
    return eval(user_input)
"""
    report = ASTPolicyScanner.scan_code_string(code)
    assert len(report.violations) >= 1
    assert any(v.rule_id == "BANNED_DYNAMIC_EVAL" for v in report.violations)
    assert report.critical_count >= 1
    assert report.compliance_score < 100

def test_hardcoded_aws_secret_caught():
    code = """
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
"""
    report = ASTPolicyScanner.scan_code_string(code)
    assert len(report.violations) >= 1
    assert any(v.rule_id == "HARDCODED_AWS_KEY" for v in report.violations)
