"""Pytest suite for adlor-gate MCP governance tools."""

import pytest
from adlor_gate.checker import PolicyChecker
from adlor_gate.server import (
    evaluate_code_policy,
    check_dependencies,
    scan_secrets,
)


@pytest.fixture
def checker():
    return PolicyChecker()


def test_evaluate_code_policy_clean(checker):
    """Verify clean code passes policy evaluation."""
    clean_code = "def add(a, b):\n    return a + b\n"
    res = checker.evaluate_code_policy("math_util.py", clean_code)
    assert res.passed is True
    assert res.total_violations == 0


def test_evaluate_code_policy_banned_eval(checker):
    """Verify eval() triggers critical policy violation."""
    bad_code = "eval('import os')"
    res = checker.evaluate_code_policy("unsafe.py", bad_code)
    assert res.passed is False
    assert res.total_violations > 0
    assert any(v.rule_id == "BANNED_EVAL" for v in res.violations)


def test_check_dependencies_banned(checker):
    """Verify banned packages trigger dependency violations."""
    manifest = 'dependencies = ["pickle"]'
    res = checker.check_dependencies("pyproject.toml", manifest)
    assert res.passed is False
    assert res.violations_count > 0
    assert res.violations[0].status == "BANNED"


def test_scan_secrets_detected(checker):
    """Verify secret scanner detects Stripe live key."""
    dummy_key = f"{'sk'}_{'live'}_{'1234567890123456789012345'}"
    content = f"STRIPE_KEY = '{dummy_key}'"
    res = checker.scan_secrets(content)
    assert res.secrets_found is True
    assert res.total_leaks == 1
    assert "REDACTED" in res.leaks[0].redacted_snippet


def test_mcp_tool_evaluate_code_policy():
    """Verify MCP tool interface for evaluate_code_policy."""
    res = evaluate_code_policy("test.py", "eval('1+1')")
    assert res["passed"] is False
    assert res["total_violations"] > 0


def test_mcp_tool_scan_secrets():
    """Verify MCP tool interface for scan_secrets."""
    dummy_key = f"{'sk'}_{'live'}_{'000011112222333344445555'}"
    res = scan_secrets(f"API_KEY = '{dummy_key}'")
    assert res["secrets_found"] is True
    assert res["total_leaks"] == 1
