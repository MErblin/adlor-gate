"""Tests for TypeScript scanning and SARIF 2.1 formatting in adlor-gate."""

import json
import pytest
from adlor_gate.ts_scanner import TSPolicyScanner, TS_SECURITY_RULES
from adlor_gate.sarif_formatter import convert_violations_to_sarif, format_sarif_report
from adlor_gate.ast_scanner import ASTPolicyScanner


class TestTSPolicyScanner:
    """Test TypeScript/JavaScript security scanner."""

    def test_detect_eval_call(self):
        code = "const result = eval('2 + 2');"
        violations = TSPolicyScanner.scan_code(code, "app.ts")
        assert len(violations) >= 1
        eval_v = next(v for v in violations if v.rule_id == "TS_EVAL_CALL")
        assert eval_v.severity == "CRITICAL"
        assert "eval()" in eval_v.message

    def test_detect_function_constructor(self):
        code = "const fn = new Function('a', 'b', 'return a + b');"
        violations = TSPolicyScanner.scan_code(code, "handler.js")
        assert any(v.rule_id == "TS_FUNCTION_CONSTRUCTOR" for v in violations)

    def test_detect_child_process_exec(self):
        code = "import cp from 'child_process'; cp.exec(`rm -rf ${userPath}`);"
        violations = TSPolicyScanner.scan_code(code, "script.ts")
        assert any(v.rule_id == "TS_CHILD_PROCESS_EXEC" for v in violations)

    def test_detect_dangerously_set_inner_html(self):
        code = '<div dangerouslySetInnerHTML={{ __html: userSuppliedMarkup }} />'
        violations = TSPolicyScanner.scan_code(code, "Component.tsx")
        assert any(v.rule_id == "TS_DANGEROUSLY_SET_INNER_HTML" for v in violations)

    def test_detect_prototype_pollution(self):
        code = 'obj["__proto__"]["admin"] = true;'
        violations = TSPolicyScanner.scan_code(code, "merge.js")
        assert any(v.rule_id == "TS_PROTOTYPE_POLLUTION" for v in violations)

    def test_detect_openai_secret(self):
        dummy_openai = f"{'sk'}-{'proj'}-{'abc12345678901234567890abcdef'}"
        code = f'const apiKey = "{dummy_openai}";'
        violations = TSPolicyScanner.scan_code(code, "client.ts")
        assert any(v.rule_id == "TS_HARDCODED_OPENAI_KEY" for v in violations)

    def test_clean_typescript_passes(self):
        code = """
        import { useState } from 'react';
        export function SafeComponent({ name }: { name: string }) {
            const [count, setCount] = useState(0);
            return <p>Hello {name}, count is {count}</p>;
        }
        """
        violations = TSPolicyScanner.scan_code(code, "Safe.tsx")
        assert len(violations) == 0


class TestSARIFFormatter:
    """Test SARIF 2.1 schema formatting."""

    def test_sarif_valid_json_structure(self):
        py_code = "import os\nos.system('dir')"
        violations = ASTPolicyScanner.scan_code(py_code, "test.py")
        sarif = convert_violations_to_sarif(violations)

        assert sarif["version"] == "2.1.0"
        assert "$schema" in sarif
        assert len(sarif["runs"]) == 1
        assert sarif["runs"][0]["tool"]["driver"]["name"] == "adlor-gate"
        assert len(sarif["runs"][0]["results"]) >= 1

    def test_sarif_severity_mapping(self):
        py_code = "eval('1+1')"
        violations = ASTPolicyScanner.scan_code(py_code, "test.py")
        sarif = convert_violations_to_sarif(violations)
        result = sarif["runs"][0]["results"][0]
        assert result["level"] == "error"  # CRITICAL/HIGH maps to error
