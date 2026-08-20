"""Abstract Syntax Tree (AST) Security and Policy Scanner for AI-Generated Code."""

import ast
import os
import re
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field

class ASTViolation(BaseModel):
    file_path: str
    line_number: int
    column_offset: int
    rule_id: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    node_type: str
    message: str
    remediation: str
    mitre_atlas_ref: str
    owasp_genai_ref: str
    code_snippet: Optional[str] = None

class ASTScanReport(BaseModel):
    files_scanned: int
    total_violations: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    compliance_score: int  # 0 to 100
    violations: List[ASTViolation] = Field(default_factory=list)

class ASTPolicyVisitor(ast.NodeVisitor):
    def __init__(self, file_path: str, source_lines: List[str]):
        self.file_path = file_path
        self.source_lines = source_lines
        self.violations: List[ASTViolation] = []

    def _get_snippet(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.source_lines):
            return self.source_lines[lineno - 1].strip()
        return ""

    def visit_Call(self, node: ast.Call):
        # 1. Check for dynamic eval() / exec()
        func_name = ""
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                func_name = f"{node.func.value.id}.{node.func.attr}"

        if func_name in ["eval", "exec"]:
            self.violations.append(
                ASTViolation(
                    file_path=self.file_path,
                    line_number=node.lineno,
                    column_offset=node.col_offset,
                    rule_id="BANNED_DYNAMIC_EVAL",
                    severity="CRITICAL",
                    node_type="ast.Call",
                    message=f"Dynamic code execution via '{func_name}()' is prohibited.",
                    remediation="Use ast.literal_eval() for safe literal parsing or a deterministic state-machine parser.",
                    mitre_atlas_ref="AML.T0054: LLM-Generated Malicious Code Execution",
                    owasp_genai_ref="OWASP LLM02: Insecure Output Handling",
                    code_snippet=self._get_snippet(node.lineno),
                )
            )

        # 2. Check for os.system / subprocess with shell=True
        if func_name in ["os.system", "os.popen"]:
            self.violations.append(
                ASTViolation(
                    file_path=self.file_path,
                    line_number=node.lineno,
                    column_offset=node.col_offset,
                    rule_id="COMMAND_INJECTION_RISK",
                    severity="CRITICAL",
                    node_type="ast.Call",
                    message=f"Direct shell invocation via '{func_name}()' introduces command injection vulnerabilities.",
                    remediation="Use subprocess.run(['cmd', 'arg'], shell=False) with strictly validated argument lists.",
                    mitre_atlas_ref="AML.T0054: Code Execution",
                    owasp_genai_ref="OWASP LLM02: Insecure Output Handling",
                    code_snippet=self._get_snippet(node.lineno),
                )
            )

        if func_name in ["subprocess.Popen", "subprocess.run", "subprocess.call"]:
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self.violations.append(
                        ASTViolation(
                            file_path=self.file_path,
                            line_number=node.lineno,
                            column_offset=node.col_offset,
                            rule_id="SUBPROCESS_SHELL_TRUE",
                            severity="CRITICAL",
                            node_type="ast.Call",
                            message="subprocess invoked with shell=True allows unescaped shell expansion.",
                            remediation="Set shell=False and pass arguments as a list of strings.",
                            mitre_atlas_ref="AML.T0054: Code Execution",
                            owasp_genai_ref="OWASP LLM02: Insecure Output Handling",
                            code_snippet=self._get_snippet(node.lineno),
                        )
                    )

        # 3. Unsafe Deserialization: pickle.loads / yaml.load
        if func_name in ["pickle.loads", "pickle.load", "_pickle.loads"]:
            self.violations.append(
                ASTViolation(
                    file_path=self.file_path,
                    line_number=node.lineno,
                    column_offset=node.col_offset,
                    rule_id="UNSAFE_PICKLE_DESERIALIZATION",
                    severity="HIGH",
                    node_type="ast.Call",
                    message="pickle deserialization can trigger arbitrary bytecode execution.",
                    remediation="Use json.loads() or msgpack for safe structured serialization.",
                    mitre_atlas_ref="AML.T0054: Deserialization Code Execution",
                    owasp_genai_ref="OWASP LLM02: Insecure Output Handling",
                    code_snippet=self._get_snippet(node.lineno),
                )
            )

        if func_name == "yaml.load":
            has_safe_loader = False
            for kw in node.keywords:
                if kw.arg == "Loader":
                    has_safe_loader = True
            if len(node.args) >= 2:
                has_safe_loader = True

            if not has_safe_loader:
                self.violations.append(
                    ASTViolation(
                        file_path=self.file_path,
                        line_number=node.lineno,
                        column_offset=node.col_offset,
                        rule_id="UNSAFE_YAML_LOAD",
                        severity="HIGH",
                        node_type="ast.Call",
                        message="yaml.load() without Loader=SafeLoader can execute arbitrary Python constructors.",
                        remediation="Use yaml.safe_load() or specify Loader=yaml.SafeLoader.",
                        mitre_atlas_ref="AML.T0054: Unsafe Object Instantiation",
                        owasp_genai_ref="OWASP LLM02: Insecure Output Handling",
                        code_snippet=self._get_snippet(node.lineno),
                    )
                )

        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign):
        # Check for hardcoded API keys and secrets in variable assignments
        SECRET_PATTERNS = [
            (r"AKIA[0-9A-Z]{16}", "HARDCODED_AWS_KEY", "CRITICAL", "Hardcoded AWS Access Key ID detected."),
            (r"sk-[a-zA-Z0-9_-]{32,}", "HARDCODED_OPENAI_KEY", "CRITICAL", "Hardcoded OpenAI API Secret Key detected."),
            (r"sk-ant-[a-zA-Z0-9_-]{32,}", "HARDCODED_ANTHROPIC_KEY", "CRITICAL", "Hardcoded Anthropic API Secret Key detected."),
            (r"ghp_[0-9a-zA-Z]{36}", "HARDCODED_GITHUB_TOKEN", "CRITICAL", "Hardcoded GitHub Personal Access Token detected."),
        ]

        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            val = node.value.value
            for pattern, rule_id, severity, msg in SECRET_PATTERNS:
                if re.search(pattern, val):
                    self.violations.append(
                        ASTViolation(
                            file_path=self.file_path,
                            line_number=node.lineno,
                            column_offset=node.col_offset,
                            rule_id=rule_id,
                            severity=severity,
                            node_type="ast.Assign",
                            message=msg,
                            remediation="Move credentials into environment variables or Azure Key Vault / AWS Secrets Manager.",
                            mitre_atlas_ref="AML.T0043: Credential Disclosure",
                            owasp_genai_ref="OWASP LLM06: Sensitive Information Disclosure",
                            code_snippet=self._get_snippet(node.lineno),
                        )
                    )

        self.generic_visit(node)


class ASTPolicyScanner:
    """Orchestrates AST parsing and rule evaluation across source directories."""

    @staticmethod
    def scan_code_string(code: str, file_path: str = "<memory>") -> ASTScanReport:
        lines = code.splitlines()
        try:
            tree = ast.parse(code, filename=file_path)
            visitor = ASTPolicyVisitor(file_path, lines)
            visitor.visit(tree)
            violations = visitor.violations
        except SyntaxError as e:
            violations = [
                ASTViolation(
                    file_path=file_path,
                    line_number=e.lineno or 1,
                    column_offset=e.offset or 0,
                    rule_id="SYNTAX_ERROR",
                    severity="HIGH",
                    node_type="ast.SyntaxError",
                    message=f"Failed to parse AST: {e.msg}",
                    remediation="Fix Python syntax errors prior to security scanning.",
                    mitre_atlas_ref="AML.T0054: Malformed AST",
                    owasp_genai_ref="OWASP LLM02",
                    code_snippet=lines[e.lineno - 1] if e.lineno and e.lineno <= len(lines) else "",
                )
            ]

        critical = sum(1 for v in violations if v.severity == "CRITICAL")
        high = sum(1 for v in violations if v.severity == "HIGH")
        medium = sum(1 for v in violations if v.severity == "MEDIUM")
        low = sum(1 for v in violations if v.severity == "LOW")

        # Penalty score model
        penalty = (critical * 35) + (high * 20) + (medium * 10) + (low * 5)
        compliance_score = max(0, 100 - penalty)

        return ASTScanReport(
            files_scanned=1,
            total_violations=len(violations),
            critical_count=critical,
            high_count=high,
            medium_count=medium,
            low_count=low,
            compliance_score=compliance_score,
            violations=violations,
        )

    @classmethod
    def scan_code(cls, code: str, file_path: str = "snippet.py") -> List[ASTViolation]:
        """Convenience method returning violations list directly."""
        report = cls.scan_code_string(code, file_path=file_path)
        return report.violations

    @classmethod
    def scan_path(cls, path: str) -> ASTScanReport:
        all_violations: List[ASTViolation] = []
        files_scanned = 0

        if os.path.isfile(path) and path.endswith(".py"):
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            report = cls.scan_code_string(content, file_path=path)
            return report

        for root, _, files in os.walk(path):
            if any(ignore in root for ignore in [".git", ".venv", "node_modules", "__pycache__", ".next"]):
                continue
            for file in files:
                if file.endswith(".py"):
                    full_path = os.path.join(root, file)
                    try:
                        with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                            content = f.read()
                        res = cls.scan_code_string(content, file_path=full_path)
                        all_violations.extend(res.violations)
                        files_scanned += 1
                    except Exception:
                        pass

        critical = sum(1 for v in all_violations if v.severity == "CRITICAL")
        high = sum(1 for v in all_violations if v.severity == "HIGH")
        medium = sum(1 for v in all_violations if v.severity == "MEDIUM")
        low = sum(1 for v in all_violations if v.severity == "LOW")

        penalty = (critical * 35) + (high * 20) + (medium * 10) + (low * 5)
        compliance_score = max(0, 100 - penalty)

        return ASTScanReport(
            files_scanned=files_scanned,
            total_violations=len(all_violations),
            critical_count=critical,
            high_count=high,
            medium_count=medium,
            low_count=low,
            compliance_score=compliance_score,
            violations=all_violations,
        )
