"""TypeScript and JavaScript Security and Policy Scanner for AI-Generated Code."""

import os
import re
from typing import List, Optional
from pydantic import BaseModel, Field


class TSViolation(BaseModel):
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


class TSScanReport(BaseModel):
    files_scanned: int
    total_violations: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    compliance_score: int  # 0 to 100
    violations: List[TSViolation] = Field(default_factory=list)


# Rules definitions for TypeScript / JavaScript
TS_SECURITY_RULES = [
    {
        "rule_id": "TS_EVAL_CALL",
        "severity": "CRITICAL",
        "pattern": r"\beval\s*\(",
        "node_type": "CallExpression",
        "message": "Use of eval() executes arbitrary code and is strictly prohibited in enterprise applications.",
        "remediation": "Replace eval() with structured JSON.parse() or dedicated domain parsing logic.",
        "mitre_atlas_ref": "AML.T0054 (LLM Jailbreak / Unsafe Execution)",
        "owasp_genai_ref": "OWASP LLM02: Insecure Output Handling",
    },
    {
        "rule_id": "TS_FUNCTION_CONSTRUCTOR",
        "severity": "CRITICAL",
        "pattern": r"new\s+Function\s*\(",
        "node_type": "NewExpression",
        "message": "Dynamic code execution via `new Function(...)` bypasses static analysis and strict CSP.",
        "remediation": "Refactor dynamic logic into statically typed functions.",
        "mitre_atlas_ref": "AML.T0054 (Unsafe Code Execution)",
        "owasp_genai_ref": "OWASP LLM02: Insecure Output Handling",
    },
    {
        "rule_id": "TS_CHILD_PROCESS_EXEC",
        "severity": "CRITICAL",
        "pattern": r"(?:child_process|cp)\.(?:exec|execSync)\s*\(",
        "node_type": "CallExpression",
        "message": "Direct OS shell execution via child_process.exec() is vulnerable to command injection.",
        "remediation": "Use child_process.execFile() or spawn() with explicit argument arrays and shell: false.",
        "mitre_atlas_ref": "AML.T0054 (Arbitrary Code Execution)",
        "owasp_genai_ref": "CWE-78: OS Command Injection",
    },
    {
        "rule_id": "TS_DANGEROUSLY_SET_INNER_HTML",
        "severity": "HIGH",
        "pattern": r"dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:",
        "node_type": "JSXAttribute",
        "message": "Direct injection of HTML via dangerouslySetInnerHTML exposes the application to Cross-Site Scripting (XSS).",
        "remediation": "Sanitize HTML using DOMPurify before rendering, or use native React component trees.",
        "mitre_atlas_ref": "AML.T0054 (Client-Side Injection)",
        "owasp_genai_ref": "CWE-79: Cross-site Scripting (XSS)",
    },
    {
        "rule_id": "TS_INNER_HTML_ASSIGNMENT",
        "severity": "HIGH",
        "pattern": r"\.innerHTML\s*=",
        "node_type": "AssignmentExpression",
        "message": "Direct assignment to element.innerHTML risks DOM-based Cross-Site Scripting.",
        "remediation": "Use element.textContent or DOMPurify.sanitize().",
        "mitre_atlas_ref": "AML.T0054 (DOM XSS)",
        "owasp_genai_ref": "CWE-79: Cross-site Scripting (XSS)",
    },
    {
        "rule_id": "TS_PROTOTYPE_POLLUTION",
        "severity": "HIGH",
        "pattern": r"\[\s*['\"](?:__proto__|constructor|prototype)['\"]\s*\]",
        "node_type": "MemberExpression",
        "message": "Direct access to prototype properties (__proto__, constructor) risks Prototype Pollution.",
        "remediation": "Use Object.create(null), Map, or validate property keys against an allowlist.",
        "mitre_atlas_ref": "AML.T0054 (Object Tampering)",
        "owasp_genai_ref": "CWE-1321: Improper Globally Scoped Variable Modification",
    },
    {
        "rule_id": "TS_HARDCODED_OPENAI_KEY",
        "severity": "CRITICAL",
        "pattern": r"sk-[a-zA-Z0-9_-]{20,}",
        "node_type": "LiteralSecret",
        "message": "Exposed OpenAI API secret key detected in source code.",
        "remediation": "Move API keys to environment variables (.env / process.env) and add to .gitignore.",
        "mitre_atlas_ref": "AML.T0054 (Credential Exposure)",
        "owasp_genai_ref": "CWE-798: Use of Hard-coded Credentials",
    },
    {
        "rule_id": "TS_HARDCODED_AWS_KEY",
        "severity": "HIGH",
        "pattern": r"\b(AKIA|ASIA)[0-9A-Z]{16}\b",
        "node_type": "LiteralSecret",
        "message": "Exposed AWS Access Key ID detected in client/server code.",
        "remediation": "Use IAM Roles, AWS Secrets Manager, or process.env variables.",
        "mitre_atlas_ref": "AML.T0054 (Credential Exposure)",
        "owasp_genai_ref": "CWE-798: Use of Hard-coded Credentials",
    },
    {
        "rule_id": "TS_HARDCODED_STRIPE_KEY",
        "severity": "CRITICAL",
        "pattern": r"sk_live_[0-9a-zA-Z]{24,}",
        "node_type": "LiteralSecret",
        "message": "Exposed Stripe Live secret key detected in code.",
        "remediation": "Store secret keys in a secure backend environment and rotate compromised keys immediately.",
        "mitre_atlas_ref": "AML.T0054 (Credential Exposure)",
        "owasp_genai_ref": "CWE-798: Use of Hard-coded Credentials",
    },
    {
        "rule_id": "TS_HARDCODED_JWT_SECRET",
        "severity": "HIGH",
        "pattern": r"(?:jwt_secret|jwtSecret|JWT_SECRET)\s*[:=]\s*['\"][A-Za-z0-9+/=_\-]{16,}['\"]",
        "node_type": "LiteralSecret",
        "message": "Hardcoded JWT secret token assignment detected.",
        "remediation": "Load JWT signing secrets from process.env with runtime assertion checks.",
        "mitre_atlas_ref": "AML.T0054 (Cryptographic Weakness)",
        "owasp_genai_ref": "CWE-798: Use of Hard-coded Credentials",
    },
]


class TSPolicyScanner:
    """Scanner for TypeScript and JavaScript files."""

    @classmethod
    def scan_code(cls, code: str, file_path: str = "snippet.ts") -> List[TSViolation]:
        """Scan TypeScript/JavaScript source code string."""
        violations: List[TSViolation] = []
        lines = code.split("\n")

        for line_idx, line in enumerate(lines, start=1):
            # Strip comments for rule checking unless scanning for secrets
            stripped_line = line.strip()
            if stripped_line.startswith("//") or stripped_line.startswith("/*") or stripped_line.startswith("*"):
                # Still check for hardcoded secrets in comments
                for rule in TS_SECURITY_RULES:
                    if "HARDCODED" in rule["rule_id"]:
                        match = re.search(rule["pattern"], line)
                        if match:
                            violations.append(
                                TSViolation(
                                    file_path=file_path,
                                    line_number=line_idx,
                                    column_offset=match.start(),
                                    rule_id=rule["rule_id"],
                                    severity=rule["severity"],
                                    node_type=rule["node_type"],
                                    message=rule["message"],
                                    remediation=rule["remediation"],
                                    mitre_atlas_ref=rule["mitre_atlas_ref"],
                                    owasp_genai_ref=rule["owasp_genai_ref"],
                                    code_snippet=stripped_line,
                                )
                            )
                continue

            for rule in TS_SECURITY_RULES:
                match = re.search(rule["pattern"], line)
                if match:
                    violations.append(
                        TSViolation(
                            file_path=file_path,
                            line_number=line_idx,
                            column_offset=match.start(),
                            rule_id=rule["rule_id"],
                            severity=rule["severity"],
                            node_type=rule["node_type"],
                            message=rule["message"],
                            remediation=rule["remediation"],
                            mitre_atlas_ref=rule["mitre_atlas_ref"],
                            owasp_genai_ref=rule["owasp_genai_ref"],
                            code_snippet=stripped_line,
                        )
                    )

        return violations

    @classmethod
    def scan_file(cls, file_path: str) -> List[TSViolation]:
        """Scan a single TypeScript/JavaScript file."""
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                code = f.read()
            return cls.scan_code(code, file_path)
        except Exception:
            return []

    @classmethod
    def scan_path(cls, path: str) -> TSScanReport:
        """Scan a file or recursively scan a directory for TS/JS files."""
        all_violations: List[TSViolation] = []
        files_scanned = 0
        target_exts = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}

        if os.path.isfile(path):
            ext = os.path.splitext(path)[1].lower()
            if ext in target_exts:
                files_scanned = 1
                all_violations.extend(cls.scan_file(path))
        elif os.path.isdir(path):
            for root, dirs, files in os.walk(path):
                # Ignore common vendor/build directories
                dirs[:] = [
                    d for d in dirs if d not in {
                        "node_modules", ".next", "dist", "build", ".git", ".turbo", "coverage"
                    }
                ]
                for file in files:
                    ext = os.path.splitext(file)[1].lower()
                    if ext in target_exts:
                        files_scanned += 1
                        all_violations.extend(cls.scan_file(os.path.join(root, file)))

        critical_count = sum(1 for v in all_violations if v.severity == "CRITICAL")
        high_count = sum(1 for v in all_violations if v.severity == "HIGH")
        medium_count = sum(1 for v in all_violations if v.severity == "MEDIUM")
        low_count = sum(1 for v in all_violations if v.severity == "LOW")

        # Score calculation: 100 minus weighted penalties
        penalty = (critical_count * 25) + (high_count * 15) + (medium_count * 5) + (low_count * 1)
        compliance_score = max(0, 100 - penalty)

        return TSScanReport(
            files_scanned=files_scanned,
            total_violations=len(all_violations),
            critical_count=critical_count,
            high_count=high_count,
            medium_count=medium_count,
            low_count=low_count,
            compliance_score=compliance_score,
            violations=all_violations,
        )
