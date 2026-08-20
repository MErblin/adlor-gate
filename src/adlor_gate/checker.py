"""Core Policy Engine, Dependency Evaluator, and Secret Leak Detector."""

import json
import re
from typing import Dict, List, Any
from adlor_gate.models import (
    PolicyViolation,
    PolicyEvaluationResult,
    DependencyViolation,
    DependencyCheckResult,
    SecretLeakItem,
    SecretScanResult,
)

DEFAULT_POLICY_PACK = {
    "name": "engineering-standard-v1",
    "banned_patterns": [
        {
            "rule_id": "BANNED_EVAL",
            "regex": r"\beval\s*\(",
            "message": "Use of eval() is strictly prohibited due to severe code execution risks.",
            "severity": "CRITICAL",
        },
        {
            "rule_id": "BANNED_EXEC",
            "regex": r"\bexec\s*\(",
            "message": "Use of exec() is strictly prohibited.",
            "severity": "CRITICAL",
        },
        {
            "rule_id": "SQL_INJECTION_RISK",
            "regex": r"(?i)SELECT\s+.*\s+\+\s*",
            "message": "Potential SQL Injection: raw string concatenation detected in SQL query.",
            "severity": "HIGH",
        },
        {
            "rule_id": "DEBUG_CONSOLE_LOG",
            "regex": r"console\.log\(",
            "message": "Production code should not contain residual console.log() calls.",
            "severity": "LOW",
        },
    ],
    "dependency_allowlist": {
        "python": {
            "allowed": [
                "fastapi", "pydantic", "httpx", "uvicorn", "pytest", "mcp",
                "supabase", "pyyaml", "hatchling", "asyncio", "pytest-asyncio"
            ],
            "banned": ["pickle", "telnetlib", "pycrypto"]
        },
        "node": {
            "allowed": [
                "next", "react", "react-dom", "@heroui/react", "framer-motion",
                "lucide-react", "clsx", "tailwind-merge", "@supabase/supabase-js", "typescript"
            ],
            "banned": ["request", "event-stream", "flatmap-stream"]
        }
    },
    "secret_patterns": [
        {
            "name": "Stripe Live Secret Key",
            "regex": r"sk_live_[0-9a-zA-Z]{24,}",
            "severity": "CRITICAL"
        },
        {
            "name": "Generic Private SSH/RSA Key",
            "regex": r"-----BEGIN (?:RSA|OPENSSH|EC|DSA) PRIVATE KEY-----",
            "severity": "CRITICAL"
        },
        {
            "name": "AWS Access Key ID",
            "regex": r"\b(AKIA|ASIA)[0-9A-Z]{16}\b",
            "severity": "HIGH"
        },
        {
            "name": "Hardcoded Secret Assignment",
            "regex": r"(?i)(private_key_pem|secret_token_raw)\s*[:=]\s*[\"'][A-Za-z0-9+/=_\-]{16,}['\"]",
            "severity": "CRITICAL"
        }
    ]
}


class PolicyChecker:
    """Governance evaluation engine for code quality, dependencies, and secret safety."""

    def __init__(self, policy_pack: Dict[str, Any] = DEFAULT_POLICY_PACK):
        self.policy_pack = policy_pack

    def evaluate_code_policy(self, file_name: str, code_content: str) -> PolicyEvaluationResult:
        """Scans code_content line by line for policy violations."""
        lines = code_content.split("\n")
        violations: List[PolicyViolation] = []

        banned_rules = self.policy_pack.get("banned_patterns", [])

        for idx, line in enumerate(lines, 1):
            for rule in banned_rules:
                if re.search(rule["regex"], line):
                    violations.append(
                        PolicyViolation(
                            rule_id=rule["rule_id"],
                            severity=rule["severity"],
                            message=rule["message"],
                            line_number=idx,
                            snippet=line.strip(),
                        )
                    )

        has_critical_or_high = any(v.severity in ("CRITICAL", "HIGH") for v in violations)

        return PolicyEvaluationResult(
            passed=not has_critical_or_high,
            file_name=file_name,
            policy_pack_name=self.policy_pack.get("name", "default"),
            total_violations=len(violations),
            violations=violations,
        )

    def check_dependencies(self, manifest_type: str, manifest_content: str) -> DependencyCheckResult:
        """Validates package.json or pyproject.toml against approved allowlists and blocklists."""
        violations: List[DependencyViolation] = []
        allowed_count = 0

        manifest_type_clean = manifest_type.lower()
        if "package.json" in manifest_type_clean or "node" in manifest_type_clean:
            lang = "node"
            try:
                data = json.loads(manifest_content)
                deps = list(data.get("dependencies", {}).keys()) + list(data.get("devDependencies", {}).keys())
            except Exception:
                deps = []
        else:
            lang = "python"
            # Extract package names from pyproject.toml string or list format
            deps = re.findall(r'["\']?([a-zA-Z0-9_\-]+)(?:[><=~^].*|["\']?\s*)', manifest_content)

        allowlist = set(self.policy_pack.get("dependency_allowlist", {}).get(lang, {}).get("allowed", []))
        blocklist = set(self.policy_pack.get("dependency_allowlist", {}).get(lang, {}).get("banned", []))

        for pkg in deps:
            pkg_name = pkg.lower().strip()
            if not pkg_name or pkg_name in ("dependencies", "name", "version"):
                continue

            if pkg_name in blocklist:
                violations.append(
                    DependencyViolation(
                        package_name=pkg_name,
                        status="BANNED",
                        reason=f"Package '{pkg_name}' is explicitly banned by security policy.",
                    )
                )
            elif allowlist and pkg_name not in allowlist and not pkg_name.startswith("@types/"):
                violations.append(
                    DependencyViolation(
                        package_name=pkg_name,
                        status="NOT_ALLOWED",
                        reason=f"Package '{pkg_name}' is not in approved organization allowlist.",
                    )
                )
            else:
                allowed_count += 1

        return DependencyCheckResult(
            passed=len(violations) == 0,
            manifest_type=manifest_type,
            allowed_count=allowed_count,
            violations_count=len(violations),
            violations=violations,
        )

    def scan_secrets(self, content: str) -> SecretScanResult:
        """Scans code or configuration content for secret leak patterns."""
        lines = content.split("\n")
        leaks: List[SecretLeakItem] = []

        patterns = self.policy_pack.get("secret_patterns", [])

        for idx, line in enumerate(lines, 1):
            for p in patterns:
                match = re.search(p["regex"], line)
                if match:
                    matched_str = match.group(0)
                    redacted = line.replace(matched_str, f"{matched_str[:4]}...[REDACTED]")
                    leaks.append(
                        SecretLeakItem(
                            secret_type=p["name"],
                            line_number=idx,
                            redacted_snippet=redacted.strip(),
                            severity=p.get("severity", "CRITICAL"),
                        )
                    )

        return SecretScanResult(
            secrets_found=len(leaks) > 0,
            total_leaks=len(leaks),
            leaks=leaks,
        )
