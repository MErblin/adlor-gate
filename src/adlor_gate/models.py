"""Pydantic data models for adlor-gate policy evaluation, dependency verification, and secret scanning."""

from typing import List, Optional
from pydantic import BaseModel, Field


class PolicyViolation(BaseModel):
    """Specific policy violation entry."""

    rule_id: str = Field(..., description="Rule identifier (e.g. BANNED_PATTERN_EVAL)")
    severity: str = Field(..., description="Severity level: CRITICAL, HIGH, MEDIUM, LOW")
    message: str = Field(..., description="Human readable explanation of the violation")
    line_number: Optional[int] = Field(None, description="Line number in source code if applicable")
    snippet: Optional[str] = Field(None, description="Code snippet triggering the violation")


class PolicyEvaluationResult(BaseModel):
    """Overall evaluation result of checking code against a policy pack."""

    passed: bool = Field(..., description="True if no CRITICAL or HIGH violations were found")
    file_name: str = Field(..., description="Source file name evaluated")
    policy_pack_name: str = Field(..., description="Name of policy pack applied")
    total_violations: int = Field(0, description="Total count of violations")
    violations: List[PolicyViolation] = Field(default_factory=list)


class DependencyViolation(BaseModel):
    """Dependency check violation (e.g. unapproved or banned package)."""

    package_name: str
    status: str  # "BANNED", "NOT_ALLOWED", "OUTDATED"
    reason: str


class DependencyCheckResult(BaseModel):
    """Result of checking a manifest file against dependency allowlists."""

    passed: bool
    manifest_type: str  # "package.json" or "pyproject.toml"
    allowed_count: int
    violations_count: int
    violations: List[DependencyViolation] = Field(default_factory=list)


class SecretLeakItem(BaseModel):
    """Detected exposed secret or API key."""

    secret_type: str
    line_number: int
    redacted_snippet: str
    severity: str = "CRITICAL"


class SecretScanResult(BaseModel):
    """Result of scanning text/code for secret leaks."""

    secrets_found: bool
    total_leaks: int
    leaks: List[SecretLeakItem] = Field(default_factory=list)
