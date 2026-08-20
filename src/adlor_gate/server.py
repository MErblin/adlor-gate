"""Model Context Protocol (MCP) Server for adlor-gate governance."""

import logging
from typing import Any, Dict, Optional
from mcp.server.fastmcp import FastMCP
from adlor_gate.checker import PolicyChecker

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("adlor-gate.server")

# Initialize MCP Server using FastMCP
mcp = FastMCP("adlor-gate")
checker = PolicyChecker()


@mcp.tool()
def evaluate_code_policy(
    file_name: str,
    code_content: str,
    policy_pack_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Evaluates source code against YAML policy rules (banned patterns, unsafe calls, SQL injection risks).

    Args:
        file_name: Target source code filename (e.g. 'auth.py' or 'db.ts').
        code_content: Full source code text to evaluate.
        policy_pack_name: Optional policy pack name override.

    Returns:
        Dictionary containing policy evaluation result, passed status, and list of violations.
    """
    logger.info(f"evaluate_code_policy called for {file_name}")
    result = checker.evaluate_code_policy(file_name=file_name, code_content=code_content)
    return result.model_dump()


@mcp.tool()
def check_dependencies(
    manifest_type: str,
    manifest_content: str,
) -> Dict[str, Any]:
    """Validates dependency manifests (package.json or pyproject.toml) against approved allowlists and blocklists.

    Args:
        manifest_type: Type of manifest ('package.json' or 'pyproject.toml').
        manifest_content: Full text or JSON string of the manifest.

    Returns:
        Dictionary containing dependency check result, allowed counts, and violations.
    """
    logger.info(f"check_dependencies called for {manifest_type}")
    result = checker.check_dependencies(manifest_type=manifest_type, manifest_content=manifest_content)
    return result.model_dump()


@mcp.tool()
def scan_secrets(content: str) -> Dict[str, Any]:
    """Scans code or configuration content for exposed secret keys, API tokens, and private SSH keys.

    Args:
        content: Text or code content to scan for secret leaks.

    Returns:
        Dictionary containing secrets_found boolean, total_leaks count, and redacted leak snippets.
    """
    logger.info("scan_secrets called")
    result = checker.scan_secrets(content=content)
    return result.model_dump()


def main():
    """Runs the MCP stdio server."""
    logger.info("Starting adlor-gate MCP server on stdio...")
    mcp.run()


if __name__ == "__main__":
    main()
