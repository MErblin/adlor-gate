# `adlor-gate` — Open Source AI Code Governance MCP Server

**`adlor-gate`** is an open-source Model Context Protocol (MCP) server that enforces policy packs, coding standards, dependency allowlists, and secret leak scanning for AI-assisted software engineering.

## MCP Tools Exposed

- **`evaluate_code_policy(file_name, code_content, policy_pack_name)`**: Runs AST and regex linting against YAML policy rules (naming conventions, banned patterns like `eval()` or raw SQL concatenation).
- **`check_dependencies(manifest_type, manifest_content)`**: Validates `package.json` or `pyproject.toml` against organization allowlists and blocklists.
- **`scan_secrets(content)`**: Detects exposed API keys, secret tokens, private keys, and passwords.

## Usage

```bash
cd mcp/adlor-gate
uv run test_cli.py
```
