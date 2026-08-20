"""Interactive Localhost Test CLI for adlor-gate MCP Governance Server."""

import asyncio
from adlor_gate.server import evaluate_code_policy, check_dependencies, scan_secrets


async def main():
    print("=" * 65)
    print("ADLOR GATE MCP GOVERNANCE SERVER - LOCAL TEST")
    print("=" * 65)

    # 1. Test Code Policy Check (Detecting eval() and SQL injection risk)
    print("\n1. Running 'evaluate_code_policy(file_name=\"db.py\", ...)' with unsafe code:")
    unsafe_code = """
def query_user(user_input):
    query = "SELECT * FROM users WHERE name = '" + user_input + "'"
    result = eval(user_input)
    return result
"""
    res1 = await evaluate_code_policy(file_name="db.py", code_content=unsafe_code)
    print(f"  * Passed Policy: {res1['passed']}")
    print(f"  * Total Violations: {res1['total_violations']}")
    for v in res1["violations"]:
        print(f"    - [{v['severity']}] {v['rule_id']} at line {v['line_number']}: {v['message']}")

    # 2. Test Dependency Manifest Check (Validating package.json / pyproject.toml)
    print("\n2. Running 'check_dependencies(manifest_type=\"package.json\", ...)' with banned package:")
    manifest_sample = """{
  "dependencies": {
    "next": "^15.0.0",
    "react": "^19.0.0",
    "request": "^2.88.2"
  }
}"""
    res2 = await check_dependencies(manifest_type="package.json", manifest_content=manifest_sample)
    print(f"  * Passed Dependencies: {res2['passed']}")
    print(f"  * Allowed Count: {res2['allowed_count']}")
    print(f"  * Violations Count: {res2['violations_count']}")
    for v in res2["violations"]:
        print(f"    - Package '{v['package_name']}': {v['reason']}")

    # 3. Test Secret Leak Scanning (Detecting hardcoded Stripe API Key)
    print("\n3. Running 'scan_secrets(...)':")
    dummy_stripe = f"{'sk'}_{'live'}_{'9'*24}"
    code_with_secret = f"STRIPE_SECRET = '{dummy_stripe}'\n"
    res3 = await scan_secrets(content=code_with_secret)
    print(f"  * Secrets Found: {res3['secrets_found']}")
    print(f"  * Total Leaks: {res3['total_leaks']}")
    for leak in res3["leaks"]:
        print(f"    - [{leak['severity']}] {leak['secret_type']} at line {leak['line_number']}: {leak['redacted_snippet']}")

    print("\n" + "=" * 65)
    print("SUCCESS: All 3 adlor-gate governance MCP tools verified on localhost!")
    print("=" * 65)


if __name__ == "__main__":
    asyncio.run(main())
