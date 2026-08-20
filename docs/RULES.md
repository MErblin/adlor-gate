# Adlor Gate Rule & Standard Mapping Reference

This document catalogs all security and governance rules enforced by `adlor-gate` across Python, TypeScript/JavaScript, and dependency manifests.

---

## 🐍 Python AST & Security Rules

| Rule ID | Severity | Target AST Node | Primary Authority / CWE | MITRE ATLAS | Description & Remediation |
|---|---|---|---|---|---|
| `DYNAMIC_EVAL_EXEC` | **CRITICAL** | `ast.Call (eval/exec)` | [CWE-95](https://cwe.mitre.org/data/definitions/95.html) | AML.T0054 | Arbitrary code execution vulnerability. Replace with `ast.literal_eval()` or structured JSON parsing. |
| `UNSAFE_OS_SYSTEM` | **CRITICAL** | `ast.Call (os.system)` | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) | AML.T0054 | Direct OS command injection risk. Use `subprocess.run(["cmd", "arg"], shell=False)`. |
| `UNSAFE_PICKLE_LOADS` | **CRITICAL** | `ast.Call (pickle.loads)` | [CWE-502](https://cwe.mitre.org/data/definitions/502.html) | AML.T0054 | Insecure object deserialization leading to RCE. Use `json.loads()` or `safetensors`. |
| `SUBPROCESS_SHELL_TRUE` | **HIGH** | `ast.Call (subprocess.*)` | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) | AML.T0054 | Subprocess invoked with `shell=True`. Set `shell=False` and pass arguments as a list. |
| `INSECURE_RANDOM_CRYPTO` | **MEDIUM** | `ast.Call (random.*)` | [CWE-338](https://cwe.mitre.org/data/definitions/338.html) | AML.T0054 | Pseudo-random number generator used for security. Use `secrets.token_hex()` or `secrets.SystemRandom`. |
| `HARDCODED_OPENAI_KEY` | **CRITICAL** | `ast.Constant / Regex` | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) | AML.T0054 | Hardcoded OpenAI API key (`sk-...`). Move to `os.environ["OPENAI_API_KEY"]`. |
| `HARDCODED_AWS_KEY` | **HIGH** | `ast.Constant / Regex` | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) | AML.T0054 | Exposed AWS access key ID. Use IAM Roles or AWS Secrets Manager. |
| `HARDCODED_STRIPE_KEY` | **CRITICAL** | `ast.Constant / Regex` | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) | AML.T0054 | Exposed Stripe live secret key. Move to vault or environment variable. |

---

## ⚡ TypeScript & JavaScript Security Rules

| Rule ID | Severity | Node Type | Primary Authority / CWE | MITRE ATLAS | Description & Remediation |
|---|---|---|---|---|---|
| `TS_EVAL_CALL` | **CRITICAL** | `CallExpression` | [CWE-95](https://cwe.mitre.org/data/definitions/95.html) | AML.T0054 | Use of `eval()` executes arbitrary code. Replace with `JSON.parse()`. |
| `TS_FUNCTION_CONSTRUCTOR` | **CRITICAL** | `NewExpression` | [CWE-95](https://cwe.mitre.org/data/definitions/95.html) | AML.T0054 | `new Function(...)` bypasses CSP. Refactor to statically defined functions. |
| `TS_CHILD_PROCESS_EXEC` | **CRITICAL** | `CallExpression` | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) | AML.T0054 | `child_process.exec()` allows shell injection. Use `execFile` or `spawn(..., { shell: false })`. |
| `TS_DANGEROUSLY_SET_INNER_HTML` | **HIGH** | `JSXAttribute` | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | AML.T0054 | Direct HTML injection in React. Sanitize using DOMPurify before rendering. |
| `TS_INNER_HTML_ASSIGNMENT` | **HIGH** | `AssignmentExpression` | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | AML.T0054 | Direct assignment to `element.innerHTML`. Use `textContent` or DOMPurify. |
| `TS_PROTOTYPE_POLLUTION` | **HIGH** | `MemberExpression` | [CWE-1321](https://cwe.mitre.org/data/definitions/1321.html) | AML.T0054 | Access to `__proto__` / `constructor`. Use `Object.create(null)` or `Map`. |

---

## 📦 Dependency Allowlist & Blocklist Governance

| Manifest | Prohibited Packages | Rationale |
|---|---|---|
| `pyproject.toml` / `requirements.txt` | `pickle`, `telnetlib`, `pycrypto` | Known high-severity CVEs or insecure transport mechanisms. |
| `package.json` | `request`, `event-stream`, `flatmap-stream` | Deprecated or compromised supply-chain dependencies. |
