# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories:
https://github.com/RaKa8904/tripwire-mcp/security/advisories/new

Include:
- A clear description of the issue and affected component (`proxy`, `detectors`, `quarantine`, `policy`, `canary`, or `dashboard`).
- Minimal reproduction steps using inert payloads (no real credentials or third-party targets).
- Any suggested remediation.

## Scope

In scope:
- Bypassing `pre_call` enforcement order (pinning, canary, lockdown, argument rules, lineage, trifecta).
- State-changing endpoints or XSS/DNS-rebinding in the read-only local dashboard.
- Secret leakage into logs or agent-visible error messages.
- SQL injection or path traversal in quarantine/config/rule handling.

Out of scope:
- Paraphrased semantic injections and cross-call split attacks (documented in `README.md` and `attacks/RESULTS.md` as known limitations).
