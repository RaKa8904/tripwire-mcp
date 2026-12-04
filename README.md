# Tripwire MCP Security Proxy

**Tripwire** is an open-source security proxy for the Model Context Protocol (MCP). It sits between an AI agent client (such as Antigravity IDE) and multiple downstream MCP servers, inspecting and controlling traffic in both directions.

> **Status:** Early development (Phase 0 & Phase 1 scaffold).

## Planned Features

- **Transparent MCP Proxy:** Namespaces downstream tools as `<server>__<tool>` over stdio.
- **Tool Pinning (Rug-Pull Defense):** Hashes tool metadata in `.tripwire/pins.json` and blocks unapproved changes.
- **Pluggable Detectors:** Prompt-injection heuristics, invisible/Unicode smuggling, encoded payload detection, and optional LLM judge.
- **Quarantine & Review:** Neutralizes suspicious outputs, stores originals in SQLite, and lets you review/release via `tripwire review`.
- **Session Taint Tracking:** Enforces the "lethal trifecta" rule (`private_source` + `untrusted_source` -> `egress` blocked).
- **Canary Tokens:** Hard-blocks egress calls containing canary secrets with a `CRITICAL` audit event.
- **Argument Rules:** Per-tool domain allowlists, path allowlists, and regex deny rules.
- **Attack Lab & Demo:** `tripwire test` and `tripwire demo` with a safe local testbed.

## Quick Start (Development)

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
tripwire version
```
