# Changelog

All notable changes to `tripwire-proxy` are documented here.

## [0.1.0] - 2026-12-13

### Added
- Transparent stdio MCP proxy (`tripwire serve`) namespacing downstream tools as `<server>__<tool>`.
- Redacting append-only JSONL audit log (`src/tripwire/audit.py`).
- SHA-256 tool pinning (rug-pull defense) with TOFU and strict modes (`tripwire pin`).
- Pluggable detectors (prompt-injection heuristics, Unicode smuggling, encoded payloads, exfil vectors, LLM judge stub) and noisy-OR scoring.
- SQLite quarantine store with content-hash allowlisting and human-only `tripwire quarantine` CLI.
- Session taint tracking, lethal trifecta policy with single-use `approvals`, hash-only data-lineage fingerprinting, and argument rules (`tripwire session`, `tripwire approvals`).
- Canary tokens (honeytokens) with multi-view detection, CRITICAL alerting, and persistent session lockdown (`tripwire canary`).
- Attack lab corpus (`attacks/`), `tripwire test` scorecard, and `tripwire demo` sandbox.
- Strictly read-only local FastAPI dashboard (`tripwire dashboard`, optional `[dashboard]` extra).
- Starter config generator (`tripwire init`), GitHub Actions CI & release workflows, and MIT license.
