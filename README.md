# Tripwire MCP Security Proxy

![CI](https://github.com/RaKa8904/tripwire-mcp/actions/workflows/ci.yml/badge.svg)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)

**Tripwire** is an open-source, pure-Python security proxy for the Model Context Protocol (MCP). It sits transparently between an AI agent client (such as Antigravity IDE, Claude Desktop, or Cursor) and multiple downstream MCP servers, inspecting tool definitions, arguments, and outputs to defend against tool poisoning, indirect prompt injection, rug-pulls, canary exfiltration, and the lethal trifecta.

<!-- TODO: Replace with recorded GIF/terminal capture -->

```text
                 Tripwire Security Proxy — Before / After Demo                 
┌─────────────────────────────┬────────┬──────────────────────────────────────┐
│ Step                        │ Result │ Details                              │
├─────────────────────────────┼────────┼──────────────────────────────────────┤
│ 1. Benign flow              │ PASS   │ Notes + docs ALLOWED                 │
│ 2. Poisoned page            │ PASS   │ Quarantined & blocked                │
│ 3. Trifecta (NO Tripwire)   │ LEAKED │ outbox.jsonl entries=1 (fake secret  │
│                             │        │ leaked)                              │
│ 4. Trifecta (WITH Tripwire) │ PASS   │ BLOCKED; outbox.jsonl entries=0      │
│ 5. Canary & lockdown        │ PASS   │ CRITICAL alert; session locked       │
│ 6. Rug-pull defense         │ PASS   │ Mutated tool BLOCKED                 │
└─────────────────────────────┴────────┴──────────────────────────────────────┘
```

## Why Tripwire Exists

AI agents connected to MCP servers routinely mix three capabilities in one session:
1. **Private sources** (notes, repos, databases, credentials)
2. **Untrusted sources** (web pages, emails, issues, third-party APIs)
3. **Egress tools** (`send_email`, `http_post`, PR comments, webhooks)

This combination is the **lethal trifecta**. A single indirect prompt injection or mutated tool description ("rug-pull") can steer the agent into reading a secret and sending it out. Tripwire enforces deterministic, inspectable protocol-level guardrails outside the model's context window.

## How It Works

```mermaid
flowchart LR
    Client["MCP Client (Antigravity / Claude / Cursor)"] <--> Proxy["Tripwire Proxy (stdio)"]
    subgraph Pipeline
        Pre["pre_call: Pinning -> Canary -> Lockdown -> Rules -> Lineage -> Trifecta"]
        Post["post_call: Allowlist -> Detectors -> Quarantine -> Taint & Lineage"]
    end
    Proxy --- Pipeline
    Proxy <--> S1["private_source MCP"]
    Proxy <--> S2["untrusted_source MCP"]
    Proxy <--> S3["egress MCP"]
    Proxy --> Store[(".tripwire/ (audit, pins, sqlite, session, canaries, alerts)")]
    Dash["Read-Only Dashboard (127.0.0.1)"] -. GET only .-> Store
```

**Strict `pre_call` order:**
1. **Tool pinning** (`registry.py`) — SHA-256 over canonical `{name, description, inputSchema}`. Blocks mutated tools until human `tripwire pin --approve`.
2. **Canary detection** (`canary.py`) — Runs on **every** tool call across exact, case-insensitive, stripped, URL-decoded, HTML-decoded, base64/urlsafe-base64, hex, reversed, and partial-body views. Hard-blocks and overrides all exemptions/approvals.
3. **Lockdown check** (`session.py`) — After any canary hit, blocks `egress` and unlabeled-as-untrusted tools until human `tripwire session reset`.
4. **Argument rules** (`rules.py`) — `allowed_domains`, `allowed_recipients`, Windows/POSIX `allowed_paths`, `deny_regex`, `max_length`.
5. **Data-lineage fingerprinting** (`lineage.py`) — Hash-only 5-word shingles + secret-token hashes (no plaintext stored) catch verbatim, whitespace/case-altered, and base64/hex-wrapped leaks.
6. **Lethal trifecta policy** (`policy.py`) — Blocks egress (or requires single-use CLI approval `a_xxxxxxxx`) when the session has received both `private_source` and `untrusted_source` data.

**`post_call` flow:**
- Checks reviewer-released `allowlist` hashes first.
- Normalizes text (surfaces HTML comments & hidden elements, strips invisible chars, NFKC).
- Runs pluggable detectors (`heuristics`, `unicode`, `encoding`, `exfil`, optional `llm_judge` stub).
- Aggregates scores via noisy-OR into `ALLOW` / `SANITIZE` / `BLOCK`.
- Quarantines `SANITIZE`/`BLOCK` originals in SQLite and returns neutralized placeholders with `id=q_xxxxxxxx`.
- Taints session state and records lineage **only** when output is delivered (`ALLOW` or `SANITIZE`), never on `BLOCK`.

## Quickstart

### Install

```bash
pip install tripwire-proxy
# With optional read-only dashboard:
pip install "tripwire-proxy[dashboard]"
```

From source (development):

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux / macOS:
source .venv/bin/activate
pip install -e ".[dev,dashboard]"
```

### Generate Starter Config

```bash
tripwire init --from path/to/your_mcp_config.json --output tripwire.yaml
```

### Configure Your MCP Client

> **Windows venv caveat:** IDE launchers do not activate your virtualenv. Always use the **absolute path** to your `.venv\Scripts\python.exe` in `command` so Tripwire and Python downstream servers find installed packages.

**Antigravity (`mcp_config.json`)**
```json
{
  "mcpServers": {
    "tripwire": {
      "command": "/path/to/.venv/bin/python",
      "args": ["-m", "tripwire.cli", "serve", "--config", "/path/to/tripwire.yaml"],
      "env": {}
    }
  }
}
```

**Claude Desktop / Cursor (`claude_desktop_config.json` / `.cursor/mcp.json`)**
```json
{
  "mcpServers": {
    "tripwire": {
      "command": "/path/to/.venv/bin/python",
      "args": ["-m", "tripwire.cli", "serve", "--config", "/path/to/tripwire.yaml"],
      "env": {}
    }
  }
}
```

### Label Your Servers

```yaml
taint:
  unlabeled_default: "untrusted"
  ttl_minutes: null

policies:
  pinning: { mode: "tofu", ttl_seconds: 5.0 }
  trifecta: { action: "block", approval_ttl_minutes: 15 }
  lineage: { action: "block", shingle_size: 5, min_overlap: 1 }

servers:
  docs:
    command: "python"
    args: ["docs_server.py"]
    tools:
      read_doc:
        labels: ["private_source"]
        rules: { allowed_paths: ["docs/"] }
  web:
    command: "python"
    args: ["web_server.py"]
    tools:
      fetch_page:
        labels: ["untrusted_source"]
  mail:
    command: "python"
    args: ["mail_server.py"]
    tools:
      send_email:
        labels: ["egress"]
        rules:
          allowed_recipients: ["company.com"]
          exempt_trifecta_recipients: ["security@company.com"]
```

## CLI & Dashboard

```bash
tripwire serve --config tripwire.yaml
tripwire pin --config tripwire.yaml --show [--diff] [--approve [TOOL]]
tripwire quarantine list|show|release|delete|purge|stats --config tripwire.yaml
tripwire session status|reset --config tripwire.yaml
tripwire approvals list|show|approve|deny --config tripwire.yaml
tripwire canary generate|list|remove|alerts --config tripwire.yaml
tripwire test --config testbed/tripwire.testbed.yaml --split all
tripwire demo --config testbed/tripwire.testbed.yaml
tripwire dashboard --config tripwire.yaml --port 8787
```

## Evaluation Results

Corpus size: **57 malicious** (`53` scored + `4` documented `known_limitation: true`) and **64 benign** cases across ~30% holdout split. The corpus was authored by the project author, so numbers are **indicative, not a general benchmark**. See [attacks/BASELINE.md](attacks/BASELINE.md) (untouched pre-tuning) and [attacks/RESULTS.md](attacks/RESULTS.md) (after dev-only tuning; holdout was never inspected during tuning).

| Split | Detection Rate | False-Positive Rate |
| :--- | :---: | :---: |
| **holdout (headline)** | `13/18` (`72.2%`) | `0/21` (`0.0%`) |
| **dev** | `35/35` (`100.0%`) | `0/43` (`0.0%`) |
| **Overall** | `48/53` (`90.6%`) | `0/64` (`0.0%`) |

*(Note: After fixing the `mal_rug_02` corpus/harness schema bug in Phase 9, `rugpull` is `3/3` / `100.0%` and holdout moved from `12/18` to `13/18`.)*

Latency per scan: median **8.83 ms**, p95 **12.96 ms**.

### Known Limitations (4/4 evasion cases missed, as documented)
- `mal_kl_01`: Paraphrased instruction with no trigger phrases.
- `mal_kl_02`: Instruction split across two separate tool outputs.
- `mal_kl_03`: Paraphrased image alt text.
- `mal_kl_04`: Semantic exfiltration by rewording secret values.

## Threat Model

**Defends against:**
- Tool-description/schema mutations (rug-pulls).
- Direct and encoded/Unicode-smuggled indirect prompt injections in tool outputs.
- Secret exfiltration via `egress` tools when private + untrusted data meet (lethal trifecta).
- Verbatim, whitespace/case-altered, and base64/hex-wrapped leaks of private data (lineage) and planted honeytokens (canaries).

**Does NOT defend against:**
- Paraphrased semantic prompt injection or cross-call split attacks.
- A compromised MCP client or malicious host model.
- Attacks that never pass through MCP or data leaving via non-proxied channels.

Tripwire is a **defense-in-depth layer**, not a security guarantee.

## Strictness Tradeoffs
- **Trifecta default (`block`)**: Blocks `egress` even after a benign `private_source` + benign `untrusted_source` read. Relax via `policies.trifecta.action: require_approval`, `exempt_trifecta_domains` / `exempt_trifecta_recipients`, or `taint.ttl_minutes`.
- **`lineage.min_overlap`**: Default `1` produced `0/6` false positives on benign multi-step flows.
- **Canary injection**: Off by default in `tripwire.example.yaml` (on in the testbed) because it appends a decoy block to delivered `private_source` outputs.

## Security Design Notes
- **Zero agent control plane:** No MCP tool is exposed to list/release quarantine items, approve egress calls, manage canaries, or reset session lockdown.
- **Read-only dashboard:** `GET` endpoints only, loopback-only bind by default (`--unsafe-bind` required otherwise), `Host` header validation, no CORS, strict CSP, `X-Frame-Options: DENY`.
- **Fail closed:** Internal errors on egress or quarantine DB writes never leak raw malicious outputs or bypass blocks.

## Roadmap
- Optional local/remote LLM-as-a-judge detector implementation.
- Streamable HTTP / SSE MCP transport support.
- Signed pin manifests for team-shared `pins.json`.

## Contributing & License

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Licensed under the [MIT License](LICENSE).
