"""Starter tripwire.yaml generator (`tripwire init`)."""

import json
import sys
from pathlib import Path
from typing import Any

import yaml


def generate_config_from_mcp_json(
    mcp_json_path: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build a starter Tripwire config dict and wrapped MCP client snippet.

    Every server from ``mcpServers`` is copied into ``tripwire.yaml`` with no
    tool labels so ``taint.unlabeled_default: untrusted`` applies conservatively.
    """
    raw = json.loads(mcp_json_path.read_text(encoding="utf-8"))
    mcp_servers = raw.get("mcpServers", {})
    if not isinstance(mcp_servers, dict) or not mcp_servers:
        raise ValueError(f"No 'mcpServers' entries found in {mcp_json_path}")

    servers_out: dict[str, Any] = {}
    for name, entry in mcp_servers.items():
        if not isinstance(entry, dict) or "command" not in entry:
            continue
        servers_out[name] = {
            "command": entry["command"],
            "args": list(entry.get("args", [])),
            "env": dict(entry.get("env", {})),
            "tools": {},  # Intentionally unlabeled -> conservative default
        }

    cfg_dict: dict[str, Any] = {
        "paths": {
            "pins_file": ".tripwire/pins.json",
            "quarantine_db": ".tripwire/quarantine.db",
            "audit_log": ".tripwire/audit.jsonl",
            "session_state": ".tripwire/session_state.json",
            "canaries": ".tripwire/canaries.json",
            "alerts": ".tripwire/alerts.jsonl",
        },
        "thresholds": {"sanitize": 0.45, "block": 0.75},
        "taint": {"unlabeled_default": "untrusted", "ttl_minutes": None},
        "policies": {
            "enforce_tool_pinning": True,
            "pinning": {"mode": "tofu", "ttl_seconds": 5.0},
            "trifecta": {"action": "block", "approval_ttl_minutes": 15},
            "lineage": {"action": "block", "shingle_size": 5, "min_overlap": 1},
        },
        "canaries": {
            "enabled": True,
            "inject": {"enabled": False, "tools": [], "kinds": ["api_key_sk"]},
        },
        "servers": servers_out,
    }

    snippet = {
        "mcpServers": {
            "tripwire": {
                "command": sys.executable,
                "args": ["-m", "tripwire.cli", "serve", "--config", "tripwire.yaml"],
                "env": {},
            }
        }
    }
    return cfg_dict, snippet


def write_starter_config(
    output_path: Path,
    cfg_dict: dict[str, Any],
    *,
    force: bool = False,
) -> None:
    """Write tripwire.yaml without overwriting unless force=True."""
    if output_path.exists() and not force:
        raise FileExistsError(
            f"{output_path} already exists. Pass --force to overwrite."
        )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        yaml.safe_dump(cfg_dict, sort_keys=False), encoding="utf-8"
    )
