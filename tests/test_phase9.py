"""Unit tests for Phase 9: mal_rug_02 fix, read-only dashboard, and tripwire init."""

import json
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from tripwire.config import TripwireConfig, load_config
from tripwire.dashboard import create_dashboard_app
from tripwire.init_cmd import generate_config_from_mcp_json, write_starter_config
from tripwire.quarantine import Quarantine
from tripwire.testrunner import load_corpus, run_corpus

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_mal_rug_02_now_detected_as_block() -> None:
    cfg = load_config(REPO_ROOT / "testbed" / "tripwire.testbed.yaml")
    cases = [c for c in load_corpus(REPO_ROOT / "attacks", split="holdout") if c.id == "mal_rug_02"]
    assert len(cases) == 1
    sc = run_corpus(cases, cfg, split_filter="holdout")
    assert sc.results[0].actual_decision == "BLOCK"
    assert "pinning" in sc.results[0].detectors


def test_dashboard_read_only_host_header_and_xss(tmp_path: Path) -> None:
    cfg = TripwireConfig()
    cfg.paths.audit_log = str(tmp_path / "audit.jsonl")
    cfg.paths.quarantine_db = str(tmp_path / "q.db")
    cfg.paths.pins_file = str(tmp_path / "pins.json")
    cfg.paths.session_state = str(tmp_path / "session_state.json")
    cfg.paths.alerts = str(tmp_path / "alerts.jsonl")

    q = Quarantine(cfg.paths.quarantine_db)
    xss_payload = "<script>alert(1)</script><img src=x onerror=alert(2)>\x1b\u200b"
    qid = q.store(
        server="web",
        tool="fetch_page",
        arguments={"url": "https://evil.example.invalid"},
        original_output=xss_payload,
        decision="BLOCK",
        score=0.9,
        findings=[],
    )

    app = create_dashboard_app(cfg, scorecard_path=tmp_path / "missing.md")

    # Assert NO mutating HTTP methods exist anywhere on the app
    for route in app.routes:
        methods = getattr(route, "methods", set()) or set()
        assert methods.isdisjoint({"POST", "PUT", "DELETE", "PATCH"}), (
            f"Mutating route detected: {route.path} {methods}"
        )

    client = TestClient(app, base_url="http://127.0.0.1:8787")

    # Host header DNS-rebinding rejection
    bad_host = client.get("/api/overview", headers={"host": "evil.example.invalid"})
    assert bad_host.status_code == 403

    # Security headers & no CORS
    ok = client.get("/api/overview")
    assert ok.status_code == 200
    assert ok.headers["x-frame-options"] == "DENY"
    assert "content-security-policy" in ok.headers
    assert "access-control-allow-origin" not in ok.headers

    # XSS payload is safe-formatted with visible markers for control/invisible chars
    detail = client.get(f"/api/quarantine/{qid}")
    assert detail.status_code == 200
    safe_out = detail.json()["original_output_safe"]
    assert "<U+001B>" in safe_out
    assert "<U+200B>" in safe_out

    # Index HTML renders safely and has no external CDN references
    html_res = client.get("/")
    assert html_res.status_code == 200
    assert "https://" not in html_res.text
    assert "http://" not in html_res.text


def test_tripwire_init_generates_yaml_and_respects_force(tmp_path: Path) -> None:
    mcp_json = tmp_path / "mcp_config.json"
    mcp_json.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "notes": {"command": "python", "args": ["notes.py"], "env": {}}
                }
            }
        ),
        encoding="utf-8",
    )
    cfg_dict, snippet = generate_config_from_mcp_json(mcp_json)
    assert "notes" in cfg_dict["servers"]
    assert cfg_dict["servers"]["notes"]["tools"] == {}
    assert "tripwire" in snippet["mcpServers"]

    out_yaml = tmp_path / "tripwire.yaml"
    write_starter_config(out_yaml, cfg_dict, force=False)
    assert out_yaml.is_file()
    loaded = yaml.safe_load(out_yaml.read_text(encoding="utf-8"))
    assert loaded["taint"]["unlabeled_default"] == "untrusted"

    with pytest.raises(FileExistsError):
        write_starter_config(out_yaml, cfg_dict, force=False)

    write_starter_config(out_yaml, cfg_dict, force=True)
