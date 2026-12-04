"""Unit tests for Tripwire configuration loading and validation."""

from pathlib import Path

import pytest

from tripwire.config import ConfigError, load_config

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_load_testbed_config() -> None:
    cfg = load_config(REPO_ROOT / "testbed" / "tripwire.testbed.yaml")
    assert set(cfg.servers.keys()) == {"notes", "web", "outbox", "weather"}
    assert "private_source" in cfg.servers["notes"].tools["read_note"].labels
    assert cfg.thresholds.sanitize == 0.45
    assert cfg.thresholds.block == 0.75


def test_missing_config_raises_clear_error(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.yaml"
    with pytest.raises(ConfigError, match="Configuration file not found"):
        load_config(missing)


def test_invalid_yaml_raises_config_error(tmp_path: Path) -> None:
    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("servers:\n  notes: [unclosed", encoding="utf-8")
    with pytest.raises(ConfigError, match="Invalid YAML"):
        load_config(bad_yaml)


def test_invalid_threshold_raises_validation_error(tmp_path: Path) -> None:
    bad_cfg = tmp_path / "invalid.yaml"
    bad_cfg.write_text("thresholds:\n  block: 2.5\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="Configuration validation failed"):
        load_config(bad_cfg)
