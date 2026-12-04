"""Configuration loading and validation for Tripwire."""

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, ValidationError


class ConfigError(Exception):
    """Raised when tripwire.yaml cannot be loaded or fails validation."""


class PathsConfig(BaseModel):
    """Filesystem paths for Tripwire state and logs."""

    pins_file: str = ".tripwire/pins.json"
    quarantine_db: str = ".tripwire/quarantine.db"
    audit_log: str = ".tripwire/audit.jsonl"


class ThresholdsConfig(BaseModel):
    """Score thresholds for detector aggregation."""

    sanitize: float = Field(default=0.45, ge=0.0, le=1.0)
    block: float = Field(default=0.75, ge=0.0, le=1.0)


class PinningPolicyConfig(BaseModel):
    """Tool pinning (rug-pull defense) policy."""

    mode: Literal["tofu", "strict"] = "tofu"
    ttl_seconds: float = Field(default=5.0, ge=0.0)


class PoliciesConfig(BaseModel):
    """Security policy toggles."""

    fail_closed_egress: bool = True
    fail_open_readonly: bool = True
    lethal_trifecta: Literal["block", "confirm", "allow"] = "block"
    enforce_tool_pinning: bool = True
    pinning: PinningPolicyConfig = Field(default_factory=PinningPolicyConfig)
    max_scan_bytes: int = Field(default=200_000, ge=1024)
    block_sets_is_error: bool = False


class CanariesConfig(BaseModel):
    """Canary token generation settings."""

    enabled: bool = True
    count: int = Field(default=3, ge=0, le=50)
    prefix: str = "sk-TW-CANARY-"


class DetectorConfig(BaseModel):
    """Per-detector enablement and weight."""

    enabled: bool = True
    weight: float = Field(default=1.0, ge=0.0)


class DetectorsConfig(BaseModel):
    """Pluggable detector configuration."""

    prompt_injection: DetectorConfig = Field(default_factory=DetectorConfig)
    unicode_smuggling: DetectorConfig = Field(default_factory=DetectorConfig)
    encoded_payloads: DetectorConfig = Field(
        default_factory=lambda: DetectorConfig(enabled=True, weight=0.9)
    )
    exfil: DetectorConfig = Field(default_factory=DetectorConfig)
    llm_judge: DetectorConfig = Field(
        default_factory=lambda: DetectorConfig(enabled=False, weight=1.0)
    )


class ToolRulesConfig(BaseModel):
    """Argument validation rules for a specific tool."""

    domain_allowlist: list[str] = Field(default_factory=list)
    path_allowlist: list[str] = Field(default_factory=list)
    regex_deny: list[str] = Field(default_factory=list)


class ToolConfig(BaseModel):
    """Per-tool security labels and argument rules."""

    labels: list[str] = Field(default_factory=list)
    rules: ToolRulesConfig = Field(default_factory=ToolRulesConfig)


class ServerConfig(BaseModel):
    """Downstream MCP server configuration."""

    command: str = Field(min_length=1)
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    tools: dict[str, ToolConfig] = Field(default_factory=dict)


class TripwireConfig(BaseModel):
    """Top-level Tripwire configuration model."""

    paths: PathsConfig = Field(default_factory=PathsConfig)
    thresholds: ThresholdsConfig = Field(default_factory=ThresholdsConfig)
    policies: PoliciesConfig = Field(default_factory=PoliciesConfig)
    canaries: CanariesConfig = Field(default_factory=CanariesConfig)
    detectors: DetectorsConfig = Field(default_factory=DetectorsConfig)
    servers: dict[str, ServerConfig] = Field(default_factory=dict)


def load_config(path: str | Path) -> TripwireConfig:
    """Load and validate a Tripwire YAML configuration file.

    Raises:
        ConfigError: If the file does not exist, contains invalid YAML, or fails
            schema validation.
    """
    config_path = Path(path)
    if not config_path.is_file():
        raise ConfigError(f"Configuration file not found: {config_path}")

    try:
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in {config_path}: {exc}") from exc

    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ConfigError(
            f"Invalid configuration in {config_path}: top-level YAML value must be a mapping."
        )

    try:
        return TripwireConfig.model_validate(raw)
    except ValidationError as exc:
        details = "; ".join(
            f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}"
            for err in exc.errors()
        )
        raise ConfigError(f"Configuration validation failed ({config_path}): {details}") from exc
