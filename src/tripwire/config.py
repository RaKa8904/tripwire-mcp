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
    session_state: str = ".tripwire/session_state.json"
    canaries: str = ".tripwire/canaries.json"
    alerts: str = ".tripwire/alerts.jsonl"


class ThresholdsConfig(BaseModel):
    """Score thresholds for detector aggregation."""

    sanitize: float = Field(default=0.45, ge=0.0, le=1.0)
    block: float = Field(default=0.75, ge=0.0, le=1.0)


class PinningPolicyConfig(BaseModel):
    """Tool pinning (rug-pull defense) policy."""

    mode: Literal["tofu", "strict"] = "tofu"
    ttl_seconds: float = Field(default=5.0, ge=0.0)


class TaintConfig(BaseModel):
    """Session taint tracking settings."""

    unlabeled_default: Literal["untrusted", "ignore"] = "untrusted"
    ttl_minutes: float | None = Field(default=None, gt=0.0)


class TrifectaPolicyConfig(BaseModel):
    """Lethal trifecta policy settings."""

    action: Literal["block", "require_approval", "allow"] = "block"
    approval_ttl_minutes: float = Field(default=15.0, gt=0.0)


class LineagePolicyConfig(BaseModel):
    """Data-lineage fingerprinting settings."""

    action: Literal["block", "allow"] = "block"
    shingle_size: int = Field(default=5, ge=2)
    min_overlap: int = Field(default=1, ge=1)
    max_fingerprints: int = Field(default=5000, ge=100)


class PoliciesConfig(BaseModel):
    """Security policy toggles."""

    fail_closed_egress: bool = True
    fail_open_readonly: bool = True
    lethal_trifecta: Literal["block", "confirm", "allow"] = "block"
    enforce_tool_pinning: bool = True
    pinning: PinningPolicyConfig = Field(default_factory=PinningPolicyConfig)
    trifecta: TrifectaPolicyConfig = Field(default_factory=TrifectaPolicyConfig)
    lineage: LineagePolicyConfig = Field(default_factory=LineagePolicyConfig)
    max_scan_bytes: int = Field(default=200_000, ge=1024)
    block_sets_is_error: bool = False


class StaticCanaryConfig(BaseModel):
    """User-provided canary token planted outside Tripwire."""

    label: str
    value: str = Field(min_length=16)
    kind: str = "static"


class AutoGenerateCanariesConfig(BaseModel):
    """Auto-generation settings for canary tokens."""

    count: int = Field(default=0, ge=0, le=50)
    kinds: list[str] = Field(
        default_factory=lambda: [
            "api_key_sk",
            "api_key_aws",
            "password",
            "bearer",
            "internal_url",
            "email",
        ]
    )


class CanaryInjectConfig(BaseModel):
    """Optional decoy injection into listed private_source tool outputs."""

    enabled: bool = False
    tools: list[str] = Field(default_factory=list)
    kinds: list[str] = Field(default_factory=lambda: ["api_key_sk"])


class CanariesConfig(BaseModel):
    """Canary token generation, static registration, and injection settings."""

    enabled: bool = True
    count: int = Field(default=3, ge=0, le=50)
    prefix: str = "sk-TW-CANARY-"
    min_body_length: int = Field(default=16, ge=16)
    partial_match_length: int = Field(default=12, ge=8)
    static: list[StaticCanaryConfig] = Field(default_factory=list)
    auto_generate: AutoGenerateCanariesConfig = Field(
        default_factory=AutoGenerateCanariesConfig
    )
    inject: CanaryInjectConfig = Field(default_factory=CanaryInjectConfig)


class QuarantineConfig(BaseModel):
    """Quarantine storage and retention settings."""

    retention_days: int = Field(default=30, ge=1)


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
    allowed_domains: list[str] = Field(default_factory=list)
    path_allowlist: list[str] = Field(default_factory=list)
    allowed_paths: list[str] = Field(default_factory=list)
    regex_deny: list[str] = Field(default_factory=list)
    deny_regex: list[str] = Field(default_factory=list)
    max_length: int | None = Field(default=None, ge=1)
    allowed_recipients: list[str] = Field(default_factory=list)
    exempt_trifecta_domains: list[str] = Field(default_factory=list)
    exempt_trifecta_recipients: list[str] = Field(default_factory=list)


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
    taint: TaintConfig = Field(default_factory=TaintConfig)
    canaries: CanariesConfig = Field(default_factory=CanariesConfig)
    quarantine: QuarantineConfig = Field(default_factory=QuarantineConfig)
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
