"""Unit tests for the append-only AuditLogger and secret redaction."""

import json
from pathlib import Path

from tripwire.audit import AuditLogger, make_preview, redact_secrets


def test_redact_secrets_patterns_and_extra() -> None:
    text = (
        "key=sk-FAKE-1234567890abcdef "
        "auth='Bearer tok_secret_abc123' "
        "password=mysecretpass "
        "custom=SUPER_SECRET_ENV_VAL"
    )
    cleaned = redact_secrets(text, extra_secrets=["SUPER_SECRET_ENV_VAL"])
    assert "sk-FAKE-" not in cleaned
    assert "tok_secret_abc123" not in cleaned
    assert "mysecretpass" not in cleaned
    assert "SUPER_SECRET_ENV_VAL" not in cleaned
    assert "[REDACTED:API_KEY]" in cleaned
    assert "Bearer [REDACTED]" in cleaned
    assert "[REDACTED]" in cleaned


def test_make_preview_truncates_and_normalizes() -> None:
    long_text = "line1\n" + ("a" * 300)
    preview = make_preview(long_text, max_chars=200)
    assert len(preview) <= 200
    assert preview.endswith("...")
    assert "\n" not in preview


def test_audit_logger_writes_jsonl(tmp_path: Path) -> None:
    log_path = tmp_path / "nested" / "audit.jsonl"
    logger = AuditLogger(log_path, extra_secrets=["ENV_SECRET_XYZ"])

    logger.log(
        "tool_call",
        server="notes",
        tool="read_note",
        decision="ALLOW",
        reasons=[],
        preview={"secret": "ENV_SECRET_XYZ", "key": "sk-1234567890"},
    )

    assert log_path.is_file()
    lines = log_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["event"] == "tool_call"
    assert record["server"] == "notes"
    assert record["tool"] == "read_note"
    assert record["decision"] == "ALLOW"
    assert "ts" in record
    assert "ENV_SECRET_XYZ" not in record["preview"]
    assert "sk-1234567890" not in record["preview"]
