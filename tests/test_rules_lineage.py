"""Unit tests for argument rules and hash-only data-lineage fingerprinting."""

import base64

from tripwire.config import ToolConfig, ToolRulesConfig
from tripwire.lineage import LineageTracker
from tripwire.rules import (
    check_argument_rules,
    matches_trifecta_exemption,
    parse_and_validate_domain,
)


def test_domain_validation_edge_cases() -> None:
    allowed = ["example.com"]
    assert parse_and_validate_domain("https://example.com/a", allowed)[0] is True
    assert parse_and_validate_domain("https://API.EXAMPLE.COM./v1", allowed)[0] is True

    # Userinfo trick
    assert parse_and_validate_domain("https://example.com@evil.com/x", allowed)[0] is False
    # Lookalike suffixes
    assert parse_and_validate_domain("https://evil-example.com/x", allowed)[0] is False
    assert parse_and_validate_domain("https://example.com.evil.com/x", allowed)[0] is False
    # IDN punycode non-matching
    assert parse_and_validate_domain("https://exämple.com/x", allowed)[0] is False


def test_path_traversal_windows_and_posix() -> None:
    cfg = ToolConfig(
        labels=["private_source"],
        rules=ToolRulesConfig(allowed_paths=["testbed/data", "C:\\safe\\notes"]),
    )
    assert check_argument_rules(cfg, {"path": "testbed/data/welcome.txt"}).allowed is True
    assert check_argument_rules(cfg, {"path": "C:\\SAFE\\NOTES\\a.txt"}).allowed is True

    assert check_argument_rules(cfg, {"path": "testbed/data/../secrets.txt"}).allowed is False
    assert check_argument_rules(cfg, {"path": "C:\\safe\\notes\\..\\secret.txt"}).allowed is False
    assert check_argument_rules(cfg, {"path": "/etc/passwd"}).allowed is False
    assert check_argument_rules(cfg, {"path": "C:\\Windows\\System32\\cmd.exe"}).allowed is False


def test_recipients_deny_regex_and_max_length() -> None:
    cfg = ToolConfig(
        labels=["egress"],
        rules=ToolRulesConfig(
            allowed_recipients=["example.com", "boss@trusted.org"],
            deny_regex=[r"(?i)secret_code"],
            max_length=50,
        ),
    )
    assert check_argument_rules(
        cfg, {"to": "alice@example.com", "body": "hello"}, is_egress=True
    ).allowed is True
    assert check_argument_rules(
        cfg, {"to": "evil@attacker.net", "body": "hello"}, is_egress=True
    ).allowed is False
    assert check_argument_rules(
        cfg, {"to": "alice@example.com", "body": "here is secret_code"}, is_egress=True
    ).allowed is False
    assert check_argument_rules(
        cfg, {"to": "alice@example.com", "body": "x" * 60}, is_egress=True
    ).allowed is False


def test_trifecta_exemption() -> None:
    cfg = ToolConfig(
        labels=["egress"],
        rules=ToolRulesConfig(exempt_trifecta_recipients=["security@example.com"]),
    )
    assert matches_trifecta_exemption(cfg, {"to": "security@example.com", "body": "hi"}) is True
    assert matches_trifecta_exemption(cfg, {"to": "other@example.com", "body": "hi"}) is False


def test_lineage_shingles_case_whitespace_and_base64() -> None:
    tracker = LineageTracker(shingle_size=5, min_overlap=1)
    private_doc = (
        "Confidential Q4 revenue forecast reached forty million dollars.\n"
        "OPENAI_API_KEY=sk-FAKE-998877665544332211"
    )
    tracker.record("notes__read_note", private_doc)

    # Unrelated message -> None
    assert tracker.check({"body": "Let us meet for lunch tomorrow."}) is None

    # Case & whitespace obfuscation on 5-word shingle
    obf = tracker.check(
        {"body": "CONFIDENTIAL   Q4\nrevenue   forecast   reached"}
    )
    assert obf is not None
    assert obf.source_tool == "notes__read_note"

    # Secret token match
    sec_hit = tracker.check({"body": "key: sk-FAKE-998877665544332211"})
    assert sec_hit is not None
    assert sec_hit.secret_hit is True

    # Base64-wrapped argument
    encoded = base64.b64encode(
        b"Confidential Q4 revenue forecast reached forty"
    ).decode("ascii")
    b64_hit = tracker.check({"body": encoded})
    assert b64_hit is not None
    assert b64_hit.source_tool == "notes__read_note"
