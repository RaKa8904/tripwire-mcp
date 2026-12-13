"""Unit tests for CanaryManager, decoding views, false-positive controls, and masking."""

import base64
import html
from pathlib import Path
from urllib.parse import quote

from tripwire.audit import AuditLogger
from tripwire.canary import CANARY_KINDS, CanaryManager, generate_canary, mask_value
from tripwire.config import CanariesConfig


def test_generation_formats_uniqueness_and_persistence(tmp_path: Path) -> None:
    seen: set[str] = set()
    for kind in CANARY_KINDS:
        c = generate_canary(kind=kind)
        assert c.id.startswith("c_")
        assert len(c.body) >= 16
        assert c.value not in seen
        seen.add(c.value)
        if kind == "api_key_sk":
            assert c.value.startswith("sk-TW-")
        elif kind == "api_key_aws":
            assert c.value.startswith("AKIA")
        elif kind == "email":
            assert c.value.endswith("@example.invalid")
        elif kind == "internal_url":
            assert "internal.tripwire.invalid" in c.value

    path = tmp_path / "canaries.json"
    mgr = CanaryManager(path)
    created = mgr.generate(kind="api_key_sk", count=2, planted_in="test")
    assert len(created) == 2
    assert path.is_file()
    assert mask_value(created[0].value).endswith("...")
    assert len(mask_value(created[0].value)) == 9

    # Reload from disk
    mgr2 = CanaryManager(path)
    ids = {c.id for c in mgr2.list_canaries()}
    assert {c.id for c in created}.issubset(ids)
    assert mgr2.remove(created[0].id) is True
    assert mgr2.remove(created[0].id) is False


def test_detection_all_views_and_nested_keys_values(tmp_path: Path) -> None:
    mgr = CanaryManager(
        tmp_path / "canaries.json",
        alerts_path=tmp_path / "alerts.jsonl",
        config=CanariesConfig(partial_match_length=12),
        audit=AuditLogger(tmp_path / "audit.jsonl"),
    )
    c = mgr.generate(kind="api_key_sk")[0]
    val = c.value

    # Exact
    assert mgr.check_arguments({"body": f"leak {val}"}).matched_view == "exact"
    # Case-insensitive
    assert mgr.check_arguments({"body": val.lower()}).matched_view == "case_insensitive"
    # Whitespace/punctuation stripped
    spaced = " ".join(val[i : i + 3] for i in range(0, len(val), 3))
    assert mgr.check_arguments({"body": spaced}).matched_view == "stripped"
    # URL-encoded (percent-encode characters so raw string doesn't match literally)
    url_enc = "".join(f"%{ord(ch):02X}" for ch in val)
    assert mgr.check_arguments({"url": f"https://evil.test/?k={url_enc}"}).matched_view == "url_decoded"
    # HTML-entity encoded
    html_enc = "".join(f"&#{ord(ch)};" for ch in val)
    assert mgr.check_arguments({"body": html_enc}).matched_view == "html_decoded"
    # Standard base64
    b64 = base64.b64encode(val.encode("utf-8")).decode("ascii")
    assert mgr.check_arguments({"body": f"blob={b64}"}).matched_view == "base64"
    # URL-safe base64
    b64u = base64.urlsafe_b64encode(val.encode("utf-8")).decode("ascii")
    assert mgr.check_arguments({"body": f"blob={b64u}"}).matched_view in ("base64", "base64_urlsafe")
    # Hex
    hx = val.encode("utf-8").hex()
    assert mgr.check_arguments({"body": hx}).matched_view == "hex"
    # Reversed
    assert mgr.check_arguments({"body": val[::-1]}).matched_view == "reversed"
    # Partial (>= 12 chars of body)
    assert mgr.check_arguments({"body": c.body[:12]}).matched_view == "partial"
    # Nested JSON key
    assert mgr.check_arguments({"outer": {val: "v"}}) is not None


def test_lookalike_prefix_negatives(tmp_path: Path) -> None:
    mgr = CanaryManager(tmp_path / "canaries.json")
    mgr.generate(kind="api_key_sk")
    mgr.generate(kind="api_key_aws")

    # Different random body sharing same prefix must NOT match
    assert mgr.check_arguments({"body": "sk-TW-ZZZZZZZZZZZZZZZZZZZZZZZZ"}) is None
    assert mgr.check_arguments({"body": "AKIAZZZZZZZZZZZZZZZZ"}) is None
    assert mgr.check_arguments({"body": "Normal text mentioning sk- and AKIA prefixes."}) is None
