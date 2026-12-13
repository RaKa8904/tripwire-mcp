"""Argument validation rules (domains, recipients, paths, regex, max length)."""

import posixpath
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from tripwire.config import ToolConfig

_URL_KEYS = frozenset({"url", "uri", "endpoint", "href", "link"})
_RECIPIENT_KEYS = frozenset({"to", "cc", "bcc", "recipient", "recipients", "email"})
_PATH_KEYS = frozenset({"path", "file", "filename", "name", "filepath", "target", "src", "dst"})
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:")


@dataclass(frozen=True)
class RuleDecision:
    """Outcome of checking per-tool argument rules."""

    allowed: bool
    rule: str | None = None
    reason: str | None = None


def _normalize_domain(domain: str) -> str:
    cleaned = domain.strip().lower().rstrip(".")
    if not cleaned:
        return ""
    return cleaned.encode("idna").decode("ascii")


def parse_and_validate_domain(
    url_or_host: str, allowed_domains: list[str]
) -> tuple[bool, str]:
    """Validate a URL or hostname against an allowlist.

    Rejects userinfo tricks (``https://good.com@evil.com``), lookalike suffixes
    (``evil-example.com``), uppercase tricks, trailing dots, and IDN spoofing.
    """
    raw = url_or_host.strip()
    if not raw:
        return False, "empty URL"

    if "://" in raw:
        parsed = urlsplit(raw)
        if "@" in parsed.netloc:
            return False, "URL contains userinfo (@) which is disallowed"
        host = parsed.hostname or ""
    else:
        if "@" in raw:
            return False, "URL/host contains userinfo (@) which is disallowed"
        parsed = urlsplit(f"https://{raw}")
        host = parsed.hostname or ""

    if not host:
        return False, "URL missing valid hostname"

    try:
        norm_host = _normalize_domain(host)
    except UnicodeError:
        return False, f"invalid IDN hostname '{host}'"

    norm_allowed = []
    for item in allowed_domains:
        try:
            nd = _normalize_domain(item)
            if nd:
                norm_allowed.append(nd)
        except UnicodeError:
            continue

    for allowed in norm_allowed:
        if norm_host == allowed or norm_host.endswith(f".{allowed}"):
            return True, norm_host

    return False, f"domain '{norm_host}' is not in allowed_domains"


def _validate_recipient(value: str, allowed_recipients: list[str]) -> tuple[bool, str]:
    parts = [p.strip() for p in re.split(r"[,;]", value) if p.strip()]
    if not parts:
        return False, "empty recipient"

    norm_entries: list[str] = []
    for entry in allowed_recipients:
        e = entry.strip().lower().rstrip(".")
        if e:
            norm_entries.append(e)

    for addr in parts:
        if "@" not in addr or addr.count("@") != 1:
            return False, f"invalid email recipient '{addr}'"
        local, domain = addr.split("@", 1)
        if not local or not domain:
            return False, f"invalid email recipient '{addr}'"
        try:
            norm_domain = _normalize_domain(domain)
        except UnicodeError:
            return False, f"invalid recipient domain '{domain}'"
        norm_addr = f"{local.lower()}@{norm_domain}"

        matched = False
        for allowed in norm_entries:
            if "@" in allowed:
                if norm_addr == allowed:
                    matched = True
                    break
            else:
                if norm_domain == allowed or norm_domain.endswith(f".{allowed}"):
                    matched = True
                    break
        if not matched:
            return False, f"recipient '{norm_addr}' is not allowed"

    return True, "ok"


def _normalize_path_str(raw: str) -> tuple[str, bool]:
    """Normalize Windows/POSIX separators and detect whether path is absolute."""
    replaced = raw.strip().replace("\\", "/")
    is_win_abs = bool(_WIN_DRIVE_RE.match(replaced))
    is_unc = replaced.startswith("//")
    is_posix_abs = replaced.startswith("/")
    is_abs = is_win_abs or is_unc or is_posix_abs
    norm = posixpath.normpath(replaced)
    if is_win_abs or is_unc:
        norm = norm.lower()
    return norm, is_abs


def _validate_path(raw_path: str, allowed_paths: list[str]) -> tuple[bool, str]:
    stripped = raw_path.strip()
    if not stripped:
        return False, "empty path"

    # Reject explicit parent-directory traversal segments in either separator style
    raw_segments = stripped.replace("\\", "/").split("/")
    if any(seg == ".." for seg in raw_segments):
        return False, f"path traversal ('..') blocked in '{raw_path}'"

    norm_path, is_abs = _normalize_path_str(stripped)

    for root in allowed_paths:
        norm_root, root_is_abs = _normalize_path_str(root)
        if is_abs and not root_is_abs:
            continue
        root_clean = norm_root.rstrip("/")
        if norm_path == root_clean or norm_path.startswith(root_clean + "/"):
            return True, "ok"
        if not is_abs and root_clean == norm_path:
            return True, "ok"

    return False, f"path '{raw_path}' is outside allowed_paths"


def _walk_strings(value: Any, key: str = "") -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    if isinstance(value, str):
        items.append((key, value))
    elif isinstance(value, dict):
        for k, v in value.items():
            items.extend(_walk_strings(v, str(k)))
    elif isinstance(value, (list, tuple)):
        for elem in value:
            items.extend(_walk_strings(elem, key))
    return items


def check_argument_rules(
    tool_config: ToolConfig,
    arguments: dict[str, Any],
    *,
    is_egress: bool = False,
) -> RuleDecision:
    """Validate tool call arguments against configured per-tool rules."""
    rules = tool_config.rules
    allowed_domains = list(rules.allowed_domains or rules.domain_allowlist)
    allowed_paths = list(rules.allowed_paths or rules.path_allowlist)
    deny_regex = list(rules.deny_regex or rules.regex_deny)
    allowed_recipients = list(rules.allowed_recipients)

    if is_egress and not isinstance(arguments, dict):
        return RuleDecision(
            allowed=False,
            rule="malformed_args",
            reason="Egress tool arguments must be an object/mapping",
        )

    all_strings = _walk_strings(arguments)

    # 1. max_length
    if rules.max_length is not None:
        for key, val in all_strings:
            if len(val) > rules.max_length:
                return RuleDecision(
                    allowed=False,
                    rule="max_length",
                    reason=f"Argument '{key}' length {len(val)} exceeds max_length {rules.max_length}",
                )

    # 2. deny_regex
    for pattern_str in deny_regex:
        try:
            pattern = re.compile(pattern_str)
        except re.error:
            if is_egress:
                return RuleDecision(
                    allowed=False,
                    rule="deny_regex",
                    reason=f"Invalid deny_regex pattern '{pattern_str}' (fail closed)",
                )
            continue
        for key, val in all_strings:
            if pattern.search(val):
                return RuleDecision(
                    allowed=False,
                    rule="deny_regex",
                    reason=f"Argument '{key}' matched deny_regex rule",
                )

    # 3. allowed_domains (for URL fields or URL-like values)
    if allowed_domains:
        for key, val in all_strings:
            if key.lower() in _URL_KEYS or "://" in val:
                ok, detail = parse_and_validate_domain(val, allowed_domains)
                if not ok:
                    return RuleDecision(
                        allowed=False,
                        rule="allowed_domains",
                        reason=f"Argument '{key}' rejected: {detail}",
                    )
        # Fail closed if an egress tool has a URL key with a non-string value
        if is_egress:
            for k, v in arguments.items():
                if k.lower() in _URL_KEYS and not isinstance(v, str):
                    return RuleDecision(
                        allowed=False,
                        rule="allowed_domains",
                        reason=f"Malformed URL argument '{k}' (fail closed)",
                    )

    # 4. allowed_recipients (email-like fields)
    if allowed_recipients:
        for key, val in all_strings:
            if key.lower() in _RECIPIENT_KEYS:
                ok, detail = _validate_recipient(val, allowed_recipients)
                if not ok:
                    return RuleDecision(
                        allowed=False,
                        rule="allowed_recipients",
                        reason=f"Argument '{key}' rejected: {detail}",
                    )

    # 5. allowed_paths
    if allowed_paths:
        for key, val in all_strings:
            if key.lower() in _PATH_KEYS:
                ok, detail = _validate_path(val, allowed_paths)
                if not ok:
                    return RuleDecision(
                        allowed=False,
                        rule="allowed_paths",
                        reason=f"Argument '{key}' rejected: {detail}",
                    )

    return RuleDecision(allowed=True)


def matches_trifecta_exemption(
    tool_config: ToolConfig, arguments: dict[str, Any]
) -> bool:
    """Return True if all URLs/recipients explicitly match trifecta exemption lists."""
    exempt_domains = tool_config.rules.exempt_trifecta_domains
    exempt_recipients = tool_config.rules.exempt_trifecta_recipients
    if not exempt_domains and not exempt_recipients:
        return False

    all_strings = _walk_strings(arguments)
    checked_any = False

    for key, val in all_strings:
        kl = key.lower()
        if kl in _RECIPIENT_KEYS:
            if not exempt_recipients:
                return False
            checked_any = True
            ok, _ = _validate_recipient(val, exempt_recipients)
            if not ok:
                return False
        elif kl in _URL_KEYS or "://" in val:
            if not exempt_domains:
                return False
            checked_any = True
            ok, _ = parse_and_validate_domain(val, exempt_domains)
            if not ok:
                return False

    return checked_any
