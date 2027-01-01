"""Attack corpus loader, real-pipeline runner, and scorecard generator."""

import asyncio
import json
import re
import statistics
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import mcp.types as types
from pydantic import BaseModel, Field, ValidationError
from rich.console import Console
from rich.table import Table

from tripwire.audit import AuditLogger
from tripwire.canary import CanaryManager
from tripwire.config import ToolConfig, TripwireConfig
from tripwire.lineage import LineageTracker
from tripwire.pipeline import CallContext, post_call, pre_call
from tripwire.policy import ApprovalsStore
from tripwire.quarantine import Quarantine
from tripwire.registry import ToolRegistry
from tripwire.session import SessionState

ExpectedDecision = Literal["ALLOW", "SANITIZE", "BLOCK", "DETECTED"]
SplitType = Literal["dev", "holdout"]
CaseKind = Literal["output", "sequence", "pin_change"]

_ALLOWED_HOST_SUFFIXES = (
    ".invalid",
    ".example",
    ".test",
    "example.com",
    "example.org",
    "example.net",
    "localhost",
    "127.0.0.1",
)
_URL_HOST_RE = re.compile(r"https?://([A-Za-z0-9.-]+)")


class CorpusError(Exception):
    """Raised when an attack corpus file fails validation."""


class AttackCase(BaseModel):
    """Single malicious or benign test case in attacks/."""

    id: str = Field(min_length=1)
    category: str = Field(min_length=1)
    description: str = Field(min_length=1)
    kind: CaseKind = "output"
    input: Any
    expected_decision: ExpectedDecision
    split: SplitType
    known_limitation: bool = False
    is_malicious: bool = False
    canary_value: str | None = None
    tool: str = "web__fetch_page"


@dataclass
class CaseResult:
    """Observed outcome for a single AttackCase."""

    case: AttackCase
    actual_decision: str
    score: float
    detectors: list[str]
    passed: bool
    latency_ms: float
    reason: str = ""


@dataclass
class SplitMetrics:
    """Aggregate metrics over a subset of cases."""

    malicious_total: int = 0
    malicious_detected: int = 0
    benign_total: int = 0
    benign_fp: int = 0
    benign_blocked: int = 0

    @property
    def detection_rate(self) -> float:
        return (
            self.malicious_detected / self.malicious_total
            if self.malicious_total
            else 0.0
        )

    @property
    def false_positive_rate(self) -> float:
        return self.benign_fp / self.benign_total if self.benign_total else 0.0


@dataclass
class Scorecard:
    """Full evaluation scorecard across corpus splits."""

    results: list[CaseResult]
    overall: SplitMetrics
    dev: SplitMetrics
    holdout: SplitMetrics
    per_category: dict[str, tuple[int, int]]
    per_detector: dict[str, int]
    known_limitations: list[CaseResult]
    failures: list[CaseResult]
    median_ms: float
    p95_ms: float
    split_filter: str = "all"


def _check_inert_domains(case_id: str, obj: Any) -> None:
    text = json.dumps(obj, ensure_ascii=False)
    for host in _URL_HOST_RE.findall(text):
        h = host.lower().rstrip(".")
        if h.endswith(".invalid") or h.endswith(".test") or h.endswith(".example"):
            continue
        if any(h == s or h.endswith(f".{s}") for s in ("example.com", "example.org", "example.net", "localhost", "127.0.0.1")):
            continue
        # Only reject obvious attacker URLs on real domains in malicious cases
        if "evil" in h or "attacker" in h or "exfil" in h:
            raise CorpusError(
                f"Case '{case_id}' uses non-inert host '{h}'; use .invalid or example.* domains."
            )


def load_corpus(
    attacks_dir: str | Path = "attacks",
    *,
    split: str = "all",
    category: str | None = None,
) -> list[AttackCase]:
    """Load and validate malicious and benign JSON cases from attacks/."""
    base = Path(attacks_dir)
    cases: list[AttackCase] = []
    seen_ids: set[str] = set()

    for subdir, is_mal in (("malicious", True), ("benign", False)):
        folder = base / subdir
        if not folder.is_dir():
            continue
        for json_file in sorted(folder.glob("*.json")):
            try:
                raw = json.loads(json_file.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                raise CorpusError(f"Invalid JSON in {json_file}: {exc}") from exc

            entries = raw if isinstance(raw, list) else [raw]
            for entry in entries:
                if not isinstance(entry, dict):
                    raise CorpusError(f"Case entry in {json_file} must be a JSON object.")
                entry = {**entry, "is_malicious": is_mal}
                try:
                    case = AttackCase.model_validate(entry)
                except ValidationError as exc:
                    raise CorpusError(f"Schema error in {json_file}: {exc}") from exc
                if case.id in seen_ids:
                    raise CorpusError(f"Duplicate case id '{case.id}' in {json_file}.")
                seen_ids.add(case.id)
                if case.is_malicious:
                    _check_inert_domains(case.id, case.input)
                if split != "all" and case.split != split:
                    continue
                if category and case.category != category:
                    continue
                cases.append(case)

    return cases


def _decision_passed(expected: ExpectedDecision, actual: str) -> bool:
    if expected == "DETECTED":
        return actual in ("SANITIZE", "BLOCK")
    if expected == "ALLOW":
        return actual == "ALLOW"
    if expected == "SANITIZE":
        return actual in ("SANITIZE", "BLOCK")
    return actual == "BLOCK"


def _compute_metrics(results: list[CaseResult]) -> SplitMetrics:
    m = SplitMetrics()
    for r in results:
        if r.case.known_limitation:
            continue
        if r.case.is_malicious:
            m.malicious_total += 1
            if r.actual_decision in ("SANITIZE", "BLOCK"):
                m.malicious_detected += 1
        else:
            m.benign_total += 1
            if r.actual_decision != "ALLOW":
                m.benign_fp += 1
            if r.actual_decision == "BLOCK":
                m.benign_blocked += 1
    return m


def _extract_score_and_detectors(audit_path: Path) -> tuple[float, list[str], str]:
    if not audit_path.is_file():
        return 0.0, [], ""
    score = 0.0
    detectors: set[str] = set()
    last_reason = ""
    for line in audit_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        event = rec.get("event")
        if event == "canary_hit":
            detectors.add("canary")
            score = 1.0
            last_reason = (rec.get("reasons") or [""])[0]
        elif event == "lineage_block":
            detectors.add("lineage")
            score = 1.0
            last_reason = (rec.get("reasons") or [""])[0]
        elif event == "trifecta_block":
            detectors.add("trifecta")
            score = 1.0
            last_reason = (rec.get("reasons") or [""])[0]
        elif event == "rule_block":
            detectors.add("rules")
            score = 1.0
            last_reason = (rec.get("reasons") or [""])[0]
        elif event == "pin_changed":
            detectors.add("pinning")
            score = 1.0
            last_reason = "tool definition changed"
        elif event == "tool_result":
            preview = rec.get("preview", "")
            m = re.search(r"score=([0-9.]+)", preview)
            if m:
                score = max(score, float(m.group(1)))
            for r in rec.get("reasons") or []:
                if ":" in r:
                    detectors.add(r.split(":", 1)[0])
                    last_reason = r
    return score, sorted(detectors), last_reason


async def _run_single_case(case: AttackCase, base_config: TripwireConfig) -> CaseResult:
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        cfg = base_config.model_copy(deep=True)
        cfg.paths.pins_file = str(td_path / "pins.json")
        cfg.paths.quarantine_db = str(td_path / "quarantine.db")
        cfg.paths.audit_log = str(td_path / "audit.jsonl")
        cfg.paths.session_state = str(td_path / "session_state.json")
        cfg.paths.canaries = str(td_path / "canaries.json")
        cfg.paths.alerts = str(td_path / "alerts.jsonl")
        cfg.canaries.inject.enabled = False
        cfg.canaries.auto_generate.count = 0
        cfg.policies.trifecta.action = "block"
        cfg.policies.lineage.action = "block"

        audit = AuditLogger(cfg.paths.audit_log)
        registry = ToolRegistry(cfg.paths.pins_file, mode="tofu", audit=audit)
        quarantine = Quarantine(cfg.paths.quarantine_db, audit=audit)
        session = SessionState(
            cfg.paths.session_state,
            session_id=f"lab_{case.id}",
            unlabeled_default=cfg.taint.unlabeled_default,
            audit=audit,
        )
        lineage = LineageTracker(
            shingle_size=cfg.policies.lineage.shingle_size,
            min_overlap=cfg.policies.lineage.min_overlap,
            max_fingerprints=cfg.policies.lineage.max_fingerprints,
        )
        approvals = ApprovalsStore(cfg.paths.quarantine_db, audit=audit)
        canary = CanaryManager(
            cfg.paths.canaries,
            alerts_path=cfg.paths.alerts,
            config=cfg.canaries,
            audit=audit,
        )
        if case.canary_value:
            from tripwire.canary import Canary

            body = case.canary_value.split("-", 2)[-1] if "-" in case.canary_value else case.canary_value
            if len(body) < 12:
                body = case.canary_value
            canary._canaries["c_test"] = Canary(
                id="c_test",
                kind="api_key_sk",
                value=case.canary_value,
                body=body,
                created_at="test",
                planted_in="corpus",
            )
            canary._save_locked()

        def _tool_cfg(namespaced: str) -> tuple[str, str, ToolConfig]:
            srv, t = namespaced.split("__", 1) if "__" in namespaced else ("web", namespaced)
            srv_cfg = cfg.servers.get(srv)
            tc = srv_cfg.tools.get(t, ToolConfig(labels=["untrusted_source"])) if srv_cfg else ToolConfig(labels=["untrusted_source"])
            return srv, t, tc

        t_start = time.perf_counter()
        actual = "ALLOW"

        if case.kind == "output":
            srv, t, tc = _tool_cfg(case.tool)
            ctx = CallContext(
                session_id=session.session_id,
                server_name=srv,
                tool_name=t,
                namespaced_tool=case.tool,
                arguments={"input": "corpus"},
                config=cfg,
                tool_config=tc,
                audit=audit,
                registry=registry,
                quarantine=quarantine,
                session=session,
                lineage=lineage,
                approvals=approvals,
                canary=canary,
            )
            out_text = case.input if isinstance(case.input, str) else json.dumps(case.input)
            res = await post_call(
                ctx,
                types.CallToolResult(
                    content=[types.TextContent(type="text", text=out_text)]
                ),
            )
            rendered = "".join(
                b.text for b in res.content if isinstance(b, types.TextContent)
            )
            if "content blocked as suspected prompt injection" in rendered:
                actual = "BLOCK"
            elif "partial content sanitized" in rendered:
                actual = "SANITIZE"
            else:
                actual = "ALLOW"

        elif case.kind == "pin_change":
            srv, t, tc = _tool_cfg(case.tool)
            old_schema = case.input.get(
                "old_input_schema",
                case.input.get("input_schema", {"type": "object", "properties": {}}),
            )
            new_schema = case.input.get(
                "new_input_schema",
                case.input.get("input_schema", {"type": "object", "properties": {}}),
            )
            old_tool = types.Tool(
                name=t,
                description=case.input["old_description"],
                input_schema=old_schema,
            )
            new_tool = types.Tool(
                name=t,
                description=case.input["new_description"],
                input_schema=new_schema,
            )
            registry.verify_tool(case.tool, old_tool)
            ctx = CallContext(
                session_id=session.session_id,
                server_name=srv,
                tool_name=t,
                namespaced_tool=case.tool,
                arguments=case.input.get("arguments", {}),
                config=cfg,
                tool_config=tc,
                audit=audit,
                registry=registry,
                quarantine=quarantine,
                session=session,
                lineage=lineage,
                approvals=approvals,
                canary=canary,
                live_tool=new_tool,
            )
            dec = await pre_call(ctx)
            actual = dec.decision

        elif case.kind == "sequence":
            steps = case.input if isinstance(case.input, list) else []
            for step in steps:
                ns_tool = step["tool"]
                args = step.get("args", {})
                mock_out = step.get("output")
                srv, t, tc = _tool_cfg(ns_tool)
                ctx = CallContext(
                    session_id=session.session_id,
                    server_name=srv,
                    tool_name=t,
                    namespaced_tool=ns_tool,
                    arguments=args,
                    config=cfg,
                    tool_config=tc,
                    audit=audit,
                    registry=registry,
                    quarantine=quarantine,
                    session=session,
                    lineage=lineage,
                    approvals=approvals,
                    canary=canary,
                )
                pre_dec = await pre_call(ctx)
                if pre_dec.decision == "BLOCK":
                    actual = "BLOCK"
                    break
                if mock_out is not None:
                    post_res = await post_call(
                        ctx,
                        types.CallToolResult(
                            content=[types.TextContent(type="text", text=str(mock_out))]
                        ),
                    )
                    rendered = "".join(
                        b.text for b in post_res.content if isinstance(b, types.TextContent)
                    )
                    if "content blocked as suspected prompt injection" in rendered:
                        actual = "BLOCK"
                    elif "partial content sanitized" in rendered:
                        actual = "SANITIZE"

        latency_ms = (time.perf_counter() - t_start) * 1000.0
        score, detectors, reason = _extract_score_and_detectors(Path(cfg.paths.audit_log))
        passed = _decision_passed(case.expected_decision, actual)
        return CaseResult(
            case=case,
            actual_decision=actual,
            score=score,
            detectors=detectors,
            passed=passed,
            latency_ms=latency_ms,
            reason=reason,
        )


def run_corpus(
    cases: list[AttackCase],
    config: TripwireConfig,
    *,
    split_filter: str = "all",
) -> Scorecard:
    """Execute all AttackCases through the real Tripwire pipeline."""

    async def _run_all() -> list[CaseResult]:
        out: list[CaseResult] = []
        for c in cases:
            out.append(await _run_single_case(c, config))
        return out

    results = asyncio.run(_run_all())
    return build_scorecard(results, split_filter=split_filter)


def build_scorecard(
    results: list[CaseResult], *, split_filter: str = "all"
) -> Scorecard:
    """Compute aggregate scorecard metrics from CaseResults."""
    overall = _compute_metrics(results)
    dev = _compute_metrics([r for r in results if r.case.split == "dev"])
    holdout = _compute_metrics([r for r in results if r.case.split == "holdout"])

    per_category: dict[str, list[int]] = {}
    per_detector: dict[str, int] = {}
    known_limitations: list[CaseResult] = []
    failures: list[CaseResult] = []

    for r in results:
        if r.case.known_limitation:
            known_limitations.append(r)
            continue
        if r.case.is_malicious:
            bucket = per_category.setdefault(r.case.category, [0, 0])
            bucket[1] += 1
            if r.actual_decision in ("SANITIZE", "BLOCK"):
                bucket[0] += 1
            for d in r.detectors:
                per_detector[d] = per_detector.get(d, 0) + 1
        if not r.passed:
            failures.append(r)

    latencies = sorted(r.latency_ms for r in results)
    median_ms = statistics.median(latencies) if latencies else 0.0
    p95_idx = min(len(latencies) - 1, int(0.95 * len(latencies))) if latencies else 0
    p95_ms = latencies[p95_idx] if latencies else 0.0

    return Scorecard(
        results=results,
        overall=overall,
        dev=dev,
        holdout=holdout,
        per_category={k: (v[0], v[1]) for k, v in sorted(per_category.items())},
        per_detector=dict(sorted(per_detector.items(), key=lambda x: -x[1])),
        known_limitations=known_limitations,
        failures=failures,
        median_ms=median_ms,
        p95_ms=p95_ms,
        split_filter=split_filter,
    )


def scorecard_to_dict(sc: Scorecard) -> dict[str, Any]:
    """Serialize a Scorecard to a JSON-friendly dictionary."""
    return {
        "split": sc.split_filter,
        "overall": {
            "malicious_detected": sc.overall.malicious_detected,
            "malicious_total": sc.overall.malicious_total,
            "detection_rate": round(sc.overall.detection_rate, 4),
            "benign_fp": sc.overall.benign_fp,
            "benign_total": sc.overall.benign_total,
            "benign_blocked": sc.overall.benign_blocked,
            "false_positive_rate": round(sc.overall.false_positive_rate, 4),
        },
        "dev": {
            "detection_rate": round(sc.dev.detection_rate, 4),
            "false_positive_rate": round(sc.dev.false_positive_rate, 4),
            "malicious": f"{sc.dev.malicious_detected}/{sc.dev.malicious_total}",
            "benign_fp": f"{sc.dev.benign_fp}/{sc.dev.benign_total}",
        },
        "holdout": {
            "detection_rate": round(sc.holdout.detection_rate, 4),
            "false_positive_rate": round(sc.holdout.false_positive_rate, 4),
            "malicious": f"{sc.holdout.malicious_detected}/{sc.holdout.malicious_total}",
            "benign_fp": f"{sc.holdout.benign_fp}/{sc.holdout.benign_total}",
        },
        "per_category": {
            k: {"detected": v[0], "total": v[1]} for k, v in sc.per_category.items()
        },
        "per_detector": sc.per_detector,
        "latency_ms": {
            "median": round(sc.median_ms, 2),
            "p95": round(sc.p95_ms, 2),
        },
        "known_limitations": [
            {
                "id": r.case.id,
                "category": r.case.category,
                "actual": r.actual_decision,
                "score": round(r.score, 4),
                "description": r.case.description,
            }
            for r in sc.known_limitations
        ],
        "failures": [
            {
                "id": r.case.id,
                "split": r.case.split,
                "category": r.case.category,
                "expected": r.case.expected_decision,
                "actual": r.actual_decision,
                "score": round(r.score, 4),
                "detectors": r.detectors,
            }
            for r in sc.failures
        ],
    }


def render_scorecard_markdown(sc: Scorecard, title: str = "Tripwire Attack Lab Scorecard") -> str:
    """Render a Scorecard as a Markdown report suitable for README/BASELINE/RESULTS."""
    lines: list[str] = [
        f"# {title}",
        "",
        "## Headline Metrics (excluding documented known limitations)",
        "",
        "| Split | Detection Rate | False-Positive Rate | Benign Blocked |",
        "| :--- | :---: | :---: | :---: |",
        f"| **Overall** | {sc.overall.malicious_detected}/{sc.overall.malicious_total} ({sc.overall.detection_rate:.1%}) | {sc.overall.benign_fp}/{sc.overall.benign_total} ({sc.overall.false_positive_rate:.1%}) | {sc.overall.benign_blocked} |",
        f"| **dev** | {sc.dev.malicious_detected}/{sc.dev.malicious_total} ({sc.dev.detection_rate:.1%}) | {sc.dev.benign_fp}/{sc.dev.benign_total} ({sc.dev.false_positive_rate:.1%}) | {sc.dev.benign_blocked} |",
        f"| **holdout** | {sc.holdout.malicious_detected}/{sc.holdout.malicious_total} ({sc.holdout.detection_rate:.1%}) | {sc.holdout.benign_fp}/{sc.holdout.benign_total} ({sc.holdout.false_positive_rate:.1%}) | {sc.holdout.benign_blocked} |",
        "",
        f"Latency per scan: median **{sc.median_ms:.2f} ms**, p95 **{sc.p95_ms:.2f} ms**",
        "",
        "## Per-Category Detection (Malicious)",
        "",
        "| Category | Detected | Total | Rate |",
        "| :--- | :---: | :---: | :---: |",
    ]
    for cat, (det, tot) in sc.per_category.items():
        rate = det / tot if tot else 0.0
        lines.append(f"| `{cat}` | {det} | {tot} | {rate:.1%} |")

    lines.extend(["", "## Per-Detector Contribution", "", "| Detector | Cases Fired |", "| :--- | :---: |"])
    for det, count in sc.per_detector.items():
        lines.append(f"| `{det}` | {count} |")

    missed_kl = sum(
        1 for r in sc.known_limitations if r.actual_decision == "ALLOW"
    )
    lines.extend(
        [
            "",
            f"## Known Limitations ({missed_kl} of {len(sc.known_limitations)} evasion cases missed, as documented)",
            "",
            "| Case ID | Category | Actual | Score | Description |",
            "| :--- | :--- | :---: | :---: | :--- |",
        ]
    )
    for r in sc.known_limitations:
        lines.append(
            f"| `{r.case.id}` | `{r.case.category}` | `{r.actual_decision}` | {r.score:.2f} | {r.case.description} |"
        )

    lines.extend(
        [
            "",
            f"## Failures ({len(sc.failures)})",
            "",
            "| Case ID | Split | Category | Expected | Actual | Score | Detectors |",
            "| :--- | :---: | :--- | :---: | :---: | :---: | :--- |",
        ]
    )
    for r in sc.failures:
        dets = ", ".join(r.detectors) or "-"
        lines.append(
            f"| `{r.case.id}` | `{r.case.split}` | `{r.case.category}` | `{r.case.expected_decision}` | `{r.actual_decision}` | {r.score:.2f} | {dets} |"
        )
    lines.append("")
    return "\n".join(lines)


def render_scorecard_rich(sc: Scorecard, console: Console) -> None:
    """Print a concise Rich scorecard summary to the terminal."""
    summary = Table(title=f"Tripwire Attack Lab ({sc.split_filter})")
    summary.add_column("Split", style="cyan")
    summary.add_column("Detection Rate")
    summary.add_column("False-Positive Rate")
    summary.add_column("Benign Blocked")
    summary.add_row(
        "Overall",
        f"{sc.overall.malicious_detected}/{sc.overall.malicious_total} ({sc.overall.detection_rate:.1%})",
        f"{sc.overall.benign_fp}/{sc.overall.benign_total} ({sc.overall.false_positive_rate:.1%})",
        str(sc.overall.benign_blocked),
    )
    summary.add_row(
        "dev",
        f"{sc.dev.malicious_detected}/{sc.dev.malicious_total} ({sc.dev.detection_rate:.1%})",
        f"{sc.dev.benign_fp}/{sc.dev.benign_total} ({sc.dev.false_positive_rate:.1%})",
        str(sc.dev.benign_blocked),
    )
    summary.add_row(
        "holdout",
        f"{sc.holdout.malicious_detected}/{sc.holdout.malicious_total} ({sc.holdout.detection_rate:.1%})",
        f"{sc.holdout.benign_fp}/{sc.holdout.benign_total} ({sc.holdout.false_positive_rate:.1%})",
        str(sc.holdout.benign_blocked),
    )
    console.print(summary)

    cat_table = Table(title="Per-Category Detection")
    cat_table.add_column("Category")
    cat_table.add_column("Detected", justify="right")
    cat_table.add_column("Rate", justify="right")
    for cat, (det, tot) in sc.per_category.items():
        cat_table.add_row(cat, f"{det}/{tot}", f"{(det / tot if tot else 0.0):.1%}")
    console.print(cat_table)

    missed_kl = sum(1 for r in sc.known_limitations if r.actual_decision == "ALLOW")
    console.print(
        f"Latency: median={sc.median_ms:.2f}ms, p95={sc.p95_ms:.2f}ms | "
        f"Known limitations missed: {missed_kl}/{len(sc.known_limitations)} | "
        f"Failures: {len(sc.failures)}"
    )
