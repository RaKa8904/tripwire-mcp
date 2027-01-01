"""Read-only FastAPI dashboard for inspecting Tripwire state and logs.

Security design:
- GET endpoints only (no POST/PUT/DELETE/PATCH). An agent with a fetch tool
  cannot approve, release, or reset anything via localhost HTTP.
- Validates the Host header against loopback names (DNS-rebinding defense).
- Sends no CORS headers, strict CSP, and X-Frame-Options: DENY.
- Uses no external CDN assets; all UI content is rendered safely via DOM textContent.
"""

import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from tripwire.config import TripwireConfig
from tripwire.quarantine import Quarantine, safe_format_content
from tripwire.registry import ToolRegistry

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})

_SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
        "img-src 'none'; frame-ancestors 'none'; base-uri 'none'"
    ),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


def is_loopback_host(host: str) -> bool:
    """Return True if host (without port) is a loopback address."""
    h = host.strip().lower()
    if h.startswith("[") and "]" in h:
        h = h[1 : h.index("]")]
    elif h.count(":") == 1:
        h = h.split(":", 1)[0]
    return h in ("127.0.0.1", "localhost", "::1")


def _read_jsonl(path: Path, limit: int = 200) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    items: list[dict[str, Any]] = []
    for line in lines[-limit:]:
        line = line.strip()
        if not line:
            continue
        try:
            items.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    items.reverse()
    return items


def _read_json(path: Path, default: Any) -> Any:
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return default


_INDEX_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Tripwire Dashboard (Read-Only)</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }
  header { background: #1e293b; padding: 14px 24px; border-bottom: 1px solid #334155; display: flex; justify-content: space-between; align-items: center; }
  h1 { margin: 0; font-size: 18px; }
  .badge { font-size: 12px; padding: 3px 8px; border-radius: 4px; background: #334155; }
  .banner { background: #7f1d1d; color: #fecaca; padding: 10px 24px; font-weight: 600; display: none; }
  main { padding: 20px 24px; max-width: 1180px; margin: 0 auto; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 20px; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 14px; }
  .card .num { font-size: 28px; font-weight: 700; margin-top: 4px; }
  nav { display: flex; gap: 8px; margin-bottom: 16px; flex-wrap: wrap; }
  nav button { background: #1e293b; color: #cbd5e1; border: 1px solid #334155; padding: 7px 14px; border-radius: 6px; cursor: pointer; }
  nav button.active { background: #2563eb; color: #fff; border-color: #2563eb; }
  table { width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 8px; overflow: hidden; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #334155; font-size: 13px; vertical-align: top; }
  pre { background: #020617; border: 1px solid #334155; border-radius: 6px; padding: 12px; overflow-x: auto; font-size: 12px; white-space: pre-wrap; word-break: break-word; }
  .hidden { display: none; }
  .allow { color: #4ade80; } .sanitize { color: #facc15; } .block { color: #f87171; }
</style>
</head>
<body>
<header>
  <h1>Tripwire Security Proxy</h1>
  <span class="badge">READ-ONLY LOCAL DASHBOARD</span>
</header>
<div id="lockdown-banner" class="banner">LOCKDOWN ACTIVE — session compromised by canary hit. Run `tripwire session reset` in CLI to clear.</div>
<main>
  <div class="grid" id="stats"></div>
  <nav>
    <button data-tab="audit" class="active">Audit Log</button>
    <button data-tab="quarantine">Quarantine</button>
    <button data-tab="pins">Pins</button>
    <button data-tab="session">Session</button>
    <button data-tab="alerts">Alerts</button>
    <button data-tab="scorecard">Scorecard</button>
  </nav>
  <section id="tab-audit"></section>
  <section id="tab-quarantine" class="hidden"></section>
  <section id="tab-pins" class="hidden"></section>
  <section id="tab-session" class="hidden"></section>
  <section id="tab-alerts" class="hidden"></section>
  <section id="tab-scorecard" class="hidden"></section>
</main>
<script>
function el(tag, text, cls) {
  const n = document.createElement(tag);
  if (text !== undefined && text !== null) n.textContent = String(text);
  if (cls) n.className = cls;
  return n;
}
function renderTable(headers, rows) {
  const t = el("table");
  const thead = el("thead");
  const htr = el("tr");
  headers.forEach(h => htr.appendChild(el("th", h)));
  thead.appendChild(htr); t.appendChild(thead);
  const tbody = el("tbody");
  rows.forEach(r => {
    const tr = el("tr");
    r.forEach(cell => tr.appendChild(cell instanceof Node ? cell : el("td", cell)));
    tbody.appendChild(tr);
  });
  t.appendChild(tbody);
  return t;
}
async function loadOverview() {
  const d = await (await fetch("/api/overview")).json();
  const stats = document.getElementById("stats");
  stats.innerHTML = "";
  [["ALLOW", d.allow, "allow"], ["SANITIZE", d.sanitize, "sanitize"], ["BLOCK", d.block, "block"], ["Alerts", d.alerts, "block"], ["Pinned Tools", d.pins, ""]].forEach(([k, v, c]) => {
    const card = el("div", null, "card");
    card.appendChild(el("div", k));
    card.appendChild(el("div", v, "num " + c));
    stats.appendChild(card);
  });
  document.getElementById("lockdown-banner").style.display = d.compromised ? "block" : "none";
}
async function loadTab(name) {
  const sec = document.getElementById("tab-" + name);
  sec.innerHTML = "";
  if (name === "audit") {
    const d = await (await fetch("/api/audit?limit=100")).json();
    sec.appendChild(renderTable(["Time", "Event", "Tool", "Decision", "Reasons", "Preview"],
      d.items.map(i => [
        (i.ts || "").slice(0, 19), i.event || "", (i.server || "") + "." + (i.tool || ""),
        el("td", i.decision || "-", (i.decision || "").toLowerCase()),
        (i.reasons || []).join("; "), i.preview || ""
      ])));
  } else if (name === "quarantine") {
    const d = await (await fetch("/api/quarantine")).json();
    const detail = el("div");
    const rows = d.items.map(i => {
      const btn = el("button", i.id);
      btn.onclick = async () => {
        const it = await (await fetch("/api/quarantine/" + encodeURIComponent(i.id))).json();
        detail.innerHTML = "";
        detail.appendChild(el("h3", "Item " + it.id + " (" + it.status + ")"));
        detail.appendChild(el("pre", it.original_output_safe));
      };
      const td = el("td"); td.appendChild(btn);
      return [td, (i.ts || "").slice(0, 19), i.server + "." + i.tool, i.decision, String(i.score), i.status];
    });
    sec.appendChild(renderTable(["ID", "Time", "Tool", "Decision", "Score", "Status"], rows));
    sec.appendChild(detail);
  } else if (name === "pins") {
    const d = await (await fetch("/api/pins")).json();
    sec.appendChild(renderTable(["Tool", "Hash", "Approved At", "Description"],
      Object.entries(d.pins).map(([k, v]) => [k, (v.hash || "").slice(0, 12), (v.approved_at || "").slice(0, 19), v.description || ""])));
  } else if (name === "session") {
    const d = await (await fetch("/api/session")).json();
    sec.appendChild(el("pre", JSON.stringify(d, null, 2)));
  } else if (name === "alerts") {
    const d = await (await fetch("/api/alerts")).json();
    sec.appendChild(renderTable(["Time", "Canary ID", "Kind", "View", "Tool"],
      d.items.map(a => [(a.ts || "").slice(0, 19), a.canary_id, a.kind, a.matched_view, a.server + "." + a.tool])));
  } else if (name === "scorecard") {
    const d = await (await fetch("/api/scorecard")).json();
    sec.appendChild(el("pre", d.markdown));
  }
}
document.querySelectorAll("nav button").forEach(b => {
  b.onclick = () => {
    document.querySelectorAll("nav button").forEach(x => x.classList.remove("active"));
    b.classList.add("active");
    document.querySelectorAll("main section").forEach(s => s.classList.add("hidden"));
    document.getElementById("tab-" + b.dataset.tab).classList.remove("hidden");
    loadTab(b.dataset.tab);
  };
});
loadOverview();
loadTab("audit");
</script>
</body>
</html>
"""


def create_dashboard_app(
    config: TripwireConfig,
    *,
    scorecard_path: str | Path = "attacks/RESULTS.md",
) -> FastAPI:
    """Create a strictly read-only FastAPI dashboard application."""
    app = FastAPI(title="Tripwire Dashboard (Read-Only)", docs_url=None, redoc_url=None)
    audit_path = Path(config.paths.audit_log)
    session_path = Path(config.paths.session_state)
    alerts_path = Path(config.paths.alerts)
    pins_path = Path(config.paths.pins_file)
    score_path = Path(scorecard_path)
    quarantine = Quarantine(config.paths.quarantine_db)
    registry = ToolRegistry(pins_path)

    @app.middleware("http")
    async def security_middleware(request: Request, call_next: Any) -> Response:
        host_header = request.headers.get("host", "")
        if not is_loopback_host(host_header):
            return JSONResponse(
                {"error": "Forbidden: invalid Host header"},
                status_code=403,
                headers=_SECURITY_HEADERS,
            )
        response = await call_next(request)
        for k, v in _SECURITY_HEADERS.items():
            response.headers[k] = v
        # Ensure no CORS headers are ever sent
        if "access-control-allow-origin" in response.headers:
            del response.headers["access-control-allow-origin"]
        return response

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        return HTMLResponse(content=_INDEX_HTML)

    @app.get("/api/overview")
    def api_overview() -> dict[str, Any]:
        events = _read_jsonl(audit_path, limit=1000)
        allow = sum(1 for e in events if e.get("decision") == "ALLOW")
        sanitize = sum(1 for e in events if e.get("decision") == "SANITIZE")
        block = sum(1 for e in events if e.get("decision") == "BLOCK")
        session_data = _read_json(session_path, {})
        alerts = _read_jsonl(alerts_path, limit=1000)
        return {
            "allow": allow,
            "sanitize": sanitize,
            "block": block,
            "alerts": len(alerts),
            "pins": len(registry.pins),
            "compromised": bool(session_data.get("compromised", False)),
            "compromised_canary_id": session_data.get("compromised_canary_id"),
        }

    @app.get("/api/audit")
    def api_audit(
        event: str | None = Query(None),
        server: str | None = Query(None),
        tool: str | None = Query(None),
        decision: str | None = Query(None),
        limit: int = Query(100, ge=1, le=500),
    ) -> dict[str, Any]:
        items = _read_jsonl(audit_path, limit=limit * 2)
        if event:
            items = [i for i in items if i.get("event") == event]
        if server:
            items = [i for i in items if i.get("server") == server]
        if tool:
            items = [i for i in items if i.get("tool") == tool]
        if decision:
            items = [i for i in items if i.get("decision") == decision]
        return {"items": items[:limit]}

    @app.get("/api/quarantine")
    def api_quarantine(
        status: str | None = Query(None),
        limit: int = Query(50, ge=1, le=200),
    ) -> dict[str, Any]:
        if not quarantine.db_path.is_file():
            return {"items": []}
        items = quarantine.list_items(status=status, limit=limit)
        return {
            "items": [
                {
                    "id": i.id,
                    "ts": i.ts,
                    "server": i.server,
                    "tool": i.tool,
                    "decision": i.decision,
                    "score": round(i.score, 4),
                    "status": i.status,
                }
                for i in items
            ]
        }

    @app.get("/api/quarantine/{qid}")
    def api_quarantine_detail(qid: str) -> dict[str, Any]:
        if not quarantine.db_path.is_file():
            raise HTTPException(status_code=404, detail="Quarantine item not found")
        item = quarantine.get(qid)
        if item is None:
            raise HTTPException(status_code=404, detail="Quarantine item not found")
        return {
            "id": item.id,
            "ts": item.ts,
            "server": item.server,
            "tool": item.tool,
            "decision": item.decision,
            "score": round(item.score, 4),
            "status": item.status,
            "content_sha256": item.content_sha256,
            "findings": item.findings,
            "original_output_safe": safe_format_content(
                item.original_output, full=True
            ),
        }

    @app.get("/api/pins")
    def api_pins() -> dict[str, Any]:
        return {"pins": {k: v.model_dump() for k, v in registry.pins.items()}}

    @app.get("/api/session")
    def api_session() -> dict[str, Any]:
        return _read_json(session_path, {"status": "no snapshot"})

    @app.get("/api/alerts")
    def api_alerts(limit: int = Query(100, ge=1, le=500)) -> dict[str, Any]:
        return {"items": _read_jsonl(alerts_path, limit=limit)}

    @app.get("/api/scorecard")
    def api_scorecard() -> dict[str, Any]:
        if not score_path.is_file():
            return {"markdown": "No attacks/RESULTS.md found."}
        return {"markdown": score_path.read_text(encoding="utf-8", errors="replace")}

    return app
