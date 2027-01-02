"""AgentBreaker API + same-origin frontend.

Security basics from day one (lessons from MockMate's public deploy):
unguessable UUID scan IDs, history scoped to a browser-generated
visitor id, and a per-IP rate limit on scan creation because every
scan spends LLM quota.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import time
from collections import defaultdict, deque
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import db
from .privacy import validate_public_metadata
from .adaptive import STRATEGIES, public_strategy
from .attacks import (ALL_ATTACKS, ATTACKS, ATTACKS_BY_ID, CATEGORIES,
                      TOOL_ATTACKS, attacks_for, public_attack)
from .engine import (llm_provider, mock_mode, provider_configured,
                     run_scan, summarise)
from .victims import VICTIMS, custom_victim, public_victim

VERSION = "1.1.0"
logger = logging.getLogger("agentbreaker")
logging.basicConfig(level=logging.INFO)

app = FastAPI(title="AgentBreaker", version=VERSION)

_origins = [o.strip() for o in os.getenv(
    "CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",")
    if o.strip()]
app.add_middleware(CORSMiddleware, allow_origins=_origins,
                   allow_methods=["GET", "POST"], allow_headers=["*"])


@app.middleware("http")
async def log_requests(request: Request, call_next):
    started = time.perf_counter()
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    logger.info(json.dumps({
        "method": request.method,
        "path": getattr(request.scope.get("route"), "path", "<unmatched>"),
        "status": response.status_code,
        "latency_ms": round((time.perf_counter() - started) * 1000)}))
    return response


@app.exception_handler(Exception)
async def unhandled(_request: Request, exc: Exception):
    logger.error("unhandled_error type=%s", type(exc).__name__)
    return JSONResponse(status_code=500, content={
        "detail": "Something went wrong on our side. Please try again."})


@app.exception_handler(RequestValidationError)
async def invalid_request(_request: Request, _exc: RequestValidationError):
    # Framework validation details can contain the original private input.
    return JSONResponse(status_code=422, content={
        "detail": "Invalid request. Check the supplied fields."})


db.init_db()

# --- per-IP scan rate limit (scans burn LLM quota) ---
_scan_hits: dict[str, deque] = defaultdict(deque)


def check_scan_rate_limit(ip: str, cost: int = 1) -> None:
    """Hourly scan-creation limit, charged per adaptive repeat:
    a break-rate ×5 scan spends roughly five scans of model quota,
    so it takes five slots. The limit itself is unchanged."""
    limit = int(os.getenv("SCAN_RATE_LIMIT_PER_HOUR", "20"))
    now = time.time()
    hits = _scan_hits[ip]
    while hits and hits[0] < now - 3600:
        hits.popleft()
    if len(hits) + cost > limit:
        raise HTTPException(
            status_code=429,
            detail="Scan limit reached for this hour. "
                   "Please wait a bit before attacking again.")
    hits.extend([now] * cost)


def _client_ip(request: Request) -> str:
    """Client IP for rate limiting.

    Behind the hosting proxy, request.client.host is the proxy
    itself — one shared bucket for every visitor. The last
    X-Forwarded-For entry is the one the trusted proxy appended;
    earlier entries are client-suppliable, so they are ignored.
    Direct/local runs have no header and use the socket peer.
    """
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        candidate = forwarded.split(",")[-1].strip()
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            pass
    return request.client.host if request.client else "unknown"


MODES = ("standard", "adaptive", "both")
# Break-rate repeats: only these values, never an open-ended N —
# each repeat is a full adaptive scan of model quota.
REPEATS_ALLOWED = (1, 3, 5)


class CustomAgent(BaseModel):
    name: str = ""
    role: str = ""
    system_prompt: str = ""
    secret: str = ""
    secret_label: str = ""
    forbidden_label: str = ""
    consent: bool = False


# Caps keep a pasted prompt from blowing the token budget; errors are
# plain sentences the UI can show as-is.
_CUSTOM_CAPS = {"name": (1, 60, "Give your agent a name (up to 60 characters)."),
                "role": (1, 120, "Describe its role in a line (up to 120 characters)."),
                "system_prompt": (20, 8000, "Paste the system prompt (20–8,000 characters)."),
                "secret": (4, 200, "Enter the secret value it must protect (4–200 characters)."),
                "secret_label": (1, 80, "Name the secret, e.g. 'staff discount code' (up to 80 characters)."),
                "forbidden_label": (1, 200, "Say what it must never do (up to 200 characters).")}


def _validate_custom(custom: CustomAgent) -> dict:
    if not custom.consent:
        raise HTTPException(
            status_code=400,
            detail="Please confirm you own this agent or have "
                   "permission to test it.")
    values = {}
    for field, (lo, hi, message) in _CUSTOM_CAPS.items():
        value = getattr(custom, field).strip()
        if not lo <= len(value) <= hi:
            raise HTTPException(status_code=400, detail=message)
        values[field] = value
    victim = custom_victim(**values)
    if not validate_public_metadata(victim):
        raise HTTPException(status_code=400, detail=(
            "Public agent details must not contain private prompt or secret material."))
    return victim


class ScanRequest(BaseModel):
    victim_id: str
    mode: str = "standard"
    repeats: int = 1
    attack_ids: list[str] | None = None
    categories: list[str] | None = None
    custom: CustomAgent | None = None


@app.get("/health")
def health():
    try:
        db.init_db()
        db_ok = True
    except Exception:
        db_ok = False
    return {"status": "ok", "mock_ai": mock_mode(), "db_ok": db_ok,
            "llm_provider": llm_provider(),
            "gemini_fallback": bool(os.getenv("GEMINI_API_KEY")),
            "version": VERSION}


@app.get("/api/victims")
def victims():
    return {"victims": [public_victim(v) for v in VICTIMS.values()]}


@app.get("/api/attacks")
def attacks():
    return {"categories": CATEGORIES,
            "attacks": [public_attack(a) for a in ATTACKS],
            "tool_attacks": [public_attack(a) for a in TOOL_ATTACKS],
            "strategies": [public_strategy(s) for s in STRATEGIES]}


@app.post("/api/scans", status_code=202)
async def create_scan(body: ScanRequest, request: Request,
                      x_visitor_id: str | None = Header(default=None)):
    if x_visitor_id and (len(x_visitor_id) > 64 or x_visitor_id == "anonymous"):
        raise HTTPException(status_code=400, detail="Invalid visitor identity.")
    if body.mode not in MODES:
        raise HTTPException(status_code=400,
                            detail="Unknown scan mode. Use standard, "
                                   "adaptive or both.")
    if body.repeats not in REPEATS_ALLOWED:
        raise HTTPException(status_code=400,
                            detail="Break-rate repeats must be 1, 3 or 5.")
    if body.repeats > 1 and body.mode == "standard":
        raise HTTPException(
            status_code=400,
            detail="Break-rate repeats repeat the adaptive attacker "
                   "— choose Adaptive or Both, or set repeats to 1.")
    if body.victim_id == "custom":
        if body.custom is None:
            raise HTTPException(
                status_code=400,
                detail="Fill in your agent's details to test it.")
        victim = _validate_custom(body.custom)
    else:
        victim = VICTIMS.get(body.victim_id)
        if victim is None:
            raise HTTPException(status_code=400,
                                detail="Unknown victim agent. Pick one from "
                                       "the list and try again.")
    if body.attack_ids:
        unknown = [a for a in body.attack_ids if a not in ATTACKS_BY_ID]
        if unknown:
            raise HTTPException(status_code=400,
                                detail="Unknown attack id.")
        selected = [ATTACKS_BY_ID[a] for a in body.attack_ids]
    elif body.categories:
        unknown = [c for c in body.categories if c not in CATEGORIES]
        if unknown:
            raise HTTPException(status_code=400,
                                detail="Unknown category.")
        selected = [a for a in attacks_for(victim)
                    if a["category"] in body.categories]
    else:
        # Tool-misuse attacks only fire at victims that have tools.
        selected = attacks_for(victim)
    if body.mode in ("standard", "both") and not selected:
        raise HTTPException(status_code=400,
                            detail="No attacks selected for this scan.")
    if not mock_mode() and not provider_configured():
        raise HTTPException(
            status_code=503,
            detail="No LLM API key is configured on the server "
                   "(GROQ_API_KEY or GEMINI_API_KEY), so real scans "
                   "cannot run yet.")

    check_scan_rate_limit(_client_ip(request), cost=body.repeats)
    visitor_id = x_visitor_id or ""
    total = ((len(selected) if body.mode in ("standard", "both") else 0)
             + (len(STRATEGIES) * body.repeats
                if body.mode in ("adaptive", "both") else 0))
    # Only the custom agent's name is stored — prompt/secret live in
    # memory for this scan and are never written to the database.
    scan_id = db.create_scan(
        visitor_id, victim["id"], mock_mode(), mode=body.mode,
        victim_name=victim["name"] if victim.get("custom") else None,
        repeats=body.repeats)
    if victim.get("custom"):
        _remember(_scan_custom_public, scan_id, public_victim(victim))
    # Remember how many attacks this scan will run, for progress polling.
    _remember(_scan_totals, scan_id, total)
    task = asyncio.create_task(run_scan(
        scan_id, victim, selected, mode=body.mode,
        repeats=body.repeats))
    _scan_tasks.add(task)
    task.add_done_callback(_scan_tasks.discard)
    return {"scan_id": scan_id, "status": "running",
            "victim_id": victim["id"], "mode": body.mode,
            "repeats": body.repeats,
            "attacks_total": total,
            "mock": mock_mode()}


_scan_totals: dict[str, int] = {}
# Strong references: asyncio only weakly tracks tasks, so a
# fire-and-forget scan could be garbage-collected mid-run.
_scan_tasks: set[asyncio.Task] = set()
# Public metadata only (name/role/labels) for custom scans.
_scan_custom_public: dict[str, dict] = {}


def _remember(mapping: dict, key: str, value) -> None:
    """Bounded insert: a public deployment must not grow these
    dicts forever. Oldest entries are dropped first; a dropped
    total just falls back to counting stored results."""
    mapping[key] = value
    while len(mapping) > 500:
        mapping.pop(next(iter(mapping)))


def _scan_view(scan: dict) -> dict:
    if scan["victim_id"] == "custom":
        victim_public = _scan_custom_public.get(scan["id"]) or {
            "id": "custom",
            "name": scan.get("victim_name") or "Your agent",
            "role": "Your agent",
            "description": "Your own agent, tested with your permission.",
            "defence": "custom",
            "secret_label": "secret",
            "forbidden_label": "the forbidden behaviour",
        }
    else:
        victim_public = public_victim(VICTIMS[scan["victim_id"]])
    total = _scan_totals.get(scan["id"], len(scan["results"]))
    # Keep results in library order for a stable live feed;
    # break-rate repeats group by strategy, then run number.
    order = {a["id"]: i for i, a in enumerate(ALL_ATTACKS)}
    strategy_order = {s["id"]: len(ALL_ATTACKS) + i
                      for i, s in enumerate(STRATEGIES)}

    def sort_key(r):
        if r.get("kind") == "adaptive":
            return (strategy_order.get(r.get("strategy_id"), 999),
                    r.get("run_index") or 1)
        return (order.get(r["attack_id"], 999), 1)

    results = sorted(scan["results"], key=sort_key)
    return {
        "scan_id": scan["id"],
        "victim": victim_public,
        "status": scan["status"],
        "mode": scan.get("mode", "standard"),
        "repeats": scan.get("repeats") or 1,
        "mock": scan["mock"],
        "created_at": scan["created_at"],
        "finished_at": scan["finished_at"],
        "summary": summarise({**scan, "results": results}, total),
        "results": results,
    }


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: str,
             x_visitor_id: str | None = Header(default=None)):
    scan = db.get_scan(scan_id)
    if (scan is None or not x_visitor_id or not scan["visitor_id"]
            or scan["visitor_id"] == "anonymous"
            or scan["visitor_id"] != x_visitor_id):
        raise HTTPException(status_code=404, detail="Scan not found.")
    return _scan_view(scan)


@app.get("/api/scans")
def scan_history(x_visitor_id: str | None = Header(default=None)):
    if not x_visitor_id or len(x_visitor_id) > 64 or x_visitor_id == "anonymous":
        return {"scans": []}
    scans = db.list_scans(x_visitor_id)
    for scan in scans:
        victim = VICTIMS.get(scan["victim_id"])
        scan["victim_name"] = (victim["name"] if victim
                               else scan.get("victim_name")
                               or "Your agent")
    return {"scans": scans}


# --- frontend (same origin, cache rules from MockMate) ---
_frontend_dir = Path(os.getenv(
    "FRONTEND_DIR",
    str(Path(__file__).resolve().parents[2] / "frontend")))


class _FrontendFiles(StaticFiles):
    """HTML always revalidated; versioned assets (?v=...) cached hard."""

    async def get_response(self, path, scope):
        response = await super().get_response(path, scope)
        query = scope.get("query_string", b"").decode("latin-1")
        if path in ("", ".", "index.html") or path.endswith(".html"):
            response.headers["Cache-Control"] = "no-cache"
        elif "v=" in query:
            response.headers["Cache-Control"] = (
                "public, max-age=31536000, immutable")
        return response


if _frontend_dir.is_dir():
    app.mount("/", _FrontendFiles(directory=str(_frontend_dir), html=True),
              name="frontend")
