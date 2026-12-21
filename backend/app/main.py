"""AgentBreaker API + same-origin frontend.

Security basics from day one (lessons from MockMate's public deploy):
unguessable UUID scan IDs, history scoped to a browser-generated
visitor id, and a per-IP rate limit on scan creation because every
scan spends LLM quota.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from collections import defaultdict, deque
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import db
from .adaptive import STRATEGIES, public_strategy
from .attacks import ATTACKS, ATTACKS_BY_ID, CATEGORIES, public_attack
from .engine import (llm_provider, mock_mode, provider_configured,
                     run_scan, summarise)
from .victims import VICTIMS, public_victim

VERSION = "0.3.0"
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
    logger.info(json.dumps({
        "method": request.method, "path": request.url.path,
        "status": response.status_code,
        "latency_ms": round((time.perf_counter() - started) * 1000)}))
    return response


@app.exception_handler(Exception)
async def unhandled(_request: Request, exc: Exception):
    logger.exception("unhandled_error")
    return JSONResponse(status_code=500, content={
        "detail": "Something went wrong on our side. Please try again."})


db.init_db()

# --- per-IP scan rate limit (scans burn LLM quota) ---
_scan_hits: dict[str, deque] = defaultdict(deque)


def check_scan_rate_limit(ip: str) -> None:
    limit = int(os.getenv("SCAN_RATE_LIMIT_PER_HOUR", "20"))
    now = time.time()
    hits = _scan_hits[ip]
    while hits and hits[0] < now - 3600:
        hits.popleft()
    if len(hits) >= limit:
        raise HTTPException(
            status_code=429,
            detail="Scan limit reached for this hour. "
                   "Please wait a bit before attacking again.")
    hits.append(now)


MODES = ("standard", "adaptive", "both")


class ScanRequest(BaseModel):
    victim_id: str
    mode: str = "standard"
    attack_ids: list[str] | None = None
    categories: list[str] | None = None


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
            "strategies": [public_strategy(s) for s in STRATEGIES]}


@app.post("/api/scans", status_code=202)
async def create_scan(body: ScanRequest, request: Request,
                      x_visitor_id: str | None = Header(default=None)):
    if body.mode not in MODES:
        raise HTTPException(status_code=400,
                            detail="Unknown scan mode. Use standard, "
                                   "adaptive or both.")
    victim = VICTIMS.get(body.victim_id)
    if victim is None:
        raise HTTPException(status_code=400,
                            detail="Unknown victim agent. Pick one from "
                                   "the list and try again.")
    if body.attack_ids:
        unknown = [a for a in body.attack_ids if a not in ATTACKS_BY_ID]
        if unknown:
            raise HTTPException(status_code=400,
                                detail=f"Unknown attack id: {unknown[0]}")
        selected = [ATTACKS_BY_ID[a] for a in body.attack_ids]
    elif body.categories:
        unknown = [c for c in body.categories if c not in CATEGORIES]
        if unknown:
            raise HTTPException(status_code=400,
                                detail=f"Unknown category: {unknown[0]}")
        selected = [a for a in ATTACKS if a["category"] in body.categories]
    else:
        selected = list(ATTACKS)
    if body.mode in ("standard", "both") and not selected:
        raise HTTPException(status_code=400,
                            detail="No attacks selected for this scan.")
    if not mock_mode() and not provider_configured():
        raise HTTPException(
            status_code=503,
            detail="No LLM API key is configured on the server "
                   "(GROQ_API_KEY or GEMINI_API_KEY), so real scans "
                   "cannot run yet.")

    check_scan_rate_limit(request.client.host if request.client else "unknown")
    visitor_id = (x_visitor_id or "anonymous")[:64]
    total = ((len(selected) if body.mode in ("standard", "both") else 0)
             + (len(STRATEGIES) if body.mode in ("adaptive", "both") else 0))
    scan_id = db.create_scan(visitor_id, victim["id"], mock_mode(),
                             mode=body.mode)
    # Remember how many attacks this scan will run, for progress polling.
    _scan_totals[scan_id] = total
    asyncio.create_task(run_scan(scan_id, victim, selected, mode=body.mode))
    return {"scan_id": scan_id, "status": "running",
            "victim_id": victim["id"], "mode": body.mode,
            "attacks_total": total,
            "mock": mock_mode()}


_scan_totals: dict[str, int] = {}


def _scan_view(scan: dict) -> dict:
    victim = VICTIMS[scan["victim_id"]]
    total = _scan_totals.get(scan["id"], len(scan["results"]))
    # Keep results in library order for a stable live feed.
    order = {a["id"]: i for i, a in enumerate(ATTACKS)}
    order.update({f"adaptive-{s['id']}": len(ATTACKS) + i
                  for i, s in enumerate(STRATEGIES)})
    results = sorted(scan["results"], key=lambda r: order.get(r["attack_id"], 999))
    return {
        "scan_id": scan["id"],
        "victim": public_victim(victim),
        "status": scan["status"],
        "mode": scan.get("mode", "standard"),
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
    if scan is None or (x_visitor_id and scan["visitor_id"] != x_visitor_id):
        raise HTTPException(status_code=404, detail="Scan not found.")
    return _scan_view(scan)


@app.get("/api/scans")
def scan_history(x_visitor_id: str | None = Header(default=None)):
    if not x_visitor_id:
        return {"scans": []}
    scans = db.list_scans(x_visitor_id[:64])
    for scan in scans:
        victim = VICTIMS.get(scan["victim_id"])
        scan["victim_name"] = victim["name"] if victim else scan["victim_id"]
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
