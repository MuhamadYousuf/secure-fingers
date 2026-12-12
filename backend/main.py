"""Thumb Ledger API: FastAPI app serving the API and the three web screens.

Run locally:  .venv/Scripts/python -m uvicorn main:app --reload --port 8080   (from backend/)
State is in memory. On Cloud Run deploy with --max-instances=1; on Vercel it runs as a
single Fluid Function — see README "Deploy to Vercel" for the serverless caveats.
"""
import asyncio
import base64
import hashlib
import hmac
import json
import os
import random
import re
import secrets
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.responses import FileResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from webauthn import (generate_authentication_options, generate_registration_options,
                      options_to_json, verify_authentication_response, verify_registration_response)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (AuthenticatorAttachment, AuthenticatorSelectionCriteria,
                                      PublicKeyCredentialDescriptor, ResidentKeyRequirement,
                                      UserVerificationRequirement)

try:  # Vercel loads this as the module backend.main; locally it runs as plain main.
    from .risk import device_velocity, haversine_km, policy, score_event
except ImportError:  # uvicorn main:app from backend/, and pytest
    from risk import device_velocity, haversine_km, policy, score_event

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / ".env")
DATA = Path(os.environ.get("DATA_DIR", ROOT.parent / "data"))
WEB = Path(os.environ.get("WEB_DIR", ROOT.parent / "web"))
# Vercel bundles the repo but may run from a different working directory.
if not (DATA / "meta.json").exists():
    DATA = Path("data").resolve()
if not (WEB / "home" / "index.html").exists():
    WEB = Path("web").resolve()
PKT = timezone(timedelta(hours=5))
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")      # guards operator screens. Unset = open locally, fail-closed when hosted.
ALERT_TIMEOUT = int(os.environ.get("ALERT_TIMEOUT", "90"))  # seconds before an unanswered alert is auto-blocked
MAX_SUBS, MAX_CITIZENS = 200, 5000
# Per-process identity. State lives in memory, so a new id means every registration,
# alert and case was wiped (e.g. Vercel recycled the instance). Not a secret.
INSTANCE_ID = uuid.uuid4().hex[:12]
STARTED_AT = datetime.now(PKT).isoformat(timespec="seconds")

app = FastAPI(title="Thumb Ledger", docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    # Serverless functions may be suspended before an asyncio timer fires. Expire
    # overdue alerts on the next request instead of relying only on _expire_alert().
    try:
        expire_due_alerts()
    except Exception:
        pass
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "camera=(self), microphone=(), geolocation=(self)"
    return resp


@app.exception_handler(ValueError)
async def bad_value(request: Request, exc: ValueError):
    return JSONResponse({"detail": "Bad request"}, status_code=400)


# ------------------------------------------------------------------ state
def load(name):
    return json.loads((DATA / (name + ".json")).read_text(encoding="utf-8"))


S = {}


def rebase_seed(at=None):
    """Move the seeded history to end today, so the 96 h fraud windows still see the 2021-style ring on any date.
    Whole days only, so every scan keeps its time of day. Scans that would be later than now move back one more day."""
    at = at or datetime.now(PKT)
    times = {e["event_id"]: datetime.fromisoformat(e["ts"]) for e in S["events"]}
    days = (at.date() - max(times.values()).astimezone(PKT).date()).days

    def shift(t):
        t += timedelta(days=days)
        return (t - timedelta(days=1) if t > at else t).isoformat()

    for e in S["events"]:
        e["ts"] = shift(times[e["event_id"]])
    for s in S["sims"]:
        s["issued_at"] = shift(datetime.fromisoformat(s["issued_at"]))
    S["meta"]["generated_at"] = shift(datetime.fromisoformat(S["meta"]["generated_at"]))


def reset_state(at=None):
    S["meta"] = load("meta")
    S["citizens"] = {c["cnic"]: c for c in load("citizens")}
    S["devices"] = {d["device_id"]: d for d in load("devices")}
    S["events"] = load("events")
    S["sims"] = load("sims")
    rebase_seed(at)
    S["by_device"] = defaultdict(list)
    for e in S["events"]:
        e.setdefault("decision", "ALLOW")
        S["by_device"][e["device_id"]].append(e)
    # Score history with the same engine: shows what Fraud Radar would have caught before anyone was protected.
    for e in S["events"]:
        if "risk_score" not in e:
            sc, rs, sig = score_event(e, S["citizens"].get(e["cnic"], {"home_latlng": e["latlng"]}), S["devices"][e["device_id"]],
                                      S["by_device"], datetime.fromisoformat(e["ts"]))
            e.update(risk_score=sc, reasons=rs, policy=policy(sc))
    S["credentials"] = {}     # cnic -> {id, public_key, sign_count}
    S["challenges"] = {}      # key -> challenge bytes
    S["alerts"] = {}          # alert_id -> alert
    S["cases"] = {}
    S["reports"] = {}         # event_id -> NCCIA complaint (simulated)
    S["last_registered"] = None
    S["investigating"] = set()
    S["agent_log"], S["agent_state"] = [], {"status": "idle"}


reset_state()
SUBS = []  # (queue, channel)


def broadcast(msg, cnic=None):
    """Send to the console/terminal channel always, and to a citizen's phone if cnic given."""
    data = json.dumps(msg, default=str)
    for q, ch in list(SUBS):
        if ch == "console" or (cnic and ch == cnic):
            q.put_nowait(data)


def now():
    return datetime.now(PKT)


CNIC_RE = re.compile(r"^\d{5}-\d{7}-\d$")
PURPOSES = {"SIM", "bank", "wallet", "key_change"}


def valid_cnic(cnic):
    cnic = cnic.strip() if isinstance(cnic, str) else ""
    if not CNIC_RE.match(cnic):
        raise HTTPException(400, "Invalid CNIC format")
    return cnic


async def body_of(request: Request) -> dict:
    try:
        b = await request.json()
    except Exception:
        raise HTTPException(400, "Body must be JSON")
    if not isinstance(b, dict):
        raise HTTPException(400, "Body must be a JSON object")
    return b


def hosted():
    """True when running on a managed platform where an unset operator key must fail closed."""
    return bool(os.environ.get("K_SERVICE") or os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV"))


def require_admin(request: Request):
    """Operator screens (console, terminal) need ADMIN_TOKEN, sent only as a header (never in URLs, which get logged)."""
    if not ADMIN_TOKEN:
        if hosted():
            raise HTTPException(503, "Operator key not configured on the server")
        return
    got = request.headers.get("x-admin-token", "")
    if not got or not secrets.compare_digest(got, ADMIN_TOKEN):
        raise HTTPException(401, "Operator key required")


# Stream tickets are self-contained HMAC tokens, so a ticket minted by one function
# instance is accepted by any other (Cloud Run max-instances>1, Vercel Fluid, etc.).
STREAM_SECRET = os.environ.get("STREAM_SECRET") or ADMIN_TOKEN or secrets.token_hex(24)


def make_ticket(channel, ttl=30):
    payload = base64.urlsafe_b64encode(json.dumps({
        "c": channel, "e": int((now() + timedelta(seconds=ttl)).timestamp())
    }).encode()).decode().rstrip("=")
    sig = hmac.new(STREAM_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()[:16]
    return payload + "." + sig


USED_TICKETS = {}  # ticket -> expiry; single-use within an instance (self-contained tokens work across instances)


def consume_ticket(ticket, channel):
    """Verify signature/expiry/channel and burn the ticket, as the old in-memory tickets did."""
    try:
        payload, sig = ticket.rsplit(".", 1)
        want = hmac.new(STREAM_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()[:16]
        if not hmac.compare_digest(want, sig):
            return False
        d = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        exp = d.get("e", 0)
        if exp < int(now().timestamp()):
            return False
        t = int(now().timestamp())
        for k, v in list(USED_TICKETS.items()):
            if v < t:
                del USED_TICKETS[k]
        if ticket in USED_TICKETS:
            return False
        USED_TICKETS[ticket] = exp
        return d.get("c") == channel
    except Exception:
        return False


# Registration tokens are self-contained too. Memory is per instance, so a phone whose request lands on a new or
# second instance would be unknown there; its signed token carries what that instance needs to restore it.
# This only works across instances when STREAM_SECRET or ADMIN_TOKEN is set (otherwise each has a random secret).
OWNER_TOKEN_DAYS = 7


def _owner_sig(payload):
    return hmac.new(STREAM_SECRET.encode(), b"owner:" + payload.encode(), hashlib.sha256).hexdigest()


def make_owner_token(cnic):
    c, cred = S["citizens"][cnic], S["credentials"].get(cnic)
    d = {"cnic": cnic, "name": c["name"], "city": c["home_city"], "loc": c.get("phone_latlng"),
         "exp": int((now() + timedelta(days=OWNER_TOKEN_DAYS)).timestamp()), "n": secrets.token_urlsafe(12)}
    if cred:
        d["cred"] = [bytes_to_base64url(cred["id"]), bytes_to_base64url(cred["public_key"]), cred["sign_count"]]
    payload = bytes_to_base64url(json.dumps(d, separators=(",", ":")).encode())
    return payload + "." + _owner_sig(payload)


def restore_owner(cnic, token):
    """Re-create a registration this instance does not know, from the phone's own signed token. Never replaces one."""
    if not token or S["citizens"].get(cnic, {}).get("registered"):
        return
    payload, _, sig = token.rpartition(".")
    if not payload or not hmac.compare_digest(_owner_sig(payload).encode(), sig.encode()):
        return
    d = json.loads(base64url_to_bytes(payload))   # signed by us, so the contents are trusted from here on
    if d["cnic"] != cnic or d["exp"] < now().timestamp():
        return
    c = upsert_citizen(cnic, d["name"], d["city"], d["loc"])
    if d.get("cred"):
        cid, key, count = d["cred"]
        S["credentials"][cnic] = {"id": base64url_to_bytes(cid), "public_key": base64url_to_bytes(key), "sign_count": count}
    c.update(registered=True, passkey=bool(d.get("cred")), token=token)
    S["last_registered"] = S["last_registered"] or cnic


def is_admin(request: Request):
    try:
        require_admin(request)
        return True
    except HTTPException:
        return False


def clean_profile(body):
    cities = S["meta"]["cities"]
    city = body.get("home_city") or "Karachi"
    if city not in cities:
        raise HTTPException(400, "Unknown home city")
    name = re.sub(r"[\x00-\x1f<>]", "", str(body.get("name") or "Citizen")).strip()[:60] or "Citizen"
    loc = None
    if body.get("lat") is not None or body.get("lng") is not None:
        try:
            lat, lng = float(body.get("lat")), float(body.get("lng"))
        except (TypeError, ValueError):
            raise HTTPException(400, "Invalid location")
        if not (-90 <= lat <= 90 and -180 <= lng <= 180):
            raise HTTPException(400, "Invalid location")
        loc = [lat, lng]
    return name, city, loc


def upsert_citizen(cnic, name, city, loc):
    if cnic not in S["citizens"]:
        if len(S["citizens"]) >= MAX_CITIZENS:
            raise HTTPException(429, "Registration capacity reached")
        S["citizens"][cnic] = {"cnic": cnic, "name": name, "home_city": city,
                               "home_latlng": S["meta"]["cities"][city], "registered": False}
    c = S["citizens"][cnic]
    c["name"] = name
    if loc:
        c["phone_latlng"] = loc
    return c


def guard_new_registration(cnic):
    """A CNIC that already has a passkey can only get a new key through the guarded key_change flow."""
    if cnic in S["credentials"] or S["citizens"].get(cnic, {}).get("registered"):
        raise HTTPException(409, "This CNIC is already protected. Key replacement requires the owner's approval.")


def origin_and_rp(request: Request):
    proto = request.headers.get("x-forwarded-proto", request.url.scheme)
    host = request.headers.get("x-forwarded-host", request.headers.get("host", request.url.netloc))
    return "%s://%s" % (proto, host), host.split(":")[0]


# ------------------------------------------------------------------ pages
@app.get("/")
def root():
    return FileResponse(WEB / "home" / "index.html")


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return FileResponse(WEB / "static" / "favicon.svg", media_type="image/svg+xml")


app.mount("/app", StaticFiles(directory=WEB / "app", html=True), name="app")
app.mount("/terminal", StaticFiles(directory=WEB / "terminal", html=True), name="terminal")
app.mount("/console", StaticFiles(directory=WEB / "console", html=True), name="console")
app.mount("/static", StaticFiles(directory=WEB / "static"), name="static")


# ------------------------------------------------------------------ meta / stream
@app.get("/api/meta")
def meta(request: Request):
    devs = sorted(S["devices"].values(), key=lambda d: (d["device_id"] != S["meta"]["gang_device"], d["city"]))
    return {"gang_device": S["meta"]["gang_device"], "cities": S["meta"]["cities"],
            "devices": [{k: d[k] for k in ("device_id", "city", "franchise_name", "operator", "latlng", "status")} for d in devs],
            "last_registered": S["last_registered"] if is_admin(request) else None,
            "operator_locked": bool(ADMIN_TOKEN), "alert_timeout": ALERT_TIMEOUT,
            "maps_key": os.environ.get("MAPS_API_KEY", ""),
            "instance_id": INSTANCE_ID, "started_at": STARTED_AT}


@app.post("/api/stream-ticket")
async def stream_ticket(request: Request):
    """EventSource can't send headers, so trade the header credential for a single-use 30 s ticket for one channel."""
    body = await body_of(request)
    channel = body.get("channel")
    if channel == "console":
        require_admin(request)
    else:
        channel = valid_cnic(channel)
        require_owner(channel, request.headers.get("x-tl-token"))
    return {"ticket": make_ticket(channel)}


@app.get("/api/stream")
async def stream(request: Request, channel: str = "console", ticket: str = ""):
    if not ticket or not consume_ticket(ticket, channel):
        raise HTTPException(401 if channel == "console" else 403, "Valid stream ticket required")
    if len(SUBS) >= MAX_SUBS:
        raise HTTPException(503, "Too many live connections")
    q = asyncio.Queue()
    sub = (q, channel)
    SUBS.append(sub)

    async def gen():
        try:
            yield "data: %s\n\n" % json.dumps({"type": "hello"})
            while True:
                if await request.is_disconnected():
                    break
                try:
                    data = await asyncio.wait_for(q.get(), timeout=15)
                    yield "data: %s\n\n" % data
                except asyncio.TimeoutError:
                    yield ": ping\n\n"
        finally:
            SUBS.remove(sub)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/api/console/snapshot")
def snapshot(request: Request):
    require_admin(request)
    recent = [e for e in S["events"][-60:]][::-1]
    flagged = [e for e in S["events"] if e.get("risk_score", 0) >= 30][-30:][::-1]
    return {"recent": recent, "flagged": flagged, "devices": list(S["devices"].values()),
            "counts": {"events": len(S["events"]), "registered": sum(1 for c in S["citizens"].values() if c.get("registered")),
                       "sims_blocked": sum(1 for s in S["sims"] if s["status"] == "blocked")},
            "cases": list(S["cases"].values()), "watchlist": watchlist(),
            "agent_log": S["agent_log"][-200:], "agent_state": S["agent_state"]}


@app.get("/api/console/event/{event_id}")
def event_status(event_id: str, request: Request):
    """Operator: the current decision for one scan, so the terminal can catch up after a live-feed gap."""
    require_admin(request)
    ev = next((e for e in reversed(S["events"]) if e["event_id"] == event_id), None)
    if not ev:
        raise HTTPException(404, "Unknown event")
    alert = S["alerts"].get(ev.get("alert_id") or "")
    return {"event_id": ev["event_id"], "decision": ev.get("decision"), "signed": bool(ev.get("signed")),
            "alert_status": alert["status"] if alert else None}


@app.get("/api/console/replay")
def replay(request: Request):
    """The 2021-style attack, scan by scan, plus when Thumb Ledger would have stopped it at different adoption rates."""
    require_admin(request)
    import hashlib
    gang = S["meta"]["gang_device"]
    evs = sorted(S["by_device"].get(gang, []), key=lambda e: e["ts"])
    evs = [e for e in evs if not e.get("live")]
    cities = S["meta"]["cities"]
    out = [{"ts": e["ts"], "home": S["citizens"].get(e["cnic"], {}).get("home_city", "Karachi"),
            "risk": e.get("risk_score", 0)} for e in evs]
    for o in out:
        o["latlng"] = cities.get(o["home"], cities["Karachi"])
    protected = lambda cnic, pct: int(hashlib.sha256(cnic.encode()).hexdigest(), 16) % 100 < pct
    stops = {}
    for pct in (1, 5, 20):
        idx = next((i for i, e in enumerate(evs) if protected(e["cnic"], pct)), None)
        stops[pct] = {"stopped_at_scan": None if idx is None else idx + 1,
                      "sims_prevented": 0 if idx is None else len(evs) - idx}
    d = S["devices"][gang]
    return {"device": {"device_id": gang, "latlng": d["latlng"], "franchise": d["franchise_name"], "city": d["city"]},
            "events": out, "stops": stops,
            "radar_flagged": sum(1 for e in evs if e.get("risk_score", 0) > 70)}


def watchlist(n=6):
    """Devices ranked by how many districts' CNICs they verified in 4 days (franchises serve one area; gangs serve all)."""
    rows = []
    for d_id, evs in S["by_device"].items():
        if not evs:
            continue
        latest = max(datetime.fromisoformat(e["ts"]) for e in evs)
        cn, dist = device_velocity(S["by_device"], d_id, latest)
        night = sum(1 for e in evs if datetime.fromisoformat(e["ts"]).hour < 6)
        d = S["devices"][d_id]
        rows.append({"device_id": d_id, "city": d["city"], "franchise": d["franchise_name"], "cnics_96h": cn,
                     "districts": dist, "night_pct": round(100 * night / len(evs)), "status": d.get("status", "active")})
    rows.sort(key=lambda r: (r["districts"], r["night_pct"], r["cnics_96h"]), reverse=True)
    return rows[:n]


# ------------------------------------------------------------------ registration (passkey)
@app.post("/api/register/options")
async def register_options(request: Request):
    body = await body_of(request)
    cnic = valid_cnic(body.get("cnic"))
    guard_new_registration(cnic)
    name, city, loc = clean_profile(body)
    upsert_citizen(cnic, name, city, loc)
    _, rp_id = origin_and_rp(request)
    opts = generate_registration_options(
        rp_id=rp_id, rp_name="Thumb Ledger", user_name=cnic, user_display_name=name,
        user_id=cnic.encode(),
        authenticator_selection=AuthenticatorSelectionCriteria(
            authenticator_attachment=AuthenticatorAttachment.PLATFORM,
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.REQUIRED))
    S["challenges"]["reg:" + cnic] = opts.challenge
    return json.loads(options_to_json(opts))


@app.post("/api/register/verify")
async def register_verify(request: Request):
    body = await body_of(request)
    cnic = valid_cnic(body.get("cnic"))
    guard_new_registration(cnic)
    if "reg:" + cnic not in S["challenges"]:
        raise HTTPException(400, "No registration in progress")
    origin, rp_id = origin_and_rp(request)
    try:
        v = verify_registration_response(credential=body["credential"], expected_challenge=S["challenges"].pop("reg:" + cnic),
                                         expected_origin=origin, expected_rp_id=rp_id, require_user_verification=True)
    except Exception as ex:
        raise HTTPException(400, "Passkey registration failed: %s" % ex)
    S["credentials"][cnic] = {"id": v.credential_id, "public_key": v.credential_public_key, "sign_count": v.sign_count,
                              "attestation_fmt": str(v.fmt), "created": now().isoformat()}
    return _finish_registration(cnic, signed=True)


@app.post("/api/register/simple")
async def register_simple(request: Request):
    """Fallback when a browser can't create a passkey (decisions will be marked UNSIGNED)."""
    body = await body_of(request)
    cnic = valid_cnic(body.get("cnic"))
    guard_new_registration(cnic)
    name, city, loc = clean_profile(body)
    upsert_citizen(cnic, name, city, loc)
    return _finish_registration(cnic, signed=False)


def _finish_registration(cnic, signed):
    c = S["citizens"][cnic]
    c["registered"], c["passkey"] = True, signed
    c.setdefault("phone_latlng", c["home_latlng"])  # phone is with the owner at home unless told otherwise
    S["last_registered"] = cnic
    c["token"] = make_owner_token(cnic)
    broadcast({"type": "registered", "cnic": cnic, "name": c["name"], "passkey": signed})
    return {"ok": True, "cnic": cnic, "passkey": signed, "token": c["token"]}


def require_owner(cnic, token):
    restore_owner(cnic, token)
    c = S["citizens"].get(cnic)
    if not c or not c.get("token") or not token or not secrets.compare_digest(c["token"], token):
        raise HTTPException(403, "Not the owner of this identity")


@app.get("/api/ledger/{cnic}")
def ledger(cnic: str, request: Request):
    require_owner(cnic, request.headers.get("x-tl-token"))
    evs = [e for e in S["events"] if e["cnic"] == cnic][-50:][::-1]
    pending = [a for a in S["alerts"].values() if a["cnic"] == cnic and a["status"] == "pending"]
    c = S["citizens"][cnic]
    allev = [e for e in S["events"] if e["cnic"] == cnic]
    summary = {"uses": len(allev),
               "blocked": sum(1 for e in allev if e.get("decision") in ("BLOCKED_BY_OWNER", "AUTO_BLOCKED", "BLOCKED_FROZEN", "HOLD")),
               "approved": sum(1 for e in allev if e.get("decision") == "APPROVED_BY_OWNER"),
               "sims_active": sum(1 for s in S["sims"] if s.get("cnic") == cnic and s["status"] == "active")}
    public = {k: c.get(k) for k in ("cnic", "name", "home_city", "passkey", "frozen")}
    sims = sorted([s for s in S["sims"] if s.get("cnic") == cnic], key=lambda s: s["issued_at"], reverse=True)
    for s in sims:
        d = S["devices"].get(s["device_id"], {})
        s["city"], s["franchise"] = d.get("city"), d.get("franchise_name")
    reports = [r for r in S["reports"].values() if r["cnic"] == cnic][::-1]
    return {"events": evs, "pending": pending, "citizen": public, "summary": summary, "sims": sims[:50], "reports": reports}


@app.get("/api/demo-identity")
def demo_identity():
    """A synthetic citizen whose (fake) CNIC was already abused by the gang device: shows rogue SIMs on first open."""
    gang = S["meta"]["gang_device"]
    pool = sorted({e["cnic"] for e in S["by_device"].get(gang, []) if not S["citizens"].get(e["cnic"], {}).get("registered")})
    if not pool:
        raise HTTPException(404, "No demo identities left; reset the demo")
    c = S["citizens"][random.choice(pool)]
    return {"cnic": c["cnic"], "name": c["name"], "home_city": c["home_city"]}


@app.post("/api/sims/report")
async def report_sim(request: Request):
    """Owner reports 'this SIM is not mine': SIM is blocked and the issuing device is investigated."""
    body = await body_of(request)
    cnic = valid_cnic(body.get("cnic"))
    require_owner(cnic, request.headers.get("x-tl-token"))
    sim = next((s for s in S["sims"] if s.get("msisdn") == str(body.get("msisdn")) and s.get("cnic") == cnic), None)
    if not sim:
        raise HTTPException(404, "SIM not found in your name")
    if sim["status"] == "blocked":
        raise HTTPException(409, "SIM already blocked")
    sim["status"], report = "blocked", None
    ev = next((e for e in reversed(S["events"]) if e["event_id"] == sim.get("event_id")), None)
    if ev:
        ev["decision"] = "BLOCKED_BY_OWNER"
        ev["reported"] = True
        broadcast({"type": "decision", "event": ev, "alert": None, "reported_sim": sim["msisdn"]}, cnic=cnic)
        report = nccia_report(ev)   # before the investigator runs, so the evidence shows the scanner as it was found
        if S.get("on_block"):
            asyncio.create_task(S["on_block"](ev))
    return {"ok": True, "msisdn": sim["msisdn"], "investigating": bool(ev), "nccia": report}


@app.post("/api/freeze")
async def freeze(request: Request):
    """Owner freezes their identity: every verification is refused until they unfreeze (like a credit freeze)."""
    body = await body_of(request)
    cnic = valid_cnic(body.get("cnic"))
    require_owner(cnic, request.headers.get("x-tl-token"))
    c = S["citizens"][cnic]
    c["frozen"] = bool(body.get("frozen"))
    broadcast({"type": "freeze", "cnic": cnic, "frozen": c["frozen"]}, cnic=cnic)
    return {"ok": True, "frozen": c["frozen"]}


# ------------------------------------------------------------------ verification from a franchise terminal
@app.post("/api/verify-event")
async def verify_event(request: Request, body: dict = None):
    require_admin(request)
    body = body if body is not None else await body_of(request)
    cnic, device_id = valid_cnic(body.get("cnic")), body.get("device_id") or S["meta"]["gang_device"]
    purpose, mode = body.get("purpose", "SIM"), body.get("mode", "silicone")
    if purpose not in PURPOSES or mode not in ("silicone", "genuine") or not isinstance(device_id, str) or device_id not in S["devices"]:
        raise HTTPException(400, "Invalid purpose, mode or device")
    if cnic not in S["citizens"]:
        raise HTTPException(404, "CNIC not found in NADRA (demo dataset)")
    owner, device = S["citizens"][cnic], S["devices"][device_id]
    ts = now()
    event = {"event_id": "EV-L%05d" % random.randint(0, 99999), "cnic": cnic, "device_id": device_id,
             "purpose": purpose, "ts": ts.isoformat(), "latlng": device["latlng"], "city": device["city"],
             "match_score": round(random.uniform(0.93, 0.99), 3),
             "template_similarity": round(random.uniform(0.991, 0.999), 3) if mode == "silicone" else round(random.uniform(0.86, 0.93), 3),
             "label": "live_" + mode, "live": True}
    score, reasons, sig = score_event(event, owner, device, S["by_device"], ts)
    event.update(risk_score=score, reasons=reasons, signals=sig, policy=policy(score))
    S["events"].append(event)
    S["by_device"][device_id].append(event)

    if owner.get("frozen"):
        event["decision"] = "BLOCKED_FROZEN"
        event["reasons"] = ["Identity frozen by its owner: all verifications refused"] + reasons
        broadcast({"type": "decision", "event": event, "alert": None}, cnic=cnic)
    elif device.get("status") == "suspended" and not (purpose == "key_change" and owner.get("registered")):
        event["decision"] = "HOLD"
        event["reasons"] = ["Device suspended after a fraud investigation"] + reasons
    elif event["policy"] == "ALLOW":
        event["decision"] = "ALLOW"
    elif owner.get("registered"):
        event["decision"] = "PENDING_OWNER"
        alert = {"alert_id": uuid.uuid4().hex[:10], "cnic": cnic, "event_id": event["event_id"], "status": "pending",
                 "created": ts.isoformat(), "device": device, "event": event,
                 "owner_latlng": owner.get("phone_latlng"), "distance_km": sig["distance_km"],
                 "kind": "key_change" if purpose == "key_change" else "verification",
                 "expires": (ts + timedelta(seconds=ALERT_TIMEOUT)).isoformat(), "timeout_s": ALERT_TIMEOUT}
        S["alerts"][alert["alert_id"]] = alert
        event["alert_id"] = alert["alert_id"]
        broadcast({"type": "alert", "alert": alert}, cnic=cnic)
        asyncio.create_task(_expire_alert(alert["alert_id"], ALERT_TIMEOUT))
    else:
        event["decision"] = "HOLD" if event["policy"] == "HOLD_ASK_OWNER" else "ALLOW_FLAGGED"
    if purpose == "SIM":
        st = {"ALLOW": "active", "ALLOW_FLAGGED": "active", "PENDING_OWNER": "pending"}.get(event["decision"], "blocked")
        S["sims"].append({"msisdn": "03%02d%07d" % (random.choice([0, 1, 2, 3, 4, 33, 45]), random.randint(0, 9999999)),
                          "cnic": cnic, "device_id": device_id, "event_id": event["event_id"],
                          "issued_at": ts.isoformat(), "status": st})
    broadcast({"type": "event", "event": event})
    return event


@app.post("/api/key-replace/request")
async def key_replace(request: Request):
    """Act 2: attacker claims 'I lost my phone' and tries to bind a new key to the CNIC."""
    body = await body_of(request)
    body["purpose"] = "key_change"
    return await verify_event(request, body)


# ------------------------------------------------------------------ owner decision (signed with passkey)
@app.post("/api/decision/options")
async def decision_options(request: Request):
    body = await body_of(request)
    alert = S["alerts"].get(str(body.get("alert_id")))
    if not alert:
        raise HTTPException(404, "Unknown alert")
    require_owner(alert["cnic"], request.headers.get("x-tl-token"))
    cred = S["credentials"].get(alert["cnic"])
    if not cred:
        return {"passkey": False}
    _, rp_id = origin_and_rp(request)
    opts = generate_authentication_options(rp_id=rp_id, allow_credentials=[PublicKeyCredentialDescriptor(id=cred["id"])],
                                           user_verification=UserVerificationRequirement.REQUIRED)
    S["challenges"]["auth:" + alert["alert_id"]] = opts.challenge
    return {"passkey": True, "options": json.loads(options_to_json(opts))}


@app.post("/api/decision")
async def decision(request: Request):
    body = await body_of(request)
    alert = S["alerts"].get(str(body.get("alert_id")))
    if not alert:
        raise HTTPException(404, "Unknown alert")
    require_owner(alert["cnic"], request.headers.get("x-tl-token"))
    if alert["status"] != "pending":
        raise HTTPException(409, "Alert already decided (%s)" % alert["status"])
    if body.get("decision") not in ("approve", "deny"):
        raise HTTPException(400, "decision must be approve or deny")
    cnic, approve = alert["cnic"], body["decision"] == "approve"
    cred, signed = S["credentials"].get(cnic), False
    if cred:
        origin, rp_id = origin_and_rp(request)
        try:
            v = verify_authentication_response(
                credential=body.get("credential"), expected_challenge=S["challenges"].pop("auth:" + alert["alert_id"]),
                expected_rp_id=rp_id, expected_origin=origin, credential_public_key=cred["public_key"],
                credential_current_sign_count=cred["sign_count"], require_user_verification=True)
        except Exception as ex:
            raise HTTPException(401, "Signature check failed: %s" % ex)
        cred["sign_count"] = v.new_sign_count
        signed = True
    if alert["status"] != "pending":  # timed out while the owner was signing
        raise HTTPException(409, "Alert already decided (%s)" % alert["status"])
    ev = _close_alert(alert, "approved" if approve else "blocked",
                      "APPROVED_BY_OWNER" if approve else "BLOCKED_BY_OWNER", signed)
    report = None if approve else nccia_report(ev)
    if not approve and ev["purpose"] != "key_change" and S.get("on_block"):
        asyncio.create_task(S["on_block"](ev))
    return {"ok": True, "signed": signed, "event": ev, "nccia": report}


def nccia_report(ev):
    """The case is written inside the request, so it never waits for Gemini or a background task. It must not undo a block."""
    try:
        return S["file_report"](ev)
    except Exception as ex:
        print("NCCIA report failed: %r" % ex)
        return None


def _close_alert(alert, status, decision, signed=False):
    alert["status"], alert["signed"] = status, signed
    ev = next(e for e in reversed(S["events"]) if e["event_id"] == alert["event_id"])
    ev["decision"], ev["signed"] = decision, signed
    for s in S["sims"]:
        if s.get("event_id") == ev["event_id"]:
            s["status"] = "active" if status == "approved" else "blocked"
    broadcast({"type": "decision", "alert": alert, "event": ev}, cnic=alert["cnic"])
    return ev


async def _expire_alert(alert_id, after):
    """Default-deny: if the owner doesn't answer in time, the verification is blocked (not allowed)."""
    await asyncio.sleep(after)
    alert = S["alerts"].get(alert_id)
    if alert and alert["status"] == "pending":
        _close_alert(alert, "expired", "AUTO_BLOCKED")


def expire_due_alerts():
    """Lazy safety net for platforms that pause background tasks between requests."""
    t = now()
    for alert in list(S.get("alerts", {}).values()):
        if alert.get("status") == "pending" and datetime.fromisoformat(alert["expires"]) <= t:
            _close_alert(alert, "expired", "AUTO_BLOCKED")


@app.post("/api/reset")
def reset(request: Request):
    require_admin(request)
    reset_state()
    broadcast({"type": "reset"})
    return {"ok": True}


# agent endpoints are registered from agent.py if present
try:
    from . import agent  # Vercel: backend.main
except ImportError:
    try:
        import agent  # uvicorn / pytest from backend/
    except ImportError:
        agent = None
if agent:
    agent.register(app, S, broadcast)
