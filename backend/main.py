"""Thumb Ledger API: FastAPI app serving the API and the three web screens.

Run locally:  .venv/Scripts/python -m uvicorn main:app --reload --port 8080   (from backend/)
State is in memory (single instance). Deploy to Cloud Run with --max-instances=1.
"""
import asyncio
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
from fastapi.responses import FileResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from webauthn import (generate_authentication_options, generate_registration_options,
                      options_to_json, verify_authentication_response, verify_registration_response)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (AuthenticatorAttachment, AuthenticatorSelectionCriteria,
                                      PublicKeyCredentialDescriptor, ResidentKeyRequirement,
                                      UserVerificationRequirement)

from risk import haversine_km, policy, score_event

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / ".env")
DATA = Path(os.environ.get("DATA_DIR", ROOT.parent / "data"))
WEB = Path(os.environ.get("WEB_DIR", ROOT.parent / "web"))
PKT = timezone(timedelta(hours=5))

app = FastAPI(title="Thumb Ledger")


# ------------------------------------------------------------------ state
def load(name):
    return json.loads((DATA / (name + ".json")).read_text(encoding="utf-8"))


S = {}


def reset_state():
    S["meta"] = load("meta")
    S["citizens"] = {c["cnic"]: c for c in load("citizens")}
    S["devices"] = {d["device_id"]: d for d in load("devices")}
    S["events"] = load("events")
    S["sims"] = load("sims")
    S["by_device"] = defaultdict(list)
    for e in S["events"]:
        e.setdefault("decision", "ALLOW")
        S["by_device"][e["device_id"]].append(e)
    S["credentials"] = {}     # cnic -> {id, public_key, sign_count}
    S["challenges"] = {}      # key -> challenge bytes
    S["alerts"] = {}          # alert_id -> alert
    S["cases"] = {}
    S["last_registered"] = None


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
    cnic = (cnic or "").strip()
    if not CNIC_RE.match(cnic):
        raise HTTPException(400, "Invalid CNIC format")
    return cnic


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
    return RedirectResponse("/console/")


app.mount("/app", StaticFiles(directory=WEB / "app", html=True), name="app")
app.mount("/terminal", StaticFiles(directory=WEB / "terminal", html=True), name="terminal")
app.mount("/console", StaticFiles(directory=WEB / "console", html=True), name="console")
app.mount("/static", StaticFiles(directory=WEB / "static"), name="static")


# ------------------------------------------------------------------ meta / stream
@app.get("/api/meta")
def meta():
    devs = sorted(S["devices"].values(), key=lambda d: (d["device_id"] != S["meta"]["gang_device"], d["city"]))
    return {"gang_device": S["meta"]["gang_device"], "cities": S["meta"]["cities"],
            "devices": [{k: d[k] for k in ("device_id", "city", "franchise_name", "operator", "latlng", "status")} for d in devs],
            "last_registered": S["last_registered"],
            "maps_key": os.environ.get("MAPS_API_KEY", "")}


@app.get("/api/stream")
async def stream(request: Request, channel: str = "console", token: str = ""):
    if channel != "console":
        require_owner(channel, token)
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
def snapshot():
    recent = [e for e in S["events"][-60:]][::-1]
    flagged = [e for e in S["events"] if e.get("risk_score", 0) >= 30][-30:][::-1]
    return {"recent": recent, "flagged": flagged, "devices": list(S["devices"].values()),
            "counts": {"events": len(S["events"]), "registered": sum(1 for c in S["citizens"].values() if c.get("registered")),
                       "sims_blocked": sum(1 for s in S["sims"] if s["status"] == "blocked")},
            "cases": list(S["cases"].values())}


# ------------------------------------------------------------------ registration (passkey)
@app.post("/api/register/options")
async def register_options(request: Request):
    body = await request.json()
    cnic, name = valid_cnic(body.get("cnic")), (body.get("name", "Citizen").strip() or "Citizen")[:60]
    guard_new_registration(cnic)
    city = body.get("home_city", "Karachi")
    cities = S["meta"]["cities"]
    if cnic not in S["citizens"]:
        S["citizens"][cnic] = {"cnic": cnic, "name": name, "home_city": city,
                               "home_latlng": cities.get(city, cities["Karachi"]), "registered": False}
    c = S["citizens"][cnic]
    c["name"] = name
    if body.get("lat") is not None:
        c["phone_latlng"] = [body["lat"], body["lng"]]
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
    body = await request.json()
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
    body = await request.json()
    cnic = valid_cnic(body.get("cnic"))
    guard_new_registration(cnic)
    cities = S["meta"]["cities"]
    city = body.get("home_city", "Karachi")
    c = S["citizens"].setdefault(cnic, {"cnic": cnic, "name": str(body.get("name", "Citizen"))[:60], "home_city": city,
                                        "home_latlng": cities.get(city, cities["Karachi"]), "registered": False})
    if body.get("lat") is not None:
        c["phone_latlng"] = [body["lat"], body["lng"]]
    return _finish_registration(cnic, signed=False)


def _finish_registration(cnic, signed):
    c = S["citizens"][cnic]
    c["registered"], c["passkey"] = True, signed
    c.setdefault("phone_latlng", c["home_latlng"])  # phone is with the owner at home unless told otherwise
    S["last_registered"] = cnic
    c["token"] = secrets.token_urlsafe(24)
    broadcast({"type": "registered", "cnic": cnic, "name": c["name"], "passkey": signed})
    return {"ok": True, "cnic": cnic, "passkey": signed, "token": c["token"]}


def require_owner(cnic, token):
    c = S["citizens"].get(cnic)
    if not c or not c.get("token") or not token or not secrets.compare_digest(c["token"], token):
        raise HTTPException(403, "Not the owner of this identity")


@app.get("/api/ledger/{cnic}")
def ledger(cnic: str, request: Request):
    require_owner(cnic, request.headers.get("x-tl-token"))
    evs = [e for e in S["events"] if e["cnic"] == cnic][-50:][::-1]
    pending = [a for a in S["alerts"].values() if a["cnic"] == cnic and a["status"] == "pending"]
    return {"events": evs, "pending": pending, "citizen": S["citizens"].get(cnic)}


# ------------------------------------------------------------------ verification from a franchise terminal
@app.post("/api/verify-event")
async def verify_event(request: Request):
    body = await request.json()
    cnic, device_id = valid_cnic(body.get("cnic")), body.get("device_id") or S["meta"]["gang_device"]
    purpose, mode = body.get("purpose", "SIM"), body.get("mode", "silicone")
    if purpose not in PURPOSES or mode not in ("silicone", "genuine") or device_id not in S["devices"]:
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

    if event["policy"] == "ALLOW":
        event["decision"] = "ALLOW"
    elif owner.get("registered"):
        event["decision"] = "PENDING_OWNER"
        alert = {"alert_id": uuid.uuid4().hex[:10], "cnic": cnic, "event_id": event["event_id"], "status": "pending",
                 "created": ts.isoformat(), "device": device, "event": event,
                 "owner_latlng": owner.get("phone_latlng"), "distance_km": sig["distance_km"],
                 "kind": "key_change" if purpose == "key_change" else "verification"}
        S["alerts"][alert["alert_id"]] = alert
        event["alert_id"] = alert["alert_id"]
        broadcast({"type": "alert", "alert": alert}, cnic=cnic)
    else:
        event["decision"] = "HOLD" if event["policy"] == "HOLD_ASK_OWNER" else "ALLOW_FLAGGED"
    broadcast({"type": "event", "event": event})
    return event


@app.post("/api/key-replace/request")
async def key_replace(request: Request):
    """Act 2: attacker claims 'I lost my phone' and tries to bind a new key to the CNIC."""
    body = await request.json()
    body.setdefault("purpose", "key_change")
    body["purpose"] = "key_change"
    request._json = body  # reuse verify flow
    return await verify_event(request)


# ------------------------------------------------------------------ owner decision (signed with passkey)
@app.post("/api/decision/options")
async def decision_options(request: Request):
    body = await request.json()
    alert = S["alerts"].get(body.get("alert_id"))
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
    body = await request.json()
    alert = S["alerts"].get(body["alert_id"])
    if not alert or alert["status"] != "pending":
        raise HTTPException(409, "Alert already decided")
    require_owner(alert["cnic"], request.headers.get("x-tl-token"))
    cnic, approve = alert["cnic"], body["decision"] == "approve"
    cred, signed = S["credentials"].get(cnic), False
    if cred:
        origin, rp_id = origin_and_rp(request)
        try:
            v = verify_authentication_response(
                credential=body["credential"], expected_challenge=S["challenges"].pop("auth:" + alert["alert_id"]),
                expected_rp_id=rp_id, expected_origin=origin, credential_public_key=cred["public_key"],
                credential_current_sign_count=cred["sign_count"], require_user_verification=True)
        except Exception as ex:
            raise HTTPException(401, "Signature check failed: %s" % ex)
        cred["sign_count"] = v.new_sign_count
        signed = True
    alert["status"] = "approved" if approve else "blocked"
    alert["signed"] = signed
    ev = next(e for e in reversed(S["events"]) if e["event_id"] == alert["event_id"])
    ev["decision"] = "APPROVED_BY_OWNER" if approve else "BLOCKED_BY_OWNER"
    ev["signed"] = signed
    if not approve:
        for s in S["sims"]:
            if s.get("event_id") == ev["event_id"]:
                s["status"] = "blocked"
    broadcast({"type": "decision", "alert": alert, "event": ev}, cnic=cnic)
    if not approve and ev["purpose"] != "key_change" and S.get("on_block"):
        asyncio.create_task(S["on_block"](ev))
    return {"ok": True, "signed": signed, "event": ev}


@app.post("/api/reset")
def reset():
    reset_state()
    broadcast({"type": "reset"})
    return {"ok": True}


# agent endpoints are registered from agent.py if present
try:
    import agent  # noqa: F401
    agent.register(app, S, broadcast)
except ImportError:
    pass
