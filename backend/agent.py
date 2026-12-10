"""Investigator Agent: turns one 'Not me' into a gang takedown.

Gemini (via Google ADK) plans the investigation and calls tools that act on the data.
If GOOGLE_API_KEY is missing or the model call fails, a scripted offline run uses the
same tools so the demo never dies (it is labelled 'offline mode' on screen).
"""
import asyncio
import html
import os
import uuid
from datetime import datetime, timedelta

S = None
BROADCAST = None
MODEL = os.environ.get("GEMINI_MODEL", "gemini-flash-latest")
# Tried in order if a model is overloaded (503) or unavailable.
FALLBACK_MODELS = [m for m in dict.fromkeys([MODEL, "gemini-flash-latest", "gemini-flash-lite-latest",
                                              "gemini-2.5-flash", "gemini-pro-latest"]) if m]


def fmt(d):
    return ", ".join("%s: %s" % (k.replace("_", " "), v) for k, v in dict(d).items())


def say(text, cls=""):
    text = html.escape(str(text))
    step = {"type": "agent_step", "text": text, "cls": cls}
    S.setdefault("agent_log", []).append(step)   # kept so a reloaded console can replay the investigation
    BROADCAST(step)


def _window(device_id, hours=96):
    evs = S["by_device"].get(device_id, [])
    if not evs:
        return []
    latest = max(datetime.fromisoformat(e["ts"]) for e in evs)
    since = latest - timedelta(hours=hours)
    return [e for e in evs if datetime.fromisoformat(e["ts"]) >= since]


# ------------------------------------------------------------------ tools (plain functions, used by ADK and offline)
def get_device_profile(device_id: str) -> dict:
    """Return the franchise, city, operator and recent activity profile of a biometric verification device."""
    d = S["devices"].get(device_id)
    if not d:
        return {"error": "unknown device"}
    evs = _window(device_id)
    night = sum(1 for e in evs if datetime.fromisoformat(e["ts"]).hour < 6)
    sims = [e for e in evs if e["purpose"] == "SIM"]
    return {"device_id": device_id, "franchise": d["franchise_name"], "city": d["city"], "operator": d["operator"],
            "verifications_96h": len(evs), "sim_activations_96h": len(sims),
            "night_share_pct": round(100 * night / max(len(evs), 1)),
            "avg_template_similarity": round(sum(e["template_similarity"] for e in evs) / max(len(evs), 1), 3)}


def find_linked_identities(device_id: str) -> dict:
    """Find every CNIC verified by this device in the last 4 days, with their home districts and SIMs issued."""
    evs = _window(device_id)
    cnics = {}
    for e in evs:
        c = S["citizens"].get(e["cnic"], {})
        cnics.setdefault(e["cnic"], c.get("home_city", "?"))
    by_city = {}
    for city in cnics.values():
        by_city[city] = by_city.get(city, 0) + 1
    sims = [s for s in S["sims"] if s["device_id"] == device_id and s["status"] == "active"]
    far = sum(1 for city in cnics.values() if city != S["devices"][device_id]["city"])
    return {"distinct_cnics": len(cnics), "cnics_from_other_cities": far, "home_cities": by_city,
            "active_sims_issued": len(sims)}


def block_sims(device_id: str) -> dict:
    """Block every active SIM issued by this device in the investigation window and report them to PTA."""
    n = 0
    for s in S["sims"]:
        if s["device_id"] == device_id and s["status"] == "active":
            s["status"] = "blocked"
            n += 1
    BROADCAST({"type": "stats", "counts": {"events": len(S["events"]), "registered": sum(1 for c in S["citizens"].values() if c.get("registered")),
                                           "sims_blocked": sum(1 for s in S["sims"] if s["status"] == "blocked")}})
    return {"sims_blocked": n, "reported_to": "PTA (DIRBS) and operator"}


def notify_victims(device_id: str) -> dict:
    """Send an alert to every citizen whose identity was used by this device."""
    victims = {e["cnic"] for e in _window(device_id)}
    return {"victims_notified": len(victims), "channel": "Thumb Ledger app + SMS"}


def flag_device(device_id: str) -> dict:
    """Suspend the biometric device and flag its franchise for an FIA raid."""
    d = S["devices"][device_id]
    d["status"] = "suspended"
    return {"device": device_id, "status": "suspended", "franchise_flagged": d["franchise_name"]}


TOOLS = [get_device_profile, find_linked_identities, block_sims, notify_victims, flag_device]

INSTRUCTION = """You are the Thumb Ledger Investigator, a fraud investigator for Pakistan's telecom regulator.
A citizen just tapped "NOT ME" on a biometric verification done with their (likely silicone-copied) fingerprint.
Investigate the device used, step by step, using your tools in this order:
get_device_profile -> find_linked_identities -> block_sims -> notify_victims -> flag_device.
Before each tool call, write ONE short sentence on what you are checking and why.
Finish with a case summary of at most 8 short lines for an FIA/PTA case file: what happened, evidence
(numbers), actions taken, and recommended next step (raid the franchise, check insider staff).
Be factual, use the numbers returned by the tools, no markdown headings."""


def _case(ev, summary, mode):
    device_id = ev["device_id"]
    evs = _window(device_id)
    victims, seen = [], set()
    for e in evs:
        if e["cnic"] not in seen:
            seen.add(e["cnic"])
            victims.append({"cnic": e["cnic"], "home_city": S["citizens"].get(e["cnic"], {}).get("home_city", "?")})
    sims = [s["msisdn"] for s in S["sims"] if s["device_id"] == device_id]
    night = sum(1 for e in evs if datetime.fromisoformat(e["ts"]).hour < 6)
    c = {"case_id": "CASE-" + uuid.uuid4().hex[:6].upper(), "device_id": device_id,
         "franchise": S["devices"][device_id]["franchise_name"], "trigger_cnic": ev["cnic"],
         "victims": victims, "sims": sims, "night_pct": round(100 * night / max(len(evs), 1)),
         "headline": "One 'Not me' exposed a SIM-fraud ring", "summary": summary, "mode": mode}
    S["cases"][c["case_id"]] = c
    BROADCAST({"type": "case", "case": c})


async def _run_offline(ev):
    d = ev["device_id"]
    say("[offline mode] Investigating device %s" % d, "text-slate-400")
    lines = []
    for fn, why in [(get_device_profile, "Profiling the device that read the thumb..."),
                    (find_linked_identities, "Who else did this device verify?"),
                    (block_sims, "Blocking every SIM this device issued..."),
                    (notify_victims, "Alerting every victim..."),
                    (flag_device, "Suspending the device and flagging the franchise...")]:
        say(why)
        await asyncio.sleep(0.9)
        r = fn(d)
        say("  -> " + fmt(r), "text-red-700")
        lines.append(r)
    p, l, b = lines[0], lines[1], dict(lines[2])
    b["sims_blocked"] = sum(1 for s_ in S["sims"] if s_["device_id"] == d and s_["status"] == "blocked")
    summary = ("Device %s at %s (%s) verified %d CNICs in 4 days, %d of them from other cities, %d%% at night, "
               "with near-identical fingerprint captures (avg similarity %.3f), consistent with silicone casts.\n"
               "Actions: %d SIMs blocked and reported to PTA; %d victims alerted; device suspended.\n"
               "Next step: FIA raid on the franchise and audit of staff with BVS access."
               % (d, p["franchise"], p["city"], l["distinct_cnics"], l["cnics_from_other_cities"], p["night_share_pct"],
                  p["avg_template_similarity"], b["sims_blocked"], l["distinct_cnics"]))
    say(summary, "text-slate-900 font-sans whitespace-pre-wrap")
    _case(ev, summary, "offline")


async def _run_adk(ev, model):
    from google.adk.agents import Agent
    from google.adk.runners import InMemoryRunner
    from google.genai import types

    agent = Agent(name="thumb_ledger_investigator", model=model, instruction=INSTRUCTION, tools=TOOLS)
    runner = InMemoryRunner(agent=agent, app_name="thumb_ledger")
    session = await runner.session_service.create_session(app_name="thumb_ledger", user_id="console")
    prompt = ("Citizen %s tapped NOT ME. Event %s: purpose %s, device %s in %s, %d km from the owner's phone, "
              "fingerprint template similarity %.3f. Investigate." %
              (ev["cnic"], ev["event_id"], ev["purpose"], ev["device_id"], ev["city"],
               ev.get("signals", {}).get("distance_km", 0), ev["template_similarity"]))
    say("Gemini (%s) via ADK is investigating..." % model, "text-slate-400")
    final = []
    async for e in runner.run_async(user_id="console", session_id=session.id,
                                    new_message=types.Content(role="user", parts=[types.Part(text=prompt)])):
        if not e.content or not e.content.parts:
            continue
        for part in e.content.parts:
            if part.function_call:
                say("  tool: %s(%s)" % (part.function_call.name, part.function_call.args.get("device_id", "")), "text-indigo-700")
            elif part.function_response:
                say("  -> " + fmt(part.function_response.response or {}), "text-red-700")
            elif part.text:
                say(part.text, "text-slate-900 font-sans whitespace-pre-wrap")
                final.append(part.text)
    _case(ev, final[-1] if final else "", "gemini")


async def investigate(ev):
    """One investigation per device at a time; a device already under a case is not re-investigated."""
    busy = S.setdefault("investigating", set())
    d = ev["device_id"]
    if d in busy or any(c["device_id"] == d for c in S["cases"].values()):
        say("Device %s is already under investigation; linking this report to the open case." % d, "text-slate-400")
        return
    busy.add(d)
    S["agent_log"] = []
    S["agent_state"] = {"status": "investigating", "device_id": d}
    BROADCAST({"type": "investigation", "device_id": d, "event": ev})
    try:
        await _investigate(ev)
    finally:
        busy.discard(d)
        S["agent_state"] = {"status": "idle", "device_id": d}


async def _investigate(ev):
    try:
        if not (os.environ.get("GOOGLE_API_KEY") or os.environ.get("GEMINI_API_KEY")):
            raise RuntimeError("no API key")
    except Exception as ex:
        say("Gemini unavailable (%s). Switching to offline investigator." % str(ex)[:80], "text-amber-700")
        return await _run_offline(ev)
    loop = asyncio.get_running_loop()
    deadline = loop.time() + 55
    for model in FALLBACK_MODELS:
        left = deadline - loop.time()
        if left < 8:
            break
        try:
            await asyncio.wait_for(_run_adk(ev, model), timeout=min(35, left))
            return
        except Exception as ex:
            say("%s busy/unavailable (%s). Trying next model..." % (model, str(ex)[:60]), "text-amber-700")
    say("All Gemini models busy. Switching to offline investigator.", "text-amber-700")
    await _run_offline(ev)


_HEALTH = {"at": 0, "result": None}


async def gemini_health(fresh=False):
    import time
    if _HEALTH["result"] and time.time() - _HEALTH["at"] < (20 if fresh else 300):
        return _HEALTH["result"]
    if not (os.environ.get("GOOGLE_API_KEY") or os.environ.get("GEMINI_API_KEY")):
        res = {"ok": False, "model": None, "detail": "No Gemini API key on the server: offline investigator will be used"}
    else:
        from google import genai
        res = {"ok": False, "model": None, "detail": "All models busy"}
        client = genai.Client()   # keep a reference: the client closes itself when garbage-collected
        for model in FALLBACK_MODELS:
            try:
                r = await asyncio.wait_for(client.aio.models.generate_content(model=model, contents="Reply with the single word OK."), 15)
                res = {"ok": True, "model": model, "detail": (r.text or "").strip()[:20]}
                break
            except Exception as ex:
                res = {"ok": False, "model": model, "detail": str(ex)[:160]}
    _HEALTH.update(at=__import__("time").time(), result=res)
    return res


def register(app, state, broadcast):
    global S, BROADCAST
    S, BROADCAST = state, broadcast
    state["on_block"] = investigate
    from fastapi import HTTPException, Request
    try:
        from .main import require_admin  # Vercel: backend.agent
    except ImportError:
        from main import require_admin  # uvicorn / pytest from backend/

    @app.get("/api/agent/health")
    async def health(request: Request):
        """Operator check: is Gemini reachable with this server's key? One tiny call, cached for 5 minutes."""
        require_admin(request)
        return await gemini_health(fresh=request.query_params.get("fresh") == "1")

    @app.post("/api/investigate/{event_id}")
    async def run(event_id: str, request: Request):
        require_admin(request)
        ev = next((e for e in reversed(S["events"]) if e["event_id"] == event_id), None)
        if not ev:
            raise HTTPException(404, "Unknown event")
        # Run to completion inside the request: serverless functions may be paused
        # as soon as a response returns, so a detached task is not reliable.
        await investigate(ev)
        return {"ok": True}
