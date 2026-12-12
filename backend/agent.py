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


# ------------------------------------------------------------------ NCCIA case report (written by fixed rules, no AI)
# The complaint is complete the moment a citizen says "not me", with or without Gemini. It is a DEMO: nothing is
# sent to the National Cyber Crime Investigation Agency, which is why every report is marked simulated.
PURPOSE_TEXT = {"SIM": ("a new SIM", "نئی سم"), "bank": ("a bank account", "بینک اکاؤنٹ"), "wallet": ("a mobile wallet", "موبائل والٹ"),
                "key_change": ("a replacement identity key", "شناختی کلید کی تبدیلی"), "reverify": ("a re-verification", "دوبارہ تصدیق")}


def two(en, ur):
    return {"en": en, "ur": ur}


def file_report(ev):
    """Write the NCCIA complaint for one scan. Filing the same scan twice returns the first report."""
    if ev["event_id"] in S["reports"]:
        return S["reports"][ev["event_id"]]
    d, owner = S["devices"][ev["device_id"]], S["citizens"].get(ev["cnic"], {})
    prof, linked = get_device_profile(ev["device_id"]), find_linked_identities(ev["device_id"])
    victims, night = linked["distinct_cnics"], prof["night_share_pct"]
    ring = victims > 100 and len(linked["home_cities"]) >= 4
    en, ur = PURPOSE_TEXT.get(ev["purpose"], (ev["purpose"], ev["purpose"]))
    shop, sim_score = "%s, %s" % (d["franchise_name"], d["city"]), ev["template_similarity"]
    silicone = sim_score >= 0.98
    filed = datetime.fromisoformat(ev["ts"]).tzinfo
    filed_at = datetime.now(filed).isoformat()
    by = {"BLOCKED_BY_OWNER": "owner", "AUTO_BLOCKED": "timeout"}.get(ev.get("decision"), "operator")
    trigger = {"owner": two("The citizen reported: this was not me.", "شہری نے رپورٹ کیا: یہ میں نہیں تھا۔"),
               "timeout": two("The citizen did not answer in time, so the scan was blocked.", "شہری نے وقت پر جواب نہیں دیا، اس لیے اسکین روک دیا گیا۔"),
               "operator": two("An operator opened the investigation.", "آپریٹر نے تحقیق شروع کی۔")}[by]
    story = two("A thumbprint on this citizen's CNIC was scanned at %s to get %s. %s" % (shop, en, trigger["en"]),
                "اس شہری کے شناختی کارڈ پر انگوٹھا %s پر اسکین ہوا۔ مقصد: %s۔ %s" % (shop, ur, trigger["ur"]))
    if silicone:
        story["en"] += " The print is almost identical to an earlier capture, which points to a silicone copy."
        story["ur"] += " یہ نشان پچھلے اسکین سے تقریباً ہو بہو ملتا ہے، جو سلیکون کی کاپی کی علامت ہے۔"
    if ring:
        story["en"] += " The same scanner was used on %d people's CNICs in 4 days, which suggests an organised SIM-fraud ring." % victims
        story["ur"] += " اسی آلے سے 4 دن میں %d افراد کے شناختی کارڈ استعمال ہوئے، جو ایک منظم گروہ کی طرف اشارہ ہے۔" % victims
    evidence = [two("Risk score: %d out of 100" % ev.get("risk_score", 0), "خطرے کا اسکور: 100 میں سے %d" % ev.get("risk_score", 0)),
                two("Fingerprint similarity: %.3f (real fingers: 0.84 to 0.95)" % sim_score, "نشان کی مماثلت: %.3f (اصل انگلی: 0.84 سے 0.95)" % sim_score)]
    if ev.get("signals", {}).get("distance_km"):
        km = ev["signals"]["distance_km"]
        evidence.append(two("Distance from the citizen to the scanner: %d km" % km, "شہری اور آلے کا فاصلہ: %d کلومیٹر" % km))
    evidence += [two("CNICs used on this scanner in 4 days: %d" % victims, "4 دن میں اس آلے پر استعمال ہونے والے شناختی کارڈ: %d" % victims),
                 two("SIMs issued by this scanner in 4 days: %d" % prof["sim_activations_96h"], "4 دن میں اس آلے سے جاری سمیں: %d" % prof["sim_activations_96h"]),
                 two("Scans between midnight and 6 am: %d%%" % night, "رات 12 سے صبح 6 بجے کے اسکین: %d%%" % night)]
    if ev.get("signed"):
        evidence.append(two("The citizen's answer is signed with their phone's passkey", "شہری کا جواب ان کے فون کی کلید سے دستخط شدہ ہے"))
    timeline = [{"ts": ev["ts"], "text": two("Thumb scanned on %s" % ev["device_id"], "%s پر انگوٹھا اسکین ہوا" % ev["device_id"])},
                {"ts": filed_at, "text": trigger},
                {"ts": filed_at, "text": two("Evidence collected and case written automatically", "ثبوت جمع ہوئے اور کیس خودبخود تیار ہوا")},
                {"ts": filed_at, "text": two("NCCIA report prepared (demo, not sent)", "این سی سی آئی اے رپورٹ تیار (ڈیمو، بھیجی نہیں گئی)")}]
    laws = [two("PECA 2016, section 16: unauthorised use of identity information", "پیکا 2016، دفعہ 16: شناختی معلومات کا غیر مجاز استعمال")]
    if ev["purpose"] == "SIM":
        laws.append(two("PECA 2016, section 17: unauthorised issuance of SIM cards", "پیکا 2016، دفعہ 17: سم کارڈ کا غیر مجاز اجرا"))
    else:
        laws.append(two("PECA 2016, section 14: electronic fraud", "پیکا 2016، دفعہ 14: الیکٹرانک فراڈ"))
    asks = [two("Inspect the shop and take the scanner into custody", "دکان کا معائنہ کریں اور آلہ تحویل میں لیں"),
            two("Secure the scanner logs and CCTV before they are deleted", "آلے کا ریکارڈ اور سی سی ٹی وی ضائع ہونے سے پہلے محفوظ کریں"),
            two("Identify the staff who were using the scanner", "آلہ استعمال کرنے والے عملے کی شناخت کریں")]
    if victims > 1:
        asks.append(two("Contact the other people whose CNICs were used", "دیگر متاثرہ افراد سے رابطہ کریں"))
    r = {"ref": "DEMO-NCCIA-" + uuid.uuid4().hex[:6].upper(), "simulated": True, "event_id": ev["event_id"], "filed_at": filed_at, "by": by,
         "cnic": ev["cnic"], "name": owner.get("name", ""), "device_id": ev["device_id"], "shop": shop, "ring": ring,
         "title": two("Organised SIM fraud using copied thumbprints", "نقلی انگوٹھوں سے منظم سم فراڈ") if ring
         else two("Identity misuse at a biometric scanner", "بائیومیٹرک آلے پر شناخت کا غلط استعمال"),
         "story": story, "timeline": timeline, "evidence": evidence, "laws": laws, "asks": asks}
    S["reports"][ev["event_id"]] = r
    BROADCAST({"type": "nccia", "report": r}, cnic=ev["cnic"])
    return r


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
         "headline": "One 'Not me' exposed a SIM-fraud ring", "summary": summary, "mode": mode, "nccia": file_report(ev)}
    S["cases"][c["case_id"]] = c
    say("NCCIA report %s completed (simulated, not sent)" % c["nccia"]["ref"], "text-slate-900")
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
        print("Gemini unavailable (%s). Using offline investigator." % str(ex)[:80])   # server log only, not on screen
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
            print("%s busy/unavailable (%s). Trying next model..." % (model, str(ex)[:160]))
    print("All Gemini models busy. Using offline investigator.")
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
    state["file_report"] = file_report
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
