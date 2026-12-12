"""Thumb Ledger test suite: functional flows, edge cases and attacks.

Run from backend/:  ../.venv/Scripts/python -m pytest -q test_app.py
"""
import os
import time

os.environ["ADMIN_TOKEN"] = "test-admin"
os.environ["ALERT_TIMEOUT"] = "2"
os.environ["GOOGLE_API_KEY"] = ""   # force the offline investigator (no network, no cost)
os.environ["GEMINI_API_KEY"] = ""

import pytest
from fastapi.testclient import TestClient

import main

ADMIN = {"X-Admin-Token": "test-admin"}
GANG = "FSD-BVS-0019"
KHI_DEVICE = None


@pytest.fixture()
def c():
    with TestClient(main.app) as client:
        main.reset_state()
        global KHI_DEVICE
        KHI_DEVICE = next(d for d, v in main.S["devices"].items() if v["city"] == "Karachi" and d != GANG)
        yield client


def register(c, cnic="42101-1111111-1", city="Karachi", lat=24.86, lng=67.0):
    r = c.post("/api/register/simple", json={"cnic": cnic, "name": "Test User", "home_city": city, "lat": lat, "lng": lng})
    assert r.status_code == 200, r.text
    return r.json()["token"]


def owner(tok):
    return {"X-TL-Token": tok}


def attack(c, cnic, device=GANG, mode="silicone", purpose="SIM"):
    return c.post("/api/verify-event", headers=ADMIN, json={"cnic": cnic, "device_id": device, "mode": mode, "purpose": purpose})


# ------------------------------------------------------------------ functional
def test_pages_and_meta(c):
    for path in ("/app/", "/terminal/", "/console/"):
        assert c.get(path).status_code == 200
    m = c.get("/api/meta").json()
    assert m["gang_device"] == GANG and m["operator_locked"] is True
    assert m["last_registered"] is None            # hidden from the public


def test_genuine_local_scan_is_allowed(c):
    tok = register(c)
    ev = attack(c, "42101-1111111-1", device=KHI_DEVICE, mode="genuine").json()
    assert ev["policy"] == "ALLOW" and ev["decision"] == "ALLOW"
    sims = c.get("/api/ledger/42101-1111111-1", headers=owner(tok)).json()["sims"]
    assert sims and sims[0]["status"] == "active"


def test_silicone_gang_scan_alerts_owner_and_block_opens_case(c):
    tok = register(c)
    ev = attack(c, "42101-1111111-1").json()
    assert ev["risk_score"] > 70 and ev["decision"] == "PENDING_OWNER"
    assert any("Impossible travel" in r for r in ev["reasons"])
    assert any("silicone" in r for r in ev["reasons"])
    led = c.get("/api/ledger/42101-1111111-1", headers=owner(tok)).json()
    assert len(led["pending"]) == 1 and led["sims"][0]["status"] == "pending"
    r = c.post("/api/decision", headers=owner(tok), json={"alert_id": ev["alert_id"], "decision": "deny"})
    assert r.status_code == 200 and r.json()["event"]["decision"] == "BLOCKED_BY_OWNER"
    for _ in range(40):                              # offline investigator runs ~5 s
        if main.S["cases"]:
            break
        time.sleep(0.25)
    case = next(iter(main.S["cases"].values()))
    assert case["device_id"] == GANG and len(case["sims"]) >= 300 and len(case["victims"]) >= 280
    assert main.S["devices"][GANG]["status"] == "suspended"
    # once suspended, the gang device is held automatically
    assert attack(c, "42101-1111111-1").json()["decision"] == "HOLD"


def test_owner_approves(c):
    tok = register(c)
    ev = attack(c, "42101-1111111-1").json()
    r = c.post("/api/decision", headers=owner(tok), json={"alert_id": ev["alert_id"], "decision": "approve"})
    assert r.json()["event"]["decision"] == "APPROVED_BY_OWNER"
    assert c.get("/api/ledger/42101-1111111-1", headers=owner(tok)).json()["sims"][0]["status"] == "active"


def test_unanswered_alert_is_auto_blocked(c):
    tok = register(c)
    ev = attack(c, "42101-1111111-1").json()
    time.sleep(2.6)
    led = c.get("/api/ledger/42101-1111111-1", headers=owner(tok)).json()
    assert led["pending"] == [] and led["events"][0]["decision"] == "AUTO_BLOCKED"
    assert led["sims"][0]["status"] == "blocked"
    r = c.post("/api/decision", headers=owner(tok), json={"alert_id": ev["alert_id"], "decision": "approve"})
    assert r.status_code == 409                      # too late to approve


def test_identity_freeze(c):
    tok = register(c)
    assert c.post("/api/freeze", headers=owner(tok), json={"cnic": "42101-1111111-1", "frozen": True}).json()["frozen"]
    ev = attack(c, "42101-1111111-1", device=KHI_DEVICE, mode="genuine").json()
    assert ev["decision"] == "BLOCKED_FROZEN"        # even a genuine local scan is refused
    c.post("/api/freeze", headers=owner(tok), json={"cnic": "42101-1111111-1", "frozen": False})
    assert attack(c, "42101-1111111-1", device=KHI_DEVICE, mode="genuine").json()["decision"] == "ALLOW"


def test_key_replacement_needs_owner(c):
    tok = register(c)
    r = c.post("/api/key-replace/request", headers=ADMIN, json={"cnic": "42101-1111111-1", "device_id": GANG, "purpose": "SIM"})
    ev = r.json()
    assert ev["purpose"] == "key_change" and ev["decision"] == "PENDING_OWNER"
    assert c.post("/api/register/simple", json={"cnic": "42101-1111111-1"}).status_code == 409


def test_unregistered_citizen_gets_hold_not_alert(c):
    cnic = next(k for k, v in main.S["citizens"].items() if not v.get("registered"))
    ev = attack(c, cnic).json()
    assert ev["decision"] == "HOLD" and "alert_id" not in ev


def test_demo_identity_has_rogue_sims_and_report_triggers_case(c):
    d = c.get("/api/demo-identity").json()
    tok = register(c, cnic=d["cnic"], city=d["home_city"])
    led = c.get("/api/ledger/" + d["cnic"], headers=owner(tok)).json()
    rogue = [s for s in led["sims"] if s["device_id"] == GANG and s["status"] == "active"]
    assert rogue, "demo identity should already have SIMs from the gang device"
    r = c.post("/api/sims/report", headers=owner(tok), json={"cnic": d["cnic"], "msisdn": rogue[0]["msisdn"]})
    assert r.status_code == 200 and r.json()["investigating"]
    assert c.post("/api/sims/report", headers=owner(tok), json={"cnic": d["cnic"], "msisdn": rogue[0]["msisdn"]}).status_code == 409


def test_ledger_summary(c):
    tok = register(c)
    attack(c, "42101-1111111-1", device=KHI_DEVICE, mode="genuine")
    s = c.get("/api/ledger/42101-1111111-1", headers=owner(tok)).json()["summary"]
    assert s["uses"] == 1 and s["sims_active"] == 1


# ------------------------------------------------------------------ input validation
@pytest.mark.parametrize("cnic", ["", "123", "42101-1234567", "42101_1234567_1", "<script>", "42101-1234567-1; DROP", None, 42])
def test_bad_cnic_rejected(c, cnic):
    assert c.post("/api/register/simple", json={"cnic": cnic}).status_code == 400


@pytest.mark.parametrize("body", [
    {"home_city": "Atlantis"}, {"lat": "abc", "lng": 1}, {"lat": 200, "lng": 1}, {"lat": 10, "lng": 999}, {"lat": 10}])
def test_bad_profile_rejected(c, body):
    assert c.post("/api/register/simple", json={"cnic": "42101-2222222-2", **body}).status_code == 400


def test_name_is_sanitised(c):
    tok = register(c)
    c.post("/api/register/simple", json={"cnic": "42101-3333333-3", "name": "<img src=x onerror=alert(1)>" + "A" * 200})
    n = main.S["citizens"]["42101-3333333-3"]["name"]
    assert "<" not in n and ">" not in n and len(n) <= 60


@pytest.mark.parametrize("payload", [
    {"cnic": "42101-1111111-1", "purpose": "loan"}, {"cnic": "42101-1111111-1", "mode": "gummy"},
    {"cnic": "42101-1111111-1", "device_id": "NOPE"}, {"cnic": "42101-1111111-1", "device_id": ["x"]}])
def test_bad_verify_payloads(c, payload):
    register(c)
    assert c.post("/api/verify-event", headers=ADMIN, json=payload).status_code == 400


def test_unknown_cnic_404(c):
    assert attack(c, "99999-9999999-9").status_code == 404


@pytest.mark.parametrize("raw", ["not json", "[1,2]", "null", '"str"'])
def test_malformed_body_is_400_not_500(c, raw):
    for path in ("/api/register/simple", "/api/decision", "/api/register/options"):
        r = c.post(path, content=raw, headers={"Content-Type": "application/json"})
        assert r.status_code == 400, (path, raw, r.status_code)


def test_decision_value_validated(c):
    tok = register(c)
    ev = attack(c, "42101-1111111-1").json()
    assert c.post("/api/decision", headers=owner(tok), json={"alert_id": ev["alert_id"], "decision": "maybe"}).status_code == 400


# ------------------------------------------------------------------ attacks
def test_reregistration_hijack_blocked(c):
    register(c)
    assert c.post("/api/register/simple", json={"cnic": "42101-1111111-1"}).status_code == 409
    assert c.post("/api/register/options", json={"cnic": "42101-1111111-1"}).status_code == 409


def test_ledger_needs_owner_token(c):
    tok = register(c)
    register(c, cnic="42101-4444444-4")
    assert c.get("/api/ledger/42101-1111111-1").status_code == 403
    assert c.get("/api/ledger/42101-1111111-1", headers=owner("guess")).status_code == 403
    other = c.post("/api/register/simple", json={"cnic": "42101-5555555-5"}).json()["token"]
    assert c.get("/api/ledger/42101-1111111-1", headers=owner(other)).status_code == 403   # another user's token
    assert c.get("/api/ledger/42101-1111111-1", headers=owner(tok)).status_code == 200


def test_ledger_never_leaks_token(c):
    tok = register(c)
    assert tok not in c.get("/api/ledger/42101-1111111-1", headers=owner(tok)).text


def test_attacker_cannot_answer_victims_alert(c):
    register(c)
    attacker = c.post("/api/register/simple", json={"cnic": "42101-6666666-6"}).json()["token"]
    ev = attack(c, "42101-1111111-1").json()
    for path in ("/api/decision", "/api/decision/options"):
        assert c.post(path, headers=owner(attacker), json={"alert_id": ev["alert_id"], "decision": "approve"}).status_code == 403
        assert c.post(path, json={"alert_id": ev["alert_id"], "decision": "approve"}).status_code == 403


def test_double_decision_and_unknown_alert(c):
    tok = register(c)
    ev = attack(c, "42101-1111111-1").json()
    assert c.post("/api/decision", headers=owner(tok), json={"alert_id": ev["alert_id"], "decision": "deny"}).status_code == 200
    assert c.post("/api/decision", headers=owner(tok), json={"alert_id": ev["alert_id"], "decision": "approve"}).status_code == 409
    assert c.post("/api/decision", headers=owner(tok), json={"alert_id": "nope", "decision": "deny"}).status_code == 404


def test_freeze_and_report_need_owner(c):
    register(c)
    assert c.post("/api/freeze", json={"cnic": "42101-1111111-1", "frozen": True}).status_code == 403
    assert c.post("/api/sims/report", json={"cnic": "42101-1111111-1", "msisdn": "0300"}).status_code == 403


def test_cannot_report_someone_elses_sim(c):
    tok = register(c)
    other_sim = next(s for s in main.S["sims"] if s["cnic"] != "42101-1111111-1" and s["status"] == "active")
    r = c.post("/api/sims/report", headers=owner(tok), json={"cnic": "42101-1111111-1", "msisdn": other_sim["msisdn"]})
    assert r.status_code == 404 and other_sim["status"] == "active"


@pytest.mark.parametrize("method,path,body", [
    ("post", "/api/reset", {}), ("post", "/api/verify-event", {"cnic": "42101-1111111-1"}),
    ("post", "/api/key-replace/request", {"cnic": "42101-1111111-1"}), ("get", "/api/console/snapshot", None),
    ("post", "/api/investigate/EV-000001", {})])
def test_operator_endpoints_need_admin_key(c, method, path, body):
    kw = {"json": body} if body is not None else {}
    assert getattr(c, method)(path, **kw).status_code == 401
    assert getattr(c, method)(path, headers={"X-Admin-Token": "wrong"}, **kw).status_code == 401


def test_admin_key_works(c):
    assert c.get("/api/console/snapshot", headers=ADMIN).status_code == 200
    assert c.get("/api/console/snapshot?key=test-admin").status_code == 401   # never accepted in URLs (logged)
    register(c)
    assert c.get("/api/meta", headers=ADMIN).json()["last_registered"] == "42101-1111111-1"


def test_streams_need_single_use_ticket(c):
    tok = register(c)
    assert c.get("/api/stream?channel=console").status_code == 401
    assert c.get("/api/stream?channel=console&key=test-admin").status_code == 401
    assert c.get("/api/stream?channel=42101-1111111-1&token=" + tok).status_code == 403   # old URL-token style refused
    assert c.post("/api/stream-ticket", json={"channel": "console"}).status_code == 401
    assert c.post("/api/stream-ticket", json={"channel": "42101-1111111-1"}).status_code == 403
    t = c.post("/api/stream-ticket", headers=owner(tok), json={"channel": "42101-1111111-1"}).json()["ticket"]
    assert c.get("/api/stream?channel=console&ticket=" + t).status_code == 401           # ticket bound to its channel
    assert c.get("/api/stream?channel=42101-1111111-1&ticket=" + t).status_code == 403   # and single-use
    assert c.post("/api/stream-ticket", headers=ADMIN, json={"channel": "console"}).status_code == 200


def test_fail_closed_on_cloud_run_without_key(c, monkeypatch):
    monkeypatch.setattr(main, "ADMIN_TOKEN", "")
    monkeypatch.setenv("K_SERVICE", "thumb-ledger")
    assert c.post("/api/reset", headers=ADMIN).status_code == 503


def test_investigate_unknown_event_404(c):
    assert c.post("/api/investigate/NOPE", headers=ADMIN).status_code == 404


def test_security_headers_and_no_docs(c):
    r = c.get("/api/meta")
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["x-frame-options"] == "DENY"
    assert c.get("/docs").status_code == 404 and c.get("/openapi.json").status_code == 404


def test_risk_engine_decoy_traveller(c):
    """A genuine owner travelling to another city on a normal device: asked, not blocked outright."""
    tok = register(c)
    lhr = next(d for d, v in main.S["devices"].items() if v["city"] == "Lahore")
    ev = attack(c, "42101-1111111-1", device=lhr, mode="genuine", purpose="bank").json()
    assert 30 <= ev["risk_score"] <= 70 and ev["policy"] == "ASK_OWNER"


def test_key_change_on_suspended_device_still_asks_owner(c):
    tok = register(c)
    main.S["devices"][GANG]["status"] = "suspended"
    ev = c.post("/api/key-replace/request", headers=ADMIN, json={"cnic": "42101-1111111-1", "device_id": GANG}).json()
    assert ev["decision"] == "PENDING_OWNER"
    assert attack(c, "42101-1111111-1").json()["decision"] == "HOLD"   # SIMs on a suspended device are just held


def test_landing_page(c):
    r = c.get("/")
    assert r.status_code == 200 and "Thumb Ledger" in r.text


def test_agent_health_needs_admin_and_reports_offline(c):
    assert c.get("/api/agent/health").status_code == 401
    h = c.get("/api/agent/health", headers=ADMIN).json()
    assert h["ok"] is False and "offline" in h["detail"]


def test_replay_shows_adoption_impact(c):
    assert c.get("/api/console/replay").status_code == 401
    r = c.get("/api/console/replay", headers=ADMIN).json()
    assert len(r["events"]) == 312 and r["radar_flagged"] > 280
    s = r["stops"]
    assert s["20"]["sims_prevented"] >= s["5"]["sims_prevented"] >= s["1"]["sims_prevented"] > 0
    assert all("cnic" not in e for e in r["events"])        # no identities leaked in the replay


def test_agent_transcript_survives_console_reload(c):
    tok = register(c)
    ev = attack(c, "42101-1111111-1").json()
    c.post("/api/decision", headers=owner(tok), json={"alert_id": ev["alert_id"], "decision": "deny"})
    for _ in range(40):
        if main.S["cases"]:
            break
        time.sleep(0.25)
    snap = c.get("/api/console/snapshot", headers=ADMIN).json()
    assert len(snap["agent_log"]) >= 5 and snap["cases"] and snap["agent_state"]["status"] == "idle"
    # a second "not me" on the same device links to the open case instead of re-running
    tok2 = register(c, cnic="42101-7777777-7")
    ev2 = attack(c, "42101-7777777-7").json()
    assert ev2["decision"] == "HOLD"   # device already suspended by the first case


# ------------------------------------------------------------------ live-feed catch-up and restart indicator
def test_phone_survives_server_restart(c):
    cnic = "42101-1111111-1"
    tok = register(c, cnic)
    main.S["credentials"][cnic] = {"id": b"cred-id", "public_key": b"pub-key", "sign_count": 3}
    main.S["citizens"][cnic]["passkey"] = True
    tok = main.S["citizens"][cnic]["token"] = main.make_owner_token(cnic)
    main.reset_state()                                 # what a new or second instance looks like
    r = c.get("/api/ledger/" + cnic, headers=owner(tok))
    assert r.status_code == 200
    assert r.json()["citizen"]["name"] == "Test User" and r.json()["citizen"]["passkey"] is True
    assert main.S["credentials"][cnic] == {"id": b"cred-id", "public_key": b"pub-key", "sign_count": 3}
    assert main.S["last_registered"] == cnic           # the terminal's "Latest sign-up" works again
    ev = attack(c, cnic).json()                        # and the phone is asked again, as before the restart
    assert ev["decision"] == "PENDING_OWNER"
    assert len(c.get("/api/ledger/" + cnic, headers=owner(tok)).json()["pending"]) == 1


def test_restart_does_not_accept_bad_owner_tokens(c, monkeypatch):
    cnic, other = "42101-1111111-1", "42101-2222222-2"
    tok = register(c, cnic)
    monkeypatch.setattr(main, "OWNER_TOKEN_DAYS", -1)
    expired = main.make_owner_token(cnic)
    main.reset_state()
    payload, sig = tok.rsplit(".", 1)
    for bad in (payload + "." + "0" * 64, "x" + tok, payload, ".", "guess", expired, main.make_ticket(cnic)):
        assert c.get("/api/ledger/" + cnic, headers=owner(bad)).status_code == 403
    assert c.get("/api/ledger/" + other, headers=owner(tok)).status_code == 403    # someone else's valid token
    assert not main.S["credentials"] and not main.S["citizens"].get(cnic, {}).get("registered")


def test_old_token_cannot_replace_a_newer_registration(c):
    old = register(c)
    main.reset_state()
    new = register(c)
    assert c.get("/api/ledger/42101-1111111-1", headers=owner(old)).status_code == 403
    assert c.get("/api/ledger/42101-1111111-1", headers=owner(new)).status_code == 200


def test_meta_exposes_instance_id_and_start_time(c):
    from datetime import datetime
    m = c.get("/api/meta").json()   # public: not secrets
    assert m["instance_id"] == main.INSTANCE_ID and len(m["instance_id"]) >= 8
    assert datetime.fromisoformat(m["started_at"]).tzinfo is not None
    main.reset_state()              # "Reset demo" is not a restart: same instance
    assert c.get("/api/meta").json()["instance_id"] == m["instance_id"]


def test_event_status_needs_operator_key(c):
    tok = register(c)
    ev = attack(c, "42101-1111111-1").json()
    path = "/api/console/event/" + ev["event_id"]
    assert c.get(path).status_code == 401
    assert c.get(path, headers={"X-Admin-Token": "wrong"}).status_code == 401
    r = c.get(path, headers=ADMIN)
    assert r.status_code == 200 and r.json()["decision"] == "PENDING_OWNER" and r.json()["alert_status"] == "pending"
    c.post("/api/decision", headers=owner(tok), json={"alert_id": ev["alert_id"], "decision": "deny"})
    s = c.get(path, headers=ADMIN).json()
    assert s == {"event_id": ev["event_id"], "decision": "BLOCKED_BY_OWNER", "signed": False, "alert_status": "blocked"}
    assert c.get("/api/console/event/NOPE", headers=ADMIN).status_code == 404


# ------------------------------------------------------------------ seeded history stays recent on any date
@pytest.mark.parametrize("hour,minute", [(0, 30), (2, 30), (12, 0), (23, 55)])
def test_seed_is_rebased_to_now(c, monkeypatch, hour, minute):
    from datetime import datetime, timedelta
    import risk
    at = datetime(2027, 3, 9, hour, minute, tzinfo=main.PKT)
    raw = {e["event_id"]: e["ts"] for e in main.load("events")}
    monkeypatch.setattr(main, "now", lambda: at)
    main.reset_state(at)
    evs = {e["event_id"]: datetime.fromisoformat(e["ts"]) for e in main.S["events"]}
    assert at - timedelta(hours=24) < max(evs.values()) <= at
    assert all(t.timetz() == datetime.fromisoformat(raw[i]).timetz() for i, t in evs.items())
    assert all(datetime.fromisoformat(s["issued_at"]) == evs[s["event_id"]] for s in main.S["sims"])
    cnics, districts = risk.device_velocity(main.S["by_device"], "FSD-BVS-0019", at)
    assert cnics == 287 and districts >= 4
    assert main.watchlist()[0]["device_id"] == "FSD-BVS-0019"
    register(c)
    ev = attack(c, "42101-1111111-1").json()
    assert ev["decision"] == "PENDING_OWNER" and ev["risk_score"] >= 90
    assert main.watchlist()[0]["device_id"] == "FSD-BVS-0019"


def test_console_works_when_loaded_like_vercel():
    """Vercel imports backend.main from the repo root, where `import risk` does not exist."""
    import subprocess
    import sys
    code = ("from fastapi.testclient import TestClient; from backend.main import app; "
            "r = TestClient(app).get('/api/console/snapshot', headers={'X-Admin-Token': 'test-admin'}); "
            "assert r.status_code == 200 and r.json()['watchlist'], r.text")
    r = subprocess.run([sys.executable, "-c", code], cwd=main.ROOT.parent, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-1500:]


# ------------------------------------------------------------------ NCCIA report (simulated)
def test_not_me_writes_full_nccia_case_at_once(c):
    tok = register(c)
    ev = attack(c, "42101-1111111-1").json()
    r = c.post("/api/decision", headers=owner(tok), json={"alert_id": ev["alert_id"], "decision": "deny"}).json()["nccia"]
    assert r["simulated"] is True and r["ref"].startswith("DEMO-NCCIA-") and r["by"] == "owner" and r["ring"]
    assert all(r[k] for k in ("timeline", "evidence", "laws", "asks"))
    texts = [r["title"], r["story"]] + [t["text"] for t in r["timeline"]] + r["evidence"] + r["laws"] + r["asks"]
    assert all(t["en"] and t["ur"] for t in texts)
    led = c.get("/api/ledger/42101-1111111-1", headers=owner(tok)).json()
    assert [x["ref"] for x in led["reports"]] == [r["ref"]]
    for _ in range(40):
        if main.S["cases"]:
            break
        time.sleep(0.25)
    assert next(iter(main.S["cases"].values()))["nccia"]["ref"] == r["ref"]     # same report, not a second one


def test_nccia_report_for_sim_and_key_change_but_not_for_approval(c):
    d = c.get("/api/demo-identity").json()
    tok = register(c, cnic=d["cnic"], city=d["home_city"])
    sims = c.get("/api/ledger/" + d["cnic"], headers=owner(tok)).json()["sims"]
    rogue = next(s for s in sims if s["device_id"] == GANG)
    r = c.post("/api/sims/report", headers=owner(tok), json={"cnic": d["cnic"], "msisdn": rogue["msisdn"]}).json()["nccia"]
    assert r["event_id"] == rogue["event_id"] and any("section 17" in x["en"] for x in r["laws"])
    other = register(c)
    a = attack(c, "42101-1111111-1", purpose="key_change", device=KHI_DEVICE).json()
    r = c.post("/api/decision", headers=owner(other), json={"alert_id": a["alert_id"], "decision": "deny"}).json()["nccia"]
    assert any("section 14" in x["en"] for x in r["laws"]) and not r["ring"]
    a = attack(c, "42101-1111111-1", device=KHI_DEVICE).json()
    assert c.post("/api/decision", headers=owner(other), json={"alert_id": a["alert_id"], "decision": "approve"}).json()["nccia"] is None
    reports = c.get("/api/ledger/42101-1111111-1", headers=owner(other)).json()["reports"]
    assert len(reports) == 1 and reports[0]["cnic"] == "42101-1111111-1"        # never another citizen's report
