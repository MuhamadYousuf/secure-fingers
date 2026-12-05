"""Fraud Radar: explainable risk scoring for a biometric verification event."""
import math
from datetime import datetime, timedelta


def haversine_km(a, b):
    lat1, lon1, lat2, lon2 = map(math.radians, (a[0], a[1], b[0], b[1]))
    h = math.sin((lat2 - lat1) / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2
    return 2 * 6371 * math.asin(math.sqrt(h))


def device_velocity(events_by_device, device_id, now, hours=96):
    """Distinct CNICs verified by this device recently, and how many home districts they span."""
    since = now - timedelta(hours=hours)
    cnics = set()
    for e in events_by_device.get(device_id, []):
        if datetime.fromisoformat(e["ts"]) >= since:
            cnics.add(e["cnic"])
    districts = {c.split("-")[0] for c in cnics}
    return len(cnics), len(districts)


def score_event(event, owner, device, events_by_device, now):
    """Return (score 0-100, reasons[], signals{}). owner may carry a live phone location."""
    score, reasons, sig = 0, [], {}

    # 1. Impossible travel: owner's live phone location (or home) vs the device location
    owner_loc = owner.get("phone_latlng") or owner["home_latlng"]
    live = bool(owner.get("phone_latlng"))
    dist = haversine_km(owner_loc, device["latlng"])
    sig["distance_km"] = round(dist)
    if dist > 300:
        pts = 35 if live else 20
        score += pts
        reasons.append("Impossible travel: your phone is %d km away from this %s device" % (dist, device["city"])
                       if live else "Verification %d km from your home city" % dist)
    elif dist > 50:
        score += 8
        reasons.append("Verification in another city (%d km)" % dist)

    # 2. Replay similarity: real fingers vary; silicone casts repeat almost exactly
    sim = event["template_similarity"]
    sig["template_similarity"] = sim
    if sim >= 0.98:
        score += 25
        reasons.append("Too-perfect scan: %.3f similarity to a previous capture (real fingers: 0.84-0.95). Likely a silicone copy" % sim)
    elif sim >= 0.96:
        score += 12
        reasons.append("Unusually repeatable scan (%.3f)" % sim)

    # 3. Device velocity: one device verifying many CNICs from many districts
    n_cnics, n_districts = device_velocity(events_by_device, device["device_id"], now)
    sig["device_cnics_96h"], sig["device_districts"] = n_cnics, n_districts
    # A franchise serves its own neighbourhood; a gang device verifies stolen CNICs from all over Pakistan.
    if n_cnics > 100 and n_districts >= 4:
        score += 20
        reasons.append("Device %s verified %d different CNICs from %d districts in 4 days" % (device["device_id"], n_cnics, n_districts))
    elif n_districts >= 4 or n_cnics > 150:
        score += 10
        reasons.append("Device serving unusually many districts (%d) / CNICs (%d)" % (n_districts, n_cnics))

    # 4. Time of day
    hour = datetime.fromisoformat(event["ts"]).hour
    if hour < 6:
        score += 10
        reasons.append("Night-time verification (%02d:00)" % hour)

    # 5. Purpose
    pts = {"SIM": 10, "key_change": 10, "bank": 6, "wallet": 6}.get(event["purpose"], 0)
    if pts:
        score += pts
        reasons.append("High-impact action: %s" % {"SIM": "new SIM activation", "key_change": "identity key replacement",
                                                    "bank": "bank account opening", "wallet": "wallet account opening"}[event["purpose"]])
    return min(score, 100), reasons, sig


def policy(score):
    if score < 30:
        return "ALLOW"
    if score <= 70:
        return "ASK_OWNER"
    return "HOLD_ASK_OWNER"
