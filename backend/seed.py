"""Generate the synthetic Thumb Ledger dataset.

Modelled (scaled down) on the FIA Faisalabad 2021 case: one rogue BVS device
activating hundreds of SIMs on stolen CNICs, mostly at night, with
near-identical ("too perfect") fingerprint captures. All CNICs are fake test
values. No real person's data is used.

Usage: python seed.py [out_dir]   -> writes JSON files into out_dir (default ../data)
"""
import json
import os
import random
import sys
from datetime import datetime, timedelta, timezone

random.seed(42)
PKT = timezone(timedelta(hours=5))
NOW = datetime(2026, 12, 5, 12, 0, tzinfo=PKT)

CITIES = {
    "Karachi": (24.8607, 67.0011),
    "Lahore": (31.5204, 74.3587),
    "Islamabad": (33.6844, 73.0479),
    "Faisalabad": (31.4504, 73.1350),
    "Hyderabad": (25.3960, 68.3578),
    "Multan": (30.1575, 71.5249),
    "Peshawar": (34.0151, 71.5249),
    "Quetta": (30.1798, 66.9750),
    "Sukkur": (27.7052, 68.8574),
    "Gujranwala": (32.1877, 74.1945),
}
CITY_CODES = {"Karachi": "42101", "Lahore": "35202", "Islamabad": "61101", "Faisalabad": "33100",
              "Hyderabad": "41303", "Multan": "36302", "Peshawar": "17301", "Quetta": "54400",
              "Sukkur": "45504", "Gujranwala": "34101"}
OPERATORS = ["Jazz", "Zong", "Telenor", "Ufone"]
FIRST = ["Ahmed", "Ali", "Fatima", "Ayesha", "Bilal", "Hira", "Usman", "Sana", "Hamza", "Zainab",
         "Imran", "Maryam", "Faisal", "Noor", "Kashif", "Rabia", "Saad", "Iqra", "Talha", "Mehwish"]
LAST = ["Khan", "Siddiqui", "Qureshi", "Sheikh", "Malik", "Butt", "Abbasi", "Memon", "Baloch", "Chaudhry"]

GANG_DEVICE = "FSD-BVS-0019"


def jitter(latlng, km=6):
    d = km / 111.0
    return (round(latlng[0] + random.uniform(-d, d), 5), round(latlng[1] + random.uniform(-d, d), 5))


def make_cnic(city, used):
    while True:
        cnic = "%s-%07d-%d" % (CITY_CODES[city], random.randint(0, 9999999), random.randint(1, 9))
        if cnic not in used:
            used.add(cnic)
            return cnic


def iso(dt):
    return dt.isoformat()


def main(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    used = set()

    # ---- devices: ~40 legit franchise BVS devices + the gang device
    devices = []
    for i in range(40):
        city = random.choice(list(CITIES))
        devices.append({
            "device_id": "%s-BVS-%04d" % (city[:3].upper(), i + 1),
            "operator": random.choice(OPERATORS),
            "franchise_id": "FR-%03d" % (i + 1),
            "franchise_name": "%s Mobile Point %d" % (city, i + 1),
            "city": city, "latlng": jitter(CITIES[city]), "status": "ok",
        })
    devices.append({"device_id": GANG_DEVICE, "operator": "Zong", "franchise_id": "FR-019",
                    "franchise_name": "Madina Mobile Franchise, Jhang Bazaar", "city": "Faisalabad",
                    "latlng": (31.4187, 73.0791), "status": "ok"})
    legit_devices = [d for d in devices if d["device_id"] != GANG_DEVICE]

    # ---- citizens: 1,200 people across Pakistan
    citizens = []
    for _ in range(1200):
        city = random.choices(list(CITIES), weights=[30, 20, 8, 8, 7, 7, 6, 4, 4, 6])[0]
        citizens.append({"cnic": make_cnic(city, used), "name": "%s %s" % (random.choice(FIRST), random.choice(LAST)),
                         "home_city": city, "home_latlng": jitter(CITIES[city]), "registered": False})

    events, sims = [], []
    eid = 0

    def add_event(cnic, dev, ts, purpose, similarity, label):
        nonlocal eid
        eid += 1
        events.append({"event_id": "EV-%06d" % eid, "cnic": cnic, "device_id": dev["device_id"],
                       "purpose": purpose, "ts": iso(ts), "latlng": dev["latlng"], "city": dev["city"],
                       "match_score": round(random.uniform(0.91, 0.99), 3),
                       "template_similarity": similarity, "label": label})
        if purpose == "SIM":
            sims.append({"msisdn": "03%02d%07d" % (random.randint(0, 49), random.randint(0, 9999999)),
                         "cnic": cnic, "device_id": dev["device_id"], "event_id": "EV-%06d" % eid,
                         "issued_at": iso(ts), "status": "active"})

    # ---- background traffic: ~5,000 normal verifications over 30 days, daytime, at devices near home
    for _ in range(5000):
        c = random.choice(citizens)
        near = [d for d in legit_devices if d["city"] == c["home_city"]] or legit_devices
        dev = random.choice(near)
        ts = NOW - timedelta(days=random.uniform(0, 30))
        ts = ts.replace(hour=random.randint(9, 20), minute=random.randint(0, 59))
        purpose = random.choices(["SIM", "bank", "wallet", "reverify"], weights=[30, 25, 25, 20])[0]
        add_event(c["cnic"], dev, ts, purpose, round(random.uniform(0.84, 0.95), 3), "normal")

    # ---- decoys: genuine travellers verifying in another city (should score medium, not high)
    for _ in range(6):
        c = random.choice(citizens)
        dev = random.choice([d for d in legit_devices if d["city"] != c["home_city"]])
        ts = NOW - timedelta(days=random.uniform(0, 5))
        ts = ts.replace(hour=random.randint(10, 18))
        add_event(c["cnic"], dev, ts, "SIM", round(random.uniform(0.86, 0.93), 3), "decoy_traveller")

    # ---- the gang: 312 SIM activations on 287 stolen CNICs in 3 days, mostly 01:00-04:00
    gang = next(d for d in devices if d["device_id"] == GANG_DEVICE)
    victims = random.sample([c for c in citizens if c["home_city"] != "Faisalabad"], 287)
    plan = victims + random.sample(victims, 25)  # 25 victims get a 2nd SIM -> 312
    random.shuffle(plan)
    start = NOW - timedelta(days=3)
    for i, c in enumerate(plan):
        day = start + timedelta(days=i * 3 / len(plan))
        hour = random.choices([1, 2, 3, 4, 23, 13], weights=[25, 30, 25, 12, 5, 3])[0]
        ts = day.replace(hour=hour, minute=random.randint(0, 59), second=random.randint(0, 59))
        add_event(c["cnic"], gang, ts, "SIM", round(random.uniform(0.981, 0.999), 3), "gang")

    events.sort(key=lambda e: e["ts"])
    meta = {"generated_at": iso(NOW), "gang_device": GANG_DEVICE, "cities": CITIES,
            "counts": {"citizens": len(citizens), "devices": len(devices), "events": len(events),
                       "sims": len(sims), "gang_events": len(plan), "gang_victims": len(victims)}}

    for name, obj in [("citizens", citizens), ("devices", devices), ("events", events), ("sims", sims), ("meta", meta)]:
        with open(os.path.join(out_dir, name + ".json"), "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=1)
    print(json.dumps(meta["counts"], indent=1))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data"))
