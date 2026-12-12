# Thumb Ledger

**A copied thumb should never be enough to become you.**

In Pakistan a thumbprint opens SIMs, bank accounts and mobile wallets. Gangs lift prints from voter lists, forms and CNIC copies, cast them in silicone, and use them at franchise biometric scanners. In one 2021 FIA case in Faisalabad, a single ring held 6,000+ silicone prints and activated ~7,000 SIMs in victims' names. The victim finds out when police come about a crime committed with "their" SIM.

Thumb Ledger makes the CNIC owner's phone the second factor for their thumb:

1. **Bind once.** Face check, then the phone creates a WebAuthn passkey inside its secure hardware.
2. **Every scan is scored.** Fraud Radar scores each biometric verification: impossible travel from the owner's phone, a too-perfect (silicone) print, a scanner verifying CNICs from all over the country, night-time, and the action's impact.
3. **Risky scans ask the owner.** The phone shows shop, city and distance. "Not me" is signed with the passkey. No answer in 90 seconds means **blocked** (default deny).
4. **One tap exposes the ring.** A Gemini agent (Google ADK) investigates the scanner, blocks every SIM it issued on stolen identities, notifies the other victims, suspends the device and writes the FIA/PTA case file.

## Try it (judges start here)

Live app: **<YOUR_APP_URL>**

| Screen | Full URL | Who |
|---|---|---|
| Landing page | <YOUR_APP_URL>/ | Everyone |
| Citizen app (PWA, English and Urdu) | <YOUR_APP_URL>/app/ | Citizens, on a phone. No key needed |
| Franchise scanner (attack simulator) | <YOUR_APP_URL>/terminal/ | Operator key needed |
| Fraud operations console | <YOUR_APP_URL>/console/ | Operator key needed |

The landing page also has an **Operator console** button (top right) and a "Try it" section linking all three screens.

### The operator key

The scanner and console show citizens' verification data and can reset the demo, so they are locked with an operator key.
The key is set as the `ADMIN_TOKEN` environment variable on the server (Vercel project settings) and shared privately with judges and the demo team. It is never written in this repository.

One-click links (replace `<YOUR_APP_URL>` with the deployment and `<OPERATOR_KEY>` with the key you were given):
- Console: `<YOUR_APP_URL>/console/#key=<OPERATOR_KEY>`
- Scanner: `<YOUR_APP_URL>/terminal/#key=<OPERATOR_KEY>`

Other ways to use it:
- Open a screen and paste the key into the **Operator sign-in** box that appears. It is remembered in that browser.
- The part after `#` is never sent to the server, and the page removes it from the address bar.

### How to test it (about 5 minutes)

You need a laptop. A phone makes it more realistic, but a second browser tab works too.

1. **Open the three screens.**
   - On the laptop, open the **console** and the **scanner** in two tabs and enter the operator key.
   - On your phone (or a third tab), open the **citizen app**. On the console you can click the small QR code to get a big one to scan.
   - Optional: click **Reset demo** in the console header for clean numbers.
2. **Sign up as a citizen.**
   - In the app, tap **Use a demo identity** (a synthetic CNIC that already has a rogue 4 am SIM in its name), then Continue.
   - Do the face check (any face works; the match is simulated).
   - Tap **Create identity key**. Your phone or laptop asks for your fingerprint, face or PIN to create a passkey.
   - If your device can't create one, tap **My phone can't create a key (demo fallback)**.
3. **Attack with a copied thumb.**
   - In the scanner, click **Latest sign-up** (fills the CNIC you just registered).
   - Pick scanner **FSD-BVS-0019** (Faisalabad), keep **Silicone copy** selected, and press **Scan thumb**.
   - The console map draws an impossible-travel line and Fraud Radar scores the scan.
4. **Answer as the owner.**
   - The citizen app shows a full-screen red alert with the shop, city and distance.
   - Tap **Not me** and confirm with your fingerprint, face or PIN. The decision is signed with your passkey.
   - The scanner flips to **Blocked by owner**. If you don't answer within 90 seconds it is blocked anyway.
5. **Watch the Gemini agent.**
   - The console's agent panel investigates the scanner: it links the stolen identities, blocks the SIMs, notifies other victims and suspends the device.
   - A case graph and a downloadable case file open when it finishes.
   - Scanning again on that device now shows **Held**: the device is suspended.
6. **Try the other features.**
   - Scanner: **Try to steal the identity key ("I lost my phone")**. The owner's phone is asked again.
   - App: open the **SIMs** tab and tap **Not mine, block this SIM** on the 4 am SIM.
   - App: turn on **Freeze my identity**, scan again, and see it refused.
   - App: switch to Urdu.
   - Console: click **Replay 2021 attack** to see when Thumb Ledger would have stopped the real Faisalabad ring at 1%, 5% and 20% adoption.
   - Console: click **Investigate this scanner** on any red Fraud Radar item to run the agent without a phone.

If Gemini is busy or has no key, an offline investigator runs the same tools, so the flow still completes.

## Features

- **Citizen app:**
  - Three-step onboarding with a live selfie face check (the match itself is simulated) and passkey creation.
  - An identity ledger of every use of your thumb.
  - **SIMs in your name**, with "Not mine, block this SIM", which also triggers an investigation.
  - **Freeze my identity**, which refuses every verification until you unfreeze.
  - Full-screen alerts with an auto-block countdown, signed decisions and receipts.
  - An NCCIA case report written automatically when you tap "Not me" or report a SIM, with or without Gemini (demo: not sent).
  - English and Urdu (Nastaliq, right-to-left).
- **Console:**
  - Live map with impossible-travel routes.
  - Fraud Radar feed and a device watchlist (scanners serving many districts at night).
  - The investigator agent transcript, which survives a reload.
  - Case graph and a downloadable case file.
  - **Replay the 2021 attack:** 312 scans in 3 nights, and when Thumb Ledger would have stopped the ring at 1%, 5% and 20% adoption (at 5%: stopped at scan 21, 292 SIMs prevented).
- **Terminal:** a realistic biometric verification device. Real thumb or silicone copy, any CNIC, any scanner, and the "I lost my phone" key-replacement attack.

## Security

- **Passkeys:** owner decisions are WebAuthn assertions verified server-side (challenge, origin, RP ID, sign count, user verification).
- **No silent re-registration:** a protected CNIC cannot be re-registered (409). A key replacement always goes to the current owner.
- **Owner-only data:** per-owner session tokens are checked with constant-time comparison. Ledgers, decisions, freezes and SIM reports are owner-only.
- **Operator key:** the operator screens and endpoints need `ADMIN_TOKEN`, sent only as a header. The server fails closed when hosted (Vercel or Cloud Run) if the key is missing.
- **No credentials in URLs:** live streams use signed, single-use, channel-bound, 30-second tickets (HMAC, valid across instances).
- **Input handling:** strict validation of CNICs, purposes, cities and coordinates. Malformed bodies get a 400, never a 500. Names are sanitised and all output is HTML-escaped.
- **Server hardening:** security headers, API docs disabled, caps on connections and registrations.

## Tests

```
cd backend
../.venv/Scripts/python -m pytest -q test_app.py
```

57 tests:
- **Flows:** allow, alert, deny, approve, auto-block, freeze, key change, SIM report, agent case.
- **Validation:** bad CNICs, cities, coordinates, payloads and malformed JSON.
- **Attacks:** re-registration hijack, cross-user tokens, forged or double decisions, reporting someone else's SIM, operator endpoints without a key, URL credentials, stream-ticket reuse.

## Built with

Gemini API, Google Agent Development Kit, Cloud Run, Cloud Build, FastAPI, WebAuthn (py_webauthn and SimpleWebAuthn), Leaflet, Cytoscape.

## Run locally

```
python -m venv .venv && .venv/Scripts/pip install -r backend/requirements.txt
cd backend && ../.venv/Scripts/python -m uvicorn main:app --port 8080
```

Optional environment variables:
- `GOOGLE_API_KEY`: Gemini key. Without it, an offline investigator runs the same tools.
- `ADMIN_TOKEN`: operator key.
- `ALERT_TIMEOUT`: seconds before an unanswered alert is auto-blocked (default 90).
- `STREAM_SECRET`: signing key for live-feed tickets (falls back to `ADMIN_TOKEN`).

## Deploy to Vercel

The whole app (API + all four screens) deploys as one FastAPI Vercel Function. The
Cloud Run assumption of a single always-on process is handled by three changes:
stateless HMAC stream tickets, lazy expiry of timed-out alerts, and a console-side
fallback that finishes an investigation if the server's background task was paused.

1. Push this repo to GitHub.
2. In Vercel, **Add New → Project** and import it. Vercel detects FastAPI and uses
   `backend.main:app` from `pyproject.toml`. Check that the framework is **FastAPI**,
   not **Container** (the `Dockerfile` is only for Cloud Run/local Docker).
3. Add environment variables in **Project Settings → Environment Variables**:
   - `ADMIN_TOKEN` — **required**; operator screens fail closed on Vercel without it.
   - `GOOGLE_API_KEY` — optional; if absent the offline investigator runs the same tools.
   - `STREAM_SECRET` — strongly recommended: signs live tickets and phone registrations, so phones stay
     registered when the instance changes. Falls back to `ADMIN_TOKEN`; changing it signs every phone out.
   - `ALERT_TIMEOUT` — optional, default `90`.
4. Deploy. The screens are at `/`, `/app/`, `/terminal/` and `/console/` on your
   `*.vercel.app` domain. Use it as `<YOUR_APP_URL>` in this README and
   `docs/DEMO_RUNBOOK.md`.

Limits to know:
- Hobby functions have a 300 s maximum duration. The SSE feeds reconnect
  automatically when a function times out, and every screen catches up on what it
  missed (phone re-fetches its ledger, terminal looks up its scan, console reloads its
  snapshot), so no alert or decision is lost in the gap.
- State is in memory per instance and is lost when Vercel recycles an instance
  (~5 minutes idle). The console header shows "Server up since HH:MM" and a banner
  when the instance changes; an open phone restores its own registration
  from its signed token (valid 7 days), but alerts, cases and a freeze are lost. For a demo,
  click **Reset demo** when you start. For a
  production deployment, move `S` to Redis/Postgres (and WebAuthn challenges to
  a shared store) and run the agent through Vercel Queues/Workflows.
- WebAuthn needs HTTPS and a stable RP ID; your Vercel host supplies both. Register
  passkeys on the final domain — a passkey bound to the old Cloud Run host will not
  work on the Vercel host.

## What is real and what is simulated

**Real:**
- The risk engine.
- Passkey signing and the owner veto.
- Default deny.
- The Gemini/ADK agent and its tools.
- The live multi-screen system.

**Simulated:**
- The NCCIA report. The case is written automatically from the scan's real evidence, but nothing is sent to NCCIA.
- NADRA and operator integrations.
- Scanner hardware. The "silicone" button sets the capture similarity a real scanner SDK would measure.
- The face match.

All CNICs and phone numbers are synthetic, generated by `backend/seed.py` and modelled on the 2021 case.
