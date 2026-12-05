# Thumb Ledger

**A copied thumb should never be enough to become you.**

In Pakistan a thumbprint opens SIMs, bank accounts and mobile wallets. Gangs lift prints from voter lists, forms and CNIC copies, cast them in silicone, and use them at franchise biometric scanners. In one 2021 FIA case in Faisalabad, a single ring held 6,000+ silicone prints and activated ~7,000 SIMs in victims' names. The victim finds out when police come about a crime committed with "their" SIM.

Thumb Ledger makes the CNIC owner's phone the second factor for their thumb:

1. **Bind once.** Face check, then the phone creates a WebAuthn passkey inside its secure hardware.
2. **Every scan is scored.** Fraud Radar scores each biometric verification: impossible travel from the owner's phone, a too-perfect (silicone) print, a scanner verifying CNICs from all over the country, night-time, and the action's impact.
3. **Risky scans ask the owner.** The phone shows shop, city and distance. "Not me" is signed with the passkey. No answer in 90 seconds means **blocked** (default deny).
4. **One tap exposes the ring.** A Gemini agent (Google ADK) investigates the scanner, blocks every SIM it issued on stolen identities, notifies the other victims, suspends the device and writes the FIA/PTA case file.

## Try it

Live: https://thumb-ledger-842397222016.asia-south1.run.app

| Screen | Path | Who |
|---|---|---|
| Landing page | `/` | Everyone |
| Citizen app (PWA, English and Urdu) | `/app/` | Citizens, on a phone |
| Franchise scanner (attack simulator) | `/terminal/#key=OPERATOR_KEY` | Demo operator |
| Fraud operations console | `/console/#key=OPERATOR_KEY` | Telcos, banks, PTA |

## Features

- **Citizen app:**
  - Three-step onboarding with a live selfie face check (the match itself is simulated) and passkey creation.
  - An identity ledger of every use of your thumb.
  - **SIMs in your name**, with "Not mine, block this SIM", which also triggers an investigation.
  - **Freeze my identity**, which refuses every verification until you unfreeze.
  - Full-screen alerts with an auto-block countdown, signed decisions and receipts.
  - English and Urdu (Nastaliq, right-to-left).
- **Console:**
  - Live map with impossible-travel routes.
  - Fraud Radar feed and a device watchlist (scanners serving many districts at night).
  - The investigator agent transcript, which survives a reload.
  - Case graph and a downloadable case file.
  - Gemini status.
  - **Replay the 2021 attack:** 312 scans in 3 nights, and when Thumb Ledger would have stopped the ring at 1%, 5% and 20% adoption (at 5%: stopped at scan 21, 292 SIMs prevented).
- **Terminal:** a realistic biometric verification device. Real thumb or silicone copy, any CNIC, any scanner, and the "I lost my phone" key-replacement attack.

## Security

- **Passkeys:** owner decisions are WebAuthn assertions verified server-side (challenge, origin, RP ID, sign count, user verification).
- **No silent re-registration:** a protected CNIC cannot be re-registered (409). A key replacement always goes to the current owner.
- **Owner-only data:** per-owner session tokens are checked with constant-time comparison. Ledgers, decisions, freezes and SIM reports are owner-only.
- **Operator key:** the operator screens and endpoints need `ADMIN_TOKEN`, sent only as a header. The server fails closed on Cloud Run if the key is missing.
- **No credentials in URLs:** live streams use single-use, channel-bound, 30-second tickets.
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

## What is real and what is simulated

**Real:**
- The risk engine.
- Passkey signing and the owner veto.
- Default deny.
- The Gemini/ADK agent and its tools.
- The live multi-screen system.

**Simulated:**
- NADRA and operator integrations.
- Scanner hardware. The "silicone" button sets the capture similarity a real scanner SDK would measure.
- The face match.

All CNICs and phone numbers are synthetic, generated by `backend/seed.py` and modelled on the 2021 case.
