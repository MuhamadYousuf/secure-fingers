# Thumb Ledger: Demo Runbook

Live URL: `<YOUR_APP_URL>` (your Vercel deployment)
- Console (projector): `/console/#key=OPERATOR_KEY`
- Terminal (attacker laptop): `/terminal/#key=OPERATOR_KEY`
- Citizen app (phones, public): `/app/`

The operator key (the `ADMIN_TOKEN` environment variable on the host, e.g. Vercel project settings; shared privately, never committed) locks the console, terminal, reset and the live feed, so nobody in the hall can wipe the demo or spam alerts. Open each operator URL once; the key sits after `#`, so it is never sent to the server or written to logs, and it is remembered in that browser and removed from the address bar. Live feeds use single-use 30-second stream tickets instead of credentials in URLs.

## 10 minutes before
1. Open `/console/` on the projector laptop, `/terminal/` on the attacker laptop.
2. Click **Reset demo** (console header) so the stats start clean.
3. **Backup phone:** a teammate opens `/app/` and registers a passkey now (keep it unlocked, volume up).
4. Run one full rehearsal on the backup phone; check the agent says "Gemini (...) via ADK is investigating" (not offline).
5. Click **Reset demo** again. Have the fake silicone-thumb prop ready.

## On stage (2 minutes)
| Time | Who | Action |
|---|---|---|
| 0:00 | Presenter | Hold up the fake thumb: "FIA caught one gang with 6,000 of these..." |
| 0:20 | Presenter | Click the small QR on the console → big QR. Judge scans, taps **Use a demo identity** (it already has a rogue 4 am Faisalabad SIM in the SIMs tab), Continue, face check, **Create identity key**, unlocks with their phone |
| 0:45 | Attacker | Terminal: click **Latest sign-up** (fills the judge's CNIC), device = FSD-BVS-0019, press **Silicone thumb** (press the prop on the laptop for show) |
| 0:50 | - | Console map flies to Karachi ↔ Faisalabad, red line + "Impossible travel" banner |
| 0:55 | Judge | Phone goes full-screen red. Judge taps **NOT ME: BLOCK** → phone asks for their unlock → signed |
| 1:05 | - | Terminal flips to **BLOCKED BY OWNER**; agent starts in the console |
| 1:15 | - | Case overlay: gang graph bursts, 312 SIMs blocked, case file |
| 1:35 | Attacker | Close the overlay, press **Try to steal the identity key** → judge's phone alerts again → judge blocks. (Pressing Scan again now shows HELD: the device is suspended) |
| 1:45 | Judge (optional) | SIMs tab → **Not mine, block this SIM** on the old 4 am SIM; or flip **Freeze my identity** and re-scan to show REFUSED: FROZEN |
| 1:50 | Presenter | "One tap from one citizen exposed a whole gang. Aap ka angootha, aap ki ijazat." |

## If something breaks
| Problem | Do this |
|---|---|
| Judge's phone can't create a passkey | Tap "My phone can't create a passkey (demo fallback)", or switch to the backup phone |
| Alert doesn't arrive on the phone | Reload `/app/` on the phone; pending alerts re-appear on load |
| Gemini slow/busy | Fine: the agent tries other Gemini models, then the offline investigator finishes the same steps |
| Wi-Fi dies | Phone hotspot for laptops; the URL is public HTTPS |
| Everything dies | Play the backup screen recording |

## Before going on stage
- Console header shows **Gemini live** (green chip). If it says Gemini offline, hover it for the reason; the offline investigator still runs the same steps.
- If the agent panel looks empty after a reload, the transcript and case come back from the server automatically; click "Open case" in the agent panel.
- No phone handy? Click **Investigate this scanner** on any red Fraud Radar item to run the agent from the console.

## Closing line (Scale)
Click **Replay 2021 attack**: 312 scans in 3 nights converge on one Faisalabad shop. "If only 5% of Pakistanis had Thumb Ledger, this ring stops at scan 21. 292 SIMs never get issued."

## Features to mention
- Owner alert with a countdown: no answer in 90 s means it is **blocked** (silence is never consent).
- Freeze my identity (like a credit freeze): every verification is refused until unfrozen.
- SIMs in your name: block a SIM that isn't yours, which triggers the same investigation.
- Full Urdu mode (Nastaliq, right-to-left).
- Device watchlist on the console: the gang device stands out before anyone reports it (9 districts, 91% at night).
- 57 automated tests: functional, edge cases and attacks (`backend/test_app.py`).

## Honest answers (Q&A)
- **Data:** synthetic, modelled on the FIA Faisalabad 2021 case; CNICs are fake test numbers.
- **Passkeys:** real WebAuthn in the browser (phone's secure hardware). Production = Android app with StrongBox keys + Google Key Attestation.
- **Face check at registration:** simulated in the MVP (real NADRA liveness in production).
- **Google stack:** Cloud Run, Cloud Build, Gemini API, Agent Development Kit. (Map tiles are OpenStreetMap.)
- **Already protected CNIC can't be re-registered** (try it live: 409 "Key replacement requires the owner's approval").
