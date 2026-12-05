# Thumb Ledger: Demo Runbook

Live URL: https://thumb-ledger-842397222016.asia-south1.run.app
- Console (projector): `/console/`  ·  Terminal (attacker laptop): `/terminal/`  ·  Citizen app (phones): `/app/`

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
| 0:20 | Presenter | Click the small QR on the console → big QR. Judge scans, taps **Create my identity passkey**, unlocks with their phone's fingerprint/PIN |
| 0:45 | Attacker | Terminal: click **Latest registered** (fills the judge's CNIC), device = FSD-BVS-0019, press **Silicone thumb** (press the prop on the laptop for show) |
| 0:50 | - | Console map flies to Karachi ↔ Faisalabad, red line + "Impossible travel" banner |
| 0:55 | Judge | Phone goes full-screen red. Judge taps **NOT ME: BLOCK** → phone asks for their unlock → signed |
| 1:05 | - | Terminal flips to **BLOCKED BY OWNER**; agent starts in the console |
| 1:15 | - | Case overlay: gang graph bursts, 312 SIMs blocked, case file |
| 1:35 | Attacker | Close the overlay, press **Act 2: "I lost my phone", replace key** → judge's phone alerts again → judge blocks |
| 1:50 | Presenter | "One tap from one citizen exposed a whole gang. Aap ka angootha, aap ki ijazat." |

## If something breaks
| Problem | Do this |
|---|---|
| Judge's phone can't create a passkey | Tap "My phone can't create a passkey (demo fallback)", or switch to the backup phone |
| Alert doesn't arrive on the phone | Reload `/app/` on the phone; pending alerts re-appear on load |
| Gemini slow/busy | Fine: the agent tries other Gemini models, then the offline investigator finishes the same steps |
| Wi-Fi dies | Phone hotspot for laptops; the URL is public HTTPS |
| Everything dies | Play the backup screen recording |

## Honest answers (Q&A)
- **Data:** synthetic, modelled on the FIA Faisalabad 2021 case; CNICs are fake test numbers.
- **Passkeys:** real WebAuthn in the browser (phone's secure hardware). Production = Android app with StrongBox keys + Google Key Attestation.
- **Face check at registration:** simulated in the MVP (real NADRA liveness in production).
- **Google stack:** Cloud Run, Cloud Build, Gemini API, Agent Development Kit. (Map tiles are OpenStreetMap.)
- **Already protected CNIC can't be re-registered** (try it live: 409 "Key replacement requires the owner's approval").
