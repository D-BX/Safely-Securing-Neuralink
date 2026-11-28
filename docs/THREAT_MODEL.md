# Threat model — the implant ↔ companion app link

Scope: the wireless channel between an N1-class implant and the patient's
phone app, plus the implant's handling of what arrives on it. The cloud
backend, the firmware update pipeline, the surgical robot and the supply
chain are **out of scope** for the testbed and remain risk-register entries
only.

## What is being modelled, and what is not

Neuralink's link protocol is not public. The baseline in this project is a
*BLE-default medical device profile* reconstructed from published work on
implantable device radios — Halperin et al. (2008) on pacemaker radio
attacks, Denning et al. (2009) on neurosecurity, Pycroft et al. (2016) on
brainjacking — together with well-documented BLE pairing weaknesses and the
FDA's premarket cybersecurity expectations.

It is therefore a model of **a class of design choices**, not a model of
Neuralink's product. Every number in `report/REPORT.md` should be read as
"what this design choice costs or buys", never as a measurement of a real
device.

## Assets

| Asset | Why it matters |
|---|---|
| Neural decode stream | Permanent and highly identifying. Cannot be reissued like a password. |
| Actuation state (gain, safety limits, session) | Controls what the cursor does on the patient's screen. |
| Link availability | For some patients this is the primary means of communication. |
| Session key material | Compromise collapses every cryptographic control at once. |

## Attacker capability tiers

| Tier | Capability | Realistic source |
|---|---|---|
| **A1** | Passive RF observer within range | Anyone with an SDR in the same room |
| **A2** | Active RF: inject, replay, jam | Same, with a transmitter |
| **A3** | A2 **plus the session key** | Malware on the paired phone; a stolen unlocked phone — the "companion app compromise" risk from the deck |

Tier enforcement is a code-level invariant, not a convention:
`SessionContext.key_if_compromised(tier)` raises `PermissionError` below A3,
so an A1 or A2 result cannot be quietly contaminated by key material the
attacker should not hold (`tests/test_frames_and_session.py`).

## STRIDE, scoped to this link

| STRIDE | Concrete threat here | v0 baseline | v1 hardened | Evidence |
|---|---|---|---|---|
| **S**poofing | Attacker transmits frames that appear to come from the paired app | No origin authentication at all; any well-formed frame is accepted | AEAD over an ECDH/HKDF session key; forgery requires the key | exp2 |
| **T**ampering | Frames altered in flight — cursor deltas, or a gain command's argument | Nothing detects modification | AEAD covers payload; header (type + sequence) authenticated as AAD | exp2, exp4 |
| **R**epudiation | No record of which endpoint issued an actuation change | No sequence numbers, no log binding | Monotonic per-direction sequence numbers | exp2 |
| **I**nformation disclosure | Neural decode stream read off the air | Fully readable | Encrypted — **but frame timing still leaks patient activity** | exp1 |
| **D**enial of service | Jam the link; flood the receiver to drain the battery | Keeps paying full RX cost; never reaches a safe state | Duty-cycle backoff; watchdog → SAFE mode | exp3 |
| **E**levation of privilege | Disable the safety limiter, then drive gain out of the safe envelope — above the ceiling, or below the floor into an inverted cursor | Any attacker can do this | Rate limiter throttles a fast attacker; a clinic-only, two-sided limiter keeps gain in the envelope. Stopping the session is still possible at A3 | exp2, exp6 |

## Controls in v1, and which threat each answers

1. **OOB-confirmed pairing → X25519 → HKDF session key.** Spoofing, tampering.
2. **Per-frame AES-GCM, truncatable tag.** Spoofing, tampering, disclosure.
3. **Direction-bound nonce.** Prevents reflecting an uplink frame onto the downlink.
4. **Monotonic sequence + sliding anti-replay window.** Replay of a frame already accepted.
5. **Authenticated sender timestamp, 250 ms age check.** Suppress-and-release: a
   frame jammed at the implant and transmitted later is unseen by the window,
   so only its age gives it away (exp2 delay sweep).
6. **Per-command-class token bucket.** Elevation of privilege; limits a fast keyed attacker.
7. **Clinic-only, two-sided safety limiter.** Elevation of privilege; ceiling
   *and* floor survive key compromise. A ceiling alone passes a negative gain.
8. **Watchdog → SAFE mode.** DoS; bounds how long a bad command stays in effect.
9. **RX duty-cycle backoff.** Battery-drain DoS.
10. **On-device anomaly detection.** Everything, at tier A3, where 1–5 are already defeated.

Controls 6–10 are the ones that still do work once the key is gone. That is
the argument for layering them rather than treating encryption as the
answer.

## Known weaknesses of v1 as built

These are design limitations the experiments exposed, not bugs:

- **Frame type and sequence number travel in the clear.** They are
  authenticated but not encrypted, which lets an attacker pick command
  frames out of a capture without reading any payload (`attacks/replay.py`).
- **Traffic rate leaks patient activity** unless constant-rate padding is
  enabled, which costs 49% more energy (exp1).
- **A keyed attacker on its own radio burns sequence space**, pushing the
  window past the legitimate sender and causing the honest app's frames to be
  rejected until it catches up — a denial of service available at tier A3.
  **Malware inside the app does not**: it shares the app's sequence counter,
  so it causes no collisions at all (exp6, "in-app malware"). Sequence
  collisions are therefore not a reliable tripwire for the A3 source this
  model names.
- **The watchdog is fed by any authenticated frame**, so a keyed attacker's
  own traffic keeps the device out of SAFE mode. This is why the clinic-only
  limiter, not the watchdog, is what bounds A3 impact (exp2).
- **STOP_SESSION is still remotely settable.** The limiter keeps gain inside
  the envelope, but a keyed attacker can simply take the cursor away. That is
  denial of control, not unsafe actuation, and no limiter setting prevents it
  (exp2, "inject A3, stop session").
- **The age check assumes a shared time base.** A BLE link has one in its
  connection event counter. Without it, the window alone admits a delayed
  release for as long as the frame stays inside it — about 12 s at a 64-frame
  window and ~5 Hz of keepalives.
- **Detection is not wired to any response.** The detector scores windows;
  nothing in the implant acts on an alarm. Containment (revocation, exp7) is
  modelled separately, with its latency swept as a parameter.
