# Measuring what Brain-Computer Interface link hardening actually buys

**Safely Securing Neuralink — CSCE 477-500, Fall 2026**
Wesley Hawkes, Dayo Bamgbelu, Rishab Jadhav, Avinash Kakarala, Aushmeet Singh,
Het Koradia, Christian Chhang

---

## Summary

A brain implant takes commands over a wireless link, so a security flaw on
that link is a patient-safety flaw. We built a simulated implant ↔ phone
Bluetooth link in two versions, a BLE-default baseline and a hardened design,
and ran seven attack types against them (30 seeds per condition). Five
(eavesdrop, replay, delayed release, injection, jamming) ran against both
designs; slow injection and uplink tampering need the stolen key, so they
ran against the hardened design only. Encryption and
authentication took every keyless attack from ~99% success to 0% (§4.2).
They did not stop an attacker holding the session key, which is what phone
malware provides. Once that attacker slowed down, it defeated both the rate
limiter and the anomaly detector and got 12.2 s of unsafe actuation before
any alarm (§4.7). The only control that held unsafe time at zero at every
attack rate was non-cryptographic: a safety limiter that only the clinic can
change, clamped at both ends (§4.2, §4.7). With the link hardened, the
highest remaining risk is one this testbed does not cover: malicious
firmware updates (§5).

## 1. Problem

Our check-in deck ended with a risk inventory: six risks mapped to the CIA
triad and six open questions. What it did not have was evidence. Every
mitigation we could have proposed at that point was an assertion — "use
encryption", "sign your firmware" — with no measurement behind it and no way
to say what any of it costs.

This report closes that gap for one risk area: the Bluetooth link between
the implant and the companion phone app. We built a deterministic simulation
of that link, implemented two protocol designs on it, attacked both, and
measured the difference. Three of the six deck risks are covered directly:
wireless eavesdropping/MITM, jamming/battery-drain DoS, and companion app
compromise.

The headline is not "encryption works". Encryption obviously works, and we
confirm it. The useful results are the places where it is not enough — and,
in §4.7, the place where our own first round of mitigations turned out not
to be enough either.

## 2. What is modelled — and what is not

**Neuralink's link protocol is not public.** The baseline here is not a
reconstruction of what Neuralink does. It is a _BLE-default medical device
profile_: a device that relies on BLE link-layer security and adds nothing
of its own. We assembled it from published work on implantable device radios
(Halperin et al. 2008; Denning et al. 2009; Pycroft et al. 2016), known BLE
"Just Works" pairing weaknesses, and FDA premarket cybersecurity guidance.

So the testbed evaluates **classes of design choice**, not a product. Every
number below means "what this choice costs or buys", never "what a Neuralink
implant does". We think this is the right scope for a course project: we can
be rigorous about a model we fully control, and we would be guessing about a
device whose protocol nobody outside the company has seen.

Also simulated rather than measured: the neural signal (a synthetic
center-out cursor task, not neural data), the radio (an energy model, not
hardware), and the attacker's RF access (assumed perfect within range).

## 3. The two designs

**v0 — baseline.** Link-layer encryption only. No application-layer
authentication, no sequence numbers, no command rate limiting, and no
fail-safe: on link loss the implant keeps executing the last command it
received.

**v1 — hardened.** OOB-confirmed pairing → X25519 → HKDF session key;
per-frame AES-GCM with a truncatable tag; monotonic sequence numbers with a
sliding anti-replay window; a 250 ms age check on each command's
authenticated sender timestamp; a per-command-class token bucket; a watchdog
that drops the device into SAFE mode when the link goes quiet; and RX
duty-cycle backoff under a flood.

Both designs clamp commanded gain to a safe envelope of 50–200 (the safe
default is 100). The clamp is two-sided on purpose: below the floor the
cursor freezes, and a negative gain runs it backwards. What varies between
conditions is whether a command over the air can switch the clamp off
(§4.2).

Application payload is 20 bytes in both — the BLE default ATT MTU of 23
minus the 3-byte ATT header. That matters: the v1 tag and counter do not fit
in the slack of an existing packet, so they are genuinely extra air time.

Attacker tiers are **A1** (passive listener), **A2** (active RF: inject,
replay, jam), and **A3** (A2 plus a compromised session key — phone malware,
which is exactly the "companion app compromise" risk from the deck). Full
STRIDE mapping in [`docs/THREAT_MODEL.md`](../docs/THREAT_MODEL.md).

All results are 30 seeds per condition, mean ± 95% CI.

---

## 4. Results

### 4.1 Confidentiality: encryption stops the content, not the inference

![Eavesdropping](../figures/fig2_eavesdrop.png)

| Condition          | Content recovered | Trajectory r² | Click F1 | Activity inference AUC | Drain (mJ/min) |
| ------------------ | ----------------- | ------------- | -------- | ---------------------- | -------------- |
| v0 baseline        | 100%              | 1.00          | 1.00     | **0.9999**             | 19.2           |
| v1 hardened        | 0%                | 0.00          | 0.00     | **0.9999**             | 25.7           |
| v1 + constant rate | 0%                | 0.00          | 0.00     | **0.499**              | 38.3           |

Against v0 a passive listener reconstructs the cursor path exactly and
recovers every click. Against v1 it gets nothing — no frame parses.

But the attacker can still tell **when the patient is using the device**, at
AUC 0.9999, from frame timing and size alone. The mechanism is mundane: the
implant reports at 50 Hz while the patient is active and drops to 5 Hz while
idle, because that saves power. The rate change is visible through the
encryption. A classifier trained on sessions it had never seen reads patient
activity off the traffic envelope essentially perfectly.

Constant-rate padding closes the leak completely (AUC 0.499 — chance), and
costs **49% more energy** (25.7 → 38.3 mJ/min). That is a real design
tradeoff on a battery nobody can replace without surgery, and it is not
visible from a risk list.

### 4.2 Integrity: where the defence actually comes from

![Attack success](../figures/fig1_attack_success.png)

| Attack                       | Condition                | Acceptance rate | Time outside safe envelope | Time without cursor control |
| ---------------------------- | ------------------------ | --------------- | -------------------------- | --------------------------- |
| Replay                       | v0 baseline              | 99.0%           | —                          | —                           |
| Replay                       | v1 hardened              | **0.0%**        | —                          | —                           |
| Inject (A2, no key)          | v0 baseline              | 99.3%           | 14.0 s                     | —                           |
| Inject (A2, no key)          | v1 hardened              | **0.0%**        | 0.0 s                      | —                           |
| Inject (A3, key compromised) | v1 hardened              | 29.7%           | 16.6 s                     | —                           |
| Inject (A3, key compromised) | v1, rate limiter off     | **99.3%**       | 16.9 s                     | —                           |
| Inject (A3, key compromised) | v1 + clinic-only limiter | 29.7%           | **0.0 s**                  | —                           |
| Inject (A3), inverted gain   | v1 + clinic-only limiter | 29.7%           | **0.0 s**                  | —                           |
| Inject (A3), stop session    | v1 + clinic-only limiter | 15.0%           | 0.0 s                      | **21.2 s**                  |

Against an attacker without the key, v1 is a wall: replay and injection both
go to exactly zero, and the AEAD rejects every forged frame. One caveat on
the replay row: this replayer resends a frame the implant has already
accepted, which the sequence window catches by construction. §4.6 covers the
variant it does not catch.

The A3 rows are the interesting ones. With the session key, every forged
frame authenticates perfectly and the cryptography has no objection left to
raise. What stops 70% of the attacker's frames is the **token bucket** —
turn it off and acceptance jumps straight back to 99.3%.

That last result holds only because this attacker is in a hurry. §4.7
repeats it against an attacker that slows down, and the token bucket stops
helping entirely.

And acceptance is the wrong thing to optimise anyway. The attacker's goal is
to disable the safety limiter and then drive the gain out of the safe
envelope. Making the limiter **clinic-settable only** leaves the acceptance
rate unchanged at 29.7% but takes unsafe time to **zero**: the attacker's
commands are still accepted, and the limiter clamps them anyway. That is the
single most effective control we measured against a fully compromised key,
and it is not a cryptographic one.

The clamp has to work at both ends. Aimed at the floor instead of the
ceiling — `SET_GAIN −3000`, an inverted cursor at 30× speed — the same
attack is held at 0.0 s only because the limiter also enforces a minimum. A
ceiling alone would pass that command straight through.

What the limiter cannot do is keep the patient in control. An attacker who
sends `STOP_SESSION` never leaves the envelope and still takes the cursor
away for **21.2 seconds** of the 40 that follow, until the app's next routine
`START_SESSION` restores it. That is denial of control rather than unsafe
actuation, and no limiter setting prevents it.

### 4.3 Availability: how the device fails

![DoS energy](../figures/fig3_dos_energy.png)

| Scenario             | Condition       | Drain during jam | vs. benign | Comms budget lasts | Time to SAFE mode | Unsafe time |
| -------------------- | --------------- | ---------------- | ---------- | ------------------ | ----------------- | ----------- |
| No attack            | v0 baseline     | 19.2 mJ/min      | —          | 108 h              | —                 | —           |
| No attack            | v1 hardened     | 25.7 mJ/min      | —          | 81 h               | —                 | —           |
| Jam                  | v0 baseline     | 109.7 mJ/min     | 6.2×       | **16 h**           | **never**         | —           |
| Jam                  | v1 hardened     | 30.1 mJ/min      | **1.3×**   | 62 h               | 383 ms            | —           |
| Jam                  | v1, backoff off | 144.1 mJ/min     | 6.0×       | **13 h**           | 421 ms            | —           |
| Inject → link outage | v0 baseline     | —                | —          | —                  | **never**         | **20.8 s**  |
| Inject → link outage | v1 hardened     | —                | —          | —                  | 367 ms            | **4.7 s**   |

"Comms budget lasts" is hours until the communication subsystem's share of
one charge (10 mAh at 3.0 V) is gone at that drain rate. It is a ratio
between conditions, not implant runtime (§7).

Our check-in asked how the device fails: does it enter a safe mode, or just
go dark? For v0 the answer is neither: it keeps going, executing whatever it
was last told. Inject a bad gain command and then take the link away, and
the baseline stays outside the safe envelope for the **entire 20.8-second
outage**. v1's watchdog bounds the same attack to 4.7 seconds, a 4.4×
reduction.

On battery, note which control is doing the work. v1 **without** duty-cycle
backoff drains 144 mJ/min — _worse than the baseline's 110_, because every
forged frame it now has to receive is 41 bytes instead of 21. Hardening the
protocol without also hardening the receive path makes the battery attack
stronger. With backoff enabled the drain falls to 1.3× benign.

One more baseline failure worth stating: during the jam, v0 accepted a mean
of **92 of the jammer's random byte-strings as valid commands**. The
two-sided limiter keeps the gain inside the envelope even so, but the random
`STOP_SESSION`s among them cost the patient cursor control for **17.9 s per
session** on average (±3.0 s). The baseline's actuation state was under the
attacker's control for the whole attack, not merely unavailable.

### 4.4 Detection: catching a careless attacker

![Detector](../figures/fig4_detector.png)

Threshold set at a 1% false-alarm budget from benign sessions only; training,
calibration and test seeds are disjoint. "Uplink tamper" is the reverse
direction of injection: a keyed (A3) attacker forges the implant's decode
frames, so the cursor on the patient's screen moves on its own. The frames
are cryptographically valid, so only a detector can object.

| Scenario          | Detector        | AUC   | TPR @ 1% FPR | Benign FPR | Detection latency |
| ----------------- | --------------- | ----- | ------------ | ---------- | ----------------- |
| Inject A3 (keyed) | z-score         | 0.988 | **1.00**     | 0.8%       | 0 ms              |
| Inject A3 (keyed) | IsolationForest | 1.000 | 1.00         | 0.9%       | 0 ms              |
| Uplink tamper A3  | z-score         | 1.000 | **1.00**     | 1.7%       | 0 ms              |
| Uplink tamper A3  | IsolationForest | 1.000 | 1.00         | 1.0%       | 0 ms              |
| Jam flood         | z-score         | 0.986 | **0.98**     | 0.8%       | 0 ms              |
| Jam flood         | IsolationForest | 0.874 | **0.01**     | 0.9%       | 17,103 ms         |
| Inject A2 on v0   | z-score         | 0.998 | **1.00**     | 0.8%       | 0 ms              |
| Inject A2 on v0   | IsolationForest | 1.000 | 1.00         | 1.0%       | 0 ms              |

At tier A3 the detector is the only thing left that can object, and it
catches everything in the first 500 ms window.

Read that table narrowly: it describes a detector facing the **fixed, fast**
attacker of exp2 — 40 commands in 8 seconds, twenty times the benign
command rate (5 Hz against 0.25 Hz). §4.7 removes that assumption, and these numbers do not
survive it.

The comparison we expected to lose, we won. The cheap detector — running
medians and MADs over seven counters, which an implant MCU can afford —
matches IsolationForest on three scenarios and **beats it outright on the
jam flood**, where the forest detects 1% of attacked windows and takes 17
seconds to raise its first alarm. The reason is instructive: authentication
failures are _identically zero_ in benign traffic, so a one-sided z-score on
that counter saturates the instant a flood starts, while IsolationForest
dilutes the same signal across seven dimensions.

The practical reading: on an embedded medical target, do not reach for the
ML model. The simple statistic is cheaper, interpretable, auditable, and
here it is also better.

### 4.5 What the hardening costs

![Overhead](../figures/fig5_overhead.png)

| Variant      | Wire bytes | Overhead   | Seal / open    | Crypto energy  | Drain           |
| ------------ | ---------- | ---------- | -------------- | -------------- | --------------- |
| v0 baseline  | 21 B       | —          | —              | —              | 19.2 mJ/min     |
| v1, 16 B tag | 41 B       | **+95.2%** | 3.33 / 4.18 µs | 0.074 µJ/frame | 25.7 mJ/min     |
| v1, 8 B tag  | 33 B       | +57.1%     | 3.33 / 4.19 µs | 0.075 µJ/frame | **23.2 mJ/min** |

A full 16-byte GCM tag plus a 4-byte counter nearly doubles the frame. At 50
frames per second that is 34% more energy for the whole communication
subsystem.

The cipher itself is irrelevant: crypto CPU is **0.074 µJ per frame against
11.5 µJ of radio energy — under 1%**. (Seal and open times are wall-clock
measurements on a laptop CPU and will differ on an implant MCU; the ratio is
what matters.) Optimising the cipher would be wasted effort; shortening the
tag would not. Truncating to 8 bytes recovers 2.5 mJ/min, roughly a tenth of
total drain, for a reduction in forgery resistance from 2⁻¹²⁸ to 2⁻⁶⁴ per
attempt — still far beyond what an attacker rate-limited to a few hundred
frames per second can reach. Command latency is unchanged (p95 5.74 ms in
all three).

### 4.6 Sizing the anti-replay window

![Replay window](../figures/fig6_replay_window.png)

Packet loss costs the window nothing at any size — dropping frames does not
disturb the order of the survivors. Out-of-order delivery is what forces a
wider window: at 10% reordering a 2-frame window discards **9.1% of
legitimate traffic**, while 8 frames discards none. So the window must
exceed the worst-case reorder depth, but it does not need to be large; 8
entries is enough, and 64 buys nothing.

![Delay attack](../figures/fig9_delay.png)

A large window also has a cost. It bounds how stale an accepted frame can be
in _frames_, not in seconds. An attacker who jams a single command at the
implant and transmits the captured copy later presents a frame that is
authentic, unmodified and, as far as the window can tell, never seen. It is
accepted for as long as it stays inside the window. No key is needed.

| Defence                     | Held 0.5 s | 2 s  | 5 s  | 10 s     | 15 s |
| --------------------------- | ---------- | ---- | ---- | -------- | ---- |
| v0 baseline                 | 100%       | 100% | 100% | 100%     | 100% |
| v1, window 64, no age check | 100%       | 100% | 100% | **100%** | 0%   |
| v1, window 8, no age check  | **100%**   | 0%   | 0%   | 0%       | 0%   |
| v1 + 250 ms age check       | **0%**     | 0%   | 0%   | 0%       | 0%   |

At 64 frames and ~5 Hz of keepalives the exposure is about 12 seconds; at 8
frames it is under 2. Neither is zero. What closes it is checking _when_ the
frame was sent: every command already carries an authenticated sender
timestamp, and refusing anything older than 250 ms rejects the released
command at every delay tested. Across the full loss and reordering sweep
above (180 benign sessions, 53,376 downlink frames) it refused none, because
the worst legitimate latency is about 125 ms. The check
costs no air time, provided the two endpoints share a time base, which the
BLE connection event counter supplies.

### 4.7 The attacker slows down

![Adaptive attacker](../figures/fig7_adaptive.png)

Everything above used an attacker in a hurry. That is a convenient
assumption and not a safe one. A keyed attacker needs exactly **two**
accepted commands — disable the limiter, raise the gain — so it has no
reason to send forty. Sweeping its injection rate from 5 Hz down to one
command every 20 seconds, with the detector fitted and calibrated once on
benign traffic and then held fixed:

| Rate    | Frames sent | Acceptance | Unsafe time | Detected at all | Windows flagged | **Unsafe before any alarm** |
| ------- | ----------- | ---------- | ----------- | --------------- | --------------- | --------------------------- |
| 5 Hz    | 150         | 23%        | 29.8 s      | 100%            | 1.00            | **0.0 s**                   |
| 2 Hz    | 60          | 55%        | 34.3 s      | 100%            | 0.07            | 4.0 s                       |
| 1 Hz    | 30          | 95%        | 29.8 s      | 100%            | 0.07            | 8.0 s                       |
| 0.5 Hz  | 15          | **99.3%**  | 24.2 s      | 83%             | 0.06            | 10.8 s                      |
| 0.25 Hz | 8           | 99%        | 21.0 s      | 67%             | 0.06            | **12.2 s**                  |
| 0.1 Hz  | 3           | 100%       | 5.9 s       | 60%             | 0.06            | 4.7 s                       |
| 0.05 Hz | 2           | 100%       | 5.4 s       | 57%             | 0.07            | 3.5 s                       |

Both of the controls we credited above fail together. Acceptance climbs from
23% to **effectively 100%** as the attacker slows — the token bucket refills faster than
a patient attacker spends it, so below roughly 0.5 Hz it is not a control at
all. And the detector's per-window flag rate collapses from 1.00 to
0.06–0.07, because one injected command inside a 500 ms window is
indistinguishable from the real app sending one.

The operational number is the last column. At the attacker's best rate,
0.25 Hz, the patient spends **12.2 seconds outside the safe envelope before
any alarm fires**, and in a third of sessions no alarm fires at all.

What still works is the control that does not depend on noticing anything.
The **clinic-only limiter** holds unsafe time at exactly **0.0 s at every
rate tested**, whether the attacker aims above the ceiling or below the
floor (fig. 7, dashed). The attacker's commands are still accepted, the
limiter clamps them anyway, and no detection is required.

Two secondary findings. Mimicry — padding the attack with ordinary-looking
commands — did not change detection (the same share of sessions detected at
every rate, and per-window flag rates within 0.001), and it
_reduced_ the attacker's own impact, since its cover commands keep resetting
the gain to safe values. The reason it doesn't help is that every alarm
against a slow attacker came from a single counter, commands per window. It
fires when an injected command happens to land in the same 500 ms window as
one of the app's own, and mimicry does not change how often that happens.

Second, sequence-number collisions are not a dependable tripwire. An
attacker transmitting from its own radio with a copy of the key must take
sequence numbers the real app was about to use, so each forged frame forces
about one legitimate frame to be rejected (14.8 per session at 0.5 Hz).
Malware inside the app, which is the A3 source the threat model actually
names, sends through the app's own counter and causes **no collisions at
all**. It was detected no less often (93% of sessions at 0.5 Hz, against 83%)
because the command counter does not care which radio sent the frame. A
detector built around collisions would never see it.

Attacker strategy was tuned rather than assumed. For the radio attacker,
sweeping the sequence jump: a jump of 1 collides with the app's next frame
and loses the race (45% acceptance), while 2 and above all reach 97%;
jumping further wastes sequence space and multiplies the footprint
sevenfold (58 legitimate frames rejected at a jump of 30, against 8). This
was a one-off sweep, recorded in `bci_testbed/attacks/inject.py`; it is not
re-run by `run_all`. All radio-attacker results above use the optimum of 2.

### 4.8 Containing a stolen key

![Key lifecycle](../figures/fig8_key_lifecycle.png)

Given that a keyed attacker can operate below the detector, how do you
contain one once suspected? Against the 0.5 Hz attacker from §4.7:

| Containment                           | Acceptance | Unsafe time | Attacker commands | Patient offline | Legit frames lost |
| ------------------------------------- | ---------- | ----------- | ----------------- | --------------- | ----------------- |
| None                                  | 99%        | 27.7 s      | 14.8              | 0 s             | 15                |
| Revoke bond +0.5 s                    | 7%         | **0.0 s**   | 1.0               | **44.5 s**      | 231               |
| Revoke bond +2 s                      | 7%         | 0.0 s       | 1.0               | 43.0 s          | 224               |
| Revoke bond +5 s                      | 20%        | 2.7 s       | 3.0               | 40.0 s          | 211               |
| Revoke bond +15 s                     | 53%        | 10.8 s      | 7.9               | 30.0 s          | 163               |
| Rekey every 10 s, persistent attacker | 73%        | 18.1 s      | 11.0              | 0 s             | 11                |
| Rekey every 10 s, one-time key leak   | **0%**     | **0.0 s**   | 0.0               | 0 s             | 0                 |

Revocation works and it is brutal: it ends the attack within one command,
and it ends the patient's session too — 44.5 seconds offline in a 60-second
run, until they re-pair. For a device that is someone's primary means of
communication, that is a safety decision, not just an availability one.
Every second of delay in detecting the compromise buys the attacker roughly
0.7 seconds of unsafe operation, so revocation is only as good as the
detection feeding it — and §4.7 showed that detection is exactly what a
patient attacker defeats.

Rekeying is the opposite trade: free to run, invisible to the patient, and
effective only against the wrong threat model. Against a **one-time key
leak** it is total — the attacker is locked out at the next epoch, zero
unsafe time, zero cost. Against an attacker still sitting on the phone it
barely helps (18.1 s unsafe versus 27.7 s), because it derives each new
epoch key exactly as the app does. Phone malware is the second case, which
is the case the deck's "companion app compromise" risk actually describes.

---

## 5. Residual risk

NIST SP 800-30 qualitative scale, limited to the three deck risks this
testbed covers. Each residual score points at the experiment that justifies
it — the column we could not have filled in at check-in.

| Deck risk                     | Inherent (v0)    | Residual (v1, full stack) | Evidence               | What carries the residual risk                                                                                                                                                                                                                                                                                                                                            |
| ----------------------------- | ---------------- | ------------------------- | ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Wireless eavesdropping / MITM | **High** (C·I)   | **Low**                   | §4.1, §4.2, §4.6       | Metadata leak remains unless constant-rate padding is on, at +49% energy. Suppress-and-release is closed only by the command age check                                                                                                                                                                                                                                    |
| Jamming / battery-drain DoS   | **High** (A)     | **Moderate**              | §4.3                   | Availability is not recoverable by design; SAFE mode bounds harm but the link is still gone                                                                                                                                                                                                                                                                               |
| Companion app compromise      | **High** (C·I·A) | **Moderate**              | §4.2, §4.4, §4.7, §4.8 | A patient attacker defeats both rate limiting and detection (§4.7). Unsafe actuation rests almost entirely on the clinic-only, two-sided limiter, which held at every rate in both directions. It does nothing about denial of control: a keyed `STOP_SESSION` costs the patient 21 s of cursor (§4.2). Containment after the fact costs the patient their device (§4.8). |

Note the revision. Before running §4.7 we would have rated companion-app
compromise lower, on the strength of a 70% block rate from the token bucket
and 100% detection. Both of those were artefacts of assuming a fast
attacker. The residual rating is unchanged at Moderate, but what _carries_
it is now a single non-cryptographic control rather than three layers.

For ranking against the untested risks, the presentation scores every risk
as likelihood × patient impact, each on SP 800-30's 1–5 scale (impact 5 =
harm to many patients at once, 4 = unsafe movement, 3 = lost control or
permanent data exposure). We band the products as Low 1–5, Moderate 6–11 and
High 12–25, which matches the ratings above:

| Risk | Tested | Inherent (L × I) | Residual (L × I) |
|---|---|---|---|
| Wireless eavesdropping / MITM | yes | 3 × 4 = **12** High | 2 × 2 = **4** Low |
| Companion app compromise | yes | 4 × 4 = **16** High | 3 × 3 = **9** Moderate |
| Jamming / battery-drain DoS | yes | 4 × 4 = **16** High | 4 × 2 = **8** Moderate |
| Malicious firmware update | no | 2 × 5 = **10** Moderate | not re-scored |
| Cloud breach of neural data | no | 3 × 3 = **9** Moderate | not re-scored |
| Supply-chain tampering | no | 2 × 4 = **8** Moderate | not re-scored |

The untested risks keep their research-based inherent scores. We did not
test them and claim nothing about them beyond those scores. One consequence
is worth stating: once the link is hardened, **malicious firmware update is
the highest-scoring risk on the register**. One compromised update or
signing key reaches every implant at once, and nothing in this testbed
speaks to it. Neural-data re-identification was not scored.

## 6. Recommendations

Ordered by measured benefit per unit of cost.

1. **Make the safety limiter clinic-settable only, and clamp both ends.**
   Zero runtime cost, and the only control that held tier-A3 unsafe time at
   zero across _every_ attacker rate we tried (§4.2, §4.7). The floor matters
   as much as the ceiling: a ceiling alone passes `SET_GAIN −3000`. If one
   thing from this report gets implemented, it should be this. It does not
   stop a keyed attacker from stopping the session, so session control needs
   the same treatment if denial of control is in scope.
2. **Check command age, not just sequence freshness.** A 250 ms limit on
   the authenticated sender timestamp closes suppress-and-release, an attack
   that needs no key, at no air-time cost and without refusing a single
   benign frame (§4.6).
3. **Add a watchdog with a defined SAFE state.** Bounds a stuck bad command
   from a full outage to a few hundred milliseconds (§4.3).
4. **Add RX duty-cycle backoff before adding AEAD.** Without it, hardening
   makes the battery attack _worse_ than the baseline (§4.3).
5. **Ship the cheap anomaly detector — but do not rely on it.** It is free
   insurance against a careless attacker (100% at a 1% false-alarm budget)
   and it beats the ML baseline (§4.4). A patient one walks past it (§4.7).
6. **Alarm on command rate, not on sequence collisions.** Collisions only
   appear when the attacker transmits from its own radio. Malware inside the
   app leaves none, and the plain command-rate counter caught both (§4.7).
7. **Rate-limit per command class**, but understand its scope: it cuts
   acceptance from 99.3% to 29.7% against a fast attacker and does nothing
   below ~0.5 Hz (§4.2, §4.7).
8. **Truncate the AEAD tag to 8 bytes.** ~10% of drain back for forgery
   resistance that is still far beyond reach (§4.5).
9. **Size the anti-replay window to 8**, not 64. It covers the worst
   reordering we tested, and on its own it narrows suppress-and-release from
   ~12 s to under 2 s (§4.6).
10. **Treat constant-rate padding as a conscious decision, not a default.**
    It is the only thing that closes the activity leak, and it costs 49%
    energy (§4.1).
11. **Decide the revocation policy before you need it.** Revoking a bond
    ends the attack and takes the patient offline until they re-pair
    (§4.8). Rekeying is free but only defeats a one-time key leak, not the
    phone malware the risk actually describes.

## 7. Limitations

- Synthetic kinematics, not neural data. Nothing here speaks to how
  identifiable real neural recordings are.
- A modelled radio, not hardware. Absolute mJ figures are order-of-magnitude
  only; we report ratios because those survive the modelling error. The
  "battery hours" figure covers the **communication subsystem only** — it
  excludes the analog front end and spike processing, which dominate a real
  implant's power.
- The baseline is a reconstruction. It is a plausible BLE-default device,
  not a measurement of any shipped product.
- The attacker tunes its rate and its sequence jump (§4.7) but is still
  open-loop: it does not observe the detector's state and react. A closed-
  loop attacker that backs off when a threshold is approached would do at
  least as well as the best fixed rate we found, so the §4.7 figures should
  be read as a lower bound on what an adaptive attacker achieves.
- Rekeying is modelled as atomic at both endpoints. A real implementation
  needs a handshake and would see a short transition window, so the ~0
  frame loss we measure for rekeying in §4.8 is a best case.
- Only one attacker runs per session. Combined campaigns — jam to force a
  reconnect, then inject during re-pairing — are not covered.
- v1 leaks frame type and sequence number in cleartext by design (they are
  authenticated, not encrypted), which is what lets the replay attacker pick
  out command frames to capture.
- BLE's connection events and channel hopping are not modelled. The jammer
  hits every frame it wants to and the implant's receiver pays for every
  forged frame on arrival. A real attacker has to follow the hop sequence
  first (sniffable, but not free), so §4.3's flood figures are a strong-
  attacker case.
- The detector is not wired to any response. It scores windows; nothing in
  the implant acts on an alarm. §4.8 models containment separately, with
  revocation latency as a swept parameter.
- The command age check (§4.6) assumes the endpoints share a time base to
  within a few milliseconds. A BLE link has one in its connection event
  counter; a transport without one would need a challenge-response instead.
- Pairing itself is assumed sound. Downgrade to Just Works, KNOB-style key
  shortening and MITM during re-pairing are not attacked here.

## 8. Reproducing

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest tests/ -q              # 97 tests
.venv/bin/python -m experiments.run_all --seeds 30
```

Regenerates every CSV in `results/` and every figure in `figures/`.
Deterministic from the seeds except `exp5_overhead_summary.csv`, which
contains wall-clock crypto timings.

## References

- Halperin et al., "Pacemakers and Implantable Cardiac Defibrillators:
  Software Radio Attacks and Zero-Power Defenses", IEEE S&P 2008.
- Denning, Matsuoka & Kohno, "Neurosecurity: security and privacy for neural
  devices", Neurosurgical Focus, 2009.
- Pycroft et al., "Brainjacking: Implant Security Issues in Invasive
  Neuromodulation", World Neurosurgery, 2016.
- Martinovic et al., "On the Feasibility of Side-Channel Attacks with
  Brain-Computer Interfaces", USENIX Security 2012.
- FDA, _Cybersecurity in Medical Devices: Quality System Considerations and
  Content of Premarket Submissions_, 2023 (updated 2025); FD&C Act §524B.
- MITRE/MDIC, _Playbook for Threat Modeling Medical Devices_, 2021.
- NIST SP 800-30 Rev. 1, _Guide for Conducting Risk Assessments_.
- Neuralink, "PRIME Study Progress Update", May 8, 2024
  (thread retraction in the first participant, mitigated by software
  updates).
- RAPS, "Abbott Recalls 465,000 Pacemakers for Cybersecurity Patch",
  Aug 30, 2017.
