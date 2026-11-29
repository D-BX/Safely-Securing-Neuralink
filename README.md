# Safely Securing Neuralink

CSCE 477-500 · Fall 2026 · Prof. Shreyas Kumar

Wesley Hawkes, Dayo Bamgbelu, Rishab Jadhav, Avinash Kakarala,
Aushmeet Singh, Het Koradia, Christian Chhang

---

A deterministic testbed for the implant ↔ companion-app Bluetooth link in a
brain-computer interface. It implements a **baseline** protocol and a
**hardened** one, runs seven attack types against them, and measures the
difference: acceptance rates, patient-impact time, battery drain, detection
rates, and what the hardening costs.

**Read the results first:** [`report/REPORT.md`](report/REPORT.md).
Threat model: [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

> **Scope.** Neuralink's link protocol is not public. The baseline here is a
> *BLE-default medical device profile* reconstructed from published work on
> implantable device radios — not a model of Neuralink's product. Results
> describe classes of design choice, not any shipped device. No real
> hardware, neural data, or live system is touched.

## Headline findings

| | |
|---|---|
| Encryption blocks 100% of content recovery — and **0%** of activity inference | AUC 0.9999 from frame timing alone |
| Constant-rate padding closes that leak, at **+49% energy** | 25.7 → 38.3 mJ/min |
| With the session key stolen, the **rate limiter** blocks 70% of forged frames | not the cryptography |
| A **clinic-only, two-sided safety limiter** takes unsafe time to zero even then — a ceiling alone would pass an inverted gain | 16.6 s → 0.0 s unsafe |
| No limiter stops a keyed attacker from **stopping the session** | 0.0 s unsafe, 21.2 s without cursor control |
| The baseline never reaches a safe state; it stays unsafe for a full outage | 20.8 s vs 4.7 s |
| Hardening *without* RX backoff makes the battery attack **worse** than baseline | 144 vs 110 mJ/min |
| A median/MAD detector beats IsolationForest on the jam flood | TPR 0.98 vs 0.01 |
| The cipher is <1% of per-frame energy; the **tag length** is what costs | 0.07 µJ vs 11.5 µJ |
| The replay window bounds staleness in frames, not seconds: a **suppressed command released 10 s later is accepted** without a key | 100% at window 64; 0% with a 250 ms age check |
| **An attacker that slows to 0.5 Hz defeats the rate limiter *and* the detector** | acceptance 23% → 99%, flagged 1.00 → 0.06 |
| …and at 0.25 Hz gets **12.2 s of unsafe operation before any alarm**, undetected in a third of sessions | the clinic-only limiter still holds it at 0.0 s |
| Phone malware sending through the app causes **no sequence collisions** — they are not a reliable tripwire | 0 vs 14.8 legit frames rejected |
| Revoking a stolen bond ends the attack and takes the patient offline | 0 s unsafe, 44.5 s offline |
| Rekeying beats a one-time key leak completely, phone malware barely at all | 0.0 s vs 18.1 s unsafe |

## Running it

```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt

.venv/bin/python -m pytest tests/ -q                 # 97 unit tests
.venv/bin/python -m experiments.run_all --seeds 30   # all results + figures
.venv/bin/python -m experiments.run_all --seeds 5    # quick pass
```

Outputs land in `results/` (CSV) and `figures/` (PNG). Runs are reproducible
from their seeds; the only non-deterministic output is the wall-clock crypto
timing column in `exp5_overhead_summary.csv`.

## Layout

```
bci_testbed/          the simulation
  sim.py              discrete-event scheduler (virtual ms clock)
  frames.py           v0 / v1 wire formats
  crypto.py           X25519 + HKDF, AES-GCM, anti-replay window
  channel.py          RF medium: delay, jitter, loss, reordering, taps
  signals.py          synthetic center-out cursor task
  implant.py          N1 model: commands, two-sided limiter, age check,
                      token bucket, watchdog, SAFE mode
  app.py              companion app: session setup, keepalives, commands
  energy.py           BLE radio + CPU energy model
  detector.py         window features, z-score and IsolationForest scorers
  metrics.py          ASR, r², F1, ROC, confidence intervals
  attacks/            eavesdrop, replay, delay (suppress + release),
                      inject, adaptive / in-app inject, uplink tamper, jam
experiments/          exp1–exp7, figures, run_all
tests/                97 pytest cases
results/ figures/     generated — safe to delete and regenerate
docs/THREAT_MODEL.md  STRIDE, attacker tiers, known weaknesses of v1
report/REPORT.md      the write-up
```

## The seven experiments

| | Question | Key output |
|---|---|---|
| exp1 | What does a passive listener learn? | Content recovery vs. metadata inference |
| exp2 | Do replay, delayed release and injection work? | Acceptance rate, time outside the safe envelope, time without cursor control |
| exp3 | How does the device fail under a jam? | Drain, time-to-SAFE-mode, stuck-command duration |
| exp4 | Can we detect an attacker who holds the key? | TPR at a 1% false-alarm budget |
| exp5 | What does the hardening cost? | Bytes, µJ, µs, mJ/min per frame |
| exp6 | What if the attacker is patient, or inside the app? | Acceptance, detection and harm vs. injection rate |
| exp7 | How do you contain a stolen key? | Unsafe time vs. patient downtime, for revocation and rekeying |
