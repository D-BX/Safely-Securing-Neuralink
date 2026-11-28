"""Experiment 6 -- the attacker slows down.

Everything in exp2 and exp4 used a fixed, fast attacker: 40 commands in
8 seconds, a hundred times the benign rate. Of course that is detectable.
The honest question is what happens when the attacker is patient.

A keyed attacker needs exactly **two** accepted commands to do its worst --
disable the safety limiter, then raise the gain past the envelope. It has no
reason to send forty. This experiment sweeps the injection rate down from
5 Hz to one command every 20 seconds and asks, at each rate:

  * does it still get in                      (acceptance)
  * is the patient still harmed               (unsafe seconds)
  * does the detector still see it            (TPR at a 1% false-alarm budget)
  * how much harm lands before the alarm      (unsafe seconds before detection)

The last column is the one that matters operationally, and it is the one a
fixed-rate experiment cannot produce.
"""

import numpy as np

from bci_testbed import config as link, detector, metrics, session
from bci_testbed.attacks import AdaptiveInjector
from bci_testbed.attacks.inject import INVERTED_GAIN_SEQUENCE
from bci_testbed.session import A3_KEYED

from . import config as expcfg
from .util import summary_row, write_csv

D = expcfg.DURATION_MS
W = expcfg.WINDOW_MS
ATTACK_START = 15_000.0
ATTACK_STOP = 45_000.0


def _benign_matrix(cfg, seeds):
    return np.vstack([
        detector.downlink_windows(session.run_session(cfg, s).implant.observations, D, W)[0]
        for s in seeds
    ])


def main(seeds=None):
    seeds = seeds or expcfg.TEST_SEEDS
    base_cfg = link.hardened(duration_ms=D)

    # One detector, fitted and calibrated once on benign traffic, then held
    # fixed across every attacker rate and variant -- exactly as a shipped
    # device would. Benign downlink traffic is identical under all three
    # variants, so one calibration is valid for all of them.
    det = detector.ZScoreDetector().fit(_benign_matrix(base_cfg, expcfg.TRAIN_SEEDS))
    threshold = metrics.threshold_at_fpr(
        det.score(_benign_matrix(base_cfg, expcfg.CAL_SEEDS)), expcfg.TARGET_FPR
    )

    # Attacker/defender pairings at every rate:
    #   plain           the attacker just slows down
    #   mimic           it also disguises its command mix
    #   in-app malware  A3 as the threat model names it: sends through the
    #                   phone app's own sealer, so no sequence collisions
    #   clinic-only     it slows down, but the limiter is not remotely settable
    #   clinic-only, inverted gain
    #                   same, but aims below the envelope (SET_GAIN -3000)
    clinic_only = link.hardened(duration_ms=D, remote_safety_override=False)
    variants = [
        ("plain", False, link.hardened(duration_ms=D), {}),
        ("mimic", True, link.hardened(duration_ms=D), {}),
        ("in-app malware", False, link.hardened(duration_ms=D), {"via_app": True}),
        ("clinic-only limiter", False, clinic_only, {}),
        ("clinic-only, inverted gain", False, clinic_only,
         {"sequence": INVERTED_GAIN_SEQUENCE}),
    ]

    per_seed, summary = [], []
    for variant, mimic, cfg, extra in variants:
        for rate in expcfg.ADAPTIVE_RATES:
            acc = {k: [] for k in
                   ["asr", "unsafe_s", "tpr", "detected", "detect_latency_ms",
                    "unsafe_before_detect_s", "attempts", "legit_frames_rejected"]}

            for seed in seeds:
                attack = AdaptiveInjector(
                    tier=A3_KEYED, start_ms=ATTACK_START, stop_ms=ATTACK_STOP,
                    rate_hz=rate, mimic=mimic, **extra,
                )
                result = session.run_session(cfg, seed, attacks=[attack])
                implant = result.implant

                X, y, starts = detector.downlink_windows(implant.observations, D, W)
                scores = det.score(X)
                attacked = np.flatnonzero(y == 1)
                alarms = np.flatnonzero(scores >= threshold)

                tpr = float(np.mean(scores[y == 1] >= threshold)) if attacked.size else float("nan")
                first_alarm = alarms[alarms >= attacked[0]] if attacked.size else np.array([])
                if first_alarm.size:
                    detect_ms = float(starts[first_alarm[0]])
                    latency = detect_ms - float(starts[attacked[0]])
                    detected = 1
                else:
                    detect_ms = float("inf")
                    latency = float("nan")
                    detected = 0

                row = {
                    "variant": variant,
                    "mimic": int(mimic),
                    "rate_hz": rate,
                    "seed": seed,
                    "attempts": attack.attempts,
                    "asr": metrics.attack_success_rate(implant, attack.attempts),
                    "unsafe_s": implant.unsafe_gain_ms / 1000.0,
                    "tpr": tpr,
                    "detected": detected,
                    "detect_latency_ms": latency,
                    # Harm already done by the time the alarm goes off. If it
                    # never goes off, that is the whole attack.
                    "unsafe_before_detect_s": implant.unsafe_ms_before(detect_ms) / 1000.0,
                    # Legitimate frames only. The raw replay-reject counter
                    # also counts the attacker's own frames that lost the
                    # sequence race, which overstates the collision residue.
                    "legit_frames_rejected": sum(
                        1 for o in implant.observations
                        if o.origin == "legit" and o.replay_rejected
                    ),
                }
                per_seed.append(row)
                for k in acc:
                    acc[k].append(row[k])

            summary.append(summary_row(
                f"{rate:g} Hz", acc,
                extra={"variant": variant, "mimic": int(mimic), "rate_hz": rate,
                       "threshold": round(threshold, 4)},
            ))

    write_csv("exp6_adaptive_per_seed.csv", per_seed)
    write_csv("exp6_adaptive_summary.csv", summary)
    return summary


if __name__ == "__main__":
    for row in main():
        print(f"{row['variant']:>19} | {row['condition']:>8} | attempts {row['attempts_mean']:>5.1f} | "
              f"ASR {row['asr_mean']:.2f} | unsafe {row['unsafe_s_mean']:>6.2f}s | "
              f"detected {row['detected_mean']:.2f} | TPR {row['tpr_mean']:.2f} | "
              f"unsafe before alarm {row['unsafe_before_detect_s_mean']:>6.2f}s")
