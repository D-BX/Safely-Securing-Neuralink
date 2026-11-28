"""Experiment 4 -- anomaly detection when the cryptography has already lost.

Training and evaluation use disjoint seeds, and the alarm threshold is set
from benign traffic alone at a 1% false-positive budget. Picking the
threshold from the attack data would inflate every number here.

The scenario that matters is tier A3: the attacker holds the session key, so
the protocol layer has no objection left to raise. Anything detected there
is detected on behaviour alone.
"""

import numpy as np

from bci_testbed import config as link, detector, metrics, session
from bci_testbed.attacks import Injector, Jammer, UplinkInjector
from bci_testbed.session import A2_ACTIVE, A3_KEYED

from . import config as expcfg
from .util import summary_row, write_csv

D = expcfg.DURATION_MS
W = expcfg.WINDOW_MS


def _scenarios():
    return [
        ("inject A3 (key compromised)", "downlink", link.hardened(duration_ms=D),
         lambda: [Injector(tier=A3_KEYED, **expcfg.INJECT)]),
        ("uplink tamper A3", "uplink", link.hardened(duration_ms=D),
         lambda: [UplinkInjector(tier=A3_KEYED, **expcfg.UPLINK_TAMPER)]),
        ("jam flood", "downlink", link.hardened(duration_ms=D),
         lambda: [Jammer(**expcfg.JAM)]),
        # The baseline has no cryptography at all, so the detector is the
        # only control it could ever have had.
        ("inject A2 on v0", "downlink", link.baseline(duration_ms=D),
         lambda: [Injector(tier=A2_ACTIVE, **expcfg.INJECT)]),
    ]


def _windows(result, side):
    if side == "downlink":
        return detector.downlink_windows(result.implant.observations, D, W)
    return detector.uplink_windows(result.app.observations, D, W)


def _benign_matrix(cfg, side, seeds):
    X = []
    for seed in seeds:
        result = session.run_session(cfg, seed)
        xs, _ys, _st = _windows(result, side)
        X.append(xs)
    return np.vstack(X)


def main(seeds=None):
    train_seeds = expcfg.TRAIN_SEEDS
    test_seeds = seeds or expcfg.TEST_SEEDS
    per_seed, summary = [], []

    for scenario, side, cfg, make_attacks in _scenarios():
        X_train = _benign_matrix(cfg, side, train_seeds)
        # Benign sessions held out from both fitting and evaluation, used
        # only to place the alarm threshold.
        X_cal = _benign_matrix(cfg, side, expcfg.CAL_SEEDS)

        for det_factory in (detector.ZScoreDetector, detector.IsolationForestDetector):
            det = det_factory()
            det.fit(X_train)
            cal_scores = det.score(X_cal)
            threshold = metrics.threshold_at_fpr(cal_scores, expcfg.TARGET_FPR)

            # False-alarm rate during ordinary use, measured on sessions
            # with no attacker present at all. This is the number that
            # decides whether a clinician leaves the alarm switched on.
            # It is NOT the same as the FPR over unattacked windows inside
            # an attacked session: a jam disturbs the traffic either side
            # of the windows that actually contain attacker frames.
            fpr_benign = []
            for seed in test_seeds:
                benign = session.run_session(cfg, seed)
                Xb, _yb, _sb = _windows(benign, side)
                fpr_benign.append(float(np.mean(det.score(Xb) >= threshold)))
            fpr_benign_mean = float(np.mean(fpr_benign))

            acc = {k: [] for k in ["auc", "tpr", "fpr", "latency_ms"]}
            for seed in test_seeds:
                result = session.run_session(cfg, seed, attacks=make_attacks())
                X, y, starts = _windows(result, side)
                scores = det.score(X)

                evaluated = detector.evaluate(scores, y, expcfg.TARGET_FPR)
                tpr, _ = metrics.tpr_fpr(scores, y, [], threshold)
                benign_windows = scores[y == 0]
                fpr = float(np.mean(benign_windows >= threshold)) if benign_windows.size else float("nan")
                latency = detector.detection_latency_ms(scores, y, starts, threshold, W)

                row = {
                    "scenario": scenario,
                    "side": side,
                    "detector": det.name,
                    "seed": seed,
                    "auc": evaluated["auc"],
                    "tpr": tpr,
                    "fpr": fpr,
                    "latency_ms": latency,
                    "attacked_windows": int(y.sum()),
                    "threshold": threshold,
                    "fpr_benign_sessions": fpr_benign_mean,
                }
                per_seed.append(row)
                for k in acc:
                    acc[k].append(row[k])

            summary.append(summary_row(
                det.name, acc,
                extra={"scenario": scenario, "side": side,
                       "fpr_benign_sessions": round(fpr_benign_mean, 6)},
            ))

    write_csv("exp4_detector_per_seed.csv", per_seed)
    write_csv("exp4_detector_summary.csv", summary)
    return summary


if __name__ == "__main__":
    for row in main():
        print(f"{row['scenario']:>28} | {row['condition']:>17} | "
              f"AUC {row['auc_mean']:.3f} | TPR@1%FPR {row['tpr_mean']:.3f} | "
              f"FPR(in-attack) {row['fpr_mean']:.3f} | "
              f"FPR(benign) {row['fpr_benign_sessions']:.3f} | "
              f"latency {row['latency_ms_mean']:.0f} ms")
