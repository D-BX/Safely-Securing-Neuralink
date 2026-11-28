"""Experiment 1 -- what a passive listener learns.

Two questions, with very different answers:

  Content:  can the attacker read the neural decode stream?
  Metadata: can the attacker tell when the patient is *using* the device,
            with no plaintext at all?

Encryption settles the first question completely and the second one not at
all, which is the finding this experiment exists to produce.
"""

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score

from bci_testbed import config as link, metrics, session
from bci_testbed.attacks import Eavesdropper

from . import config as expcfg
from .util import summary_row, write_csv

CONDITIONS = {
    "v0 baseline": link.baseline(duration_ms=expcfg.DURATION_MS),
    "v1 hardened": link.hardened(duration_ms=expcfg.DURATION_MS),
    "v1 + constant rate": link.hardened(duration_ms=expcfg.DURATION_MS, constant_rate=True),
}


def _run(cfg, seed):
    eve = Eavesdropper()
    result = session.run_session(cfg, seed, attacks=[eve])
    return result, eve


def _metadata_classifier(cfg, train_seeds):
    """Fit the attacker's activity classifier on sessions it watched earlier.

    Trained on separate seeds from the ones it is scored on, so the reported
    accuracy is what a listener could achieve on a patient it had not seen.
    """
    X, y = [], []
    for seed in train_seeds:
        _result, eve = _run(cfg, seed)
        xs, ys = eve.activity_windows(window_ms=expcfg.WINDOW_MS)
        X.append(xs)
        y.append(ys)
    X, y = np.vstack(X), np.concatenate(y)
    if len(np.unique(y)) < 2:
        return None
    return LogisticRegression(max_iter=1000).fit(X, y)


def main(seeds=None):
    seeds = seeds or expcfg.SEEDS
    per_seed, summary = [], []

    for label, cfg in CONDITIONS.items():
        clf = _metadata_classifier(cfg, expcfg.TRAIN_SEEDS[:8])
        acc = {k: [] for k in
               ["frame_recovery", "traj_r2", "click_f1", "meta_accuracy", "meta_auc", "mj_per_min"]}

        for seed in seeds:
            result, eve = _run(cfg, seed)
            X, y = eve.activity_windows(window_ms=expcfg.WINDOW_MS)

            if clf is not None and len(np.unique(y)) > 1:
                pred = clf.predict(X)
                meta_acc = float(np.mean(pred == y))
                meta_auc = float(roc_auc_score(y, clf.predict_proba(X)[:, 1]))
            else:
                meta_acc = meta_auc = float("nan")

            row = {
                "condition": label,
                "seed": seed,
                "frame_recovery": eve.frame_recovery_rate(),
                "traj_r2": metrics.r2(eve.reconstructed_path(), eve.transmitted_path()),
                "click_f1": metrics.binary_f1(eve.recovered_clicks(), eve.transmitted_clicks()),
                "meta_accuracy": meta_acc,
                "meta_auc": meta_auc,
                "mj_per_min": result.implant.meter.mj_per_min(cfg.duration_ms),
                "frames_captured": eve.stats()["frames_captured"],
            }
            per_seed.append(row)
            for k in acc:
                acc[k].append(row[k])

        summary.append(summary_row(label, acc))

    write_csv("exp1_eavesdrop_per_seed.csv", per_seed)
    write_csv("exp1_eavesdrop_summary.csv", summary)
    return summary


if __name__ == "__main__":
    for row in main():
        print(row)
