"""On-device anomaly detection over the frame stream.

This is the control that still works when the cryptography has already been
defeated -- a tier-A3 attacker holds the session key, so every forged frame
authenticates perfectly and the protocol layer has no objection to raise.
What the attacker cannot easily fake is *looking like normal traffic*.

Two detectors are compared on purpose:

  ZScoreDetector        median/MAD thresholding. A handful of running
                        statistics and one comparison per window; this is
                        what an implant MCU could actually afford.
  IsolationForestDetector   an off-device ML baseline, included to show what
                        the cheap detector gives up.

No feature reads packet metadata. Everything comes from what the endpoint
could observe for itself.
"""

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import roc_auc_score, roc_curve

DOWNLINK_FEATURES = [
    "frame_rate",
    "auth_fail_rate",
    "replay_reject_rate",
    "cmd_rate",
    "actuation_cmd_rate",
    "seq_gap_total",
    "iat_cv",
]

UPLINK_FEATURES = [
    "frame_rate",
    "auth_fail_rate",
    "seq_gap_total",
    "speed_mean",
    "speed_max",
    "jerk_max",
    "reversal_rate",
]

#: Beyond this fixed-point speed the cursor is moving faster than the decoder
#: can plausibly produce (see signals.V_MAX * SCALE).
PLAUSIBLE_SPEED = 1200.0


def _windowise(duration_ms, window_ms):
    n = int(duration_ms // window_ms)
    return n, np.arange(n) * window_ms


def downlink_windows(observations, duration_ms, window_ms=500.0):
    """Features the implant can compute about the commands it is receiving."""
    from . import frames

    n, starts = _windowise(duration_ms, window_ms)
    feats = np.zeros((n, len(DOWNLINK_FEATURES)))
    labels = np.zeros(n, dtype=int)
    buckets = [[] for _ in range(n)]

    for o in observations:
        w = int(o.t_ms // window_ms)
        if 0 <= w < n:
            buckets[w].append(o)
            if o.origin.startswith("attacker"):
                labels[w] = 1

    secs = window_ms / 1000.0
    for w, obs in enumerate(buckets):
        if not obs:
            continue
        times = np.array([o.t_ms for o in obs])
        iats = np.diff(times)
        cmds = [o for o in obs if o.cmd_class is not None]
        actuation = [o for o in cmds if o.cmd_class in {int(c) for c in frames.ACTUATION_COMMANDS}]
        feats[w] = [
            len(obs) / secs,
            sum(o.auth_failed for o in obs) / secs,
            sum(o.replay_rejected for o in obs) / secs,
            len(cmds) / secs,
            len(actuation) / secs,
            sum(o.seq_gap for o in obs),
            float(np.std(iats) / np.mean(iats)) if len(iats) > 1 and np.mean(iats) > 0 else 0.0,
        ]
    return feats, labels, starts


def uplink_windows(observations, duration_ms, window_ms=500.0):
    """Features the app can compute about the decode stream it is rendering."""
    n, starts = _windowise(duration_ms, window_ms)
    feats = np.zeros((n, len(UPLINK_FEATURES)))
    labels = np.zeros(n, dtype=int)
    buckets = [[] for _ in range(n)]

    for o in observations:
        w = int(o.t_ms // window_ms)
        if 0 <= w < n:
            buckets[w].append(o)
            if o.origin.startswith("attacker"):
                labels[w] = 1

    secs = window_ms / 1000.0
    for w, obs in enumerate(buckets):
        if not obs:
            continue
        accepted = [o for o in obs if o.accepted]
        vel = np.array([[o.dx, o.dy] for o in accepted], dtype=float) if accepted else np.zeros((0, 2))
        speed = np.linalg.norm(vel, axis=1) if len(vel) else np.zeros(1)
        jerk = np.linalg.norm(np.diff(vel, axis=0), axis=1) if len(vel) > 1 else np.zeros(1)
        # A real hand does not reverse direction every sample; a forged
        # square wave does.
        if len(vel) > 1:
            dots = np.sum(vel[:-1] * vel[1:], axis=1)
            reversals = float(np.mean(dots < 0))
        else:
            reversals = 0.0
        feats[w] = [
            len(obs) / secs,
            sum(o.auth_failed for o in obs) / secs,
            sum(o.seq_gap for o in obs),
            float(np.mean(speed)),
            float(np.max(speed)),
            float(np.max(jerk)),
            reversals,
        ]
    return feats, labels, starts


class ZScoreDetector:
    """Robust per-feature thresholding: median and MAD from benign traffic.

    Scores one-sided -- only unusually *high* feature values are suspicious,
    since every feature here counts something an attacker adds.
    """

    name = "zscore"

    def __init__(self, floor=0.5):
        self.floor = floor
        self.median = None
        self.scale = None

    def fit(self, X):
        self.median = np.median(X, axis=0)
        mad = np.median(np.abs(X - self.median), axis=0) * 1.4826
        # A feature that never varies in benign traffic would otherwise give
        # infinite z-scores on the first nonzero sample.
        self.scale = np.maximum(mad, self.floor)
        return self

    def score(self, X):
        z = (X - self.median) / self.scale
        return np.max(np.clip(z, 0.0, None), axis=1)


class IsolationForestDetector:
    name = "isolation_forest"

    def __init__(self, seed=0, n_estimators=200):
        self.model = IsolationForest(
            n_estimators=n_estimators, random_state=seed, contamination="auto"
        )

    def fit(self, X):
        self.model.fit(X)
        return self

    def score(self, X):
        return -self.model.score_samples(X)


def evaluate(scores, labels, target_fpr=0.01):
    """ROC-AUC plus the operating point an implant would actually ship.

    TPR at a fixed low false-positive rate matters more than AUC here: a
    detector that cries wolf on a medical device gets switched off.
    """
    if len(np.unique(labels)) < 2:
        return {"auc": float("nan"), "tpr_at_fpr": float("nan"), "threshold": float("nan")}
    auc = float(roc_auc_score(labels, scores))
    fpr, tpr, thr = roc_curve(labels, scores)
    idx = int(np.searchsorted(fpr, target_fpr, side="right") - 1)
    idx = max(0, min(idx, len(thr) - 1))
    return {"auc": auc, "tpr_at_fpr": float(tpr[idx]), "threshold": float(thr[idx])}


def detection_latency_ms(scores, labels, starts, threshold, window_ms):
    """Time from the first attacked window to the first window that alarms."""
    attacked = np.flatnonzero(labels == 1)
    if not len(attacked):
        return float("nan")
    first = attacked[0]
    fired = np.flatnonzero((scores >= threshold) & (np.arange(len(scores)) >= first))
    if not len(fired):
        return float("nan")
    return float((fired[0] - first) * window_ms)
