"""Scoring helpers shared by the experiment scripts."""

import math

import numpy as np

#: Normal approximation, kept as a fallback for the bootstrap.
Z95 = 1.96

#: Bootstrap resamples. Fixed seed so a CI is reproducible run to run --
#: a confidence interval that moves when you rerun the script is not one.
BOOTSTRAP_N = 10_000
BOOTSTRAP_SEED = 20261128


def mean_ci95(values, method="bootstrap"):
    """Mean and the half-width of a 95% interval around it.

    Defaults to a percentile bootstrap rather than mean +/- 1.96 SEM. Several
    metrics here are proportions pinned at 0 or 1, or are strongly skewed
    (detection latency, unsafe time), and a normal interval on those produces
    bounds outside the range the metric can even take. The bootstrap makes no
    distributional assumption and degenerates gracefully to zero width when a
    condition is genuinely constant across seeds.
    """
    vals = np.asarray([v for v in values if v is not None and not _isnan(v)], dtype=float)
    if len(vals) == 0:
        return float("nan"), float("nan")
    if len(vals) == 1:
        return float(vals[0]), 0.0

    mean = float(np.mean(vals))
    if method == "normal" or np.ptp(vals) == 0.0:
        sem = float(np.std(vals, ddof=1) / math.sqrt(len(vals)))
        return mean, Z95 * sem

    rng = np.random.default_rng(BOOTSTRAP_SEED)
    draws = rng.choice(vals, size=(BOOTSTRAP_N, len(vals)), replace=True).mean(axis=1)
    lo, hi = np.percentile(draws, [2.5, 97.5])
    # Reported as a single half-width to keep the CSV schema flat; the
    # bootstrap interval is very nearly symmetric for every metric here.
    return mean, float((hi - lo) / 2.0)


def permutation_test(a, b, n_resamples=10_000, seed=BOOTSTRAP_SEED):
    """Two-sided permutation test on the difference in means.

    Used instead of a t-test because the per-seed distributions here are
    bounded proportions and skewed durations, not normal samples. Exact under
    the null that the condition label is exchangeable.
    """
    a = np.asarray([v for v in a if not _isnan(v)], dtype=float)
    b = np.asarray([v for v in b if not _isnan(v)], dtype=float)
    if len(a) == 0 or len(b) == 0:
        return float("nan")
    observed = abs(float(np.mean(a)) - float(np.mean(b)))
    if observed == 0.0:
        return 1.0

    pooled = np.concatenate([a, b])
    rng = np.random.default_rng(seed)
    n_a = len(a)
    count = 0
    for _ in range(n_resamples):
        rng.shuffle(pooled)
        if abs(float(np.mean(pooled[:n_a])) - float(np.mean(pooled[n_a:]))) >= observed:
            count += 1
    # Add-one correction: a p-value of exactly 0 is not something a finite
    # resampling test can license.
    return (count + 1) / (n_resamples + 1)


def cliffs_delta(a, b):
    """Non-parametric effect size in [-1, 1].

    Reported alongside p-values because with 30 seeds of a deterministic
    simulator almost any difference reaches significance; the question that
    matters is whether it is large.
    """
    a = np.asarray([v for v in a if not _isnan(v)], dtype=float)
    b = np.asarray([v for v in b if not _isnan(v)], dtype=float)
    if len(a) == 0 or len(b) == 0:
        return float("nan")
    greater = int(np.sum(a[:, None] > b[None, :]))
    less = int(np.sum(a[:, None] < b[None, :]))
    return (greater - less) / (len(a) * len(b))


def effect_magnitude(delta):
    """Romano et al.'s conventional thresholds for Cliff's delta."""
    d = abs(delta)
    if _isnan(d):
        return "undefined"
    if d < 0.147:
        return "negligible"
    if d < 0.33:
        return "small"
    if d < 0.474:
        return "medium"
    return "large"


def _isnan(v):
    try:
        return math.isnan(float(v))
    except (TypeError, ValueError):
        return False


def attack_success_rate(implant_or_app, attempts):
    """Accepted attacker frames divided by frames the attacker transmitted.

    The denominator is transmissions, not arrivals: frames the medium
    happened to drop are not a security control and should not be credited
    to the defence.
    """
    accepted = sum(
        1 for o in implant_or_app.observations if o.origin.startswith("attacker") and o.accepted
    )
    return (accepted / attempts) if attempts else 0.0


def delivered_attacker_frames(endpoint):
    return sum(1 for o in endpoint.observations if o.origin.startswith("attacker"))


def r2(predicted, truth):
    """Coefficient of determination over a 2-D path, pooled across both axes."""
    predicted = np.asarray(predicted, dtype=float)
    truth = np.asarray(truth, dtype=float)
    if predicted.size == 0 or truth.size == 0:
        return 0.0
    n = min(len(predicted), len(truth))
    p, t = predicted[:n].ravel(), truth[:n].ravel()
    ss_res = float(np.sum((t - p) ** 2))
    ss_tot = float(np.sum((t - np.mean(t)) ** 2))
    return 1.0 - ss_res / ss_tot if ss_tot > 0 else 0.0


def binary_f1(pred, true):
    pred = np.asarray(pred, dtype=bool)
    true = np.asarray(true, dtype=bool)
    n = min(len(pred), len(true))
    pred, true = pred[:n], true[:n]
    tp = int(np.sum(pred & true))
    fp = int(np.sum(pred & ~true))
    fn = int(np.sum(~pred & true))
    if tp == 0:
        return 0.0
    precision = tp / (tp + fp)
    recall = tp / (tp + fn)
    return 2 * precision * recall / (precision + recall)


def threshold_at_fpr(benign_scores, target_fpr=0.01):
    """Operating threshold chosen from benign traffic alone.

    This is how a shipped detector has to be calibrated -- you do not get to
    see the attack first. Picking the threshold off the test ROC would
    inflate every TPR reported here.
    """
    benign_scores = np.asarray(benign_scores, dtype=float)
    if benign_scores.size == 0:
        return float("inf")
    return float(np.quantile(benign_scores, 1.0 - target_fpr))


def tpr_fpr(attack_scores, attack_labels, benign_scores, threshold):
    attack_scores = np.asarray(attack_scores, dtype=float)
    attack_labels = np.asarray(attack_labels, dtype=int)
    attacked = attack_scores[attack_labels == 1]
    tpr = float(np.mean(attacked >= threshold)) if attacked.size else float("nan")
    fpr = float(np.mean(np.asarray(benign_scores) >= threshold)) if len(benign_scores) else float("nan")
    return tpr, fpr
