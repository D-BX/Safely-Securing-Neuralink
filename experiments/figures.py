"""Render the report figures from the CSVs in results/.

Palette: slots 1-3 of the validated categorical default (blue / orange /
aqua), which clears the all-pairs CVD and normal-vision floors in light mode.
Aqua sits below 3:1 against the surface, so every chart that uses it carries
visible direct labels -- the relief rule, not an optional nicety.
"""

import csv
from collections import defaultdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch
from matplotlib.ticker import PercentFormatter

from .util import FIGURES, RESULTS

SURFACE = "#fcfcfb"
INK = "#0b0b0b"
INK_SECONDARY = "#52514e"
GRID = "#e5e4e0"
SERIES = ["#2a78d6", "#eb6834", "#1baf7a"]

plt.rcParams.update({
    "figure.facecolor": SURFACE,
    "axes.facecolor": SURFACE,
    "savefig.facecolor": SURFACE,
    "font.size": 9,
    "font.family": "DejaVu Sans",
    "text.color": INK,
    "axes.labelcolor": INK_SECONDARY,
    "xtick.color": INK_SECONDARY,
    "ytick.color": INK_SECONDARY,
    "axes.edgecolor": GRID,
    "axes.linewidth": 0.8,
    "xtick.major.size": 0,
    "ytick.major.size": 0,
    "legend.frameon": False,
})


def _read(name):
    with open(RESULTS / name, newline="") as fh:
        return list(csv.DictReader(fh))


def _style(ax, ylabel=None, title=None, subtitle=None, grid_axis="y"):
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.grid(axis=grid_axis, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    if ylabel:
        ax.set_ylabel(ylabel)
    if title:
        ax.set_title(title, loc="left", fontsize=11, fontweight="bold",
                     color=INK, pad=18 if subtitle else 8)
    if subtitle:
        ax.text(0.0, 1.02, subtitle, transform=ax.transAxes, fontsize=8.5,
                color=INK_SECONDARY, va="bottom")


def _save(fig, name):
    FIGURES.mkdir(exist_ok=True)
    fig.savefig(FIGURES / name, dpi=200, bbox_inches="tight")
    plt.close(fig)
    return name


# ---------------------------------------------------------------- figure 1

def fig_attack_success():
    rows = _read("exp2_attacks_summary.csv")
    labels, values, errs, colors = [], [], [], []
    colour_for = {"v0 baseline": SERIES[1], "v1 hardened": SERIES[0]}

    for r in rows:
        labels.append(f"{r['attack']}\n{r['condition']}")
        values.append(float(r["asr_mean"]))
        errs.append(float(r["asr_ci95"]))
        colors.append(colour_for.get(r["condition"], SERIES[2]))

    fig, ax = plt.subplots(figsize=(7.2, 0.5 * len(labels) + 1.2))
    y = range(len(labels))
    ax.barh(list(y), values, height=0.62, color=colors, xerr=errs,
            error_kw=dict(ecolor=INK_SECONDARY, lw=0.9, capsize=2.5))
    ax.set_yticks(list(y))
    ax.set_yticklabels(labels, fontsize=8)
    ax.invert_yaxis()
    ax.set_xlim(0, 1.12)
    ax.xaxis.set_major_formatter(PercentFormatter(xmax=1))

    for i, v in enumerate(values):
        ax.text(v + 0.025, i, f"{v:.0%}", va="center", fontsize=8.5,
                color=INK, fontweight="bold")

    _style(ax, title="Attack success rate: frames the implant accepted",
           subtitle="Share of transmitted attacker frames that were acted on. Bars show 95% CI over 30 seeds.",
           grid_axis="x")
    handles = [Patch(facecolor=SERIES[1], label="v0 baseline"),
               Patch(facecolor=SERIES[0], label="v1 hardened"),
               Patch(facecolor=SERIES[2], label="v1 variant")]
    ax.legend(handles=handles, fontsize=8.5, loc="lower right", ncols=3)
    fig.text(0.0, -0.04,
             "Tier A3 = attacker holds the session key. There the rate limiter, not the cryptography, is doing the work.",
             fontsize=8, color=INK_SECONDARY)
    return _save(fig, "fig1_attack_success.png")


# ---------------------------------------------------------------- figure 2

def fig_eavesdrop():
    rows = _read("exp1_eavesdrop_summary.csv")
    conds = [r["condition"] for r in rows]
    content = [float(r["frame_recovery_mean"]) for r in rows]
    meta = [float(r["meta_auc_mean"]) for r in rows]
    drain = [float(r["mj_per_min_mean"]) for r in rows]

    fig, (ax, ax2) = plt.subplots(1, 2, figsize=(9.8, 4.2),
                                  gridspec_kw={"width_ratios": [1.55, 1], "wspace": 0.3})
    short = [c.replace("v1 + ", "v1 +\n") for c in conds]
    x = range(len(conds))
    w = 0.36
    ax.bar([i - w / 2 - 0.01 for i in x], content, w, label="Content recovered",
           color=SERIES[0])
    ax.bar([i + w / 2 + 0.01 for i in x], meta, w, label="Activity inferred (AUC)",
           color=SERIES[2])
    ax.axhline(0.5, color=INK_SECONDARY, lw=0.9, ls=(0, (4, 3)))
    ax.text(-0.44, 0.555, "chance", fontsize=7.5, color=INK_SECONDARY)

    for i, (c, m) in enumerate(zip(content, meta)):
        ax.text(i - w / 2 - 0.01, c + 0.02, f"{c:.2f}", ha="center", fontsize=8, color=INK)
        ax.text(i + w / 2 + 0.01, m + 0.02, f"{m:.2f}", ha="center", fontsize=8, color=INK)

    ax.set_xticks(list(x))
    ax.set_xticklabels(short, fontsize=8.5)
    ax.set_ylim(0, 1.15)
    _style(ax, title="Encryption stops the content, not the inference",
           subtitle="A listener with no key still reads activity off frame timing.")
    ax.legend(fontsize=8, loc="upper center", ncols=2, bbox_to_anchor=(0.5, -0.09))

    ax2.bar(list(x), drain, 0.52, color=SERIES[1])
    for i, d in enumerate(drain):
        ax2.text(i, d + 0.6, f"{d:.1f}", ha="center", fontsize=8.5,
                 color=INK, fontweight="bold")
    ax2.set_xticks(list(x))
    ax2.set_xticklabels(short, fontsize=8.5)
    ax2.set_ylim(0, max(drain) * 1.2)
    _style(ax2, ylabel="mJ / min",
           title="…and the fix costs battery",
           subtitle="Constant-rate padding closes the leak.")
    return _save(fig, "fig2_eavesdrop.png")


# ---------------------------------------------------------------- figure 3

def fig_dos_energy():
    rows = _read("exp3_dos_timeseries.csv")
    want = {"v0 baseline": SERIES[1], "v1 hardened": SERIES[0],
            "v1 + no RX backoff": SERIES[2]}
    series = defaultdict(list)
    for r in rows:
        if r["attack"] != "jam":
            continue
        if r["condition"] in want:
            series[r["condition"]].append(
                (float(r["t_ms"]) / 1000.0, float(r["cumulative_uj"]) / 1000.0,
                 int(r["safe_mode"]))
            )

    fig, ax = plt.subplots(figsize=(7.6, 4.3))
    ax.axvspan(20, 40, color=GRID, alpha=0.75, lw=0)
    annotated = False

    for cond, color in want.items():
        pts = sorted(series.get(cond, []))
        if not pts:
            continue
        xs = [p[0] for p in pts]
        ys = [p[1] for p in pts]
        ax.plot(xs, ys, lw=2, color=color, label=cond, solid_capstyle="round")
        ax.text(xs[-1] + 0.6, ys[-1], f"{ys[-1]:.0f} mJ", fontsize=8.5,
                color=INK, va="center", fontweight="bold")
        safe = [p[0] for p in pts if p[2]]
        if safe:
            idx = xs.index(safe[0])
            ax.plot([safe[0]], [ys[idx]], marker="o", ms=8, color=color,
                    markeredgecolor=SURFACE, markeredgewidth=2, zorder=5)
            # Both hardened variants reach SAFE mode within a few hundred
            # milliseconds of each other, so one callout covers the point.
            if not annotated:
                ax.annotate("both v1 variants enter SAFE mode\nwithin ~0.4 s",
                            (safe[0], ys[idx]), textcoords="offset points",
                            xytext=(10, -28), fontsize=8, color=INK_SECONDARY)
                annotated = True

    ax.set_xlim(0, 68)
    ax.set_ylim(bottom=0)
    ax.text(30, ax.get_ylim()[1] * 0.97, "jam active", ha="center",
            va="top", fontsize=8, color=INK_SECONDARY)
    ax.set_xlabel("session time (s)")
    _style(ax, ylabel="cumulative energy (mJ)",
           title="Battery drain under a 20-second jam",
           subtitle="Duty-cycle backoff, not encryption, is what limits the drain.")
    ax.legend(fontsize=8.5, loc="upper left")
    return _save(fig, "fig3_dos_energy.png")


# ---------------------------------------------------------------- figure 4

def fig_detector():
    rows = _read("exp4_detector_summary.csv")
    scenarios = []
    for r in rows:
        if r["scenario"] not in scenarios:
            scenarios.append(r["scenario"])
    by = {(r["scenario"], r["condition"]): r for r in rows}

    fig, ax = plt.subplots(figsize=(8.4, 4.3))
    x = range(len(scenarios))
    w = 0.36
    for k, (det, color) in enumerate([("zscore", SERIES[0]),
                                      ("isolation_forest", SERIES[1])]):
        vals, errs = [], []
        for s in scenarios:
            r = by.get((s, det))
            vals.append(float(r["tpr_mean"]) if r else 0.0)
            errs.append(float(r["tpr_ci95"]) if r else 0.0)
        off = (k - 0.5) * (w + 0.02)
        label = "median/MAD z-score (on-device)" if det == "zscore" else "IsolationForest (off-device)"
        ax.bar([i + off for i in x], vals, w, label=label, color=color,
               yerr=errs, error_kw=dict(ecolor=INK_SECONDARY, lw=0.9, capsize=2.5))
        for i, v in enumerate(vals):
            ax.text(i + off, v + 0.025, f"{v:.2f}", ha="center", fontsize=8,
                    color=INK, fontweight="bold")

    ax.set_xticks(list(x))
    ax.set_xticklabels([s.replace(" (key compromised)", "\n(key compromised)") for s in scenarios],
                       fontsize=8.5)
    ax.set_ylim(0, 1.18)
    _style(ax, ylabel="true positive rate",
           title="Detection rate at a 1% false-alarm budget",
           subtitle="Threshold set from benign sessions only; training, calibration and test seeds are disjoint.")
    ax.legend(fontsize=8.5, loc="upper center", ncols=2, bbox_to_anchor=(0.5, -0.11))
    fig.text(0.0, -0.08,
             "The cheap detector matches the ML baseline everywhere and beats it outright on the jam flood.",
             fontsize=8, color=INK_SECONDARY)
    return _save(fig, "fig4_detector.png")


# ---------------------------------------------------------------- figure 5

def fig_overhead():
    rows = _read("exp5_overhead_summary.csv")
    conds = [r["condition"] for r in rows]
    panels = [
        ("wire bytes per frame", [float(r["wire_bytes"]) for r in rows], "{:.0f} B"),
        ("TX energy per frame (µJ)", [float(r["tx_uj_per_frame"]) for r in rows], "{:.1f}"),
        ("session drain (mJ/min)", [float(r["mj_per_min_mean"]) for r in rows], "{:.1f}"),
    ]

    fig, axes = plt.subplots(1, 3, figsize=(9.6, 3.6))
    for ax, (title, vals, fmt) in zip(axes, panels):
        ax.bar(range(len(conds)), vals, 0.56, color=SERIES[0])
        for i, v in enumerate(vals):
            ax.text(i, v * 1.03, fmt.format(v), ha="center", fontsize=8.5,
                    color=INK, fontweight="bold")
        ax.set_xticks(range(len(conds)))
        ax.set_xticklabels([c.replace(" ", "\n") for c in conds], fontsize=8)
        ax.set_ylim(0, max(vals) * 1.22)
        _style(ax, title=title)
    fig.suptitle("What the hardening costs the implant", x=0.0, ha="left",
                 fontsize=11, fontweight="bold", color=INK, y=1.06)
    fig.text(0.0, 0.99,
             "Truncating the tag from 16 B to 8 B recovers about a tenth of the drain; the cipher itself is ~1% of per-frame energy.",
             fontsize=8.5, color=INK_SECONDARY)
    fig.tight_layout()
    return _save(fig, "fig5_overhead.png")


# ---------------------------------------------------------------- figure 6

def fig_replay_window():
    rows = [r for r in _read("exp2_replay_window_sweep.csv") if float(r["loss"]) == 0.01]
    by_reorder = defaultdict(list)
    for r in rows:
        by_reorder[float(r["reorder_prob"])].append(
            (int(r["replay_window"]), float(r["false_reject_rate_mean"]))
        )

    fig, ax = plt.subplots(figsize=(6.4, 4.0))
    for (reorder, pts), color in zip(sorted(by_reorder.items()), SERIES):
        pts = sorted(pts)
        xs = [p[0] for p in pts]
        ys = [p[1] for p in pts]
        ax.plot(xs, ys, lw=2, marker="o", ms=8, color=color,
                markeredgecolor=SURFACE, markeredgewidth=2,
                label=f"{reorder:.0%} reordered", solid_capstyle="round",
                zorder=3 + int(reorder * 10))
        for xv, yv in zip(xs, ys):
            if yv > 0:
                ax.annotate(f"{yv:.1%}", (xv, yv), textcoords="offset points",
                            xytext=(0, 10), ha="center", fontsize=8.5,
                            color=INK, fontweight="bold")
    ax.set_ylim(-0.004, max(y for pts in by_reorder.values() for _x, y in pts) * 1.25)

    ax.set_xscale("log", base=2)
    ax.set_xticks([2, 8, 64])
    ax.set_xticklabels(["2", "8", "64"])
    ax.set_xlabel("anti-replay window (frames)")
    ax.yaxis.set_major_formatter(PercentFormatter(xmax=1))
    _style(ax, ylabel="legitimate frames rejected",
           title="Sizing the anti-replay window",
           subtitle="Packet loss alone costs nothing. Out-of-order delivery is what forces a wider window.")
    ax.legend(fontsize=8.5)
    return _save(fig, "fig6_replay_window.png")


# ---------------------------------------------------------------- figure 7

def fig_adaptive():
    rows = _read("exp6_adaptive_summary.csv")
    by_variant = defaultdict(list)
    for r in rows:
        by_variant[r["variant"]].append(r)
    for v in by_variant:
        by_variant[v].sort(key=lambda r: float(r["rate_hz"]))

    fig, (ax, ax2) = plt.subplots(1, 2, figsize=(10.2, 4.3),
                                  gridspec_kw={"wspace": 0.28})

    plain = by_variant["plain"]
    rates = [float(r["rate_hz"]) for r in plain]
    for key, label, color in [("asr_mean", "frames accepted", SERIES[1]),
                              ("tpr_mean", "windows flagged by detector", SERIES[0])]:
        ys = [float(r[key]) for r in plain]
        ax.plot(rates, ys, lw=2, marker="o", ms=8, color=color, label=label,
                markeredgecolor=SURFACE, markeredgewidth=2, solid_capstyle="round")
    ax.set_xscale("log")
    ax.set_xlabel("attacker injection rate (Hz)")
    ax.set_ylim(-0.06, 1.12)
    ax.yaxis.set_major_formatter(PercentFormatter(xmax=1))
    ax.annotate("slowing down defeats\nboth controls at once", (0.08, 0.70),
                fontsize=8.5, color=INK_SECONDARY, ha="left")
    _style(ax, title="The attacker only has to be patient",
           subtitle="Rate limiting and detection both fail at the slow end.")
    ax.legend(fontsize=8.5, loc="upper center", ncols=1, bbox_to_anchor=(0.5, -0.17))

    # Solid = the original pairings; dashed = the same defence against the
    # variant attacker (in-app malware, or a gain aimed below the envelope).
    # Line style rather than extra hues keeps the validated 3-colour palette.
    for variant, color, style, label in [
        ("plain", SERIES[1], "-", "remote-settable limiter"),
        ("in-app malware", SERIES[1], "--", "remote-settable, in-app malware"),
        ("clinic-only limiter", SERIES[2], "-", "clinic-only limiter"),
        ("clinic-only, inverted gain", SERIES[2], "--", "clinic-only, inverted gain"),
    ]:
        vrows = by_variant.get(variant)
        if not vrows:
            continue
        xs = [float(r["rate_hz"]) for r in vrows]
        ys = [float(r["unsafe_before_detect_s_mean"]) for r in vrows]
        es = [float(r["unsafe_before_detect_s_ci95"]) for r in vrows]
        ax2.errorbar(xs, ys, yerr=es, lw=2, ls=style, marker="o", ms=8, color=color,
                     label=label, markeredgecolor=SURFACE, markeredgewidth=2,
                     ecolor=INK_SECONDARY, elinewidth=0.9, capsize=2.5)
    peak = max(by_variant["plain"], key=lambda r: float(r["unsafe_before_detect_s_mean"]))
    ax2.annotate(f"{float(peak['unsafe_before_detect_s_mean']):.1f} s",
                 (float(peak["rate_hz"]), float(peak["unsafe_before_detect_s_mean"])),
                 textcoords="offset points", xytext=(6, 8), fontsize=8.5,
                 color=INK, fontweight="bold")
    ax2.set_xscale("log")
    ax2.set_xlabel("attacker injection rate (Hz)")
    ax2.set_ylim(bottom=-0.8)
    _style(ax2, ylabel="unsafe seconds before any alarm",
           title="Harm done before anyone notices",
           subtitle="A two-sided clinic-only limiter flattens it to zero.")
    ax2.legend(fontsize=8.5, loc="upper center", ncols=2, handlelength=3.4,
               bbox_to_anchor=(0.5, -0.17))
    return _save(fig, "fig7_adaptive.png")


# ---------------------------------------------------------------- figure 9

def fig_delay():
    rows = [r for r in _read("exp2_delay_sweep.csv") if r["defence"] != "v0 baseline"]
    by_defence = defaultdict(list)
    for r in rows:
        by_defence[r["defence"]].append((float(r["delay_s"]), float(r["accepted_mean"])))

    fig, ax = plt.subplots(figsize=(6.4, 4.0))
    for (defence, color) in [("v1, window 64, no age check", SERIES[1]),
                             ("v1, window 8, no age check", SERIES[0]),
                             ("v1 + 250 ms age check", SERIES[2])]:
        pts = sorted(by_defence.get(defence, []))
        if not pts:
            continue
        xs = [p[0] for p in pts]
        ys = [p[1] for p in pts]
        ax.plot(xs, ys, lw=2, marker="o", ms=8, color=color, label=defence,
                markeredgecolor=SURFACE, markeredgewidth=2, solid_capstyle="round")
        # Direct label at the last point: aqua is below 3:1 on the surface.
        ax.annotate(f"{ys[-1]:.0%}", (xs[-1], ys[-1]), textcoords="offset points",
                    xytext=(8, 0), va="center", fontsize=8.5, color=INK, fontweight="bold")
    ax.set_xscale("log")
    ax.set_xticks([0.5, 2, 5, 10, 15])
    ax.set_xticklabels(["0.5", "2", "5", "10", "15"])
    ax.set_xlabel("time the suppressed command is held (s)")
    ax.set_ylim(-0.06, 1.12)
    ax.yaxis.set_major_formatter(PercentFormatter(xmax=1))
    _style(ax, ylabel="released command accepted",
           title="Suppress now, release later",
           subtitle="The sequence window bounds staleness in frames, not seconds. v0 accepts 100% at every delay.")
    ax.legend(fontsize=8.5, loc="center left")
    return _save(fig, "fig9_delay.png")


# ---------------------------------------------------------------- figure 8

def fig_key_lifecycle():
    rows = _read("exp7_key_lifecycle_summary.csv")
    labels = [r["condition"] for r in rows]
    unsafe = [float(r["unsafe_s_mean"]) for r in rows]
    offline = [float(r["offline_s_mean"]) for r in rows]

    fig, ax = plt.subplots(figsize=(8.8, 4.4))
    x = range(len(labels))
    w = 0.38
    ax.bar([i - w / 2 - 0.01 for i in x], unsafe, w,
           label="patient harmed (unsafe seconds)", color=SERIES[1])
    ax.bar([i + w / 2 + 0.01 for i in x], offline, w,
           label="patient offline (seconds)", color=SERIES[0])
    for i, (u, o) in enumerate(zip(unsafe, offline)):
        ax.text(i - w / 2 - 0.01, u + 0.9, f"{u:.0f}", ha="center", fontsize=8, color=INK)
        ax.text(i + w / 2 + 0.01, o + 0.9, f"{o:.0f}", ha="center", fontsize=8, color=INK)

    ax.set_xticks(list(x))
    short = [l.replace("persistent attacker", "persistent")
              .replace("one-time key leak", "one-time leak")
              .replace(", ", ",\n") for l in labels]
    ax.set_xticklabels(short, fontsize=8)
    ax.set_ylim(0, max(max(unsafe), max(offline)) * 1.2)
    _style(ax, ylabel="seconds",
           title="Containing a stolen key costs the patient either way",
           subtitle="Revocation stops the attack and takes the device with it. Rekeying is free but only works on the wrong threat.")
    ax.legend(fontsize=8.5, loc="upper center", ncols=2, bbox_to_anchor=(0.5, -0.16))
    return _save(fig, "fig8_key_lifecycle.png")


def main():
    return [
        fig_attack_success(),
        fig_eavesdrop(),
        fig_dos_energy(),
        fig_detector(),
        fig_overhead(),
        fig_replay_window(),
        fig_adaptive(),
        fig_key_lifecycle(),
        fig_delay(),
    ]


if __name__ == "__main__":
    for name in main():
        print("wrote", name)
