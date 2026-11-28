"""Experiment 2 -- replay and command injection.

Reports two things per condition, because they are not the same question:

  acceptance  did the implant take the attacker's frame?
  impact      how long did the patient's cursor spend outside the safe
              envelope as a result?

The tier-A3 rows are the interesting ones. There the attacker holds the
session key, every forged frame authenticates, and acceptance is governed
entirely by the non-cryptographic controls.

A loss sweep at the end sizes the anti-replay window: rejecting replays is
easy, rejecting them *without* throwing away legitimate frames on a lossy
link is the actual design problem.
"""

from bci_testbed import config as link, metrics, session
from bci_testbed.attacks import DelayAttacker, Injector, Replayer
from bci_testbed.attacks.inject import INVERTED_GAIN_SEQUENCE, STOP_SESSION_SEQUENCE
from bci_testbed.session import A2_ACTIVE, A3_KEYED

from . import config as expcfg
from .util import summary_row, write_csv

D = expcfg.DURATION_MS


def _conditions():
    return [
        ("replay", "v0 baseline", link.baseline(duration_ms=D),
         lambda: Replayer(**expcfg.REPLAY)),
        ("replay", "v1 hardened", link.hardened(duration_ms=D),
         lambda: Replayer(**expcfg.REPLAY)),
        ("inject A2", "v0 baseline", link.baseline(duration_ms=D),
         lambda: Injector(tier=A2_ACTIVE, **expcfg.INJECT)),
        ("inject A2", "v1 hardened", link.hardened(duration_ms=D),
         lambda: Injector(tier=A2_ACTIVE, **expcfg.INJECT)),
        ("inject A3 (key compromised)", "v1 hardened", link.hardened(duration_ms=D),
         lambda: Injector(tier=A3_KEYED, **expcfg.INJECT)),
        ("inject A3 (key compromised)", "v1 + no rate limit",
         link.hardened(duration_ms=D, rate_limit=False),
         lambda: Injector(tier=A3_KEYED, **expcfg.INJECT)),
        ("inject A3 (key compromised)", "v1 + clinic-only limiter",
         link.hardened(duration_ms=D, remote_safety_override=False),
         lambda: Injector(tier=A3_KEYED, **expcfg.INJECT)),
        # The same keyed attacker aimed at the floor of the envelope. A
        # ceiling-only limiter passes SET_GAIN -3000 untouched; the
        # two-sided one clamps it like any other out-of-range request.
        ("inject A3, inverted gain", "v1 + clinic-only limiter",
         link.hardened(duration_ms=D, remote_safety_override=False),
         lambda: Injector(tier=A3_KEYED, sequence=INVERTED_GAIN_SEQUENCE, **expcfg.INJECT)),
        # Denial of control. No limiter setting stops this; it is the harm
        # the clinic-only limiter leaves on the table.
        ("inject A3, stop session", "v1 + clinic-only limiter",
         link.hardened(duration_ms=D, remote_safety_override=False),
         lambda: Injector(tier=A3_KEYED, sequence=STOP_SESSION_SEQUENCE, **expcfg.INJECT)),
    ]


def main(seeds=None):
    seeds = seeds or expcfg.SEEDS
    per_seed, summary = [], []

    for attack_name, cond_name, cfg, make_attack in _conditions():
        acc = {k: [] for k in
               ["asr", "delivered_frac", "unsafe_gain_s", "session_stopped_s",
                "attacker_cmds_applied"]}

        for seed in seeds:
            attack = make_attack()
            result = session.run_session(cfg, seed, attacks=[attack])
            implant = result.implant
            attempts = attack.stats().get("replay_attempts") or attack.stats().get("inject_attempts", 0)

            row = {
                "attack": attack_name,
                "condition": cond_name,
                "seed": seed,
                "attempts": attempts,
                "asr": metrics.attack_success_rate(implant, attempts),
                "delivered_frac": (metrics.delivered_attacker_frames(implant) / attempts) if attempts else 0.0,
                "unsafe_gain_s": implant.unsafe_gain_ms / 1000.0,
                "session_stopped_s": implant.session_stopped_ms / 1000.0,
                "attacker_cmds_applied": sum(
                    1 for c in implant.accepted_commands if c[3].startswith("attacker")
                ),
                "rate_limited": implant.rejects["rate"],
                "auth_rejected": implant.rejects["auth"],
                "replay_rejected": implant.rejects["replay"],
            }
            per_seed.append(row)
            for k in acc:
                acc[k].append(row[k])

        summary.append(summary_row(cond_name, acc, extra={"attack": attack_name}))

    write_csv("exp2_attacks_per_seed.csv", per_seed)
    write_csv("exp2_attacks_summary.csv", summary)

    sweep = _loss_sweep(seeds)
    write_csv("exp2_replay_window_sweep.csv", sweep)

    delay = _delay_sweep(seeds)
    write_csv("exp2_delay_sweep.csv", delay)
    return summary, sweep


def _delay_defences():
    return [
        ("v0 baseline", link.baseline(duration_ms=D)),
        ("v1, window 64, no age check", link.hardened(duration_ms=D, max_cmd_age_ms=0.0)),
        ("v1, window 8, no age check",
         link.hardened(duration_ms=D, max_cmd_age_ms=0.0, replay_window=8)),
        ("v1 + 250 ms age check", link.hardened(duration_ms=D)),
    ]


def _delay_sweep(seeds):
    """Suppress one legitimate command and release it `delay` seconds later.

    The replay attack above resends a frame the implant already accepted,
    which the sequence window catches by construction. This one keeps the
    original from ever arriving, so the released copy is unseen and is
    accepted for as long as it stays inside the window. The window bounds
    the exposure in *frames*; only an age check bounds it in *time*.
    """
    rows = []
    for defence, cfg in _delay_defences():
        for delay_ms in expcfg.DELAY_SWEEP_MS:
            accepted = []
            for seed in seeds:
                attack = DelayAttacker(after_ms=expcfg.DELAY_AFTER_MS, delay_ms=delay_ms)
                result = session.run_session(cfg, seed, attacks=[attack])
                accepted.append(metrics.attack_success_rate(result.implant, attack.released))
            mean, ci = metrics.mean_ci95(accepted)
            rows.append({
                "defence": defence,
                "delay_s": delay_ms / 1000.0,
                "accepted_mean": round(mean, 6),
                "accepted_ci95": round(ci, 6),
                "n_seeds": len(seeds),
            })
    return rows


def _loss_sweep(seeds):
    """What the anti-replay window costs the patient when nobody is attacking.

    Measured on the uplink, where frames are 20 ms apart at 50 Hz -- that is
    the stream where window sizing actually bites. Swept over packet loss
    and over out-of-order delivery. Loss alone costs nothing at any window
    size, because dropping frames does not disturb the order of the ones
    that survive. Reordering is what forces the window to be wide, and that
    is the regime a connectionless transport puts you in.
    """
    rows = []
    for loss in expcfg.LOSS_SWEEP:
        for reorder in expcfg.REORDER_SWEEP:
            for window in expcfg.WINDOW_SWEEP:
                fr = []
                for seed in seeds:
                    cfg = link.hardened(
                        duration_ms=D, loss=loss, replay_window=window,
                        reorder_prob=reorder,
                    )
                    result = session.run_session(cfg, seed)
                    legit = [o for o in result.app.observations if o.origin == "legit"]
                    rejected = sum(1 for o in legit if o.replay_rejected)
                    fr.append(rejected / len(legit) if legit else 0.0)
                mean, ci = metrics.mean_ci95(fr)
                rows.append({
                    "loss": loss,
                    "reorder_prob": reorder,
                    "replay_window": window,
                    "false_reject_rate_mean": round(mean, 6),
                    "false_reject_rate_ci95": round(ci, 6),
                    "n_seeds": len(seeds),
                })
    return rows


if __name__ == "__main__":
    summary, sweep = main()
    for row in summary:
        print(row["attack"], "|", row["condition"], "| ASR",
              row["asr_mean"], "| unsafe s", row["unsafe_gain_s_mean"])
    print("--- replay window sweep ---")
    for row in sweep:
        print(row)
