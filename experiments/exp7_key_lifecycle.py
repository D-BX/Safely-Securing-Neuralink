"""Experiment 7 -- containing a compromised key.

Two containment stories for the deck's "what if a phone is lost?" question.

  Revocation  tear down the bond. Total, but it also takes the patient's
              device offline until re-pairing, so the latency between
              compromise and revocation is the whole ballgame.

  Rekeying    roll the session key on a timer. Free to run, and it bounds
              the damage from a *one-time* key leak -- but phone malware is
              not a one-time leak, and an attacker still sitting on the
              phone simply derives each new key alongside the app.

The attacker here runs at 0.5 Hz, which exp6 identified as its optimum:
full acceptance, and mostly below the detector.
"""

from bci_testbed import config as link, metrics, session
from bci_testbed.attacks import AdaptiveInjector
from bci_testbed.session import A3_KEYED

from . import config as expcfg
from .util import summary_row, write_csv

D = expcfg.DURATION_MS
ATTACK_START = 15_000.0
ATTACK_STOP = 45_000.0
RATE = 0.5


def _attack():
    return AdaptiveInjector(tier=A3_KEYED, start_ms=ATTACK_START,
                            stop_ms=ATTACK_STOP, rate_hz=RATE)


def main(seeds=None):
    seeds = seeds or expcfg.SEEDS
    per_seed, summary = [], []

    conditions = [
        (f"revoke +{l/1000:g}s" if l else "no containment",
         link.hardened(duration_ms=D, revoke_at_ms=(ATTACK_START + l) if l else 0.0),
         True)
        for l in expcfg.REVOKE_LATENCIES_MS
    ] + [
        ("rekey 10s, persistent attacker",
         link.hardened(duration_ms=D, rekey_interval_ms=10_000.0), True),
        ("rekey 10s, one-time key leak",
         link.hardened(duration_ms=D, rekey_interval_ms=10_000.0), False),
    ]

    for label, cfg, persistent in conditions:
        acc = {k: [] for k in
               ["asr", "unsafe_s", "attacker_cmds", "legit_cmds_after",
                "legit_frames_lost", "offline_s"]}

        for seed in seeds:
            attack = _attack()
            attack.persistent = persistent
            result = session.run_session(cfg, seed, attacks=[attack])
            implant = result.implant

            revoked_at = implant.revoked_at
            legit_after = [
                c for c in implant.accepted_commands
                if c[3] == "legit" and c[0] >= ATTACK_START
            ]
            # Service lost to the containment action itself: once the bond is
            # revoked the patient has no working link until they re-pair.
            offline_ms = (D - revoked_at) if revoked_at is not None else 0.0
            lost = sum(
                1 for o in implant.observations
                if o.origin == "legit" and not o.accepted
            )

            row = {
                "condition": label,
                "persistent_attacker": int(persistent),
                "seed": seed,
                "attempts": attack.attempts,
                "asr": metrics.attack_success_rate(implant, attack.attempts),
                "unsafe_s": implant.unsafe_gain_ms / 1000.0,
                "attacker_cmds": sum(
                    1 for c in implant.accepted_commands if c[3].startswith("attacker")
                ),
                "legit_cmds_after": len(legit_after),
                "legit_frames_lost": lost,
                "offline_s": offline_ms / 1000.0,
                "rekeys": implant.rekeys,
            }
            per_seed.append(row)
            for k in acc:
                acc[k].append(row[k])

        summary.append(summary_row(label, acc,
                                   extra={"persistent_attacker": int(persistent)}))

    write_csv("exp7_key_lifecycle_per_seed.csv", per_seed)
    write_csv("exp7_key_lifecycle_summary.csv", summary)
    return summary


if __name__ == "__main__":
    for row in main():
        print(f"{row['condition']:>32} | ASR {row['asr_mean']:.2f} | "
              f"unsafe {row['unsafe_s_mean']:>6.2f}s | "
              f"attacker cmds {row['attacker_cmds_mean']:>5.1f} | "
              f"patient offline {row['offline_s_mean']:>6.1f}s | "
              f"legit frames lost {row['legit_frames_lost_mean']:>6.1f}")
