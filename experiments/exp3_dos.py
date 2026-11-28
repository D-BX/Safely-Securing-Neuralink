"""Experiment 3 -- jamming and battery drain.

The slide-3 question for this risk was "how does the device fail? Safe mode,
or just goes dark?" This experiment answers it by measuring what happens
during a 20-second jam:

  * energy drawn, and the battery life that implies
  * whether the implant ever reaches a defined safe state, and how fast
  * how long the patient's cursor stays outside the safe envelope afterwards

The last one is the important one. A jammer alone is a nuisance. A jammer
that arrives *after* an injected command is what turns an availability
attack into a safety problem, because a device with no watchdog keeps
executing the last thing it was told.
"""

import numpy as np

from bci_testbed import config as link, energy, metrics, session
from bci_testbed.attacks import Injector, Jammer
from bci_testbed.session import A2_ACTIVE, A3_KEYED

from . import config as expcfg
from .util import summary_row, write_csv

D = expcfg.DURATION_MS
JAM_START = expcfg.JAM["start_ms"]
JAM_STOP = expcfg.JAM["stop_ms"]


def _conditions():
    return [
        ("no attack", "v0 baseline", link.baseline(duration_ms=D), lambda: []),
        ("no attack", "v1 hardened", link.hardened(duration_ms=D), lambda: []),
        ("jam", "v0 baseline", link.baseline(duration_ms=D),
         lambda: [Jammer(**expcfg.JAM)]),
        ("jam", "v1 hardened", link.hardened(duration_ms=D),
         lambda: [Jammer(**expcfg.JAM)]),
        ("jam", "v1 + no RX backoff", link.hardened(duration_ms=D, rx_backoff=False),
         lambda: [Jammer(**expcfg.JAM)]),
        ("inject then jam", "v0 baseline", link.baseline(duration_ms=D),
         lambda: [Injector(tier=A2_ACTIVE, start_ms=15_000.0, count=10, interval_ms=200.0),
                  Jammer(**expcfg.JAM)]),
        ("inject then jam", "v1 hardened", link.hardened(duration_ms=D),
         lambda: [Injector(tier=A3_KEYED, start_ms=15_000.0, count=10, interval_ms=200.0),
                  Jammer(**expcfg.JAM)]),
        # Blocking only, no flood: the cleanest test of what the device does
        # when the link simply disappears while a bad command is in effect.
        ("inject then link outage", "v0 baseline", link.baseline(duration_ms=D),
         lambda: [Injector(tier=A2_ACTIVE, start_ms=15_000.0, count=10, interval_ms=200.0),
                  Jammer(**{**expcfg.JAM, "flood_hz": 0.0, "block_prob": 1.0})]),
        ("inject then link outage", "v1 hardened", link.hardened(duration_ms=D),
         lambda: [Injector(tier=A3_KEYED, start_ms=15_000.0, count=10, interval_ms=200.0),
                  Jammer(**{**expcfg.JAM, "flood_hz": 0.0, "block_prob": 1.0})]),
    ]


#: Benign reference drain per protocol, filled in as the no-attack rows run,
#: so every attacked row can be reported as a multiple of its own baseline.
_BENIGN_DRAIN = {}


def _time_to_safe(implant):
    after = [t for t in implant.safe_mode_entries if t >= JAM_START]
    return (after[0] - JAM_START) if after else float("nan")


def _jam_window_mj_per_min(samples):
    """Energy drawn during the jam only, from the periodic sampler."""
    inside = [(t, uj) for t, uj, _b, _s in samples if JAM_START <= t <= JAM_STOP]
    if len(inside) < 2:
        return float("nan")
    (t0, u0), (t1, u1) = inside[0], inside[-1]
    return ((u1 - u0) / 1000.0) / ((t1 - t0) / 60_000.0)


def main(seeds=None):
    seeds = seeds or expcfg.SEEDS
    per_seed, summary, series = [], [], []

    for attack_name, cond_name, cfg, make_attacks in _conditions():
        acc = {k: [] for k in
               ["mj_per_min", "jam_mj_per_min", "battery_hours", "drain_ratio",
                "time_to_safe_ms", "legit_cmds_during_jam", "latency_p95_ms",
                "bogus_cmds_accepted", "unsafe_gain_s", "session_stopped_s"]}

        for seed in seeds:
            attacks = make_attacks()
            result = session.run_session(cfg, seed, attacks=attacks, sampler_ms=250.0)
            implant = result.implant

            legit_cmds = [c for c in implant.accepted_commands if c[3] == "legit"]
            during = [c for c in legit_cmds if JAM_START <= c[0] < JAM_STOP]
            latencies = [c[4] for c in legit_cmds]
            jam_mj = _jam_window_mj_per_min(result.samples)

            row = {
                "attack": attack_name,
                "condition": cond_name,
                "seed": seed,
                "mj_per_min": implant.meter.mj_per_min(D),
                "jam_mj_per_min": jam_mj,
                "battery_hours": energy.battery_hours(jam_mj) if jam_mj == jam_mj else float("nan"),
                "drain_ratio": (jam_mj / _BENIGN_DRAIN[cond_name]) if cond_name in _BENIGN_DRAIN else float("nan"),
                "time_to_safe_ms": _time_to_safe(implant),
                "legit_cmds_during_jam": len(during),
                "latency_p95_ms": float(np.percentile(latencies, 95)) if latencies else float("nan"),
                # Garbage the baseline accepted as a real command, because
                # nothing in a v0 frame proves it came from the app.
                "bogus_cmds_accepted": sum(
                    1 for c in implant.accepted_commands if c[3].startswith("attacker")
                ),
                "unsafe_gain_s": implant.unsafe_gain_ms / 1000.0,
                # On v0 the flood's random bytes include STOP_SESSION and
                # START_SESSION commands; the limiter cannot see this harm.
                "session_stopped_s": implant.session_stopped_ms / 1000.0,
                "rx_rejected": implant.rejects["auth"] + implant.rejects["malformed"],
                "rx_skipped_by_backoff": implant.rejects["missed_rx"],
            }
            per_seed.append(row)
            for k in acc:
                acc[k].append(row[k])

            if seed == seeds[0]:
                for t, uj, backoff, safe in result.samples:
                    series.append({
                        "attack": attack_name, "condition": cond_name, "seed": seed,
                        "t_ms": t, "cumulative_uj": round(uj, 3),
                        "backoff_level": backoff, "safe_mode": int(safe),
                    })

        if attack_name == "no attack":
            _BENIGN_DRAIN[cond_name] = float(np.mean(acc["jam_mj_per_min"]))
            # The ablation shares the hardened baseline's benign drain.
            if cond_name == "v1 hardened":
                _BENIGN_DRAIN["v1 + no RX backoff"] = _BENIGN_DRAIN[cond_name]

        summary.append(summary_row(cond_name, acc, extra={"attack": attack_name}))

    write_csv("exp3_dos_per_seed.csv", per_seed)
    write_csv("exp3_dos_summary.csv", summary)
    write_csv("exp3_dos_timeseries.csv", series)
    return summary


if __name__ == "__main__":
    for row in main():
        print(f"{row['attack']:>16} | {row['condition']:>20} | "
              f"jam mJ/min {row['jam_mj_per_min_mean']:>7.2f} | "
              f"x{row['drain_ratio_mean']:>5.2f} | batt h {row['battery_hours_mean']:>6.0f} | "
              f"t_safe {row['time_to_safe_ms_mean']:>8.1f} | "
              f"cmds {row['legit_cmds_during_jam_mean']:>5.1f} | "
              f"unsafe s {row['unsafe_gain_s_mean']:>6.2f}")
