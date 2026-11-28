"""Experiment 5 -- what the hardening costs.

On an implant this is not a rounding error. The authentication tag and
sequence number are pure additional air time on every single frame, at
50 frames per second, on a battery that cannot be replaced without surgery.

Reported per variant: wire bytes, measured crypto CPU time, energy per
frame, whole-session drain, and end-to-end command latency.

Note that the crypto timings here are wall-clock measurements on the
development machine and will differ from run to run. Every other CSV in
this project is deterministic; this one is not, by necessity.
"""

import numpy as np

from bci_testbed import config as link, crypto, energy, frames, session

from . import config as expcfg
from .util import summary_row, write_csv

D = expcfg.DURATION_MS


def _variants():
    return [
        ("v0 baseline", link.baseline(duration_ms=D), frames.v0_wire_len(), False),
        ("v1 tag=16B", link.hardened(duration_ms=D, tag_len=16), frames.v1_wire_len(16), True),
        ("v1 tag=8B", link.hardened(duration_ms=D, tag_len=8), frames.v1_wire_len(8), True),
    ]


def main(seeds=None):
    seeds = seeds or expcfg.SEEDS[:10]
    rows, per_seed = [], []
    baseline_bytes = frames.v0_wire_len()

    for label, cfg, wire_bytes, secure in _variants():
        if secure:
            seal_us, open_us = crypto.measure_crypto_cost_us(
                iterations=5000, tag_len=cfg.tag_len
            )
        else:
            seal_us = open_us = 0.0

        drain, lat_p50, lat_p95 = [], [], []
        for seed in seeds:
            result = session.run_session(cfg, seed)
            implant = result.implant
            drain.append(implant.meter.mj_per_min(D))
            latencies = [c[4] for c in implant.accepted_commands if c[3] == "legit"]
            if latencies:
                lat_p50.append(float(np.percentile(latencies, 50)))
                lat_p95.append(float(np.percentile(latencies, 95)))
            per_seed.append({
                "variant": label, "seed": seed,
                "mj_per_min": implant.meter.mj_per_min(D),
                "tx_uj": implant.meter.tx_uj, "rx_uj": implant.meter.rx_uj,
                "cpu_uj": implant.meter.cpu_uj,
            })

        rows.append(summary_row(label, {
            "mj_per_min": drain,
            "latency_p50_ms": lat_p50,
            "latency_p95_ms": lat_p95,
        }, extra={
            "wire_bytes": wire_bytes,
            "wire_overhead_pct": round(100.0 * (wire_bytes - baseline_bytes) / baseline_bytes, 2),
            "seal_us_measured": round(seal_us, 3),
            "open_us_measured": round(open_us, 3),
            "seal_us_used_in_sim": cfg.seal_us if secure else 0.0,
            "open_us_used_in_sim": cfg.open_us if secure else 0.0,
            "tx_uj_per_frame": round(energy.tx_energy_uj(wire_bytes), 4),
            "rx_uj_per_frame": round(energy.rx_energy_uj(wire_bytes), 4),
            "crypto_uj_per_frame": round(energy.cpu_energy_uj(seal_us + open_us), 4),
        }))

    write_csv("exp5_overhead_summary.csv", rows)
    write_csv("exp5_overhead_per_seed.csv", per_seed)
    return rows


if __name__ == "__main__":
    for row in main():
        print(f"{row['condition']:>14} | {row['wire_bytes']:>3}B "
              f"(+{row['wire_overhead_pct']:>5.1f}%) | "
              f"seal {row['seal_us_measured']:>5.2f}us open {row['open_us_measured']:>5.2f}us | "
              f"TX {row['tx_uj_per_frame']:>6.2f}uJ | "
              f"drain {row['mj_per_min_mean']:>6.2f} mJ/min | "
              f"lat p95 {row['latency_p95_ms_mean']:>5.2f} ms")
