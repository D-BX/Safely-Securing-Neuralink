"""Regenerate every result and figure from scratch.

    python -m experiments.run_all                 # full run, 30 seeds
    python -m experiments.run_all --seeds 5       # quick pass
    python -m experiments.run_all --no-figures    # CSVs only

Everything except exp5's crypto timings is deterministic: the same seeds
produce byte-identical CSVs on re-run.
"""

import argparse
import time

from . import config as expcfg
from .util import FIGURES, RESULTS


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seeds", type=int, default=len(expcfg.SEEDS),
                        help="number of seeds per condition")
    parser.add_argument("--no-figures", action="store_true")
    parser.add_argument("--only", nargs="*", default=None,
                        help="subset of exp1 exp2 exp3 exp4 exp5 exp6 exp7")
    args = parser.parse_args()

    seeds = expcfg.SEEDS[: args.seeds]
    test_seeds = expcfg.TEST_SEEDS[: args.seeds]
    RESULTS.mkdir(exist_ok=True)
    FIGURES.mkdir(exist_ok=True)

    from . import (exp1_eavesdrop, exp2_replay_inject, exp3_dos, exp4_detector,
                   exp5_overhead, exp6_adaptive, exp7_key_lifecycle)

    stages = [
        ("exp1", "passive eavesdropping", lambda: exp1_eavesdrop.main(seeds)),
        ("exp2", "replay and injection", lambda: exp2_replay_inject.main(seeds)),
        ("exp3", "jamming and battery drain", lambda: exp3_dos.main(seeds)),
        ("exp4", "anomaly detection", lambda: exp4_detector.main(test_seeds)),
        ("exp5", "hardening overhead", lambda: exp5_overhead.main(seeds)),
        ("exp6", "adaptive attacker", lambda: exp6_adaptive.main(test_seeds)),
        ("exp7", "key compromise containment", lambda: exp7_key_lifecycle.main(seeds)),
    ]

    for key, label, fn in stages:
        if args.only and key not in args.only:
            continue
        print(f"[{key}] {label} ... ", end="", flush=True)
        t0 = time.time()
        fn()
        print(f"done in {time.time() - t0:.1f}s")

    if not args.no_figures:
        from . import figures

        print("[figures] rendering ... ", end="", flush=True)
        t0 = time.time()
        figures.main()
        print(f"done in {time.time() - t0:.1f}s")

    print(f"\nresults -> {RESULTS}\nfigures -> {FIGURES}")


if __name__ == "__main__":
    main()
