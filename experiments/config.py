"""Experiment-level constants.

Everything that defines *how many* runs and *what the attacker does* lives
here, so a reviewer can change one number and regenerate every result.
"""

SEEDS = list(range(30))

#: Detector training, threshold calibration and evaluation all use disjoint
#: seed ranges. Training on the sessions you report on would make every
#: detection number meaningless, and calibrating the alarm threshold on the
#: training sessions quietly does the same thing -- the fitted statistics
#: make those windows score low, so the threshold lands too far down.
TRAIN_SEEDS = list(range(100, 115))
CAL_SEEDS = list(range(300, 315))
TEST_SEEDS = list(range(200, 230))

WINDOW_MS = 500.0
DURATION_MS = 60_000.0
TARGET_FPR = 0.01

# --- attack parameters ---
REPLAY = dict(start_ms=20_000.0, count=60, interval_ms=250.0)
INJECT = dict(start_ms=20_000.0, count=40, interval_ms=200.0)
UPLINK_TAMPER = dict(start_ms=25_000.0, count=50, interval_ms=100.0, magnitude=2500)
JAM = dict(start_ms=20_000.0, stop_ms=40_000.0, flood_hz=200.0, block_prob=0.95)

#: Injection rates swept in exp6. The slow end is one command every 20 s --
#: a keyed attacker only needs two accepted commands in total.
ADAPTIVE_RATES = [5.0, 2.0, 1.0, 0.5, 0.25, 0.1, 0.05]

#: Revocation latencies swept in exp7, measured from the moment the
#: attacker starts using the stolen key. 0 means no containment at all.
REVOKE_LATENCIES_MS = [0.0, 500.0, 2_000.0, 5_000.0, 15_000.0]

#: Tag lengths compared in exp5.
TAG_LENGTHS = [16, 8]

#: Swept in exp2 to size the anti-replay window.
LOSS_SWEEP = [0.01, 0.10]
REORDER_SWEEP = [0.0, 0.02, 0.10]
WINDOW_SWEEP = [2, 8, 64]

#: Swept in exp2's delay attack: how long a suppressed command is held
#: before release. With ~5 Hz of keepalives a 64-frame window is ~12 s wide.
DELAY_AFTER_MS = 10_000.0
DELAY_SWEEP_MS = [500.0, 2_000.0, 5_000.0, 10_000.0, 15_000.0]
