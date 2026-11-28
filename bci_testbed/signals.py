"""Synthetic neural decode output: a center-out cursor task.

This is NOT real neural data and makes no claim to be. It is a kinematic
stand-in with the two properties the experiments actually depend on:

  1. Trajectories are smooth and target-directed, so "did the eavesdropper
     recover the cursor path" is a meaningful question, and so injected
     jumps are physically distinguishable from real movement.
  2. The patient alternates between ACTIVE and IDLE. The implant reports at
     a lower rate while idle to save power -- a realistic optimisation, and
     the thing that leaks activity through an encrypted link in exp1.
"""

from dataclasses import dataclass

import numpy as np

FIELD = 1000.0          # square workspace, arbitrary display units
V_MAX = 8.0             # units per sample, caps decoder output
GAIN = 0.18             # proportional controller toward target
NOISE_SD = 0.9          # decoder noise, units per sample
TARGET_RADIUS = 25.0
DWELL_SAMPLES = 8       # samples held on target before the click registers
SCALE = 100             # fixed-point: wire carries hundredths of a unit

MEAN_ACTIVE_MS = 3200.0
MEAN_IDLE_MS = 2100.0


@dataclass
class PatientProfile:
    """Per-patient kinematics.

    Real decoder output differs between patients -- tuning quality, noise
    floor, how long someone works before resting. A detector trained on one
    cohort and deployed on a new patient has to survive that shift, which is
    what exp9 tests. `patient=None` reproduces the module defaults exactly,
    so every earlier result is unchanged.
    """

    gain: float = GAIN
    noise_sd: float = NOISE_SD
    v_max: float = V_MAX
    target_radius: float = TARGET_RADIUS
    dwell_samples: int = DWELL_SAMPLES
    mean_active_ms: float = MEAN_ACTIVE_MS
    mean_idle_ms: float = MEAN_IDLE_MS


def patient_profile(patient_id):
    """Draw a stable profile for one patient id."""
    if patient_id is None:
        return PatientProfile()
    rng = np.random.default_rng(900_000 + int(patient_id))
    return PatientProfile(
        gain=float(rng.uniform(0.10, 0.26)),
        noise_sd=float(rng.uniform(0.5, 1.6)),
        v_max=float(rng.uniform(5.0, 11.0)),
        target_radius=float(rng.uniform(18.0, 34.0)),
        dwell_samples=int(rng.integers(5, 13)),
        mean_active_ms=float(rng.uniform(2000.0, 5000.0)),
        mean_idle_ms=float(rng.uniform(1200.0, 3200.0)),
    )


@dataclass
class DecodeSample:
    t_ms: float
    dx: int           # fixed-point velocity, hundredths of a unit
    dy: int
    click: bool
    active: bool
    x: float          # ground-truth position, for reconstruction scoring
    y: float


def generate_trace(duration_ms, hz, seed, patient=None):
    """Produce the implant's decode output for one session."""
    rng = np.random.default_rng(seed)
    prof = patient_profile(patient)
    dt_ms = 1000.0 / hz
    n = int(duration_ms / dt_ms)

    active_mask = _activity_blocks(n, dt_ms, rng, prof)

    pos = np.array([FIELD / 2, FIELD / 2])
    target = _new_target(rng)
    on_target = 0
    out = []

    for i in range(n):
        active = bool(active_mask[i])
        if active:
            delta = target - pos
            vel = np.clip(delta * prof.gain, -prof.v_max, prof.v_max)
            vel = vel + rng.normal(0.0, prof.noise_sd, 2)
            pos = np.clip(pos + vel, 0.0, FIELD)

            click = False
            if np.linalg.norm(target - pos) < prof.target_radius:
                on_target += 1
                if on_target >= prof.dwell_samples:
                    click = True
                    target = _new_target(rng)
                    on_target = 0
            else:
                on_target = 0
        else:
            # Idle: the decoder still produces a little noise, but the
            # patient is not driving the cursor anywhere.
            vel = rng.normal(0.0, prof.noise_sd * 0.4, 2)
            pos = np.clip(pos + vel, 0.0, FIELD)
            click = False

        out.append(
            DecodeSample(
                t_ms=i * dt_ms,
                dx=int(np.clip(round(vel[0] * SCALE), -32768, 32767)),
                dy=int(np.clip(round(vel[1] * SCALE), -32768, 32767)),
                click=click,
                active=active,
                x=float(pos[0]),
                y=float(pos[1]),
            )
        )
    return out


def _activity_blocks(n, dt_ms, rng, prof=None):
    """Alternating active/idle runs with exponentially distributed lengths."""
    prof = prof or PatientProfile()
    mask = np.zeros(n, dtype=bool)
    i = 0
    active = True
    while i < n:
        mean = prof.mean_active_ms if active else prof.mean_idle_ms
        length = max(1, int(rng.exponential(mean) / dt_ms))
        mask[i : i + length] = active
        i += length
        active = not active
    return mask


def _new_target(rng):
    return rng.uniform(0.15 * FIELD, 0.85 * FIELD, 2)


def integrate(samples):
    """Rebuild an (x, y) path from fixed-point velocities.

    Both the honest app and the eavesdropper use this, so the comparison in
    exp1 is like-for-like.
    """
    pos = np.array([FIELD / 2, FIELD / 2])
    path = np.empty((len(samples), 2))
    for i, s in enumerate(samples):
        pos = np.clip(pos + np.array([s.dx, s.dy]) / SCALE, 0.0, FIELD)
        path[i] = pos
    return path
