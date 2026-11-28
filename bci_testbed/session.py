"""Wire up one simulated session and run it."""

import random
from dataclasses import dataclass, field

from . import crypto, signals
from .app import App
from .channel import DOWN, UP, Channel
from .implant import Implant
from .sim import Sim

#: Attacker capability tiers (see docs/THREAT_MODEL.md).
A1_PASSIVE = 1     # can listen
A2_ACTIVE = 2      # can listen, inject, replay, jam
A3_KEYED = 3       # A2 plus a compromised session key


@dataclass
class SessionContext:
    sim: Sim
    channel: Channel
    cfg: object
    rng: random.Random
    _key: bytes | None = None
    _app: object = None

    def key_if_compromised(self, tier):
        """Hand over the session key only to a tier-A3 attacker.

        Enforced here rather than left to each attack's good behaviour, so a
        tier-A1 or A2 result can never be quietly contaminated by key
        material the attacker should not have.
        """
        if tier < A3_KEYED:
            raise PermissionError(f"tier {tier} attacker must not hold the session key")
        return self._key

    def app_if_compromised(self, tier):
        """Hand over the running companion app itself, for tier A3 only.

        This is the threat model's A3 taken literally: malware *on the
        phone*, sending through the app's own sealer and sequence counter,
        rather than a separate radio that merely holds a copy of the key.
        """
        if tier < A3_KEYED:
            raise PermissionError(f"tier {tier} attacker must not control the app")
        return self._app


@dataclass
class SessionResult:
    cfg: object
    seed: int
    implant: Implant
    app: App
    channel: Channel
    trace: list
    attacks: list = field(default_factory=list)
    duration_ms: float = 0.0
    samples: list = field(default_factory=list)   # (t_ms, total_uj, backoff, safe_mode)


def run_session(cfg, seed, attacks=(), sampler_ms=None):
    """Build implant + app + channel, attach any attacks, and run to completion."""
    sim = Sim()
    chan_rng = random.Random(seed * 7919 + 1)
    atk_rng = random.Random(seed * 7919 + 2)
    app_rng = random.Random(seed * 7919 + 3)
    implant_rng = random.Random(seed * 7919 + 4)

    channel = Channel(
        sim, chan_rng, atk_rng,
        delay_ms=cfg.delay_ms, jitter_ms=cfg.jitter_ms, loss=cfg.loss,
        reorder_prob=cfg.reorder_prob,
    )
    key = crypto.establish_session(seed) if cfg.is_secure else None
    trace = signals.generate_trace(cfg.duration_ms, cfg.active_hz, seed)

    implant = Implant(sim, channel, cfg, implant_rng, trace, key=key)
    app = App(sim, channel, cfg, app_rng, key=key)
    channel.bind(DOWN, implant.on_receive)
    channel.bind(UP, app.on_receive)

    ctx = SessionContext(sim=sim, channel=channel, cfg=cfg, rng=atk_rng, _key=key, _app=app)
    for attack in attacks:
        attack.attach(ctx)

    samples = []
    if sampler_ms:
        def _sample():
            samples.append(
                (sim.now, implant.meter.total_uj, implant.backoff_level, implant.safe_mode)
            )
            sim.after(sampler_ms, _sample)

        sim.after(sampler_ms, _sample)

    implant.start()
    app.start()
    sim.run(cfg.duration_ms)
    implant.finish(cfg.duration_ms)

    return SessionResult(
        cfg=cfg, seed=seed, implant=implant, app=app, channel=channel,
        trace=trace, attacks=list(attacks), duration_ms=cfg.duration_ms,
        samples=samples,
    )
