import random

import pytest

from bci_testbed import config as link, frames, signals
from bci_testbed.channel import Channel, DOWN, UP
from bci_testbed.implant import GAIN_SAFE_MAX, SAFE_GAIN, Implant, TokenBucket
from bci_testbed.sim import Sim


class TestTokenBucket:
    def test_allows_up_to_capacity_then_throttles(self):
        b = TokenBucket(capacity=3, refill_per_sec=0.5)
        assert [b.allow(0.0) for _ in range(5)] == [True, True, True, False, False]

    def test_refills_over_time(self):
        b = TokenBucket(capacity=3, refill_per_sec=1.0)
        for _ in range(3):
            b.allow(0.0)
        assert b.allow(0.0) is False
        assert b.allow(1000.0) is True


def _build(cfg, seed=0):
    sim = Sim()
    chan = Channel(sim, random.Random(seed), random.Random(seed + 1), loss=0.0)
    key = __import__("bci_testbed.crypto", fromlist=["x"]).establish_session(seed) if cfg.is_secure else None
    trace = signals.generate_trace(cfg.duration_ms, cfg.active_hz, seed)
    implant = Implant(sim, chan, cfg, random.Random(seed + 2), trace, key=key)
    chan.bind(DOWN, implant.on_receive)
    chan.bind(UP, lambda pkt: None)
    return sim, chan, implant, key


def test_watchdog_enters_safe_mode_and_restores_safe_gain():
    cfg = link.hardened(duration_ms=5_000.0, watchdog_ms=500.0)
    sim, _chan, implant, _key = _build(cfg)
    implant.gain = 3000
    implant.safety_limits = False
    implant.start()
    sim.run(3_000.0)

    assert implant.safe_mode is True
    assert implant.safe_mode_entries
    assert implant.gain == SAFE_GAIN
    assert implant.safety_limits is True


def test_no_watchdog_means_the_device_keeps_executing_the_last_command():
    """The baseline's defining failure: no link, but the gain stays where an
    attacker left it."""
    cfg = link.baseline(duration_ms=5_000.0)
    sim, _chan, implant, _key = _build(cfg)
    implant.gain = 3000
    implant.start()
    sim.run(3_000.0)

    assert implant.safe_mode is False
    assert implant.gain == 3000


def test_safety_limiter_clamps_gain():
    cfg = link.hardened(duration_ms=1_000.0)
    _sim, _chan, implant, _key = _build(cfg)
    implant._apply(0.0, frames.CommandClass.SET_GAIN, 5000, "legit", 0)
    assert implant.gain == GAIN_SAFE_MAX


def test_clinic_only_limiter_ignores_remote_disable():
    cfg = link.hardened(duration_ms=1_000.0, remote_safety_override=False)
    _sim, _chan, implant, _key = _build(cfg)
    implant._apply(0.0, frames.CommandClass.SET_SAFETY_LIMITS, 0, "attacker:test", 0)
    implant._apply(1.0, frames.CommandClass.SET_GAIN, 5000, "attacker:test", 0)
    assert implant.safety_limits is True
    assert implant.gain == GAIN_SAFE_MAX


def test_remote_override_lets_an_attacker_remove_the_ceiling():
    cfg = link.hardened(duration_ms=1_000.0, remote_safety_override=True)
    _sim, _chan, implant, _key = _build(cfg)
    implant._apply(0.0, frames.CommandClass.SET_SAFETY_LIMITS, 0, "attacker:test", 0)
    implant._apply(1.0, frames.CommandClass.SET_GAIN, 5000, "attacker:test", 0)
    assert implant.gain == 5000


def test_unsafe_time_is_accumulated():
    cfg = link.hardened(duration_ms=1_000.0)
    _sim, _chan, implant, _key = _build(cfg)
    implant._apply(0.0, frames.CommandClass.SET_SAFETY_LIMITS, 0, "attacker:test", 0)
    implant._apply(100.0, frames.CommandClass.SET_GAIN, 5000, "attacker:test", 0)
    implant.finish(1_100.0)
    assert implant.unsafe_gain_ms == pytest.approx(1_000.0)


def test_rx_backoff_rises_under_a_flood_and_decays_after():
    cfg = link.hardened(duration_ms=20_000.0)
    sim, chan, implant, _key = _build(cfg)
    implant.start()

    junk = bytes([int(frames.FrameType.CMD)]) + b"\x00" * (frames.v1_wire_len(cfg.tag_len) - 1)
    for i in range(200):
        sim.at(100.0 + i, chan.send, DOWN, junk, "attacker:test")
    sim.run(2_000.0)
    assert implant.backoff_level > 0

    sim.run(20_000.0)
    assert implant.backoff_level == 0
