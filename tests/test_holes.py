"""Regression tests for holes found in review, plus coverage for modules that
had none (channel, energy, uplink tamper, the experiment scripts).

Each hole test pins down behaviour that was measured to be wrong before the
fix: an inverted gain scored as 0 s unsafe, a 10 s-stale command accepted,
command ACKs left out of the energy model. Several tests also assert that the
attack actually landed, so a passing result cannot come from an attack that
silently never fired.
"""

import random

import pytest

from bci_testbed import config as link, energy, frames, metrics, session
from bci_testbed.attacks import (AdaptiveInjector, DelayAttacker, Injector, Jammer,
                                 UplinkInjector)
from bci_testbed.attacks.inject import INVERTED_GAIN_SEQUENCE, STOP_SESSION_SEQUENCE
from bci_testbed.channel import DOWN, UP, Channel
from bci_testbed.implant import GAIN_SAFE_MAX, GAIN_SAFE_MIN
from bci_testbed.session import A2_ACTIVE, A3_KEYED
from bci_testbed.sim import Sim

D = 60_000.0


def _accepted(result, origin):
    return [c for c in result.implant.accepted_commands if c[3] == origin]


# ------------------------------------------------------- hole 1: envelope

class TestInvertedGain:
    def test_inverted_gain_registers_as_harm_when_the_limiter_can_be_removed(self):
        """Before the fix this scored 0.0 s unsafe with gain at -3000."""
        cfg = link.hardened(duration_ms=D, rate_limit=False)
        attack = Injector(tier=A3_KEYED, sequence=INVERTED_GAIN_SEQUENCE)
        r = session.run_session(cfg, 1, attacks=[attack])
        assert r.implant.unsafe_gain_ms > 0.0

    def test_clinic_only_limiter_keeps_an_inverted_gain_attack_in_the_envelope(self):
        cfg = link.hardened(duration_ms=D, remote_safety_override=False)
        attack = Injector(tier=A3_KEYED, sequence=INVERTED_GAIN_SEQUENCE)
        r = session.run_session(cfg, 1, attacks=[attack])
        assert _accepted(r, "attacker:inject"), "attack never landed; test is void"
        assert r.implant.unsafe_gain_ms == 0.0
        assert GAIN_SAFE_MIN <= r.implant.gain <= GAIN_SAFE_MAX

    def test_v0_jam_flood_cannot_drive_gain_out_of_the_envelope(self):
        """The flood's random bytes parse as real commands on v0 -- about 90 a
        session, some of them negative SET_GAINs."""
        r = session.run_session(link.baseline(duration_ms=D), 0, attacks=[Jammer()])
        gains = [c for c in _accepted(r, "attacker:jam")
                 if c[1] == int(frames.CommandClass.SET_GAIN)]
        assert any(c[2] < 0 for c in gains), "no negative gain drawn; test is void"
        assert r.implant.unsafe_gain_ms == 0.0


# ------------------------------------------------------- hole 2: freshness

class TestDelayAttack:
    def test_without_an_age_check_a_suppressed_command_is_accepted_seconds_later(self):
        cfg = link.hardened(duration_ms=D, max_cmd_age_ms=0.0)
        attack = DelayAttacker(after_ms=10_000.0, delay_ms=5_000.0)
        r = session.run_session(cfg, 1, attacks=[attack])
        hit = _accepted(r, "attacker:delay")
        assert attack.released == 1
        assert hit and hit[0][4] >= 5_000.0   # staleness the implant could see

    def test_age_check_rejects_the_released_command(self):
        attack = DelayAttacker(after_ms=10_000.0, delay_ms=5_000.0)
        r = session.run_session(link.hardened(duration_ms=D), 1, attacks=[attack])
        assert attack.released == 1
        assert not _accepted(r, "attacker:delay")
        assert r.implant.rejects["stale"] == 1

    def test_age_check_never_rejects_benign_traffic_even_when_reordered(self):
        cfg = link.hardened(duration_ms=D, loss=0.10, reorder_prob=0.10)
        for seed in range(3):
            r = session.run_session(cfg, seed)
            assert r.implant.rejects["stale"] == 0

    def test_stale_frames_do_not_feed_the_watchdog(self):
        cfg = link.hardened(duration_ms=2_000.0)
        sim_result = session.run_session(cfg, 0)
        implant = sim_result.implant
        before = implant._last_accept_ms
        # A validly sealed keepalive whose timestamp is 1 s old.
        wire = sim_result.app.sealer.seal(
            frames.FrameType.ACK,
            frames.pack_command(frames.CommandClass.CALIBRATE, 0, int(implant.sim.now - 1_000)),
        )
        from bci_testbed.channel import Packet
        implant.on_receive(Packet(direction=DOWN, wire=wire, meta={"origin": "attacker:test"}))
        assert implant.rejects["stale"] == 1
        assert implant._last_accept_ms == before


# ------------------------------------------------------- hole 3: malware

class TestInAppMalware:
    @staticmethod
    def _legit_rejected(result):
        return sum(1 for o in result.implant.observations
                   if o.origin == "legit" and o.replay_rejected)

    def test_malware_sending_through_the_app_causes_no_sequence_collisions(self):
        cfg = link.hardened(duration_ms=D)
        radio = session.run_session(cfg, 1, attacks=[AdaptiveInjector(rate_hz=1.0)])
        malware = AdaptiveInjector(rate_hz=1.0, via_app=True)
        inside = session.run_session(cfg, 1, attacks=[malware])

        assert self._legit_rejected(radio) > 0
        assert self._legit_rejected(inside) == 0
        assert metrics.attack_success_rate(inside.implant, malware.attempts) > 0.9

    def test_malware_follows_rekeying_for_free(self):
        cfg = link.hardened(duration_ms=D, rekey_interval_ms=5_000.0)
        malware = AdaptiveInjector(rate_hz=1.0, via_app=True)
        r = session.run_session(cfg, 1, attacks=[malware])
        assert metrics.attack_success_rate(r.implant, malware.attempts) > 0.9

    def test_the_app_is_only_handed_to_tier_a3(self):
        ctx = session.SessionContext(sim=None, channel=None, cfg=None, rng=None, _app=object())
        with pytest.raises(PermissionError):
            ctx.app_if_compromised(A2_ACTIVE)
        assert ctx.app_if_compromised(A3_KEYED) is ctx._app
        with pytest.raises(PermissionError):
            session.run_session(link.hardened(duration_ms=1_000.0), 0,
                                attacks=[AdaptiveInjector(tier=A2_ACTIVE, via_app=True)])


# ------------------------------------------------------- hole 4: STOP_SESSION

def test_stop_session_denies_control_despite_the_clinic_only_limiter():
    cfg = link.hardened(duration_ms=D, remote_safety_override=False)
    attack = Injector(tier=A3_KEYED, sequence=STOP_SESSION_SEQUENCE)
    r = session.run_session(cfg, 1, attacks=[attack])
    assert r.implant.unsafe_gain_ms == 0.0
    assert r.implant.session_stopped_ms > 0.0


# ------------------------------------------------------- hole 5: metering

def test_every_implant_transmission_is_metered():
    """Includes the ACK for each accepted command, which used to go unmetered."""
    cfg = link.hardened(duration_ms=D)
    r = session.run_session(cfg, 1, attacks=[Injector(tier=A3_KEYED)])
    per_frame = energy.tx_energy_uj(frames.v1_wire_len(cfg.tag_len))
    assert r.implant.meter.tx_uj == pytest.approx(r.channel.sent[UP] * per_frame)


# ------------------------------------------------------- coverage: channel

class TestChannel:
    def _channel(self, **kw):
        sim = Sim()
        chan = Channel(sim, random.Random(0), random.Random(1), **kw)
        got = []
        chan.bind(DOWN, lambda pkt: got.append(pkt.meta["i"]))
        return sim, chan, got

    def test_loss_rate_matches_configuration(self):
        sim, chan, got = self._channel(loss=0.2)
        for i in range(5_000):
            sim.at(float(i), lambda i=i: chan.send(DOWN, b"x", "legit", i=i))
        sim.run(10_000.0)
        assert len(got) / 5_000 == pytest.approx(0.8, abs=0.03)
        assert chan.dropped[DOWN] + len(got) == chan.sent[DOWN] == 5_000

    def test_taps_hear_frames_the_receiver_never_gets(self):
        sim, chan, got = self._channel(loss=0.5)
        heard = []
        chan.attach_tap(lambda t, p: heard.append(p))
        for i in range(200):
            sim.at(float(i), lambda i=i: chan.send(DOWN, b"x", "legit", i=i))
        sim.run(1_000.0)
        assert len(heard) == 200 > len(got)

    def test_reordering_delivers_out_of_order(self):
        sim, chan, got = self._channel(loss=0.0, reorder_prob=0.2)
        for i in range(500):
            sim.at(i * 10.0, lambda i=i: chan.send(DOWN, b"x", "legit", i=i))
        sim.run(10_000.0)
        assert sorted(got) == list(range(500))
        assert got != sorted(got)

    def test_no_reordering_by_default(self):
        sim, chan, got = self._channel(loss=0.0)
        for i in range(500):
            sim.at(i * 20.0, lambda i=i: chan.send(DOWN, b"x", "legit", i=i))
        sim.run(20_000.0)
        assert got == sorted(got)


# ------------------------------------------------------- coverage: energy

def test_energy_grows_with_frame_size_and_hardening_costs_air_time():
    assert all(energy.tx_energy_uj(n + 1) > energy.tx_energy_uj(n) for n in range(1, 64))
    assert energy.tx_energy_uj(frames.v1_wire_len(16)) > energy.tx_energy_uj(frames.v1_wire_len(8))
    assert energy.tx_energy_uj(frames.v1_wire_len(8)) > energy.tx_energy_uj(frames.v0_wire_len())
    assert energy.rx_energy_uj(30) < energy.tx_energy_uj(30)   # RX current is lower


# ------------------------------------------------------- coverage: uplink tamper

class TestUplinkTamper:
    def _asr(self, cfg, tier):
        attack = UplinkInjector(tier=tier)
        r = session.run_session(cfg, 1, attacks=[attack])
        return metrics.attack_success_rate(r.app, attack.attempts)

    def test_baseline_app_renders_forged_cursor_frames(self):
        assert self._asr(link.baseline(duration_ms=40_000.0), A2_ACTIVE) > 0.9

    def test_hardened_app_rejects_unkeyed_forgeries(self):
        assert self._asr(link.hardened(duration_ms=40_000.0), A2_ACTIVE) == 0.0

    def test_keyed_uplink_forgeries_authenticate(self):
        assert self._asr(link.hardened(duration_ms=40_000.0), A3_KEYED) > 0.5


# ------------------------------------------------------- coverage: experiments

def test_every_experiment_runs_end_to_end(tmp_path, monkeypatch):
    """Smoke test: each script runs on one seed and writes non-empty CSVs, and
    every figure renders from them. Catches a broken script before a 3-minute
    full run does."""
    from experiments import (config as expcfg, exp1_eavesdrop, exp2_replay_inject,
                             exp3_dos, exp4_detector, exp5_overhead, exp6_adaptive,
                             exp7_key_lifecycle, figures, util)

    monkeypatch.setattr(util, "RESULTS", tmp_path / "results")
    monkeypatch.setattr(figures, "RESULTS", tmp_path / "results")
    monkeypatch.setattr(figures, "FIGURES", tmp_path / "figures")
    monkeypatch.setattr(expcfg, "TRAIN_SEEDS", [100, 101])
    monkeypatch.setattr(expcfg, "CAL_SEEDS", [300, 301])
    monkeypatch.setattr(expcfg, "ADAPTIVE_RATES", [2.0, 0.5])
    monkeypatch.setattr(expcfg, "DELAY_SWEEP_MS", [2_000.0, 15_000.0])

    for exp in (exp1_eavesdrop, exp2_replay_inject, exp3_dos, exp5_overhead, exp7_key_lifecycle):
        exp.main([0])
    for exp in (exp4_detector, exp6_adaptive):
        exp.main([200])

    written = sorted(p.name for p in (tmp_path / "results").iterdir())
    assert "exp2_delay_sweep.csv" in written and len(written) == 17
    assert all((tmp_path / "results" / n).stat().st_size > 0 for n in written)

    rendered = figures.main()
    assert len(rendered) == 9
    assert all((tmp_path / "figures" / n).exists() for n in rendered)
