import numpy as np
import pytest

from bci_testbed import config as link, detector, frames, metrics, session, signals
from bci_testbed.attacks import Eavesdropper, Injector, Jammer, Replayer
from bci_testbed.session import A1_PASSIVE, A2_ACTIVE, A3_KEYED


class TestFrames:
    def test_decode_roundtrip(self):
        p = frames.pack_decode(-300, 250, True, 12345)
        assert len(p) == frames.PAYLOAD_LEN
        assert frames.unpack_decode(p) == (-300, 250, True, 12345)

    def test_command_roundtrip(self):
        p = frames.pack_command(frames.CommandClass.SET_GAIN, -5, 99)
        assert frames.unpack_command(p) == (frames.CommandClass.SET_GAIN, -5, 99)

    def test_v0_roundtrip_and_length_check(self):
        wire = frames.pack_v0(frames.FrameType.CMD, frames.pack_command(frames.CommandClass.CALIBRATE, 1, 0))
        assert len(wire) == frames.v0_wire_len()
        assert frames.unpack_v0(wire)[0] == frames.FrameType.CMD
        with pytest.raises(ValueError):
            frames.unpack_v0(wire[:-1])

    def test_oversized_payload_refused(self):
        with pytest.raises(ValueError):
            frames._pad(b"x" * (frames.PAYLOAD_LEN + 1))

    def test_hardening_adds_exactly_the_expected_bytes(self):
        assert frames.v1_wire_len(16) - frames.v0_wire_len() == 4 + 16


class TestTierEnforcement:
    def test_low_tier_attack_cannot_obtain_the_key(self):
        ctx = session.SessionContext(sim=None, channel=None, cfg=None, rng=None, _key=b"k" * 32)
        with pytest.raises(PermissionError):
            ctx.key_if_compromised(A1_PASSIVE)
        with pytest.raises(PermissionError):
            ctx.key_if_compromised(A2_ACTIVE)
        assert ctx.key_if_compromised(A3_KEYED) == b"k" * 32


class TestSession:
    def test_benign_hardened_session_has_no_rejects_or_safe_mode(self):
        cfg = link.hardened(duration_ms=30_000.0)
        r = session.run_session(cfg, seed=3)
        assert sum(r.implant.rejects.values()) == 0
        assert r.implant.safe_mode_entries == []
        assert r.implant.unsafe_gain_ms == 0.0

    def test_runs_are_reproducible_from_the_seed(self):
        cfg = link.hardened(duration_ms=20_000.0)
        a = session.run_session(cfg, seed=11, attacks=[Injector(tier=A3_KEYED)])
        b = session.run_session(cfg, seed=11, attacks=[Injector(tier=A3_KEYED)])
        assert [(o.t_ms, o.accepted) for o in a.implant.observations] == \
               [(o.t_ms, o.accepted) for o in b.implant.observations]
        assert a.implant.meter.total_uj == b.implant.meter.total_uj

    def test_different_seeds_give_different_runs(self):
        cfg = link.hardened(duration_ms=20_000.0)
        a = session.run_session(cfg, seed=11)
        b = session.run_session(cfg, seed=12)
        assert a.implant.meter.total_uj != b.implant.meter.total_uj

    def test_attack_does_not_perturb_benign_traffic(self):
        """Legitimate and attacker traffic draw from separate RNG streams, so
        the control condition must be identical with an attacker present."""
        cfg = link.hardened(duration_ms=20_000.0)
        clean = session.run_session(cfg, seed=5)
        attacked = session.run_session(cfg, seed=5, attacks=[Jammer(start_ms=50_000.0, stop_ms=60_000.0)])
        legit_clean = [(o.t_ms, o.seq) for o in clean.implant.observations if o.origin == "legit"]
        legit_attacked = [(o.t_ms, o.seq) for o in attacked.implant.observations if o.origin == "legit"]
        assert legit_clean == legit_attacked


class TestAttackOutcomes:
    def test_baseline_accepts_replays_and_hardened_does_not(self):
        v0 = session.run_session(link.baseline(duration_ms=40_000.0), 1, attacks=[Replayer()])
        v1 = session.run_session(link.hardened(duration_ms=40_000.0), 1, attacks=[Replayer()])
        assert metrics.attack_success_rate(v0.implant, v0.attacks[0].attempts) > 0.9
        assert metrics.attack_success_rate(v1.implant, v1.attacks[0].attempts) == 0.0

    def test_unkeyed_injection_never_beats_the_aead(self):
        r = session.run_session(link.hardened(duration_ms=40_000.0), 2,
                                attacks=[Injector(tier=A2_ACTIVE)])
        assert metrics.attack_success_rate(r.implant, r.attacks[0].attempts) == 0.0
        assert r.implant.rejects["auth"] > 0

    def test_keyed_injection_does_get_through(self):
        """If this ever passes at zero, the key-compromise scenario is not
        actually being exercised and the defence-in-depth result is void."""
        r = session.run_session(link.hardened(duration_ms=40_000.0), 2,
                                attacks=[Injector(tier=A3_KEYED)])
        assert metrics.attack_success_rate(r.implant, r.attacks[0].attempts) > 0.0

    def test_eavesdropper_reads_baseline_and_not_hardened(self):
        v0 = session.run_session(link.baseline(duration_ms=20_000.0), 1, attacks=[Eavesdropper()])
        v1 = session.run_session(link.hardened(duration_ms=20_000.0), 1, attacks=[Eavesdropper()])
        assert v0.attacks[0].frame_recovery_rate() == 1.0
        assert v1.attacks[0].frame_recovery_rate() == 0.0


class TestDetector:
    def test_zscore_flags_an_injection_burst(self):
        cfg = link.hardened(duration_ms=40_000.0)
        benign = session.run_session(cfg, 20)
        attacked = session.run_session(cfg, 21, attacks=[Injector(tier=A3_KEYED)])
        Xb, _, _ = detector.downlink_windows(benign.implant.observations, 40_000.0)
        Xa, ya, _ = detector.downlink_windows(attacked.implant.observations, 40_000.0)
        det = detector.ZScoreDetector().fit(Xb)
        assert detector.evaluate(det.score(Xa), ya)["auc"] > 0.8

    def test_evaluate_handles_a_single_class(self):
        out = detector.evaluate(np.array([1.0, 2.0]), np.array([0, 0]))
        assert np.isnan(out["auc"])

    def test_threshold_from_benign_only(self):
        scores = np.arange(100, dtype=float)
        assert metrics.threshold_at_fpr(scores, 0.01) == pytest.approx(99.0, abs=1.0)


class TestSignals:
    def test_trace_has_both_active_and_idle(self):
        trace = signals.generate_trace(60_000.0, 50.0, seed=4)
        actives = [s.active for s in trace]
        assert any(actives) and not all(actives)

    def test_velocity_stays_in_int16(self):
        trace = signals.generate_trace(60_000.0, 50.0, seed=4)
        assert all(-32768 <= s.dx <= 32767 and -32768 <= s.dy <= 32767 for s in trace)

    def test_integrate_recovers_the_generated_path(self):
        trace = signals.generate_trace(10_000.0, 50.0, seed=4)
        path = signals.integrate(trace)
        truth = np.array([[s.x, s.y] for s in trace])
        assert float(np.abs(path - truth).max()) < 1.0
