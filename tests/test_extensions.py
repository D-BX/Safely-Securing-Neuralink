"""Tests for the adaptive attacker, key lifecycle, and statistics."""

import numpy as np
import pytest

from bci_testbed import config as link, crypto, metrics, session, signals
from bci_testbed.attacks import AdaptiveInjector
from bci_testbed.attacks.inject import INVERTED_GAIN_SEQUENCE, MALICIOUS_SEQUENCE
from bci_testbed.session import A2_ACTIVE, A3_KEYED


class TestStatistics:
    def test_bootstrap_ci_is_reproducible(self):
        vals = list(np.random.default_rng(0).normal(5, 1, 30))
        assert metrics.mean_ci95(vals) == metrics.mean_ci95(vals)

    def test_constant_input_has_zero_width(self):
        mean, ci = metrics.mean_ci95([3.0] * 30)
        assert mean == 3.0 and ci == 0.0

    def test_ci_contains_the_mean_and_narrows_with_n(self):
        rng = np.random.default_rng(1)
        _, small = metrics.mean_ci95(list(rng.normal(0, 1, 10)))
        _, large = metrics.mean_ci95(list(rng.normal(0, 1, 500)))
        assert large < small

    def test_permutation_test_separates_and_unifies(self):
        rng = np.random.default_rng(2)
        a, b = list(rng.normal(0, 1, 40)), list(rng.normal(4, 1, 40))
        assert metrics.permutation_test(a, b) < 0.01
        assert metrics.permutation_test(a, list(rng.normal(0, 1, 40))) > 0.05

    def test_permutation_test_never_returns_zero(self):
        a, b = [0.0] * 20, [100.0] * 20
        assert metrics.permutation_test(a, b, n_resamples=200) > 0.0

    def test_cliffs_delta_bounds_and_sign(self):
        assert metrics.cliffs_delta([1, 2, 3], [4, 5, 6]) == -1.0
        assert metrics.cliffs_delta([4, 5, 6], [1, 2, 3]) == 1.0
        assert metrics.effect_magnitude(1.0) == "large"
        assert metrics.effect_magnitude(0.01) == "negligible"


class TestPatientProfiles:
    def test_default_profile_is_unchanged(self):
        a = signals.generate_trace(10_000.0, 50.0, seed=1)
        b = signals.generate_trace(10_000.0, 50.0, seed=1, patient=None)
        assert [(s.dx, s.dy, s.click) for s in a] == [(s.dx, s.dy, s.click) for s in b]

    def test_profiles_are_stable_per_patient(self):
        assert signals.patient_profile(5) == signals.patient_profile(5)
        assert signals.patient_profile(5) != signals.patient_profile(6)

    def test_different_patients_produce_different_traces(self):
        a = signals.generate_trace(10_000.0, 50.0, seed=1, patient=1)
        b = signals.generate_trace(10_000.0, 50.0, seed=1, patient=2)
        assert [s.dx for s in a] != [s.dx for s in b]


class TestKeyLifecycle:
    def test_epoch_keys_differ_and_are_deterministic(self):
        base = crypto.establish_session(1)
        assert crypto.derive_epoch_key(base, 1) == crypto.derive_epoch_key(base, 1)
        assert crypto.derive_epoch_key(base, 1) != crypto.derive_epoch_key(base, 2)
        assert crypto.derive_epoch_key(base, 1) != base

    def test_benign_session_survives_rekeying(self):
        r = session.run_session(link.hardened(duration_ms=30_000.0, rekey_interval_ms=5_000.0), 1)
        assert r.implant.rekeys >= 5
        assert sum(r.implant.rejects.values()) == 0
        assert r.app.rejects["auth"] == 0

    def test_revocation_stops_all_traffic(self):
        r = session.run_session(link.hardened(duration_ms=40_000.0, revoke_at_ms=20_000.0), 1)
        assert r.implant.revoked_at == 20_000.0
        assert not [c for c in r.implant.accepted_commands if c[0] > 20_000.0]
        assert r.implant.rejects["auth"] > 0

    def test_rekeying_locks_out_a_one_time_leak(self):
        cfg = link.hardened(duration_ms=40_000.0, rekey_interval_ms=5_000.0)
        attack = AdaptiveInjector(tier=A3_KEYED, start_ms=20_000.0, stop_ms=35_000.0,
                                  rate_hz=2.0, persistent=False)
        r = session.run_session(cfg, 1, attacks=[attack])
        assert metrics.attack_success_rate(r.implant, attack.attempts) == 0.0

    def test_rekeying_does_not_stop_a_persistent_attacker(self):
        cfg = link.hardened(duration_ms=40_000.0, rekey_interval_ms=5_000.0)
        attack = AdaptiveInjector(tier=A3_KEYED, start_ms=20_000.0, stop_ms=35_000.0,
                                  rate_hz=2.0, persistent=True)
        r = session.run_session(cfg, 1, attacks=[attack])
        assert metrics.attack_success_rate(r.implant, attack.attempts) > 0.0


class TestAdaptiveInjector:
    def test_requires_tier_a3_for_the_key(self):
        ctx = session.SessionContext(sim=None, channel=None, cfg=None, rng=None, _key=b"k" * 32)
        with pytest.raises(PermissionError):
            ctx.key_if_compromised(A2_ACTIVE)

    def test_slowing_down_evades_the_rate_limiter(self):
        """The headline of exp6: the token bucket only stops fast attackers."""
        cfg = link.hardened(duration_ms=60_000.0)
        fast = AdaptiveInjector(tier=A3_KEYED, rate_hz=5.0)
        slow = AdaptiveInjector(tier=A3_KEYED, rate_hz=0.5)
        r_fast = session.run_session(cfg, 1, attacks=[fast])
        r_slow = session.run_session(cfg, 1, attacks=[slow])
        assert metrics.attack_success_rate(r_fast.implant, fast.attempts) < 0.5
        assert metrics.attack_success_rate(r_slow.implant, slow.attempts) > 0.9

    @pytest.mark.parametrize("sequence", [MALICIOUS_SEQUENCE, INVERTED_GAIN_SEQUENCE],
                             ids=["above ceiling", "below floor"])
    def test_clinic_only_limiter_holds_at_every_rate(self, sequence):
        for rate in (5.0, 0.5, 0.05):
            cfg = link.hardened(duration_ms=60_000.0, remote_safety_override=False)
            attack = AdaptiveInjector(tier=A3_KEYED, rate_hz=rate, sequence=sequence)
            r = session.run_session(cfg, 1, attacks=[attack])
            assert metrics.attack_success_rate(r.implant, attack.attempts) > 0.0
            assert r.implant.unsafe_gain_ms == 0.0, f"rate {rate} breached the limiter"

    def test_mimic_mode_sends_cover_traffic(self):
        cfg = link.hardened(duration_ms=60_000.0)
        attack = AdaptiveInjector(tier=A3_KEYED, rate_hz=2.0, mimic=True, malicious_frac=0.25)
        session.run_session(cfg, 1, attacks=[attack])
        assert 0 < attack.malicious_attempts < attack.attempts


class TestUnsafeTimeline:
    def test_unsafe_before_is_monotone_and_bounded(self):
        cfg = link.hardened(duration_ms=60_000.0)
        attack = AdaptiveInjector(tier=A3_KEYED, rate_hz=0.5)
        r = session.run_session(cfg, 1, attacks=[attack])
        implant = r.implant
        assert implant.unsafe_ms_before(0.0) == 0.0
        assert implant.unsafe_ms_before(float("inf")) == pytest.approx(implant.unsafe_gain_ms)
        assert implant.unsafe_ms_before(30_000.0) <= implant.unsafe_ms_before(60_000.0)

    def test_intervals_sum_to_the_total(self):
        cfg = link.hardened(duration_ms=60_000.0)
        attack = AdaptiveInjector(tier=A3_KEYED, rate_hz=1.0)
        r = session.run_session(cfg, 1, attacks=[attack])
        total = sum(e - s for s, e in r.implant.unsafe_intervals)
        assert total == pytest.approx(r.implant.unsafe_gain_ms)
