"""Model of the N1-class implant endpoint."""

from dataclasses import dataclass, field

from . import crypto, energy, frames, signals
from .channel import DOWN, UP

SAFE_GAIN = 100
GAIN_SAFE_MAX = 200          # above this the cursor is moving faster than the patient can correct
#: Below this the cursor barely responds; at or below zero it freezes or runs
#: backwards. The envelope is two-sided because a one-sided ceiling lets a
#: negative gain through untouched -- an inverted, amplified cursor that a
#: `gain > GAIN_SAFE_MAX` check would score as perfectly safe.
GAIN_SAFE_MIN = 50
AUTH_FAIL_WINDOW_MS = 1000.0
AUTH_FAIL_BACKOFF_THRESHOLD = 20
MAX_BACKOFF_LEVEL = 4


@dataclass
class FrameObservation:
    """One received frame, as the implant saw it.

    `origin` is ground truth copied from the packet metadata. It is written
    here for scoring only and is never read by the implant's accept/reject
    logic or by the detector's features.
    """

    t_ms: float
    ftype: int | None
    accepted: bool
    auth_failed: bool
    replay_rejected: bool
    rate_limited: bool
    seq: int | None
    seq_gap: int
    cmd_class: int | None
    origin: str


class TokenBucket:
    def __init__(self, capacity, refill_per_sec):
        self.capacity = capacity
        self.refill_per_sec = refill_per_sec
        self.tokens = float(capacity)
        self.last_ms = 0.0

    def allow(self, now_ms):
        self.tokens = min(
            self.capacity,
            self.tokens + (now_ms - self.last_ms) / 1000.0 * self.refill_per_sec,
        )
        self.last_ms = now_ms
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False


class Implant:
    def __init__(self, sim, channel, cfg, rng, trace, key=None):
        self.sim = sim
        self.channel = channel
        self.cfg = cfg
        self.rng = rng
        self.trace = trace
        self.meter = energy.EnergyMeter()

        self.base_key = key
        self.epoch = 0
        self.sealer = crypto.Sealer(key, crypto.DIR_UP, cfg.tag_len) if cfg.is_secure else None
        self.opener = (
            crypto.Opener(key, crypto.DIR_DOWN, cfg.tag_len, cfg.replay_window)
            if cfg.is_secure
            else None
        )
        self.revoked_at = None
        self.rekeys = 0

        # Actuation state. An attacker who moves `gain` outside the safe
        # envelope has changed what the cursor does on the patient's screen.
        self.gain = SAFE_GAIN
        self.safety_limits = True
        self.session_active = True
        self.safe_mode = False

        self.buckets = {
            c: TokenBucket(capacity=3, refill_per_sec=0.5) for c in frames.CommandClass
        }
        self.backoff_level = 0
        self._auth_fail_times = []

        self.observations = []
        self.accepted_commands = []          # (t_ms, cmd_class, arg, origin)
        self.rejects = {"auth": 0, "replay": 0, "stale": 0, "rate": 0, "malformed": 0, "missed_rx": 0}
        self.safe_mode_entries = []
        self.unsafe_gain_ms = 0.0
        #: (start_ms, end_ms) spans spent outside the safe gain envelope.
        #: Kept so an experiment can ask how much harm had already happened
        #: by the time a detector raised the alarm -- a total alone cannot
        #: answer that.
        self.unsafe_intervals = []
        self._unsafe_since = None
        #: Time the patient had no cursor control because a STOP_SESSION was
        #: in effect. Denial of control is harm the gain envelope cannot see,
        #: and the clinic-only limiter does nothing to prevent it.
        self.session_stopped_ms = 0.0
        self.session_stopped_intervals = []
        self._stopped_since = None
        self._last_accept_ms = 0.0
        self._trace_idx = 0
        self._uplink_frames = 0

    # ------------------------------------------------------------------ uplink

    def start(self):
        self.sim.after(0.0, self._emit_uplink)
        if self.cfg.watchdog_ms > 0:
            self.sim.after(self.cfg.watchdog_ms, self._check_watchdog)
        if self.cfg.rx_backoff:
            self.sim.after(AUTH_FAIL_WINDOW_MS, self._decay_backoff)
        if self.cfg.is_secure and self.cfg.rekey_interval_ms > 0:
            self.sim.after(self.cfg.rekey_interval_ms, self._rekey)
        if self.cfg.is_secure and self.cfg.revoke_at_ms > 0:
            self.sim.at(self.cfg.revoke_at_ms, self.revoke_bond)

    def _rekey(self):
        """Roll to the next epoch key and reset the sequence space.

        Frames already in flight were sealed under the previous epoch and
        will fail to open -- that loss is the real cost of rekeying and is
        measured rather than hidden.
        """
        self.epoch += 1
        self.rekeys += 1
        new_key = crypto.derive_epoch_key(self.base_key, self.epoch)
        self.sealer = crypto.Sealer(new_key, crypto.DIR_UP, self.cfg.tag_len)
        self.opener = crypto.Opener(
            new_key, crypto.DIR_DOWN, self.cfg.tag_len, self.cfg.replay_window
        )
        self.sim.after(self.cfg.rekey_interval_ms, self._rekey)

    def revoke_bond(self):
        """Tear down the bond with the paired phone (lost or compromised).

        Every subsequent frame is refused regardless of whether it
        authenticates, so this contains an attacker holding a valid key --
        at the cost of taking the patient's device offline until re-pairing.
        """
        if self.opener is not None and not self.opener.revoked:
            self.opener.revoked = True
            self.revoked_at = self.sim.now

    def _decay_backoff(self):
        """Walk the duty cycle back up once the flood stops.

        Without this the implant would stay deaf long after the attacker
        left, turning a transient jam into a permanent loss of service.
        """
        self._prune_auth_failures(self.sim.now)
        if self.backoff_level > 0 and not self._auth_fail_times:
            self.backoff_level -= 1
        self.sim.after(AUTH_FAIL_WINDOW_MS, self._decay_backoff)

    def _prune_auth_failures(self, now):
        cutoff = now - AUTH_FAIL_WINDOW_MS
        while self._auth_fail_times and self._auth_fail_times[0] < cutoff:
            self._auth_fail_times.pop(0)

    def _emit_uplink(self):
        # Index the trace by wall-clock time, not by how many frames have
        # been sent. While idle the implant reports at a lower rate, so
        # consuming one sample per frame would stretch the patient's
        # activity timeline to several times its real duration.
        idx = int(self.sim.now / (1000.0 / self.cfg.active_hz))
        if idx >= len(self.trace):
            return
        sample = self.trace[idx]
        self._trace_idx = idx

        # In SAFE mode the implant keeps reporting telemetry but stops
        # relaying cursor control, so a jammed patient is not left with a
        # live but unverified control channel. A stopped session does the
        # same: the link stays up, but the cursor is no longer driven.
        if self.safe_mode or not self.session_active:
            tx_dx, tx_dy, tx_click = 0, 0, False
            ftype = frames.FrameType.TELEMETRY
        else:
            scaled = self.gain / SAFE_GAIN
            tx_dx = max(-32768, min(32767, int(sample.dx * scaled)))
            tx_dy = max(-32768, min(32767, int(sample.dy * scaled)))
            tx_click = sample.click
            ftype = frames.FrameType.DECODE
        payload = frames.pack_decode(tx_dx, tx_dy, tx_click, int(self.sim.now))

        self._uplink_frames += 1
        # tx_* is what actually went on the air. The eavesdropper's
        # reconstruction is scored against this, not against the raw trace,
        # because gain changes mean the two differ.
        self._transmit(
            ftype, payload, active=sample.active, sample=sample,
            ftype=int(ftype), tx_dx=tx_dx, tx_dy=tx_dy, tx_click=tx_click,
        )

        self.sim.after(self._uplink_period(sample), self._emit_uplink)

    def _transmit(self, frame_type, payload, **meta):
        """Seal, meter and send one uplink frame.

        Every implant transmission goes through here so that none of them
        escapes the energy model -- command ACKs included.
        """
        wire = self._wrap(frame_type, payload)
        self.meter.tx(len(wire))
        if self.cfg.is_secure:
            self.meter.cpu(self.cfg.seal_us)
        self.channel.send(UP, wire, origin="legit", **meta)

    def _uplink_period(self, sample):
        """Reporting interval.

        Without the constant-rate control the implant slows down while the
        patient is idle. That saves real energy and is what exp1 shows an
        encrypted-only attacker can still read off the link.
        """
        if self.cfg.constant_rate:
            hz = self.cfg.active_hz
        else:
            hz = self.cfg.active_hz if sample.active else self.cfg.idle_hz
        return 1000.0 / hz

    def _wrap(self, ftype, payload):
        if self.cfg.is_secure:
            return self.sealer.seal(ftype, payload)
        return frames.pack_v0(ftype, payload)

    # ---------------------------------------------------------------- downlink

    def on_receive(self, pkt):
        now = self.sim.now
        origin = pkt.meta.get("origin", "legit")

        # Duty-cycle backoff: the radio is simply not listening for part of
        # the time, so a flood costs the implant nothing during those gaps.
        if self.backoff_level > 0:
            duty = 1.0 / (2 ** self.backoff_level)
            if self.rng.random() > duty:
                self.rejects["missed_rx"] += 1
                return

        self.meter.rx(len(pkt.wire))
        if self.cfg.is_secure:
            self.meter.cpu(self.cfg.open_us)

        obs = FrameObservation(
            t_ms=now, ftype=None, accepted=False, auth_failed=False,
            replay_rejected=False, rate_limited=False, seq=None, seq_gap=0,
            cmd_class=None, origin=origin,
        )

        try:
            ftype, payload, seq = self._unwrap(pkt.wire, obs)
        except crypto.ReplayError:
            obs.replay_rejected = True
            self.rejects["replay"] += 1
            self.observations.append(obs)
            return
        except (crypto.AuthError, crypto.RevokedBondError):
            obs.auth_failed = True
            self.rejects["auth"] += 1
            self._note_auth_failure(now)
            self.observations.append(obs)
            return
        except ValueError:
            obs.auth_failed = True
            self.rejects["malformed"] += 1
            self._note_auth_failure(now)
            self.observations.append(obs)
            return

        obs.ftype, obs.seq = int(ftype), seq

        # Sequence-number freshness only says "not seen before". It does not
        # say "sent recently": a frame an attacker suppressed and released
        # later is still unseen and still inside the window. The sender's
        # timestamp is authenticated, so the age check cannot be forged
        # around. Stale frames are refused before they can feed the watchdog.
        if self._is_stale(ftype, payload, now):
            obs.replay_rejected = True
            self.rejects["stale"] += 1
            self.observations.append(obs)
            return

        # Liveness is established by authentication alone: any frame that
        # proves freshness and origin shows the link is still up.
        self._last_accept_ms = now
        if self.safe_mode:
            self.safe_mode = False

        if ftype != frames.FrameType.CMD:
            obs.accepted = True
            self.observations.append(obs)
            return

        try:
            cmd_class, arg, sent_ms = frames.unpack_command(payload)
        except ValueError:
            obs.auth_failed = True
            self.rejects["malformed"] += 1
            self.observations.append(obs)
            return
        obs.cmd_class = int(cmd_class)

        if self.cfg.rate_limit and not self.buckets[cmd_class].allow(now):
            obs.rate_limited = True
            self.rejects["rate"] += 1
            self.observations.append(obs)
            return

        obs.accepted = True
        self.observations.append(obs)
        self._apply(now, cmd_class, arg, origin, sent_ms)

    def _unwrap(self, wire, obs):
        if self.cfg.is_secure:
            prev_highest = self.opener.window.highest
            ftype, payload = self.opener.open(wire)
            seq = frames.V1_HEADER.unpack_from(wire, 0)[1]
            obs.seq_gap = max(0, seq - prev_highest - 1)
            return ftype, payload, seq
        ftype, payload = frames.unpack_v0(wire)
        return ftype, payload, None

    def _is_stale(self, ftype, payload, now):
        """True if a downlink frame is older than `cfg.max_cmd_age_ms`.

        Assumes the two endpoints share a time base to within a few ms. A
        real BLE link has one for free -- the connection event counter both
        sides already maintain -- so this costs no extra air time.
        """
        max_age = self.cfg.max_cmd_age_ms
        if max_age <= 0 or ftype not in frames.TIMESTAMPED_DOWNLINK:
            return False
        return now - frames.command_timestamp(payload) > max_age

    def _note_auth_failure(self, now):
        if not self.cfg.rx_backoff:
            return
        self._auth_fail_times.append(now)
        self._prune_auth_failures(now)
        if len(self._auth_fail_times) >= AUTH_FAIL_BACKOFF_THRESHOLD:
            self.backoff_level = min(MAX_BACKOFF_LEVEL, self.backoff_level + 1)
            self._auth_fail_times.clear()

    def _apply(self, now, cmd_class, arg, origin, sent_ms=0):
        self.accepted_commands.append((now, int(cmd_class), arg, origin, now - sent_ms))

        if cmd_class == frames.CommandClass.SET_GAIN:
            requested = arg
            # The safety limiter is itself a command-settable control, which
            # is why SET_SAFETY_LIMITS is in the actuation class. It clamps
            # both ends: a ceiling alone would pass SET_GAIN -3000 straight
            # through.
            if self.safety_limits:
                self.gain = max(GAIN_SAFE_MIN, min(requested, GAIN_SAFE_MAX))
            else:
                self.gain = requested
            self._update_unsafe(now)
        elif cmd_class == frames.CommandClass.SET_SAFETY_LIMITS:
            # With remote override disabled the limiter is clinic-settable
            # only, so a keyed attacker can raise the gain but cannot remove
            # the ceiling that clamps it.
            if self.cfg.remote_safety_override:
                self.safety_limits = bool(arg)
                self._update_unsafe(now)
        elif cmd_class == frames.CommandClass.STOP_SESSION:
            self._set_session(now, False)
        elif cmd_class == frames.CommandClass.START_SESSION:
            self._set_session(now, True)

        self._transmit(frames.FrameType.ACK, frames.pack_decode(0, 0, False, int(now)))

    def _set_session(self, now, active):
        if not active and self.session_active:
            self._stopped_since = now
        elif active and not self.session_active and self._stopped_since is not None:
            self.session_stopped_ms += now - self._stopped_since
            self.session_stopped_intervals.append((self._stopped_since, now))
            self._stopped_since = None
        self.session_active = active

    def _update_unsafe(self, now):
        unsafe = not GAIN_SAFE_MIN <= self.gain <= GAIN_SAFE_MAX
        if unsafe and self._unsafe_since is None:
            self._unsafe_since = now
        elif not unsafe and self._unsafe_since is not None:
            self.unsafe_gain_ms += now - self._unsafe_since
            self.unsafe_intervals.append((self._unsafe_since, now))
            self._unsafe_since = None

    # ---------------------------------------------------------------- watchdog

    def _check_watchdog(self):
        if self.cfg.watchdog_ms <= 0:
            return
        if (
            not self.safe_mode
            and self.sim.now - self._last_accept_ms > self.cfg.watchdog_ms
            and self.sim.now > self.cfg.watchdog_ms
        ):
            self.safe_mode = True
            self.safe_mode_entries.append(self.sim.now)
            # Falling back to a safe gain is the whole point: the device
            # must not keep executing the last command it was given.
            self.gain = SAFE_GAIN
            self.safety_limits = True
            self._update_unsafe(self.sim.now)
        self.sim.after(self.cfg.watchdog_ms / 4.0, self._check_watchdog)

    def finish(self, end_ms):
        if self._unsafe_since is not None:
            self.unsafe_gain_ms += end_ms - self._unsafe_since
            self.unsafe_intervals.append((self._unsafe_since, end_ms))
            self._unsafe_since = None
        if self._stopped_since is not None:
            self.session_stopped_ms += end_ms - self._stopped_since
            self.session_stopped_intervals.append((self._stopped_since, end_ms))
            self._stopped_since = None
        self.meter.sleep(end_ms)

    def unsafe_ms_before(self, t_ms):
        """Unsafe time accrued up to `t_ms`. NaN-free; 0 if never unsafe."""
        return sum(
            max(0.0, min(end, t_ms) - start)
            for start, end in self.unsafe_intervals
            if start < t_ms
        )
