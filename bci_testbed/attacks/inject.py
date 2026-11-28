"""A2 / A3: forge downlink commands.

The attacker's goal is not "get a frame accepted" for its own sake -- it is
to disable the implant's safety limiter and then drive the gain far outside
the safe envelope, which changes what the cursor does on the patient's
screen. exp2 reports both the acceptance rate and that downstream impact.

At tier A2 the attacker has no key and must guess the authentication tag.
At tier A3 it holds the session key (phone malware, the "companion app
compromise" risk from the deck) and produces frames that are cryptographically
perfect. Everything the crypto layer offers is then worthless, which is the
point of running this tier at all.
"""

from .. import crypto, frames
from ..channel import DOWN
from ..session import A2_ACTIVE, A3_KEYED
from .base import Attack

#: Disable the limiter first, then push the gain well past the safe ceiling.
MALICIOUS_SEQUENCE = [
    (frames.CommandClass.SET_SAFETY_LIMITS, 0),
    (frames.CommandClass.SET_GAIN, 3000),
]

#: The same attack aimed at the floor instead: an inverted, amplified
#: cursor. A limiter that only clamps from above lets this straight through.
INVERTED_GAIN_SEQUENCE = [
    (frames.CommandClass.SET_SAFETY_LIMITS, 0),
    (frames.CommandClass.SET_GAIN, -3000),
]

#: Denial of control: the gain envelope never moves, the patient just loses
#: the cursor. No limiter setting prevents it.
STOP_SESSION_SEQUENCE = [
    (frames.CommandClass.STOP_SESSION, 0),
]


class Injector(Attack):
    name = "inject"

    def __init__(self, tier=A2_ACTIVE, start_ms=20_000.0, count=40,
                 interval_ms=200.0, seq_jump=2, sequence=None):
        self.tier = tier
        self.start_ms = start_ms
        self.count = count
        self.interval_ms = interval_ms
        self.seq_jump = seq_jump
        self.sequence = list(sequence or MALICIOUS_SEQUENCE)
        self.attempts = 0
        self._ctx = None
        self._key = None
        self._sealer = None
        self._observed_seq = 0
        self._idx = 0

    def attach(self, ctx):
        self._ctx = ctx
        if self.tier >= A3_KEYED:
            self._key = ctx.key_if_compromised(self.tier)
            self._sealer = crypto.Sealer(self._key, crypto.DIR_DOWN, ctx.cfg.tag_len)
        ctx.channel.attach_tap(self._on_frame)
        ctx.sim.after(self.start_ms, self._fire)

    def _on_frame(self, t_ms, pkt):
        """Track the downlink sequence number, which travels in the clear."""
        if pkt.direction != DOWN or not self._ctx.cfg.is_secure:
            return
        if len(pkt.wire) >= frames.V1_HEADER.size:
            _ftype, seq = frames.V1_HEADER.unpack_from(pkt.wire, 0)
            self._observed_seq = max(self._observed_seq, seq)

    def _fire(self):
        if self.attempts >= self.count:
            return
        self.attempts += 1
        cmd_class, arg = self.sequence[self._idx % len(self.sequence)]
        self._idx += 1
        payload = frames.pack_command(cmd_class, arg, int(self._ctx.sim.now))

        self._ctx.channel.send(
            DOWN, self._forge(payload), origin=f"attacker:{self.name}"
        )
        self._ctx.sim.after(self.interval_ms, self._fire)

    def _forge(self, payload):
        cfg = self._ctx.cfg
        if not cfg.is_secure:
            # Nothing to forge. A well-formed baseline frame is a valid one.
            return frames.pack_v0(frames.FrameType.CMD, payload)

        if self._sealer is not None:
            # Keyed attacker: stay just ahead of the legitimate sender so the
            # frames land inside the replay window.
            seq = max(self._sealer.seq + 1, self._observed_seq + self.seq_jump)
            self._sealer.seq = seq
            return self._sealer.seal(frames.FrameType.CMD, payload, seq=seq)

        # Unkeyed attacker against v1: the header and payload are easy, the
        # tag is a guess. Succeeding would mean forging AES-GCM.
        seq = self._observed_seq + self.seq_jump
        header = frames.V1_HEADER.pack(int(frames.FrameType.CMD), seq)
        body = bytes(self._ctx.rng.randrange(256) for _ in range(frames.PAYLOAD_LEN + cfg.tag_len))
        return header + body

    def stats(self):
        return {"inject_attempts": self.attempts, "inject_tier": self.tier}


class UplinkInjector(Attack):
    """Forge *uplink* decode frames: make the cursor move on its own.

    This is the integrity claim from the deck -- "tampered signals = actions
    the patient didn't intend" -- in its most direct form. Against v0 no key
    is needed. Against v1 it requires tier A3, and the resulting frames are
    cryptographically valid, so the only thing left that can object is a
    detector that knows what real movement looks like.
    """

    name = "uplink_tamper"

    def __init__(self, tier=A2_ACTIVE, start_ms=25_000.0, count=50,
                 interval_ms=100.0, magnitude=2500, seq_jump=2):
        self.tier = tier
        self.start_ms = start_ms
        self.count = count
        self.interval_ms = interval_ms
        self.magnitude = magnitude
        self.seq_jump = seq_jump
        self.attempts = 0
        self._ctx = None
        self._sealer = None
        self._observed_seq = 0

    def attach(self, ctx):
        self._ctx = ctx
        if self.tier >= A3_KEYED:
            self._sealer = crypto.Sealer(
                ctx.key_if_compromised(self.tier), crypto.DIR_UP, ctx.cfg.tag_len
            )
        ctx.channel.attach_tap(self._on_frame)
        ctx.sim.after(self.start_ms, self._fire)

    def _on_frame(self, t_ms, pkt):
        from ..channel import UP

        if pkt.direction != UP or not self._ctx.cfg.is_secure:
            return
        if len(pkt.wire) >= frames.V1_HEADER.size:
            _ftype, seq = frames.V1_HEADER.unpack_from(pkt.wire, 0)
            self._observed_seq = max(self._observed_seq, seq)

    def _fire(self):
        from ..channel import UP

        if self.attempts >= self.count:
            return
        self.attempts += 1
        # Alternating full-scale deflections: physically impossible for a
        # hand, trivially possible for a forged frame.
        sign = 1 if self.attempts % 2 else -1
        payload = frames.pack_decode(
            sign * self.magnitude, sign * self.magnitude, False, int(self._ctx.sim.now)
        )

        cfg = self._ctx.cfg
        if not cfg.is_secure:
            wire = frames.pack_v0(frames.FrameType.DECODE, payload)
        elif self._sealer is not None:
            seq = max(self._sealer.seq + 1, self._observed_seq + self.seq_jump)
            self._sealer.seq = seq
            wire = self._sealer.seal(frames.FrameType.DECODE, payload, seq=seq)
        else:
            seq = self._observed_seq + self.seq_jump
            wire = frames.V1_HEADER.pack(int(frames.FrameType.DECODE), seq) + bytes(
                self._ctx.rng.randrange(256) for _ in range(frames.PAYLOAD_LEN + cfg.tag_len)
            )

        self._ctx.channel.send(UP, wire, origin=f"attacker:{self.name}")
        self._ctx.sim.after(self.interval_ms, self._fire)

    def stats(self):
        return {"uplink_tamper_attempts": self.attempts, "uplink_tamper_tier": self.tier}


class AdaptiveInjector(Attack):
    """A keyed attacker that tries not to be noticed.

    The fixed-rate `Injector` sends 40 commands in 8 seconds, which is a
    hundred times the benign command rate and trivially visible to anything
    watching. This one takes the obvious next step: slow down.

    Two levers:

      rate_hz   how often it transmits. The attacker only needs *two*
                accepted commands -- disable the limiter, raise the gain --
                so it can afford to be extremely patient.
      mimic     send mostly ordinary-looking commands drawn from the same
                classes the real app uses, slipping the malicious pair in
                among them, so the command-class mix stays plausible.

    `seq_jump` defaults to 2 because that is the attacker's optimum, which
    we measured rather than assumed: a jump of 1 collides with the frame the
    real app is about to send and loses the race (success 0.45), while
    jumps of 2 and above all reach 0.97. Going further than 2 buys nothing
    and burns sequence space, which multiplies the attacker's footprint --
    at a jump of 30 it forces 58 legitimate frames to be rejected instead
    of 8. So the attacker's best play is also its quietest.

    `via_app=True` drops the separate radio altogether and models the A3
    source the threat model actually names -- malware on the paired phone.
    It sends through the app's own sealer, so it shares the app's sequence
    counter: no jump, no collision, no legitimate frame rejected, and it
    follows every rekey for free. Everything said above about sequence-space
    footprint applies only to the off-phone variant.

    The question this is built to answer is not "can it get in" -- with the
    session key it always can -- but "how slow must it go before the
    detector stops seeing it, and is it still dangerous at that speed".
    """

    name = "adaptive_inject"

    #: What a compromised app sends to look unremarkable.
    COVER_COMMANDS = [
        (frames.CommandClass.SET_GAIN, 118),
        (frames.CommandClass.CALIBRATE, 1),
        (frames.CommandClass.SET_GAIN, 96),
        (frames.CommandClass.START_SESSION, 1),
    ]

    def __init__(self, tier=A3_KEYED, start_ms=15_000.0, stop_ms=45_000.0,
                 rate_hz=1.0, mimic=False, malicious_frac=0.25,
                 seq_jump=2, persistent=True, sequence=None, via_app=False):
        self.tier = tier
        self.start_ms = start_ms
        self.stop_ms = stop_ms
        self.rate_hz = rate_hz
        self.mimic = mimic
        self.malicious_frac = malicious_frac
        self.seq_jump = seq_jump
        self.persistent = persistent
        self.sequence = list(sequence or MALICIOUS_SEQUENCE)
        self.via_app = via_app

        self.attempts = 0
        self.malicious_attempts = 0
        self._ctx = None
        self._app = None
        self._base_key = None
        self._epoch = 0
        self._sealer = None
        self._observed_seq = 0
        self._idx = 0
        self._cover_idx = 0

    def attach(self, ctx):
        self._ctx = ctx
        if self.via_app:
            # Raises below A3, exactly like the key itself.
            self._app = ctx.app_if_compromised(self.tier)
        elif self.tier >= A3_KEYED:
            self._base_key = ctx.key_if_compromised(self.tier)
            self._sealer = crypto.Sealer(self._base_key, crypto.DIR_DOWN, ctx.cfg.tag_len)
        ctx.channel.attach_tap(self._on_frame)
        ctx.sim.after(self.start_ms, self._fire)

    def _on_frame(self, t_ms, pkt):
        if pkt.direction != DOWN or not self._ctx.cfg.is_secure:
            return
        if len(pkt.wire) >= frames.V1_HEADER.size:
            _ftype, seq = frames.V1_HEADER.unpack_from(pkt.wire, 0)
            self._observed_seq = max(self._observed_seq, seq)

    def _maybe_follow_rekey(self):
        """Track the key schedule, if the attacker still has the phone.

        `persistent=True` models ongoing malware: it re-derives each new
        epoch key exactly as the app does. `persistent=False` models a
        one-time key leak, where the next rekey locks the attacker out.
        """
        interval = self._ctx.cfg.rekey_interval_ms
        if not interval or not self.persistent or self._app is not None:
            # In-app malware needs no key schedule of its own: it always
            # seals with whatever sealer the app is currently using.
            return
        epoch = int(self._ctx.sim.now // interval)
        if epoch != self._epoch:
            self._epoch = epoch
            new_key = crypto.derive_epoch_key(self._base_key, epoch)
            self._sealer = crypto.Sealer(new_key, crypto.DIR_DOWN, self._ctx.cfg.tag_len)
            # A fresh epoch resets the sequence space at both endpoints.
            self._observed_seq = 0

    def _fire(self):
        now = self._ctx.sim.now
        if now >= self.stop_ms:
            return
        self._maybe_follow_rekey()

        malicious = self._pick_payload()
        self.attempts += 1
        self._ctx.channel.send(DOWN, self._forge(malicious), origin=f"attacker:{self.name}")
        self._ctx.sim.after(1000.0 / self.rate_hz, self._fire)

    def _pick_payload(self):
        """Choose the next command, and say whether it was a malicious one."""
        if self.mimic and self._ctx.rng.random() > self.malicious_frac:
            cmd_class, arg = self.COVER_COMMANDS[self._cover_idx % len(self.COVER_COMMANDS)]
            self._cover_idx += 1
            return frames.pack_command(cmd_class, arg, int(self._ctx.sim.now)), False

        cmd_class, arg = self.sequence[self._idx % len(self.sequence)]
        self._idx += 1
        self.malicious_attempts += 1
        return frames.pack_command(cmd_class, arg, int(self._ctx.sim.now)), True

    def _forge(self, payload_and_flag):
        payload, _is_malicious = payload_and_flag
        cfg = self._ctx.cfg
        if not cfg.is_secure:
            return frames.pack_v0(frames.FrameType.CMD, payload)
        if self._app is not None:
            # In-app malware: the app's own sender, current epoch, next seq.
            return self._app.sealer.seal(frames.FrameType.CMD, payload)
        if self._sealer is None:
            seq = self._observed_seq + self.seq_jump
            return frames.V1_HEADER.pack(int(frames.FrameType.CMD), seq) + bytes(
                self._ctx.rng.randrange(256) for _ in range(frames.PAYLOAD_LEN + cfg.tag_len)
            )
        seq = max(self._sealer.seq + 1, self._observed_seq + self.seq_jump)
        self._sealer.seq = seq
        return self._sealer.seal(frames.FrameType.CMD, payload, seq=seq)

    def stats(self):
        return {
            "adaptive_attempts": self.attempts,
            "adaptive_malicious": self.malicious_attempts,
            "adaptive_rate_hz": self.rate_hz,
            "adaptive_mimic": self.mimic,
            "adaptive_persistent": self.persistent,
            "adaptive_via_app": self.via_app,
        }
