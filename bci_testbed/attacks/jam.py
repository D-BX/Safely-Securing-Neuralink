"""A2: jam the link and flood the implant's receiver.

Two effects, both of which an RF attacker gets at once:

  * Legitimate frames stop arriving (the `block_filter`).
  * The implant's radio still wakes for every forged frame and pays for the
    air time before any tag is checked. That is the battery-drain half of
    the attack, and no amount of cryptography prevents it -- only not
    listening does, which is what the duty-cycle backoff models.
"""

from .. import frames
from ..channel import DOWN
from ..session import A2_ACTIVE
from .base import Attack


class Jammer(Attack):
    name = "jam"
    tier = A2_ACTIVE

    def __init__(self, start_ms=20_000.0, stop_ms=40_000.0, flood_hz=200.0,
                 block_prob=0.95):
        self.start_ms = start_ms
        self.stop_ms = stop_ms
        self.flood_hz = flood_hz
        self.block_prob = block_prob
        self.frames_sent = 0
        self.blocked = 0
        self._ctx = None

    def attach(self, ctx):
        self._ctx = ctx
        ctx.channel.block_filter = self._block
        # flood_hz = 0 models a pure blocking jam: the link goes away but
        # the implant's receiver is not being fed forged frames. It isolates
        # "how does the device behave with no link" from "how fast does a
        # flood drain it".
        if self.flood_hz > 0:
            ctx.sim.after(self.start_ms, self._fire)

    def _block(self, t_ms, pkt):
        if not self.start_ms <= t_ms < self.stop_ms:
            return False
        if self._ctx.rng.random() < self.block_prob:
            self.blocked += 1
            return True
        return False

    def _fire(self):
        now = self._ctx.sim.now
        if now >= self.stop_ms:
            return
        cfg = self._ctx.cfg
        nbytes = frames.v1_wire_len(cfg.tag_len) if cfg.is_secure else frames.v0_wire_len()
        # Correct length and a plausible type byte, so the frame travels the
        # full receive path and costs the implant as much as possible.
        wire = bytes([int(frames.FrameType.CMD)]) + bytes(
            self._ctx.rng.randrange(256) for _ in range(nbytes - 1)
        )
        self._ctx.channel.send(DOWN, wire, origin=f"attacker:{self.name}")
        self.frames_sent += 1
        self._ctx.sim.after(1000.0 / self.flood_hz, self._fire)

    def stats(self):
        return {"jam_frames": self.frames_sent, "jam_blocked_legit": self.blocked}
