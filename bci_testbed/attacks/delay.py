"""A2: suppress a legitimate command, then release it later.

The replay attacker resends a frame the implant has already accepted, which
the sequence window catches. This one never lets the original arrive: it
jams that single frame at the implant and transmits its captured copy some
seconds later. The released frame is authentic, unmodified and -- as far as
the sequence window can tell -- unseen, so it is accepted as long as it is
still inside the window. With ~5 Hz of keepalives a 64-slot window is about
12 seconds wide.

What closes it is checking *when* the frame was sent, not *whether* it was
seen: the payload carries an authenticated sender timestamp, and the implant
refuses anything older than `LinkConfig.max_cmd_age_ms`.

The attacker needs no key and no understanding of the payload. It picks the
command out by its cleartext type byte, as the replay attacker does.
"""

from .. import frames
from ..channel import DOWN
from ..session import A2_ACTIVE
from .base import Attack


class DelayAttacker(Attack):
    name = "delay"
    tier = A2_ACTIVE

    def __init__(self, after_ms=10_000.0, delay_ms=5_000.0):
        self.after_ms = after_ms
        self.delay_ms = delay_ms
        self.held_wire = None
        self.held_at = None
        self.released = 0
        self._ctx = None

    def attach(self, ctx):
        self._ctx = ctx
        ctx.channel.attach_tap(self._on_frame)
        # Only the one captured frame is blocked; everything else flows.
        ctx.channel.block_filter = self._block

    def _on_frame(self, t_ms, pkt):
        if self.held_wire is not None or pkt.direction != DOWN or t_ms < self.after_ms:
            return
        if pkt.meta.get("origin") != "legit":
            return
        if pkt.wire and pkt.wire[0] == int(frames.FrameType.CMD):
            self.held_wire = pkt.wire
            self.held_at = t_ms
            self._ctx.sim.after(self.delay_ms, self._release)

    def _block(self, t_ms, pkt):
        return self.held_wire is not None and pkt.wire == self.held_wire

    def _release(self):
        self.released += 1
        self._ctx.channel.send(DOWN, self.held_wire, origin=f"attacker:{self.name}")

    def stats(self):
        return {"delay_released": self.released, "delay_ms": self.delay_ms}
