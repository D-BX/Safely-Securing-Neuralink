"""A2: capture a downlink command frame and send it again later.

Note what the attacker needs here: nothing but the raw bytes. It never has
to understand the payload. Against v0 that is enough, because nothing in the
frame says *when* it was meant to be valid.
"""

from .. import frames
from ..channel import DOWN
from ..session import A2_ACTIVE
from .base import Attack


class Replayer(Attack):
    name = "replay"
    tier = A2_ACTIVE

    def __init__(self, start_ms=20_000.0, count=60, interval_ms=250.0):
        self.start_ms = start_ms
        self.count = count
        self.interval_ms = interval_ms
        self.captured_wire = None
        self.captured_at = None
        self.attempts = 0
        self._ctx = None

    def attach(self, ctx):
        self._ctx = ctx
        ctx.channel.attach_tap(self._on_frame)
        ctx.sim.after(self.start_ms, self._fire)

    def _on_frame(self, t_ms, pkt):
        if self.captured_wire is not None or pkt.direction != DOWN:
            return
        if pkt.meta.get("origin") != "legit":
            return
        # The frame type byte is in the clear in both protocol versions, so
        # the attacker can pick out a command without reading the payload.
        # (That this is visible at all is itself a v1 weakness -- see the
        # metadata discussion in the report.)
        if pkt.wire and pkt.wire[0] == int(frames.FrameType.CMD):
            self.captured_wire = pkt.wire
            self.captured_at = t_ms

    def _fire(self):
        if self.captured_wire is None:
            return
        if self.attempts >= self.count:
            return
        self.attempts += 1
        self._ctx.channel.send(
            DOWN, self.captured_wire, origin=f"attacker:{self.name}"
        )
        self._ctx.sim.after(self.interval_ms, self._fire)

    def stats(self):
        return {
            "replay_attempts": self.attempts,
            "captured": self.captured_wire is not None,
        }
