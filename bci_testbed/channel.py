"""Simulated RF medium between the implant and the companion app.

Carries latency, jitter and loss, and lets an attacker tap or inject. Every
packet carries a `meta` dict recording who really sent it.

IMPORTANT: `meta` is ground truth for scoring only. No endpoint and no
detector is allowed to read it when deciding whether to accept a frame --
if they did, every result in this project would be circular. Endpoints
receive `wire` and nothing else; `meta` is handed to the recording hooks.
"""

from dataclasses import dataclass, field

UP = "up"        # implant -> app
DOWN = "down"    # app -> implant


@dataclass
class Packet:
    direction: str
    wire: bytes
    meta: dict = field(default_factory=dict)


class Channel:
    def __init__(self, sim, rng, attacker_rng, delay_ms=4.0, jitter_ms=1.5, loss=0.01,
                 reorder_prob=0.0, reorder_delay_ms=(40.0, 120.0)):
        self.sim = sim
        # Legitimate and attacker traffic draw from separate streams so that
        # benign delivery is bit-identical with and without an attack
        # running. Sharing one stream would make the control condition drift.
        self.rng = rng
        self.attacker_rng = attacker_rng
        self.delay_ms = delay_ms
        self.jitter_ms = jitter_ms
        self.loss = loss
        # A connection-oriented BLE link retransmits in order, so reordering
        # is ~0. A connectionless transport (extended advertising) does not,
        # and that is the case where the anti-replay window size matters.
        self.reorder_prob = reorder_prob
        self.reorder_delay_ms = reorder_delay_ms
        self._taps = []
        # Installed by the jamming attack: returns True for a legitimate
        # frame that the jammer's RF energy prevents from being decoded.
        self.block_filter = None
        self._sinks = {}
        self.sent = {UP: 0, DOWN: 0}
        self.dropped = {UP: 0, DOWN: 0}

    def bind(self, direction, sink):
        """Register the endpoint that receives frames travelling `direction`."""
        self._sinks[direction] = sink

    def attach_tap(self, fn):
        """Attacker-side observer: fn(t_ms, packet) at transmit time."""
        self._taps.append(fn)

    def send(self, direction, wire, origin="legit", **meta):
        pkt = Packet(direction=direction, wire=wire, meta={"origin": origin, **meta})
        self.sent[direction] += 1

        # Taps hear the transmission itself, so an attacker observes frames
        # the far endpoint never receives.
        for tap in self._taps:
            tap(self.sim.now, pkt)

        if origin == "legit" and self.block_filter is not None and self.block_filter(self.sim.now, pkt):
            self.dropped[direction] += 1
            return

        rng = self.rng if origin == "legit" else self.attacker_rng
        if rng.random() < self.loss:
            self.dropped[direction] += 1
            return

        latency = self.delay_ms + rng.uniform(-self.jitter_ms, self.jitter_ms)
        if self.reorder_prob and rng.random() < self.reorder_prob:
            latency += rng.uniform(*self.reorder_delay_ms)
        self.sim.after(max(0.1, latency), self._deliver, pkt)

    def _deliver(self, pkt):
        sink = self._sinks.get(pkt.direction)
        if sink is not None:
            sink(pkt)
