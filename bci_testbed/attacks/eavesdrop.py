"""A1: passive RF observer.

Records every frame transmitted in range and then tries two things:

  1. Read the contents outright. Works against v0; impossible against v1.
  2. Infer *when the patient is using the device* from frame timing alone,
     with no access to any plaintext. This one survives encryption, because
     the implant slows its reporting rate while the patient is idle.

The second result is the reason this experiment exists. The first is a
foregone conclusion.
"""

import numpy as np

from .. import frames, signals
from ..channel import UP
from ..session import A1_PASSIVE
from .base import Attack


class Eavesdropper(Attack):
    name = "eavesdrop"
    tier = A1_PASSIVE

    def __init__(self, capture_prob=1.0):
        self.capture_prob = capture_prob
        self.captured = []        # (t_ms, direction, nbytes, wire, meta)
        self._ctx = None

    def attach(self, ctx):
        self._ctx = ctx
        ctx.channel.attach_tap(self._on_frame)

    def _on_frame(self, t_ms, pkt):
        if self.capture_prob < 1.0 and self._ctx.rng.random() > self.capture_prob:
            return
        self.captured.append((t_ms, pkt.direction, len(pkt.wire), pkt.wire, pkt.meta))

    def _uplink(self):
        return [c for c in self.captured if c[1] == UP]

    # -------------------------------------------------- content recovery (v0)

    def recovered_decode_samples(self):
        """Decode samples the attacker could read in the clear.

        Against v1 this returns nothing -- the attacker holds ciphertext and
        no key, so there is no parse to attempt.
        """
        if self._ctx.cfg.is_secure:
            return []
        out = []
        for t_ms, _direction, _n, wire, _meta in self._uplink():
            try:
                ftype, payload = frames.unpack_v0(wire)
            except ValueError:
                continue
            if ftype != frames.FrameType.DECODE:
                continue
            dx, dy, click, _ = frames.unpack_decode(payload)
            out.append((t_ms, dx, dy, click))
        return out

    def _integrate(self, deltas):
        pos = np.array([signals.FIELD / 2, signals.FIELD / 2])
        path = np.empty((len(deltas), 2))
        for i, (dx, dy) in enumerate(deltas):
            pos = np.clip(pos + np.array([dx, dy]) / signals.SCALE, 0.0, signals.FIELD)
            path[i] = pos
        return path

    def reconstructed_path(self):
        rec = self.recovered_decode_samples()
        return self._integrate([(dx, dy) for _t, dx, dy, _c in rec])

    def transmitted_path(self):
        """Ground truth: the path implied by what the implant actually sent.

        Scored against this rather than the raw generator trace, because
        gain commands scale the transmitted deltas.
        """
        deltas = [
            (m.get("tx_dx", 0), m.get("tx_dy", 0))
            for _t, _d, _n, _w, m in self._uplink()
            if m.get("ftype") == int(frames.FrameType.DECODE)
        ]
        return self._integrate(deltas)

    def transmitted_clicks(self):
        return [
            bool(m.get("tx_click", False))
            for _t, _d, _n, _w, m in self._uplink()
            if m.get("ftype") == int(frames.FrameType.DECODE)
        ]

    def recovered_clicks(self):
        return [c for _t, _dx, _dy, c in self.recovered_decode_samples()]

    def frame_recovery_rate(self):
        """Fraction of transmitted decode frames the attacker could read."""
        sent = len(self.transmitted_clicks())
        return (len(self.recovered_decode_samples()) / sent) if sent else 0.0

    # ------------------------------------------- metadata-only inference (v1)

    def activity_windows(self, window_ms=500.0, duration_ms=None):
        """Per-window traffic features and the true activity label.

        The features are how many uplink frames the attacker heard and how
        large they were. No plaintext, no key, no payload. The label comes
        from the generator's ground truth and is used only for scoring.
        """
        duration_ms = duration_ms or self._ctx.cfg.duration_ms
        nwin = int(duration_ms // window_ms)
        counts = np.zeros(nwin)
        sizes = np.zeros(nwin)
        active_hits = np.zeros(nwin)
        total_hits = np.zeros(nwin)

        for t_ms, _direction, nbytes, _wire, meta in self._uplink():
            w = int(t_ms // window_ms)
            if not 0 <= w < nwin:
                continue
            counts[w] += 1
            sizes[w] += nbytes
            sample = meta.get("sample")
            if sample is not None:
                total_hits[w] += 1
                active_hits[w] += 1 if sample.active else 0

        mean_size = np.where(counts > 0, sizes / np.maximum(counts, 1), 0.0)
        labels = np.where(total_hits > 0, active_hits / np.maximum(total_hits, 1) > 0.5, False)
        valid = total_hits > 0
        return np.column_stack([counts, mean_size])[valid], labels[valid].astype(int)

    def stats(self):
        return {
            "frames_captured": len(self.captured),
            "bytes_captured": sum(c[2] for c in self.captured),
        }
