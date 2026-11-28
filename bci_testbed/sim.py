"""Minimal deterministic discrete-event scheduler.

Everything in the testbed runs on a virtual millisecond clock. Nothing sleeps
or touches wall-clock time, so a run is reproducible from its seed alone.
"""

import heapq


class Sim:
    """Event queue ordered by (time, insertion order).

    The insertion counter is the tie-break, so two events scheduled for the
    same millisecond always fire in the order they were queued. Without it,
    heapq would try to compare the callables and the run would be
    non-deterministic (or crash).
    """

    def __init__(self):
        self.now = 0.0
        self._q = []
        self._counter = 0

    def at(self, t, fn, *args):
        if t < self.now:
            raise ValueError(f"cannot schedule into the past: {t} < {self.now}")
        heapq.heappush(self._q, (t, self._counter, fn, args))
        self._counter += 1

    def after(self, dt, fn, *args):
        self.at(self.now + dt, fn, *args)

    def run(self, until):
        """Drain the queue up to and including `until`, then park the clock there."""
        while self._q and self._q[0][0] <= until:
            t, _, fn, args = heapq.heappop(self._q)
            self.now = t
            fn(*args)
        self.now = until
