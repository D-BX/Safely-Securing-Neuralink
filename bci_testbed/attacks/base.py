"""Common attack scaffolding."""

from ..session import A1_PASSIVE, A2_ACTIVE, A3_KEYED


class Attack:
    """Base class. Subclasses declare the capability tier they require.

    An attack may only obtain the session key through
    `ctx.key_if_compromised(self.tier)`, which refuses below tier A3.
    """

    name = "attack"
    tier = A2_ACTIVE

    def attach(self, ctx):
        raise NotImplementedError

    def stats(self):
        return {}
