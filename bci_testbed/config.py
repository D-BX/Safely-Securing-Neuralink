"""Link configuration: the knobs that define v0 versus v1."""

from dataclasses import dataclass

from . import crypto


@dataclass
class LinkConfig:
    # --- protocol ---
    protocol: str = "v1"               # "v0" baseline | "v1" hardened
    tag_len: int = crypto.DEFAULT_TAG_LEN
    replay_window: int = crypto.DEFAULT_WINDOW

    # --- implant-side controls (v1 only unless stated) ---
    rate_limit: bool = True            # token bucket per command class
    watchdog_ms: float = 500.0         # 0 disables SAFE mode entirely
    rx_backoff: bool = True            # duty-cycle backoff under auth-failure floods
    constant_rate: bool = False        # pad uplink to a fixed rate (anti metadata leak)
    remote_safety_override: bool = True  # may SET_SAFETY_LIMITS disable the limiter over the air?
    revoke_at_ms: float = 0.0          # absolute time to revoke the bond; 0 = never
    rekey_interval_ms: float = 0.0     # periodic session rekey; 0 = never
    # Refuse downlink frames older than this, by their authenticated sender
    # timestamp. Closes the suppress-and-release (delay) attack that the
    # sequence window alone admits. Worst benign latency is ~125 ms even
    # with reordering, so 250 ms never rejects a legitimate frame.
    max_cmd_age_ms: float = 250.0      # 0 = no age check

    # --- traffic ---
    active_hz: float = 50.0
    idle_hz: float = 5.0
    command_hz: float = 0.25           # benign app command rate
    keepalive_hz: float = 5.0          # authenticated link keepalive from the app
    duration_ms: float = 60_000.0

    # --- medium ---
    loss: float = 0.01
    delay_ms: float = 4.0
    jitter_ms: float = 1.5
    reorder_prob: float = 0.0          # fraction of frames delivered late and out of order

    # --- crypto CPU cost, microseconds per frame ---
    # Measured by exp5 on this machine; held constant here so that a run is
    # reproducible rather than dependent on machine load.
    seal_us: float = 5.0
    open_us: float = 6.0

    @property
    def is_secure(self):
        return self.protocol == "v1"


def baseline(**overrides):
    """BLE-default medical profile: link-layer security and nothing else."""
    cfg = dict(
        protocol="v0",
        rate_limit=False,
        watchdog_ms=0.0,
        rx_backoff=False,
        constant_rate=False,
        max_cmd_age_ms=0.0,
    )
    cfg.update(overrides)
    return LinkConfig(**cfg)


def hardened(**overrides):
    cfg = dict(protocol="v1")
    cfg.update(overrides)
    return LinkConfig(**cfg)
