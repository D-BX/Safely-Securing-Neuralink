"""Model of the companion phone app endpoint."""

from dataclasses import dataclass

from . import crypto, frames
from .channel import DOWN


@dataclass
class UplinkObservation:
    t_ms: float
    ftype: int | None
    accepted: bool
    auth_failed: bool
    replay_rejected: bool
    seq: int | None
    seq_gap: int
    dx: int
    dy: int
    click: bool
    origin: str          # ground truth, for scoring only


#: What a well-behaved app actually sends during a session. Benign traffic is
#: sparse and boring, which is why a flood of commands is detectable at all.
BENIGN_COMMANDS = [
    (frames.CommandClass.SET_GAIN, 120),
    (frames.CommandClass.CALIBRATE, 1),
    (frames.CommandClass.SET_GAIN, 95),
    (frames.CommandClass.START_SESSION, 1),
]


class App:
    def __init__(self, sim, channel, cfg, rng, key=None):
        self.sim = sim
        self.channel = channel
        self.cfg = cfg
        self.rng = rng

        self.base_key = key
        self.epoch = 0
        self.sealer = crypto.Sealer(key, crypto.DIR_DOWN, cfg.tag_len) if cfg.is_secure else None
        self.opener = (
            crypto.Opener(key, crypto.DIR_UP, cfg.tag_len, cfg.replay_window)
            if cfg.is_secure
            else None
        )

        self.observations = []
        self.sent_commands = []
        self.rejects = {"auth": 0, "replay": 0, "malformed": 0}
        self._cmd_idx = 0

    def start(self):
        self.sim.after(self._next_command_gap(), self._send_command)
        self.sim.after(1000.0 / self.cfg.keepalive_hz, self._send_keepalive)
        if self.cfg.is_secure and self.cfg.rekey_interval_ms > 0:
            self.sim.after(self.cfg.rekey_interval_ms, self._rekey)

    def _rekey(self):
        """Mirror of the implant's rekey; both endpoints roll at the same tick."""
        self.epoch += 1
        new_key = crypto.derive_epoch_key(self.base_key, self.epoch)
        self.sealer = crypto.Sealer(new_key, crypto.DIR_DOWN, self.cfg.tag_len)
        self.opener = crypto.Opener(
            new_key, crypto.DIR_UP, self.cfg.tag_len, self.cfg.replay_window
        )
        self.sim.after(self.cfg.rekey_interval_ms, self._rekey)

    def _send_keepalive(self):
        """Authenticated liveness beacon.

        The implant's watchdog is fed by this, not by commands -- commands
        are far too sparse. This is the application-layer stand-in for a BLE
        connection event, and it is what makes SAFE mode fire on a genuine
        link outage rather than on an ordinary quiet period.
        """
        payload = frames.pack_command(frames.CommandClass.CALIBRATE, 0, int(self.sim.now))
        wire = (
            self.sealer.seal(frames.FrameType.ACK, payload)
            if self.cfg.is_secure
            else frames.pack_v0(frames.FrameType.ACK, payload)
        )
        self.channel.send(DOWN, wire, origin="legit", keepalive=True)
        self.sim.after(1000.0 / self.cfg.keepalive_hz, self._send_keepalive)

    def _next_command_gap(self):
        return self.rng.expovariate(self.cfg.command_hz / 1000.0)

    def _send_command(self):
        cmd_class, arg = BENIGN_COMMANDS[self._cmd_idx % len(BENIGN_COMMANDS)]
        self._cmd_idx += 1
        payload = frames.pack_command(cmd_class, arg, int(self.sim.now))
        wire = (
            self.sealer.seal(frames.FrameType.CMD, payload)
            if self.cfg.is_secure
            else frames.pack_v0(frames.FrameType.CMD, payload)
        )
        self.sent_commands.append((self.sim.now, int(cmd_class), arg))
        self.channel.send(DOWN, wire, origin="legit")
        self.sim.after(self._next_command_gap(), self._send_command)

    def on_receive(self, pkt):
        origin = pkt.meta.get("origin", "legit")
        obs = UplinkObservation(
            t_ms=self.sim.now, ftype=None, accepted=False, auth_failed=False,
            replay_rejected=False, seq=None, seq_gap=0, dx=0, dy=0,
            click=False, origin=origin,
        )
        try:
            if self.cfg.is_secure:
                prev = self.opener.window.highest
                ftype, payload = self.opener.open(pkt.wire)
                seq = frames.V1_HEADER.unpack_from(pkt.wire, 0)[1]
                obs.seq, obs.seq_gap = seq, max(0, seq - prev - 1)
            else:
                ftype, payload = frames.unpack_v0(pkt.wire)
        except crypto.ReplayError:
            obs.replay_rejected = True
            self.rejects["replay"] += 1
            self.observations.append(obs)
            return
        except (crypto.AuthError, crypto.RevokedBondError):
            obs.auth_failed = True
            self.rejects["auth"] += 1
            self.observations.append(obs)
            return
        except ValueError:
            obs.auth_failed = True
            self.rejects["malformed"] += 1
            self.observations.append(obs)
            return

        obs.ftype = int(ftype)
        obs.accepted = True
        if ftype in (frames.FrameType.DECODE, frames.FrameType.TELEMETRY):
            dx, dy, click, _ = frames.unpack_decode(payload)
            obs.dx, obs.dy, obs.click = dx, dy, click
        self.observations.append(obs)

    def decoded_path_samples(self):
        """Accepted decode frames, in order, as the app would render them."""
        return [o for o in self.observations if o.accepted and o.ftype == int(frames.FrameType.DECODE)]
