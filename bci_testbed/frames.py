"""Wire formats for the implant <-> companion app link.

Two variants are defined:

  v0  baseline. One type byte, then a cleartext payload. No authentication
      tag, no sequence number. This models a device that leans entirely on
      BLE link-layer security and adds nothing of its own.

  v1  hardened. Type byte and sequence number in the clear (both are
      authenticated as associated data), payload encrypted, truncated AEAD
      tag appended. See crypto.py for the sealing itself.

PAYLOAD_LEN is 20 bytes because the default BLE ATT MTU is 23 and the ATT
header eats 3 of them. Keeping the application payload at the default MTU is
what makes the v1 tag overhead meaningful: the extra bytes do not fit in the
slack of an existing packet, they are genuinely extra air time.
"""

import struct
from enum import IntEnum

PAYLOAD_LEN = 20

V0_HEADER = struct.Struct("!B")       # type
V1_HEADER = struct.Struct("!BI")      # type, sequence number


class FrameType(IntEnum):
    DECODE = 1      # uplink: neural decode output (cursor delta + click)
    CMD = 2         # downlink: control command
    ACK = 3         # uplink: command acknowledgement
    TELEMETRY = 4   # uplink: battery / mode status


class CommandClass(IntEnum):
    SET_GAIN = 1
    START_SESSION = 2
    STOP_SESSION = 3
    ENTER_LOW_POWER = 4
    CALIBRATE = 5
    SET_SAFETY_LIMITS = 6


#: Commands that change how the implant drives the cursor. An attacker who
#: lands one of these has altered patient-visible behaviour, which is the
#: impact we actually care about -- not merely "a frame was accepted".
ACTUATION_COMMANDS = frozenset(
    {CommandClass.SET_GAIN, CommandClass.SET_SAFETY_LIMITS, CommandClass.STOP_SESSION}
)

_DECODE = struct.Struct("!hhBI")      # dx, dy, click, t_ms
_COMMAND = struct.Struct("!BhI")      # command class, argument, t_ms


def _pad(raw):
    if len(raw) > PAYLOAD_LEN:
        raise ValueError(f"payload {len(raw)}B exceeds {PAYLOAD_LEN}B")
    return raw + b"\x00" * (PAYLOAD_LEN - len(raw))


def pack_decode(dx, dy, click, t_ms):
    return _pad(_DECODE.pack(int(dx), int(dy), int(bool(click)), int(t_ms)))


def unpack_decode(payload):
    dx, dy, click, t_ms = _DECODE.unpack_from(payload, 0)
    return dx, dy, bool(click), t_ms


def pack_command(cmd_class, arg, t_ms):
    return _pad(_COMMAND.pack(int(cmd_class), int(arg), int(t_ms)))


#: Downlink frame types that carry a sender timestamp in the command layout:
#: commands, and the app's keepalives (sent as ACK frames).
TIMESTAMPED_DOWNLINK = frozenset({FrameType.CMD, FrameType.ACK})


def command_timestamp(payload):
    """Sender timestamp of a command-layout payload, without validating the class."""
    return _COMMAND.unpack_from(payload, 0)[2]


def unpack_command(payload):
    cls, arg, t_ms = _COMMAND.unpack_from(payload, 0)
    return CommandClass(cls), arg, t_ms


def pack_v0(ftype, payload):
    return V0_HEADER.pack(int(ftype)) + payload


def unpack_v0(wire):
    """Parse a baseline frame. Raises ValueError on anything malformed.

    There is no integrity check here by construction -- that is the point of
    the baseline. Any attacker-supplied frame that is the right length and
    carries a known type byte parses cleanly.
    """
    if len(wire) != V0_HEADER.size + PAYLOAD_LEN:
        raise ValueError(f"bad v0 frame length {len(wire)}")
    (ftype,) = V0_HEADER.unpack_from(wire, 0)
    return FrameType(ftype), wire[V0_HEADER.size:]


def v0_wire_len():
    return V0_HEADER.size + PAYLOAD_LEN


def v1_wire_len(tag_len):
    return V1_HEADER.size + PAYLOAD_LEN + tag_len
