"""Application-layer security for the v1 protocol.

Design notes:

* The nonce is derived from (direction, sequence number) rather than being
  transmitted. It costs no air time and cannot be replayed into the other
  direction, because the direction byte is baked into it.
* The cleartext header (type + sequence) is authenticated as associated
  data, so an attacker cannot renumber a captured frame.
* Tags are truncatable. A 16-byte tag on a 20-byte payload is most of the
  frame, which matters when every byte is radio energy on a battery nobody
  can replace without surgery. exp5 measures what the shorter tag buys.
"""

import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import frames

DIR_UP = 0x01      # implant -> app
DIR_DOWN = 0x02    # app -> implant

DEFAULT_TAG_LEN = 16
MIN_TAG_LEN = 8
DEFAULT_WINDOW = 64


class AuthError(Exception):
    """Frame failed authentication."""


class ReplayError(Exception):
    """Frame authenticated but its sequence number was stale or reused."""


class RevokedBondError(Exception):
    """Frame came from a bond that has been revoked (lost/stolen phone)."""


def establish_session(seed):
    """Model an OOB-confirmed pairing: X25519 ECDH, then HKDF to per-direction keys.

    Deterministic in `seed` so an experiment replays exactly. Real pairing
    would draw the private scalars from a hardware RNG; the key schedule
    below is the part being modelled, not the entropy source.
    """
    implant_sk = X25519PrivateKey.from_private_bytes(_seed_bytes(seed, b"implant"))
    app_sk = X25519PrivateKey.from_private_bytes(_seed_bytes(seed, b"app"))
    shared = implant_sk.exchange(app_sk.public_key())

    okm = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"n1-oob-confirm",
        info=b"n1/ble/session/v1",
    ).derive(shared)
    # One key, two directions, separated by the nonce's direction byte.
    return okm


def _seed_bytes(seed, label):
    import hashlib

    return hashlib.sha256(label + struct.pack("!q", int(seed))).digest()


def derive_epoch_key(base_key, epoch):
    """Derive the session key for one rekey epoch.

    Rekeying costs nothing cryptographically -- it is one HKDF from material
    both endpoints already hold. Whether it *helps* depends entirely on
    whether the attacker's access was a one-time key leak or ongoing access
    to the phone, which is what exp7 measures.
    """
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=struct.pack("!Q", int(epoch)),
        info=b"n1/ble/rekey/v1",
    ).derive(base_key)


class ReplayWindow:
    """IPsec-style sliding window over sequence numbers.

    Bit i of the bitmap means "we have already accepted highest - i".
    A window is needed rather than a strict counter because the link drops
    and reorders frames; exp2 measures the benign false-reject rate this
    costs at realistic loss rates.
    """

    def __init__(self, size=DEFAULT_WINDOW):
        self.size = size
        self.highest = 0
        self._bitmap = 0

    def check_and_update(self, seq):
        if seq <= 0:
            raise ReplayError(f"invalid sequence {seq}")
        if seq > self.highest:
            shift = seq - self.highest
            self._bitmap = ((self._bitmap << shift) | 1) if shift < self.size else 1
            self._bitmap &= (1 << self.size) - 1
            self.highest = seq
            return
        offset = self.highest - seq
        if offset >= self.size:
            raise ReplayError(f"sequence {seq} older than window (highest {self.highest})")
        if self._bitmap >> offset & 1:
            raise ReplayError(f"sequence {seq} already seen")
        self._bitmap |= 1 << offset


class Sealer:
    """Transmit side of one direction."""

    def __init__(self, key, direction, tag_len=DEFAULT_TAG_LEN):
        if not MIN_TAG_LEN <= tag_len <= 16:
            raise ValueError(f"tag_len {tag_len} out of range")
        self.key = key
        self.direction = direction
        self.tag_len = tag_len
        self.seq = 0

    def next_seq(self):
        self.seq += 1
        return self.seq

    def seal(self, ftype, payload, seq=None):
        seq = self.next_seq() if seq is None else seq
        header = frames.V1_HEADER.pack(int(ftype), seq)
        enc = Cipher(algorithms.AES(self.key), modes.GCM(_nonce(self.direction, seq))).encryptor()
        enc.authenticate_additional_data(header)
        ct = enc.update(payload) + enc.finalize()
        return header + ct + enc.tag[: self.tag_len]


class Opener:
    """Receive side of one direction: authenticate, then check freshness."""

    def __init__(self, key, direction, tag_len=DEFAULT_TAG_LEN, window=DEFAULT_WINDOW):
        self.key = key
        self.direction = direction
        self.tag_len = tag_len
        self.window = ReplayWindow(window)
        self.revoked = False

    def open(self, wire):
        if self.revoked:
            raise RevokedBondError("bond revoked")
        expected = frames.v1_wire_len(self.tag_len)
        if len(wire) != expected:
            raise AuthError(f"bad v1 frame length {len(wire)} (want {expected})")

        header = wire[: frames.V1_HEADER.size]
        ct = wire[frames.V1_HEADER.size : frames.V1_HEADER.size + frames.PAYLOAD_LEN]
        tag = wire[frames.V1_HEADER.size + frames.PAYLOAD_LEN :]
        ftype_raw, seq = frames.V1_HEADER.unpack(header)

        dec = Cipher(
            algorithms.AES(self.key),
            modes.GCM(_nonce(self.direction, seq), tag, min_tag_length=self.tag_len),
        ).decryptor()
        dec.authenticate_additional_data(header)
        try:
            payload = dec.update(ct) + dec.finalize()
        except InvalidTag as exc:
            raise AuthError("tag mismatch") from exc

        # Freshness is checked only after authentication succeeds, so an
        # attacker cannot probe the window with unauthenticated garbage.
        self.window.check_and_update(seq)
        try:
            return frames.FrameType(ftype_raw), payload
        except ValueError as exc:
            raise AuthError(f"unknown frame type {ftype_raw}") from exc


def _nonce(direction, seq):
    return b"\x00" * 7 + struct.pack("!BI", direction, seq)


def measure_crypto_cost_us(iterations=2000, tag_len=DEFAULT_TAG_LEN):
    """Wall-clock cost of seal and open, in microseconds per frame.

    Called by exp5 only. The simulation itself uses the fixed constants in
    experiments/config.py so that a run stays reproducible -- timing a live
    machine inside the event loop would make every CSV machine-dependent.
    """
    import time

    key = establish_session(0)
    sealer = Sealer(key, DIR_DOWN, tag_len=tag_len)
    opener = Opener(key, DIR_DOWN, tag_len=tag_len, window=iterations + 16)
    payload = frames.pack_command(frames.CommandClass.SET_GAIN, 100, 0)

    wires = []
    t0 = time.perf_counter_ns()
    for _ in range(iterations):
        wires.append(sealer.seal(frames.FrameType.CMD, payload))
    seal_us = (time.perf_counter_ns() - t0) / 1000.0 / iterations

    t0 = time.perf_counter_ns()
    for wire in wires:
        opener.open(wire)
    open_us = (time.perf_counter_ns() - t0) / 1000.0 / iterations
    return seal_us, open_us
