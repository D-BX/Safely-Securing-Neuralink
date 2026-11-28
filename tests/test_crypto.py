import pytest

from bci_testbed import crypto, frames


@pytest.fixture
def key():
    return crypto.establish_session(42)


def test_session_key_is_deterministic_and_32_bytes():
    assert crypto.establish_session(7) == crypto.establish_session(7)
    assert crypto.establish_session(7) != crypto.establish_session(8)
    assert len(crypto.establish_session(7)) == 32


@pytest.mark.parametrize("tag_len", [8, 12, 16])
def test_seal_open_roundtrip(key, tag_len):
    sealer = crypto.Sealer(key, crypto.DIR_DOWN, tag_len)
    opener = crypto.Opener(key, crypto.DIR_DOWN, tag_len)
    payload = frames.pack_command(frames.CommandClass.SET_GAIN, 123, 50)
    wire = sealer.seal(frames.FrameType.CMD, payload)

    assert len(wire) == frames.v1_wire_len(tag_len)
    ftype, out = opener.open(wire)
    assert ftype == frames.FrameType.CMD
    assert frames.unpack_command(out) == (frames.CommandClass.SET_GAIN, 123, 50)


def test_replay_is_rejected(key):
    sealer = crypto.Sealer(key, crypto.DIR_DOWN)
    opener = crypto.Opener(key, crypto.DIR_DOWN)
    wire = sealer.seal(frames.FrameType.CMD, frames.pack_command(frames.CommandClass.CALIBRATE, 1, 0))
    opener.open(wire)
    with pytest.raises(crypto.ReplayError):
        opener.open(wire)


def test_tampered_payload_is_rejected(key):
    sealer = crypto.Sealer(key, crypto.DIR_DOWN)
    opener = crypto.Opener(key, crypto.DIR_DOWN)
    wire = bytearray(sealer.seal(frames.FrameType.CMD, frames.pack_command(frames.CommandClass.SET_GAIN, 1, 0)))
    wire[frames.V1_HEADER.size] ^= 0xFF
    with pytest.raises(crypto.AuthError):
        opener.open(bytes(wire))


def test_renumbering_a_frame_is_rejected(key):
    """The header is authenticated, so the sequence number cannot be edited."""
    sealer = crypto.Sealer(key, crypto.DIR_DOWN)
    opener = crypto.Opener(key, crypto.DIR_DOWN)
    wire = bytearray(sealer.seal(frames.FrameType.CMD, frames.pack_command(frames.CommandClass.SET_GAIN, 1, 0)))
    wire[1:5] = (99).to_bytes(4, "big")
    with pytest.raises(crypto.AuthError):
        opener.open(bytes(wire))


def test_frame_from_the_other_direction_is_rejected(key):
    """Direction is bound into the nonce, so uplink frames cannot be reflected."""
    up = crypto.Sealer(key, crypto.DIR_UP)
    down_opener = crypto.Opener(key, crypto.DIR_DOWN)
    wire = up.seal(frames.FrameType.DECODE, frames.pack_decode(1, 2, False, 0))
    with pytest.raises(crypto.AuthError):
        down_opener.open(wire)


def test_wrong_key_is_rejected():
    sealer = crypto.Sealer(crypto.establish_session(1), crypto.DIR_DOWN)
    opener = crypto.Opener(crypto.establish_session(2), crypto.DIR_DOWN)
    with pytest.raises(crypto.AuthError):
        opener.open(sealer.seal(frames.FrameType.CMD, frames.pack_command(frames.CommandClass.STOP_SESSION, 0, 0)))


def test_revoked_bond_rejects_everything(key):
    sealer = crypto.Sealer(key, crypto.DIR_DOWN)
    opener = crypto.Opener(key, crypto.DIR_DOWN)
    opener.revoked = True
    with pytest.raises(crypto.RevokedBondError):
        opener.open(sealer.seal(frames.FrameType.CMD, frames.pack_command(frames.CommandClass.CALIBRATE, 1, 0)))


class TestReplayWindow:
    def test_accepts_increasing(self):
        w = crypto.ReplayWindow(8)
        for seq in range(1, 20):
            w.check_and_update(seq)

    def test_accepts_out_of_order_inside_window(self):
        w = crypto.ReplayWindow(8)
        for seq in (1, 2, 5, 3, 4):
            w.check_and_update(seq)

    def test_rejects_duplicate_inside_window(self):
        w = crypto.ReplayWindow(8)
        w.check_and_update(5)
        w.check_and_update(3)
        with pytest.raises(crypto.ReplayError):
            w.check_and_update(3)

    def test_rejects_older_than_window(self):
        w = crypto.ReplayWindow(4)
        w.check_and_update(100)
        with pytest.raises(crypto.ReplayError):
            w.check_and_update(90)

    def test_large_jump_resets_bitmap(self):
        """A jump beyond the window must not leave stale bits set."""
        w = crypto.ReplayWindow(8)
        w.check_and_update(1)
        w.check_and_update(1000)
        w.check_and_update(998)   # inside the new window, never seen
        with pytest.raises(crypto.ReplayError):
            w.check_and_update(1000)
