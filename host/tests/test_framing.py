"""Framing: Python (binascii-based) vs the firmware's C implementation, via ctypes."""
import ctypes
import random

import pytest

import devproto as dp


@pytest.fixture(scope="module")
def cfr(devcore):
    devcore.crc16.restype = ctypes.c_uint16
    devcore.crc16.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    devcore.frame_encode.restype = ctypes.c_size_t
    devcore.frame_encode.argtypes = [ctypes.c_uint8, ctypes.c_char_p, ctypes.c_uint8,
                                     ctypes.c_char_p, ctypes.c_size_t]
    return devcore


def test_crc_check_value():
    assert dp.crc16(b"123456789") == 0x29B1


def test_c_crc_matches_binascii(cfr):
    rng = random.Random(7)
    for _ in range(5000):
        d = rng.randbytes(rng.randrange(100))
        assert cfr.crc16(d, len(d)) == dp.crc16(d)


def test_c_encoder_matches_python(cfr):
    rng = random.Random(8)
    out = ctypes.create_string_buffer(dp.MAX_PAYLOAD + dp.OVERHEAD)
    for n in range(dp.MAX_PAYLOAD + 1):
        pl = rng.randbytes(n)
        t = rng.randrange(256)
        k = cfr.frame_encode(t, pl, n, out, len(out))
        assert out.raw[:k] == dp.encode(t, pl)


def test_python_rejects_oversize():
    with pytest.raises(ValueError):
        dp.encode(1, bytes(65))


def test_decoder_handles_split_glued_and_garbage():
    frames = [dp.encode(i, bytes([dp.SOF]) * i) for i in range(10)]  # payloads full of SOFs
    stream = b"\x00junk\xa5" + b"".join(frames)
    stream = stream[:-1] + bytes([stream[-1] ^ 1])                    # corrupt the last CRC
    d = dp.Decoder()
    got = []
    rng = random.Random(9)
    i = 0
    while i < len(stream):                                            # random USB chunking
        j = i + rng.randrange(1, 7)
        got += d.feed(stream[i:j])
        i = j
    assert [(f.type, f.payload) for f in got] == [(i, bytes([dp.SOF]) * i) for i in range(9)]
