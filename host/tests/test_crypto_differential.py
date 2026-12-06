"""Differential testing: our C SHA-256/HMAC vs Python's hashlib/hmac (OpenSSL).

Known-answer vectors (RFC 4231, FIPS 180-4) prove correctness on a handful of inputs.
Differential testing adds thousands of random keys/messages of every length around the
block boundaries, where padding bugs hide (lengths 55, 56, 63, 64, 119, 120, ...)."""
import ctypes
import hashlib
import hmac
import random


def c_hmac(lib, key: bytes, msg: bytes) -> bytes:
    out = ctypes.create_string_buffer(32)
    lib.hmac_sha256(key, len(key), msg, len(msg), out)
    return out.raw


def c_sha(lib, msg: bytes) -> bytes:
    out = ctypes.create_string_buffer(32)
    lib.sha256(msg, len(msg), out)
    return out.raw


def test_sha256_every_length_0_to_300(devcore):
    rng = random.Random(1)
    for n in range(301):
        m = rng.randbytes(n)
        assert c_sha(devcore, m) == hashlib.sha256(m).digest(), n


def test_hmac_random_10000(devcore):
    rng = random.Random(4231)
    for i in range(10_000):
        key = rng.randbytes(rng.choice([0, 1, 16, 32, 63, 64, 65, 131, rng.randrange(200)]))
        msg = rng.randbytes(rng.randrange(300))
        assert c_hmac(devcore, key, msg) == hmac.new(key, msg, hashlib.sha256).digest(), (i, key, msg)
