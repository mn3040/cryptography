"""Shared pytest fixtures: build the firmware's portable C core as a shared library so
Python can call the exact code that runs on the device (via ctypes)."""
import ctypes
import pathlib
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
CORE = ROOT / "firmware" / "lib" / "devcore"
BUILD = ROOT / "host" / ".build"


@pytest.fixture(scope="session")
def devcore():
    BUILD.mkdir(exist_ok=True)
    so = BUILD / "libdevcore.so"
    srcs = sorted(str(p) for p in CORE.glob("*.c"))
    subprocess.run(["cc", "-shared", "-fPIC", "-O2", "-Wall", "-o", str(so), *srcs], check=True)
    lib = ctypes.CDLL(str(so))
    lib.hmac_sha256.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
                                ctypes.c_char_p]
    lib.sha256.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
    return lib
