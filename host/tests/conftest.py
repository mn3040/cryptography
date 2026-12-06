"""Shared pytest fixtures: build the firmware's portable C core as a shared library so
Python can call the exact code that runs on the device (via ctypes)."""
import ctypes
import pathlib
import shutil
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
CORE = ROOT / "firmware" / "lib" / "devcore"
BUILD = ROOT / "host" / ".build"
sys.path.insert(0, str(ROOT / "host"))  # make host/*.py importable in tests


@pytest.fixture(scope="session")
def devcore():
    BUILD.mkdir(exist_ok=True)
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if cc is None:
        pytest.skip("no C compiler on PATH (on Windows: install MSYS2/MinGW gcc or use WSL)")
    so = BUILD / ("devcore.dll" if sys.platform == "win32" else "libdevcore.so")
    srcs = sorted(str(p) for p in CORE.glob("*.c"))
    subprocess.run([cc, "-shared", "-fPIC", "-O2", "-Wall", "-o", str(so), *srcs], check=True)
    lib = ctypes.CDLL(str(so))
    lib.hmac_sha256.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
                                ctypes.c_char_p]
    lib.sha256.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
    return lib
