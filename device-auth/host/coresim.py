"""coresim.py - the firmware's portable C core, compiled for this PC and driven via ctypes.

Python calls the exact C code that runs on the ATmega32u4 (cart.c, device.c, nv.c, ...), on
top of a fake EEPROM that can lose power after any byte. Used by the pytest suite and by the
attack suite (attacks.py), which needs both the real design and the insecure baseline:

    lib = load_core()                 # the shipped design
    bad = load_core(insecure=True)    # -DDC_INSECURE, the M5 baseline (cart.h)
"""
from __future__ import annotations

import ctypes
import pathlib
import shutil
import subprocess
import sys

import cartproto as cp

ROOT = pathlib.Path(__file__).resolve().parents[1]
CORE = ROOT / "firmware" / "lib" / "devcore"
BUILD = ROOT / "host" / ".build"

COMMIT = ctypes.CFUNCTYPE(ctypes.c_uint8, ctypes.c_void_p, ctypes.c_uint32)
EE_READ = ctypes.CFUNCTYPE(ctypes.c_uint8, ctypes.c_void_p, ctypes.c_uint16)
EE_WRITE = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint16, ctypes.c_uint8)
EE_SIZE = 1024

_loaded: dict[bool, ctypes.CDLL] = {}


class NoCompiler(RuntimeError):
    pass


class NvOps(ctypes.Structure):
    _fields_ = [("read", EE_READ), ("write", EE_WRITE), ("user", ctypes.c_void_p)]


def load_core(insecure: bool = False) -> ctypes.CDLL:
    """Compile the C core as a shared library (once per flavour) and declare its signatures."""
    if insecure in _loaded:
        return _loaded[insecure]
    BUILD.mkdir(exist_ok=True)
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if cc is None:
        raise NoCompiler("no C compiler on PATH (on Windows: install MSYS2/MinGW gcc or use WSL)")
    name = "devcore_insecure" if insecure else "devcore"
    so = BUILD / (f"{name}.dll" if sys.platform == "win32" else f"lib{name}.so")
    srcs = sorted(str(p) for p in CORE.glob("*.c"))
    flags = ["-DDC_INSECURE"] if insecure else []
    pic = [] if sys.platform == "win32" else ["-fPIC"]   # not a thing for Windows DLLs
    subprocess.run([cc, "-shared", *pic, "-O2", "-Wall", *flags, "-o", str(so), *srcs], check=True)
    lib = ctypes.CDLL(str(so))

    lib.hmac_sha256.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
                                ctypes.c_char_p]
    lib.sha256.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
    lib.cart_ctx_size.restype = ctypes.c_size_t
    lib.cart_init.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p,
                              ctypes.c_uint32, ctypes.c_uint32, COMMIT, ctypes.c_void_p]
    lib.cart_handle.restype = ctypes.c_uint8
    lib.cart_handle.argtypes = [ctypes.c_void_p, ctypes.c_uint8, ctypes.c_char_p,
                                ctypes.c_uint8, ctypes.POINTER(ctypes.c_uint8), ctypes.c_char_p]
    lib.dev_size.restype = ctypes.c_size_t
    lib.dev_boot.argtypes = [ctypes.c_void_p, ctypes.POINTER(NvOps), ctypes.c_uint8]
    lib.dev_handle.restype = ctypes.c_uint8
    lib.dev_handle.argtypes = lib.cart_handle.argtypes
    for f in (lib.dev_used, lib.dev_boot_count):
        f.restype = ctypes.c_uint32
        f.argtypes = [ctypes.c_void_p]
    _loaded[insecure] = lib
    return lib


class CCart:
    """One cartridge engine (cart.c only): a cart_ctx in C memory, plus a fake 'EEPROM' for the
    commit callback."""

    def __init__(self, lib, key=None, cart_id=cp.DEV_CART_ID, used=0, boot=1):
        self.lib = lib
        self.ctx = ctypes.create_string_buffer(lib.cart_ctx_size())
        self.stored = used
        self.fail_commit = False

        def commit(_user, new):
            if self.fail_commit:
                return 0
            self.stored = new
            return 1

        self._cb = COMMIT(commit)   # keep a reference or ctypes frees the trampoline
        key = key if key is not None else cp.diversify(cp.DEV_MASTER, cart_id)
        lib.cart_init(self.ctx, key, cart_id, used, boot, self._cb, None)
        self.log = []               # every (request, response) seen "on the wire"

    def xfer(self, t: int, payload: bytes):
        rt = ctypes.c_uint8()
        resp = ctypes.create_string_buffer(64)
        n = self.lib.cart_handle(self.ctx, t, payload, len(payload), ctypes.byref(rt), resp)
        out = (rt.value, resp.raw[:n])
        self.log.append(((t, payload), out))
        return out


class Eeprom:
    """1 KB of fake EEPROM (erased = 0xFF) that can lose power after `budget` byte writes.
    The byte being written when power dies is left as `torn` (None: keeps its old value)."""

    def __init__(self):
        self.mem = bytearray(b"\xff" * EE_SIZE)
        self.budget = None
        self.torn = None
        self.writes = 0

        def rd(_u, a):
            return self.mem[a]

        def wr(_u, a, v):
            self.writes += 1
            if self.budget is not None:
                if self.budget == 0:
                    return
                self.budget -= 1
                if self.budget == 0:
                    if self.torn is not None:
                        self.mem[a] = self.torn
                    return
            self.mem[a] = v

        self.ops = NvOps(EE_READ(rd), EE_WRITE(wr), None)   # struct keeps the trampolines


class CDevice:
    """The whole cartridge (device.c) on top of an Eeprom. boot() = power-on reset."""

    def __init__(self, lib, ee: Eeprom | None = None):
        self.lib = lib
        self.ee = ee or Eeprom()
        self.ctx = ctypes.create_string_buffer(lib.dev_size())
        self.boot()

    def boot(self, selftest_ok=True):
        self.lib.dev_boot(self.ctx, ctypes.byref(self.ee.ops), int(selftest_ok))

    @property
    def used(self):
        return self.lib.dev_used(self.ctx)

    @property
    def boot_count(self):
        return self.lib.dev_boot_count(self.ctx)

    def xfer(self, t: int, payload: bytes):
        rt = ctypes.c_uint8()
        resp = ctypes.create_string_buffer(64)
        n = self.lib.dev_handle(self.ctx, t, payload, len(payload), ctypes.byref(rt), resp)
        return rt.value, resp.raw[:n]
