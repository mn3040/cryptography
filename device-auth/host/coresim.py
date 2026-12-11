"""coresim.py - the firmware's portable C core, compiled for this PC and driven via ctypes.

Python calls the exact C code that runs on the ATmega32u4 (cart.c, device.c, nv.c, ...), on
top of a fake EEPROM that can lose power after any byte. Used by the pytest suite and by the
attack suite (attacks.py), which needs both the real design and the insecure baseline:

    lib = load_core()                 # the shipped design
    bad = load_core(insecure=True)    # -DDC_INSECURE, the M5 baseline (cart.h)
    asan = load_core(sanitize=True)   # + AddressSanitizer/UBSan (needs use_sanitizer_runtime())
    rp = load_core(flash=True)        # -DDC_NV_FLASH: the RP2040 build's flash storage backend

A device built with flash=True runs on a fake NOR flash (Flash) instead of the fake EEPROM;
both can lose power part way through any write.

CFirmware adds the frame parser and main.cpp's receive loop on top of the device, so a byte
stream (the fuzzer's corrupted frames) goes through exactly the code path the UART feeds.
"""
from __future__ import annotations

import ctypes
import os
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
FL_READ = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint16)
FL_PROGRAM = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint16)
FL_ERASE = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint32)

_loaded: dict[tuple[bool, bool, bool], ctypes.CDLL] = {}
SANITIZE_FLAGS = ["-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                  "-fno-omit-frame-pointer", "-g"]


class NoCompiler(RuntimeError):
    pass


class NvOps(ctypes.Structure):
    _fields_ = [("read", EE_READ), ("write", EE_WRITE), ("user", ctypes.c_void_p)]


class FlashOps(ctypes.Structure):
    """nv.h's nv_ops when built with DC_NV_FLASH."""
    _fields_ = [("read", FL_READ), ("program", FL_PROGRAM), ("erase", FL_ERASE),
                ("user", ctypes.c_void_p)]


def use_sanitizer_runtime() -> None:
    """A sanitized shared library needs the ASan runtime loaded before anything else, which
    for a Python process means LD_PRELOAD. If it is not there yet, restart this same command
    with it (Linux + gcc only). Any memory error or UB in the C core then aborts the run."""
    if sys.platform != "linux":
        raise SystemExit("--sanitize needs Linux and gcc (ASan runtime via LD_PRELOAD)")
    if "libasan" in os.environ.get("LD_PRELOAD", ""):
        return
    libs = [subprocess.run(["gcc", f"-print-file-name={n}"], capture_output=True, text=True,
                           check=True).stdout.strip() for n in ("libasan.so", "libubsan.so")]
    env = dict(os.environ, LD_PRELOAD=" ".join(libs),
               # Python itself "leaks" by design at exit; we want the C core's errors only
               ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
               UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1")
    os.execve(sys.executable, [sys.executable, *sys.argv], env)


def load_core(insecure: bool = False, sanitize: bool = False, flash: bool = False) -> ctypes.CDLL:
    """Compile the C core as a shared library (once per flavour) and declare its signatures.
    flash: the RP2040 build's storage backend (nv_flash.c) instead of EEPROM (nv.c)."""
    if (insecure, sanitize, flash) in _loaded:
        return _loaded[(insecure, sanitize, flash)]
    BUILD.mkdir(exist_ok=True)
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if cc is None:
        raise NoCompiler("no C compiler on PATH (on Windows: install MSYS2/MinGW gcc or use WSL)")
    name = "devcore" + ("_insecure" if insecure else "") + ("_asan" if sanitize else "") + \
        ("_flash" if flash else "")
    so = BUILD / (f"{name}.dll" if sys.platform == "win32" else f"lib{name}.so")
    srcs = sorted(str(p) for p in CORE.glob("*.c"))
    flags = (["-DDC_INSECURE"] if insecure else []) + (SANITIZE_FLAGS if sanitize else []) + \
        (["-DDC_NV_FLASH"] if flash else [])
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
    lib.flash = flash
    lib.dev_boot.argtypes = [ctypes.c_void_p, ctypes.POINTER(FlashOps if flash else NvOps),
                             ctypes.c_uint8]
    lib.dev_handle.restype = ctypes.c_uint8
    lib.dev_handle.argtypes = [ctypes.c_void_p, ctypes.c_uint8, ctypes.c_void_p,
                               ctypes.c_uint8, ctypes.POINTER(ctypes.c_uint8), ctypes.c_void_p]
    for f in (lib.dev_used, lib.dev_boot_count):
        f.restype = ctypes.c_uint32
        f.argtypes = [ctypes.c_void_p]
    lib.fp_size.restype = ctypes.c_size_t
    lib.fp_init.argtypes = [ctypes.c_void_p]
    lib.fp_feed.restype = ctypes.c_int
    lib.fp_feed.argtypes = [ctypes.c_void_p, ctypes.c_uint8, ctypes.c_uint32]
    lib.fp_poll.restype = ctypes.c_uint8
    lib.fp_poll.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    _loaded[(insecure, sanitize, flash)] = lib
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


def c_alloc(n: int) -> int:
    """n zeroed bytes from the C allocator (intercepted by ASan when it is preloaded).
    Lives until the process exits: used for a handful of long-lived simulator objects."""
    libc = ctypes.CDLL(None)
    libc.calloc.restype = ctypes.c_void_p
    libc.calloc.argtypes = [ctypes.c_size_t, ctypes.c_size_t]
    return libc.calloc(1, n)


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


class Flash:
    """The RP2040 storage region (cartproto.NVF_SIZE bytes of NOR flash, erased = 0xFF) as
    nv_flash.c sees it: program ANDs bytes into one page, erase sets a 4 KB sector to 0xFF.

    Power fails after `budget` units of work (one per programmed byte, one per erase). With
    `torn` set, the byte being programmed at the cut becomes old AND torn, and an erase cut
    short leaves the sector half erased (some bytes 0xFF, the rest old OR torn); with torn
    None the interrupted operation leaves no trace. Programming a page that is not all 0xFF
    is recorded in `violations`: nv_flash.c promises never to do it."""

    def __init__(self):
        self.mem = bytearray(b"\xff" * cp.NVF_SIZE)
        self.budget = None
        self.torn = None
        self.writes = 0
        self.erases = 0
        self.violations: list[str] = []

        def cut() -> bool:              # True: power fails during this unit
            self.writes += 1
            if self.budget is None:
                return False
            if self.budget == 0:
                return True
            self.budget -= 1
            return self.budget == 0

        def rd(_u, off, dst, n):
            ctypes.memmove(dst, bytes(self.mem[off:off + n]), n)

        def prog(_u, off, src, n):
            if off % cp.NVF_PAGE or n > cp.NVF_PAGE or off + n > cp.NVF_SIZE:
                self.violations.append(f"bad program {off:#x}+{n}")
                return
            if self.budget != 0 and self.mem[off:off + cp.NVF_PAGE] != b"\xff" * cp.NVF_PAGE:
                self.violations.append(f"programmed page {off:#x} that was not erased")
            data = ctypes.string_at(src, n)
            for i in range(n):
                if self.budget == 0:
                    return
                if cut():
                    if self.torn is not None:
                        self.mem[off + i] &= self.torn
                    return
                self.mem[off + i] &= data[i]

        def erase(_u, off):
            if off % cp.NVF_SECTOR or off + cp.NVF_SECTOR > cp.NVF_SIZE:
                self.violations.append(f"bad erase {off:#x}")
                return
            if self.budget == 0:
                return
            self.erases += 1
            if cut():
                if self.torn is not None:
                    for i in range(cp.NVF_SECTOR):
                        if (i * 7 + self.torn) & 4:
                            self.mem[off + i] = 0xFF
                        else:
                            self.mem[off + i] |= self.torn
                return
            self.mem[off:off + cp.NVF_SECTOR] = b"\xff" * cp.NVF_SECTOR

        self.ops = FlashOps(FL_READ(rd), FL_PROGRAM(prog), FL_ERASE(erase), None)


class CDevice:
    """The whole cartridge (device.c) on top of an Eeprom (or a Flash, for a core built with
    flash=True). boot() = power-on reset. `ee` is the storage either way."""

    def __init__(self, lib, ee: Eeprom | Flash | None = None, c_heap: bool = False):
        """c_heap: put the device context on the C heap (malloc) instead of in Python's
        memory, so AddressSanitizer guards its edges (CFirmware, fuzz.py --sanitize)."""
        self.lib = lib
        self.ee = ee or (Flash() if getattr(lib, "flash", False) else Eeprom())
        self.ctx = c_alloc(lib.dev_size()) if c_heap else ctypes.create_string_buffer(lib.dev_size())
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


FP_FRAME = 1           # frame.h fp_result


class FpStats(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint16) for n in
                ("frames_ok", "err_crc", "err_len", "err_timeout", "bytes_dropped")]


class FrameParser(ctypes.Structure):
    """Mirror of frame.h's frame_parser, so Python can read the state and the counters.
    CFirmware checks ctypes.sizeof against the C sizeof, so a drift in the layout is caught."""
    _fields_ = [("st", ctypes.c_int), ("type", ctypes.c_uint8), ("len", ctypes.c_uint8),
                ("idx", ctypes.c_uint8), ("crc_calc", ctypes.c_uint16),
                ("crc_rx", ctypes.c_uint16), ("last_ms", ctypes.c_uint32),
                ("payload", ctypes.c_uint8 * 64), ("stats", FpStats)]


class CFirmware:
    """main.cpp's receive loop on the PC: bytes -> fp_feed -> dev_handle -> encoded reply.
    Time is a fake millisecond clock, so the parser's 50 ms inter-byte timeout is exact.

    Like main.cpp, dev_handle gets the parser's own payload buffer and a response buffer of
    exactly CART_RESP_MAX bytes. Those, the parser and the device context live on the C heap
    (malloc), not in Python's memory, so that under --sanitize AddressSanitizer guards their
    edges: one byte read or written past any of them aborts the run."""

    BYTE_MS = 10 / 38400 * 1000          # one 8N1 byte on the wire at 38400 baud
    RESP_MAX = 44                        # cart.h CART_RESP_MAX

    def __init__(self, lib, dev: CDevice):
        import devproto as dp
        if not isinstance(dev.ctx, int):
            raise ValueError("CFirmware needs CDevice(..., c_heap=True)")
        if ctypes.sizeof(FrameParser) != lib.fp_size():
            raise RuntimeError("FrameParser mirror does not match frame.h")
        self._encode = dp.encode
        self.lib = lib
        self.dev = dev
        self._dev = dev.ctx
        self._fp_mem = c_alloc(lib.fp_size())
        self._resp = c_alloc(self.RESP_MAX)
        self.fp = FrameParser.from_address(self._fp_mem)
        lib.fp_init(self._fp_mem)
        self._payload = self._fp_mem + FrameParser.payload.offset
        self.now = 0.0

    def rx(self, data: bytes) -> bytes:
        """Bytes arrive back to back on the UART. Returns every byte the cartridge sends."""
        out = b""
        rt = ctypes.c_uint8()
        for b in data:
            self.now += self.BYTE_MS
            if self.lib.fp_feed(self._fp_mem, b, int(self.now)) == FP_FRAME:
                if not (self.fp.idx <= self.fp.len <= 64):
                    raise AssertionError("parser invariant idx <= len <= 64 broken")
                n = self.lib.dev_handle(self._dev, self.fp.type, self._payload, self.fp.len,
                                        ctypes.byref(rt), self._resp)
                if n > self.RESP_MAX:
                    raise AssertionError(f"response length {n} > CART_RESP_MAX")
                out += self._encode(rt.value, ctypes.string_at(self._resp, n))
        return out

    def idle(self, ms: float) -> None:
        """The line stays quiet for `ms`: main.cpp's loop keeps calling fp_poll()."""
        self.now += ms
        self.lib.fp_poll(self._fp_mem, int(self.now))

    @property
    def stats(self) -> dict:
        return {n: getattr(self.fp.stats, n) for n, _ in FpStats._fields_}
