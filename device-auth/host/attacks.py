#!/usr/bin/env python3
"""attacks.py - M5 attack suite: replay, clone, tamper and rollback, each run against the
deliberately insecure BASELINE and against the real design, on the simulated C core or on
the board.

    python host/attacks.py                                   # simulated, both builds
    python host/attacks.py --storage flash                   # ... with the RP2040's flash backend
    python host/attacks.py --target board --uart COM9 --usb COM7 --profile baseline
    python host/attacks.py --target board --uart COM9 --usb COM7 --profile secure
    python host/attacks.py --target pico --uart COM9 --usb COM11 --profile secure

On the board, flash the matching image first (pio run -e device_insecure / device -t upload;
on the Pico, cartridge_insecure.uf2 / cartridge.uf2). The cartridge's storage is read and
written the way an attacker holding it can: the ATmega32u4's EEPROM through the Caterina
bootloader with avrdude, the Pico's flash in BOOTSEL mode with picotool. Each attack starts
from a freshly erased and provisioned cartridge, so THE CARTRIDGE'S STORAGE IS WIPED
(re-provision it afterwards).

The attacker model (README "Threat model"): the attacker has the cartridge in hand (can read
and write its EEPROM or flash through the bootloader), can record and inject anything on the
UART, and can build an emulator. They do not have the printer's master secret.

What each attack tries, and the flaw it needs in the baseline (cart.h, DC_INSECURE):
  replay    record one genuine print job, replay it from an emulator     needs flaw 1 (no Np)
  clone     read the key out of one cartridge, make a new cartridge      needs flaw 3 (global key)
  tamper    edit `used` back to 0 in an EEPROM dump, write it back       needs flaw 2 (no record MAC)
  rollback  write back a genuine EEPROM image taken when it was fuller   needs flaw 4 (no ledger)
"""
from __future__ import annotations

import argparse
import secrets
import pathlib
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass

import cartproto as cp
import coresim
import nvimage

BASELINE, SECURE = "baseline", "secure"
BROKEN, BLOCKED, DETECTED = "BROKEN", "BLOCKED", "DETECTED"
ID_ADDR_KEY = slice(12, 44)          # nv.h identity block: magic(4) | cart_id(8) | key(32) | crc
ID_ADDR_CART = slice(4, 12)


# ---- progress output ----------------------------------------------------------------
# 0: quiet (pytest), 1: each step of each attack (the CLI default), 2: also every frame.
VERBOSE = 0
FRAME_NAMES = {cp.T_PING: "PING", cp.T_PONG: "PONG", cp.T_CHALLENGE: "CHALLENGE",
               cp.T_AUTH: "AUTH", cp.T_CONSUME: "CONSUME", cp.T_CONSUMED: "CONSUMED",
               cp.T_PROVISION: "PROVISION", cp.T_PROVISIONED: "PROVISIONED", cp.T_ERROR: "ERROR"}


def log(msg: str, level: int = 1) -> None:
    if VERBOSE >= level:
        print(msg, flush=True)


def trace(who: str, t: int, payload: bytes, r) -> None:
    """One request/response pair on the wire (VERBOSE 2)."""
    if VERBOSE < 2:
        return
    rt, rp = r
    ans = f"ERROR {cp.ERR_NAMES.get(rp[0], '?')}" if rt == cp.T_ERROR and rp else \
        f"{FRAME_NAMES.get(rt, hex(rt))} ({len(rp)} B)"
    if rt == cp.T_AUTH:
        ans += f" used={struct.unpack('>I', rp[8:12])[0]}"
    elif rt == cp.T_CONSUMED:
        ans += f" used={struct.unpack('>I', rp[:4])[0]}"
    req = FRAME_NAMES.get(t, hex(t))
    if t == cp.T_PROVISION:
        payload = payload[:8]                 # never print the key
    print(f"        {who:>8} <- {req} {payload.hex()[:32]}  ->  {ans}", flush=True)


@dataclass
class Result:
    attack: str
    profile: str
    outcome: str        # BROKEN: the attack worked. BLOCKED / DETECTED: it did not.
    evidence: str


# ---- targets: where the cartridge runs ------------------------------------------------

class SimTarget:
    """The C core (device.c + nv.c + cart.c) on the PC, with a 1 KB fake EEPROM; or, with
    storage="flash", built like the RP2040 image (nv_flash.c) on a 36 KB fake flash."""

    name = "sim"

    def __init__(self, profile: str, storage: str = "eeprom"):
        self.profile = profile
        self.layout = nvimage.LAYOUTS[storage]
        if storage == "flash":
            self.name = "sim, flash"
        self.lib = coresim.load_core(insecure=(profile == BASELINE), flash=(storage == "flash"))
        self.dev = coresim.CDevice(self.lib)

    def xfer(self, t: int, payload: bytes):
        r = self.dev.xfer(t, payload)
        trace("cart", t, payload, r)
        return r

    def fresh(self, cart_id: bytes, key: bytes) -> None:
        log(f"    erase {self.layout.what}, provision {cart_id.decode()} "
            f"({'global' if self.profile == BASELINE else 'diversified'} key)")
        self.dev = coresim.CDevice(self.lib)
        cp.Printer(self.xfer).provision(cart_id, key)
        self.dev.boot()                                   # firmware resets after PROVISIONED

    def read_storage(self) -> bytes:
        log(f"    read {self.layout.what} ({self.layout.size // 1024} KB)")
        return bytes(self.dev.ee.mem)

    def write_storage(self, image: bytes) -> None:
        log(f"    write {self.layout.what} ({self.layout.size // 1024} KB), cartridge reboots")
        self.dev.ee.mem[:] = image
        self.dev.boot()                                   # the board restarts after avrdude

    def reboot(self) -> None:
        self.dev.boot()


class BoardTarget:
    """The real cartridge: protocol over the USB-to-UART adapter, EEPROM through the
    bootloader on the board's own USB port (avrdude, AVR109 protocol)."""

    name = "board"
    layout = nvimage.EEPROM

    def __init__(self, profile: str, uart: str, usb: str, avrdude: str | None = None):
        from link import open_serial
        self.profile = profile
        self.usb = usb
        self.link = open_serial(uart)
        self.avrdude, self.avrdude_conf = find_avrdude(avrdude)

    def xfer(self, t: int, payload: bytes):
        r = self.link.xfer(t, payload)
        trace("board", t, payload, r)
        return r

    IMAGES = ("device_insecure", "device")          # what to flash for (baseline, secure)

    def fresh(self, cart_id: bytes, key: bytes) -> None:
        log(f"    erase {self.layout.what}, provision {cart_id.decode()} "
            f"({'global' if self.profile == BASELINE else 'diversified'} key)")
        self.write_storage(self.layout.blank())           # erase: the board boots unprovisioned
        cp.Printer(self.xfer).provision(cart_id, key)
        log("    provisioned; waiting for the board to reset")
        time.sleep(3.0)                                   # goodbye animation, reset, boot
        version, _ = cp.Printer(self.xfer).ping()
        log(f"    PING: firmware reports version {version} "
            f"({'insecure baseline' if version == 0 else 'secure design'})")
        want = 0 if self.profile == BASELINE else cp.VERSION
        if version != want:
            raise SystemExit(f"the board runs the {'baseline' if version == 0 else 'secure'} "
                             f"image, but --profile is {self.profile}: flash "
                             f"{self.IMAGES[self.profile != BASELINE]} first")

    def reboot(self) -> None:
        """Reading storage already reset the board (the bootloader exits into the app)."""

    def _avrdude(self, op: str, path: pathlib.Path) -> None:
        log(f"    reset board into bootloader via {self.usb} ...")
        port = enter_bootloader(self.usb)
        log(f"    bootloader on {port}; avrdude {'reading' if op == 'r' else 'writing'} EEPROM ...")
        t0 = time.monotonic()
        cmd = [self.avrdude, "-C", self.avrdude_conf, "-p", "atmega32u4", "-c", "avr109",
               "-P", port, "-b", "57600", "-q", "-q", "-U", f"eeprom:{op}:{path}:r"]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"avrdude failed:\n{r.stderr}")
        log(f"    avrdude done ({time.monotonic() - t0:.1f} s); board restarting (comet)")
        time.sleep(2.5)            # avrdude leaves the bootloader; the app boots (~0.6 s HMAC)

    def read_storage(self) -> bytes:
        log("    read EEPROM (1 KB) through the bootloader")
        with tempfile.TemporaryDirectory() as d:
            f = pathlib.Path(d) / "ee.bin"
            self._avrdude("r", f)
            return f.read_bytes().ljust(coresim.EE_SIZE, b"\xff")

    def write_storage(self, image: bytes) -> None:
        log("    write EEPROM (1 KB) through the bootloader")
        with tempfile.TemporaryDirectory() as d:
            f = pathlib.Path(d) / "ee.bin"
            f.write_bytes(image)
            self._avrdude("w", f)


# Where the RP2040 cartridge keeps its state: the top 64 KB of the Pico's 2 MB flash, of which
# nv_flash.c uses the first 36 KB. Must match CART_STORE_OFFSET in firmware-rp2040/CMakeLists.txt.
PICO_XIP_BASE = 0x10000000
PICO_STORE_OFFSET = 0x1F0000


class PicoTarget(BoardTarget):
    """The RP2040 cartridge (firmware-rp2040/): protocol over the same USB-to-UART adapter
    (Pico GP0/GP1), flash read and written in BOOTSEL mode with picotool. BOOTSEL is the
    RP2040's ROM bootloader: like the Caterina bootloader, anyone holding the board can enter
    it (button, or a 1200-baud touch on the USB port) and read or write all of flash."""

    name = "pico"
    layout = nvimage.FLASH
    IMAGES = ("cartridge_insecure.uf2", "cartridge.uf2")

    def __init__(self, profile: str, uart: str, usb: str | None = None,
                 picotool: str | None = None):
        from link import open_serial
        self.profile = profile
        self.usb = usb
        self.link = open_serial(uart)
        self.picotool = find_picotool(picotool)

    def _run(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        r = subprocess.run([self.picotool, *args], capture_output=True, text=True)
        if check and r.returncode != 0:
            raise RuntimeError(f"picotool {' '.join(args)} failed:\n{r.stdout}{r.stderr}")
        return r

    def _enter_bootsel(self, timeout: float = 10.0) -> None:
        if self.usb:
            log(f"    reset Pico into BOOTSEL via a 1200-baud touch on {self.usb} ...")
            touch_1200(self.usb)
        else:
            log("    reset Pico into BOOTSEL via picotool (USB reset interface) ...")
            self._run("reboot", "-f", "-u", check=False)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            time.sleep(0.3)
            if self._run("info", check=False).returncode == 0:
                return
        raise RuntimeError("the Pico did not appear in BOOTSEL mode (is picotool allowed to "
                           "use the device? on Linux see the udev rules in the README)")

    def _leave_bootsel(self) -> None:
        self._run("reboot")
        log("    picotool reboot: cartridge restarting")
        time.sleep(2.0)            # USB enumeration; boot itself takes a few ms

    def _range(self) -> tuple[str, str]:
        a = PICO_XIP_BASE + PICO_STORE_OFFSET
        return hex(a), hex(a + self.layout.size)

    def read_storage(self) -> bytes:
        log(f"    read flash ({self.layout.size // 1024} KB at {self._range()[0]}) in BOOTSEL")
        with tempfile.TemporaryDirectory() as d:
            f = pathlib.Path(d) / "store.bin"
            self._enter_bootsel()
            t0 = time.monotonic()
            self._run("save", "-r", *self._range(), str(f))
            log(f"    picotool save done ({time.monotonic() - t0:.1f} s)")
            self._leave_bootsel()
            return f.read_bytes()[:self.layout.size].ljust(self.layout.size, b"\xff")

    def write_storage(self, image: bytes) -> None:
        if len(image) != self.layout.size:
            raise ValueError(f"flash image must be {self.layout.size} bytes")
        log(f"    write flash ({self.layout.size // 1024} KB at {self._range()[0]}) in BOOTSEL")
        with tempfile.TemporaryDirectory() as d:
            f = pathlib.Path(d) / "store.bin"
            f.write_bytes(image)
            self._enter_bootsel()
            t0 = time.monotonic()
            self._run("load", "-v", str(f), "-t", "bin", "-o", self._range()[0])
            log(f"    picotool load + verify done ({time.monotonic() - t0:.1f} s)")
            self._leave_bootsel()


def touch_1200(port: str) -> None:
    """Open the app's USB serial port at 1200 baud: the Pico SDK's USB stdio reboots into
    BOOTSEL when the host sets that rate (PICO_STDIO_USB_RESET_MAGIC_BAUD_RATE)."""
    import serial
    try:
        s = serial.Serial(port, 1200)
        s.dtr = False
        s.close()
    except (OSError, serial.SerialException):
        pass                       # the port can vanish under us: that is the reset working


def find_picotool(explicit: str | None) -> str:
    """picotool from --picotool, the PATH, or the firmware-rp2040 build (the Pico SDK builds
    it there when none is installed)."""
    import shutil
    if explicit:
        return explicit
    found = shutil.which("picotool")
    if found:
        return found
    root = pathlib.Path(__file__).resolve().parents[1] / "firmware-rp2040" / "build"
    for c in sorted(root.glob("**/picotool/picotool*")):
        if c.is_file() and c.suffix in ("", ".exe"):
            return str(c)
    raise SystemExit("picotool not found: install it (https://github.com/raspberrypi/picotool) "
                     "or pass --picotool")


def find_avrdude(explicit: str | None) -> tuple[str, str]:
    """PlatformIO's avrdude and its config (installed by the first `pio run -e device`)."""
    pkg = pathlib.Path.home() / ".platformio" / "packages" / "tool-avrdude"
    exe = pathlib.Path(explicit) if explicit else pkg / ("avrdude.exe" if sys.platform == "win32" else "avrdude")
    conf = (exe.parent if explicit else pkg) / "avrdude.conf"
    if not exe.exists():
        raise SystemExit(f"avrdude not found at {exe}: build the firmware once with PlatformIO "
                         "or pass --avrdude")
    return str(exe), str(conf)


def enter_bootloader(app_port: str, timeout: float = 10.0) -> str:
    """Reset the board into the Caterina bootloader the way the Arduino uploader does: open
    the app's USB port at 1200 baud and drop DTR. The bootloader enumerates as a new USB
    device (on Windows usually a new COM number) for about 8 s. Returns its port."""
    import serial
    from serial.tools import list_ports
    before = {p.device for p in list_ports.comports()}
    s = serial.Serial(app_port, 1200)
    s.dtr = False
    s.close()
    deadline = time.monotonic() + timeout
    time.sleep(0.5)
    while time.monotonic() < deadline:
        for p in list_ports.comports():
            # Adafruit VID; 0x8011 is the running app, anything else is the bootloader
            if (p.vid == 0x239A and p.pid != 0x8011) or p.device not in before:
                time.sleep(1.0)        # let the OS finish setting the port up (Windows)
                return p.device
        time.sleep(0.1)
    raise RuntimeError(f"no bootloader port appeared after resetting {app_port}")


# ---- helpers --------------------------------------------------------------------------

def printer(target, *, ledger: bool = True, xfer=None) -> cp.Printer:
    """A printer configured for the target's build. The secure design's printer keeps a
    per-cartridge high-water mark; the baseline printer does not (flaw 4)."""
    base = target.profile == BASELINE
    return cp.Printer(xfer or target.xfer, baseline=base,
                      ledger=None if base or not ledger else {})


def cart_key(target, cart_id: bytes) -> bytes:
    """What the factory provisions: diversified key (secure) or the global key (baseline)."""
    return cp.global_key(cp.DEV_MASTER) if target.profile == BASELINE \
        else cp.diversify(cp.DEV_MASTER, cart_id)


def setup(target, used: int = 0) -> cp.Printer:
    target.fresh(cp.DEV_CART_ID, cart_key(target, cp.DEV_CART_ID))
    p = printer(target)
    if used:
        log(f"    genuine print job: {used} units")
        p.print_job(used)
    return p


def set_used_everywhere(image: bytes, used: int, layout=nvimage.EEPROM) -> bytes:
    """Edit the counter the way a refiller with a hex editor would (nvimage)."""
    return layout.set_used_everywhere(image, used)


class Emulator:
    """The attacker's own cartridge, written from the protocol spec (cart.h) in plain Python:
    it answers CHALLENGE with whatever identity, key and counter the attacker chose. Needs no
    C compiler, so the board run works on any PC."""

    def __init__(self, cart_id: bytes, key: bytes, used: int = 0, baseline: bool = False):
        self.cart_id, self.used, self.baseline = cart_id, used, baseline
        self.k_auth = cp.Keys.from_cart_key(key).auth

    def xfer(self, t: int, payload: bytes):
        if t == cp.T_PING:
            r = (cp.T_PONG, bytes([0 if self.baseline else cp.VERSION]) + self.cart_id)
        elif t == cp.T_CHALLENGE and len(payload) == cp.NONCE_LEN:
            used_b, nk = struct.pack(">I", self.used), secrets.token_bytes(cp.NONCE_LEN)
            bound = () if self.baseline else (payload,)
            t1 = cp.tag(self.k_auth, 1, *bound, self.cart_id, used_b, nk)
            r = (cp.T_AUTH, self.cart_id + used_b + nk + t1)
        else:
            r = (cp.T_ERROR, bytes([cp.E_UNKNOWN]))
        trace("emulator", t, payload, r)
        return r


# ---- the attacks ----------------------------------------------------------------------

def attack_replay(target) -> list[Result]:
    """Record one genuine print job on the wire, then serve the recording from an emulator
    to the same printer again and again. Success = the printer prints with a cartridge whose
    real counter never moves."""
    setup(target, used=100)
    log_ = []

    def tap(t, payload):
        r = target.xfer(t, payload)
        log_.append((t, r))
        return r

    victim = printer(target, xfer=tap)
    log("    record one genuine print job (10 units) off the wire")
    victim.print_job(10)                                   # the genuine job, recorded
    recorded = {t: r for t, r in log_}
    log(f"    recorded {len(log_)} replies: " + ", ".join(FRAME_NAMES[r[0]] for _, r in log_))

    def replayer(t, payload):
        r = recorded[t]
        trace("replayer", t, payload, r)
        return r

    victim.xfer = replayer                                 # cartridge swapped for the emulator
    log("    swap the cartridge for an emulator that replays the recording")
    jobs = 0
    try:
        for i in range(5):
            victim.print_job(10)
            jobs += 1
            log(f"    replayed job {i + 1}: printer ACCEPTED it and printed")
    except cp.AuthFailed as e:
        log(f"    replayed job {jobs + 1}: printer REJECTED it ({e})")
        return [Result("replay", target.profile, BLOCKED,
                       f"replayed AUTH rejected ({e}): the tag covers the printer's fresh nonce")]
    return [Result("replay", target.profile, BROKEN,
                   f"{jobs} print jobs accepted from one recorded transcript; the cartridge "
                   f"stays at used=110")]


def attack_clone(target) -> list[Result]:
    """Read the key out of one cartridge's storage (the bootloader allows it), then build
    cartridges with it: first a brand-new cart_id (a full cartridge), then a copy of the
    victim's own cart_id with a fresh counter."""
    p = setup(target, used=300)
    log(f"    attacker dumps the victim cartridge's {target.layout.what}")
    image = target.read_storage()
    stolen_id, stolen_key = image[ID_ADDR_CART], image[ID_ADDR_KEY]
    log(f"    stolen: cart_id {stolen_id.decode(errors='replace')}, key {stolen_key[:4].hex()}...")

    log("    emulator 1: brand-new cart_id CLONE001, stolen key, used=0")
    clone = Emulator(b"CLONE001", stolen_key, baseline=p.baseline)
    try:
        s = cp.Printer(clone.xfer, baseline=p.baseline, ledger=p.ledger).authenticate()
        return [Result("clone", target.profile, BROKEN,
                       f"new cart_id {s.cart_id.decode()} built from one stolen key accepted "
                       f"as genuine with used={s.used}: every cartridge in the line is cloneable")]
    except cp.AuthFailed as e:
        log(f"    printer REJECTED CLONE001 ({e})")

    log(f"    emulator 2: the victim's own cart_id {stolen_id.decode(errors='replace')}, used=0")
    twin = Emulator(stolen_id, stolen_key, baseline=p.baseline)   # same identity, used = 0
    try:
        cp.Printer(twin.xfer, baseline=p.baseline, ledger=p.ledger).authenticate()
        return [Result("clone", target.profile, BROKEN,
                       "a new cart_id failed, but a fresh copy of the victim's own identity "
                       "was accepted")]
    except cp.RollbackDetected as e:
        return [Result("clone", target.profile, BLOCKED,
                       "new cart_id rejected: keys are diversified per cartridge. Copy of the "
                       f"victim's own identity caught by the printer's ledger ({e})")]


def attack_tamper(target) -> list[Result]:
    """Dump the storage, set `used` to 0 in every counter record with a hex editor, write it
    back.

    The cartridge is used first until its storage has wrapped (EEPROM: 10 jobs round the
    8-slot ring; flash: 130 jobs round the 128-page log, which erases the first sector again),
    so no record from provisioning (a genuine used=0) is left: then the only thing standing
    between the edit and a refill is the record MAC. (With that record still present, the
    cartridge falls back to it: that is a rollback, see attack_rollback.) The printer here
    keeps no ledger, so the result is the cartridge's own defence."""
    p = setup(target)
    jobs = 10 if target.layout is nvimage.EEPROM else 130
    units = 640 // jobs
    total = jobs * units
    log(f"    use the cartridge: {jobs} print jobs x {units} units (used={total}, "
        f"the {target.layout.what} counter wraps)")
    for _ in range(jobs):
        p.print_job(units)
    p.ledger = None
    log("    printer ledger OFF: this tests the cartridge's own defence")
    original = target.read_storage()
    n_rec = len(target.layout.records(original, b""))
    log(f"    hex-edit: used=0 in all {n_rec} counter records (tags left as they are)")
    target.write_storage(target.layout.set_used_everywhere(original, 0))
    try:
        log("    printer authenticates the edited cartridge")
        s = p.authenticate()
        log(f"    cartridge answered: GENUINE, used={s.used}")
        outcome = (BROKEN, f"cartridge refilled from used={total} to used={s.used}") \
            if s.used < total else (BLOCKED, f"edit ignored, used={s.used}")
    except cp.CartError as e:
        log(f"    cartridge answered: {e}")
        outcome = (BLOCKED, f"no counter record verifies: device refuses to work ({e}); "
                            "fail closed, an edited counter is never a refill")
    except cp.RollbackDetected as e:
        outcome = (DETECTED, f"printer ledger: {e}")
    finally:
        log(f"    restore the original {target.layout.what} image")
        target.write_storage(original)
    return [Result("tamper", target.profile, *outcome)]


def attack_rollback(target) -> list[Result]:
    """Image the storage while the cartridge is fuller, use it, then write the old genuine
    image back. Every record in it has a valid MAC: only a memory of the past can catch it.
    Run twice on the secure build: with the printer's ledger, and without it."""
    out = []
    for with_ledger in ([True, False] if target.profile == SECURE else [False]):
        setup(target)
        p = printer(target, ledger=with_ledger)
        log(f"    printer ledger {'ON' if p.ledger is not None else 'OFF'}")
        log(f"    print 200 units, then image the {target.layout.what} (snapshot at used=200)")
        p.print_job(200)
        snapshot = target.read_storage()                   # used = 200
        log("    print 700 more units (used=900, nearly empty)")
        p.print_job(700)                                   # used = 900, nearly empty
        log("    write the old snapshot back")
        target.write_storage(snapshot)
        log("    printer authenticates the rolled-back cartridge")
        label = "rollback" if with_ledger or target.profile == BASELINE else "rollback (no ledger)"
        try:
            s = p.authenticate()
            note = "" if target.profile == BASELINE else \
                " (known limit: a MAC proves who wrote a record, not when)"
            out.append(Result(label, target.profile, BROKEN,
                              f"counter rolled back from used=900 to used={s.used}{note}"))
        except cp.RollbackDetected as e:
            out.append(Result(label, target.profile, DETECTED,
                              f"printer refused the cartridge: {e}. The cartridge itself "
                              "cannot tell; a different printer would accept it"))
    return out


ATTACKS = {"replay": attack_replay, "clone": attack_clone, "tamper": attack_tamper,
           "rollback": attack_rollback}


def run(target, names=tuple(ATTACKS)) -> list[Result]:
    results = []
    for n in names:
        log(f"\n== {n} vs the {target.profile} build ({target.name}) ==")
        for r in ATTACKS[n](target):
            log(f"  => {r.attack}: {r.outcome}. {r.evidence}")
            results.append(r)
    return results


def table(results: list[Result]) -> str:
    rows = ["| Attack | Build | Outcome | Evidence |", "|---|---|---|---|"]
    rows += [f"| {r.attack} | {r.profile} | **{r.outcome}** | {r.evidence} |" for r in results]
    return "\n".join(rows)


def make_target(a, profile: str):
    """The target named on the command line (shared by attacks.py and stress.py)."""
    if a.target == "sim":
        return SimTarget(profile, a.storage)
    if a.target == "board":
        return BoardTarget(profile, a.uart, a.usb, a.avrdude)
    return PicoTarget(profile, a.uart, a.usb, a.picotool)


def add_target_args(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--target", choices=["sim", "board", "pico"], default="sim",
                    help="sim: the C core on this PC; board: ATmega32u4; pico: RP2040")
    ap.add_argument("--storage", choices=list(nvimage.LAYOUTS), default="eeprom",
                    help="sim: storage backend to build the core with (flash = the RP2040's)")
    ap.add_argument("--uart", help="board/pico: the USB-to-UART adapter's port (protocol)")
    ap.add_argument("--usb", help="board: the board's own USB port (bootloader, EEPROM). "
                    "pico (optional): its USB port, for a 1200-baud reset into BOOTSEL; "
                    "without it picotool resets the Pico itself")
    ap.add_argument("--avrdude", help="board: path to avrdude (default: PlatformIO's)")
    ap.add_argument("--picotool", help="pico: path to picotool (default: PATH or the build)")


def check_target_args(ap: argparse.ArgumentParser, a) -> None:
    if a.target == "board" and not (a.uart and a.usb):
        ap.error("--target board needs --uart and --usb")
    if a.target == "pico" and not a.uart:
        ap.error("--target pico needs --uart")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    add_target_args(ap)
    ap.add_argument("--profile", choices=[BASELINE, SECURE, "both"], default="both")
    ap.add_argument("--only", nargs="+", choices=list(ATTACKS), default=list(ATTACKS))
    ap.add_argument("--out", help="also write the results table (markdown) to this file")
    ap.add_argument("-v", "--verbose", action="store_true", help="also show every frame on the wire")
    ap.add_argument("-q", "--quiet", action="store_true", help="only print the results table")
    a = ap.parse_args()
    global VERBOSE
    VERBOSE = 0 if a.quiet else 2 if a.verbose else 1

    profiles = [BASELINE, SECURE] if a.profile == "both" else [a.profile]
    check_target_args(ap, a)
    if a.target != "sim" and len(profiles) != 1:
        ap.error(f"--target {a.target} needs one --profile (flash that image first)")
    results = []
    for prof in profiles:
        results += run(make_target(a, prof), a.only)
    md = table(results)
    log("\n== results ==")
    print(md)
    if a.out:
        where = a.target + (f", {a.storage}" if a.target == "sim" else "")
        pathlib.Path(a.out).write_text(f"Target: {where}\n\n{md}\n")
    # Exit status: 0 only if the baseline fell to everything and the secure build to nothing
    # it claims to stop (the no-ledger rollback is the documented limit, expected BROKEN).
    bad = [r for r in results if (r.profile == BASELINE) != (r.outcome == BROKEN)
           and r.attack != "rollback (no ledger)"]
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
