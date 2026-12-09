#!/usr/bin/env python3
"""attacks.py - M5 attack suite: replay, clone, tamper and rollback, each run against the
deliberately insecure BASELINE and against the real design, on the simulated C core or on
the board.

    python host/attacks.py                                   # simulated, both builds
    python host/attacks.py --target board --uart COM9 --usb COM7 --profile baseline
    python host/attacks.py --target board --uart COM9 --usb COM7 --profile secure

On the board, flash the matching image first (pio run -e device_insecure / device -t upload).
EEPROM is read and written through the Caterina bootloader with avrdude, which is exactly
what an attacker holding the cartridge can do. Each attack starts from a freshly erased and
provisioned cartridge, so THE BOARD'S EEPROM IS WIPED (re-provision it afterwards).

The attacker model (README "Threat model"): the attacker has the cartridge in hand (can read
and write its EEPROM through the bootloader), can record and inject anything on the UART,
and can build an emulator. They do not have the printer's master secret.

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

BASELINE, SECURE = "baseline", "secure"
BROKEN, BLOCKED, DETECTED = "BROKEN", "BLOCKED", "DETECTED"
ID_ADDR_KEY = slice(12, 44)          # nv.h identity block: magic(4) | cart_id(8) | key(32) | crc
ID_ADDR_CART = slice(4, 12)


@dataclass
class Result:
    attack: str
    profile: str
    outcome: str        # BROKEN: the attack worked. BLOCKED / DETECTED: it did not.
    evidence: str


# ---- targets: where the cartridge runs ------------------------------------------------

class SimTarget:
    """The C core (device.c + nv.c + cart.c) on the PC, with a 1 KB fake EEPROM."""

    name = "sim"

    def __init__(self, profile: str):
        self.profile = profile
        self.lib = coresim.load_core(insecure=(profile == BASELINE))
        self.dev = coresim.CDevice(self.lib)

    def xfer(self, t: int, payload: bytes):
        return self.dev.xfer(t, payload)

    def fresh(self, cart_id: bytes, key: bytes) -> None:
        self.dev = coresim.CDevice(self.lib)
        cp.Printer(self.xfer).provision(cart_id, key)
        self.dev.boot()                                   # firmware resets after PROVISIONED

    def read_eeprom(self) -> bytes:
        return bytes(self.dev.ee.mem)

    def write_eeprom(self, image: bytes) -> None:
        self.dev.ee.mem[:] = image
        self.dev.boot()                                   # the board restarts after avrdude


class BoardTarget:
    """The real cartridge: protocol over the USB-to-UART adapter, EEPROM through the
    bootloader on the board's own USB port (avrdude, AVR109 protocol)."""

    name = "board"

    def __init__(self, profile: str, uart: str, usb: str, avrdude: str | None = None):
        from link import open_serial
        self.profile = profile
        self.usb = usb
        self.link = open_serial(uart)
        self.avrdude, self.avrdude_conf = find_avrdude(avrdude)

    def xfer(self, t: int, payload: bytes):
        return self.link.xfer(t, payload)

    def fresh(self, cart_id: bytes, key: bytes) -> None:
        self.write_eeprom(b"\xff" * coresim.EE_SIZE)      # erase: the board boots unprovisioned
        cp.Printer(self.xfer).provision(cart_id, key)
        time.sleep(3.0)                                   # goodbye animation, reset, boot
        version, _ = cp.Printer(self.xfer).ping()
        want = 0 if self.profile == BASELINE else cp.VERSION
        if version != want:
            raise SystemExit(f"the board runs the {'baseline' if version == 0 else 'secure'} "
                             f"image, but --profile is {self.profile}: flash "
                             f"{'device_insecure' if self.profile == BASELINE else 'device'} first")

    def _avrdude(self, op: str, path: pathlib.Path) -> None:
        port = enter_bootloader(self.usb)
        cmd = [self.avrdude, "-C", self.avrdude_conf, "-p", "atmega32u4", "-c", "avr109",
               "-P", port, "-b", "57600", "-q", "-q", "-U", f"eeprom:{op}:{path}:r"]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"avrdude failed:\n{r.stderr}")
        time.sleep(2.5)            # avrdude leaves the bootloader; the app boots (~0.6 s HMAC)

    def read_eeprom(self) -> bytes:
        with tempfile.TemporaryDirectory() as d:
            f = pathlib.Path(d) / "ee.bin"
            self._avrdude("r", f)
            return f.read_bytes().ljust(coresim.EE_SIZE, b"\xff")

    def write_eeprom(self, image: bytes) -> None:
        with tempfile.TemporaryDirectory() as d:
            f = pathlib.Path(d) / "ee.bin"
            f.write_bytes(image)
            self._avrdude("w", f)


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
        p.print_job(used)
    return p


def set_used_everywhere(image: bytes, used: int) -> bytes:
    """Edit the counter the way a refiller with a hex editor would: put `used` into every ring
    record and leave everything else (including the 16-byte tags) alone. No key needed."""
    img = bytearray(image)
    for slot in range(cp.NV_SLOTS):
        a = cp.NV_RING_ADDR + slot * cp.NV_SLOT_SIZE
        img[a + 4:a + 8] = struct.pack(">I", used)
    return bytes(img)


class Emulator:
    """The attacker's own cartridge, written from the protocol spec (cart.h) in plain Python:
    it answers CHALLENGE with whatever identity, key and counter the attacker chose. Needs no
    C compiler, so the board run works on any PC."""

    def __init__(self, cart_id: bytes, key: bytes, used: int = 0, baseline: bool = False):
        self.cart_id, self.used, self.baseline = cart_id, used, baseline
        self.k_auth = cp.Keys.from_cart_key(key).auth

    def xfer(self, t: int, payload: bytes):
        if t == cp.T_PING:
            return cp.T_PONG, bytes([0 if self.baseline else cp.VERSION]) + self.cart_id
        if t == cp.T_CHALLENGE and len(payload) == cp.NONCE_LEN:
            used_b, nk = struct.pack(">I", self.used), secrets.token_bytes(cp.NONCE_LEN)
            bound = () if self.baseline else (payload,)
            t1 = cp.tag(self.k_auth, 1, *bound, self.cart_id, used_b, nk)
            return cp.T_AUTH, self.cart_id + used_b + nk + t1
        return cp.T_ERROR, bytes([cp.E_UNKNOWN])


# ---- the attacks ----------------------------------------------------------------------

def attack_replay(target) -> list[Result]:
    """Record one genuine print job on the wire, then serve the recording from an emulator
    to the same printer again and again. Success = the printer prints with a cartridge whose
    real counter never moves."""
    setup(target, used=100)
    log = []

    def tap(t, payload):
        r = target.xfer(t, payload)
        log.append((t, r))
        return r

    victim = printer(target, xfer=tap)
    victim.print_job(10)                                   # the genuine job, recorded
    recorded = {t: r for t, r in log}
    victim.xfer = lambda t, payload: recorded[t]           # cartridge swapped for the emulator
    jobs = 0
    try:
        for _ in range(5):
            victim.print_job(10)
            jobs += 1
    except cp.AuthFailed as e:
        return [Result("replay", target.profile, BLOCKED,
                       f"replayed AUTH rejected ({e}): the tag covers the printer's fresh nonce")]
    return [Result("replay", target.profile, BROKEN,
                   f"{jobs} print jobs accepted from one recorded transcript; the cartridge "
                   f"stays at used=110")]


def attack_clone(target) -> list[Result]:
    """Read the key out of one cartridge's EEPROM (the bootloader allows it), then build
    cartridges with it: first a brand-new cart_id (a full cartridge), then a copy of the
    victim's own cart_id with a fresh counter."""
    p = setup(target, used=300)
    image = target.read_eeprom()
    stolen_id, stolen_key = image[ID_ADDR_CART], image[ID_ADDR_KEY]

    clone = Emulator(b"CLONE001", stolen_key, baseline=p.baseline)
    try:
        s = cp.Printer(clone.xfer, baseline=p.baseline, ledger=p.ledger).authenticate()
        return [Result("clone", target.profile, BROKEN,
                       f"new cart_id {s.cart_id.decode()} built from one stolen key accepted "
                       f"as genuine with used={s.used}: every cartridge in the line is cloneable")]
    except cp.AuthFailed:
        pass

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
    """Dump EEPROM, set `used` to 0 in every counter record with a hex editor, write it back.

    The cartridge is used over 10 print jobs first, so the 8-slot ring has wrapped and no
    record from provisioning (a genuine used=0) is left: then the only thing standing between
    the edit and a refill is the record MAC. (With that record still present, the cartridge
    falls back to it: that is a rollback, see attack_rollback.) The printer here keeps no
    ledger, so the result is the cartridge's own defence."""
    p = setup(target)
    for _ in range(10):
        p.print_job(64)                                    # used = 640, ring wrapped
    p.ledger = None
    original = target.read_eeprom()
    target.write_eeprom(set_used_everywhere(original, 0))
    try:
        s = p.authenticate()
        outcome = (BROKEN, f"cartridge refilled from used=640 to used={s.used}") if s.used < 640 \
            else (BLOCKED, f"edit ignored, used={s.used}")
    except cp.CartError as e:
        outcome = (BLOCKED, f"no counter record verifies: device refuses to work ({e}); "
                            "fail closed, an edited counter is never a refill")
    except cp.RollbackDetected as e:
        outcome = (DETECTED, f"printer ledger: {e}")
    finally:
        target.write_eeprom(original)
    return [Result("tamper", target.profile, *outcome)]


def attack_rollback(target) -> list[Result]:
    """Image the EEPROM while the cartridge is fuller, use it, then write the old genuine
    image back. Every record in it has a valid MAC: only a memory of the past can catch it.
    Run twice on the secure build: with the printer's ledger, and without it."""
    out = []
    for with_ledger in ([True, False] if target.profile == SECURE else [False]):
        setup(target)
        p = printer(target, ledger=with_ledger)
        p.print_job(200)
        snapshot = target.read_eeprom()                    # used = 200
        p.print_job(700)                                   # used = 900, nearly empty
        target.write_eeprom(snapshot)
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
        results += ATTACKS[n](target)
    return results


def table(results: list[Result]) -> str:
    rows = ["| Attack | Build | Outcome | Evidence |", "|---|---|---|---|"]
    rows += [f"| {r.attack} | {r.profile} | **{r.outcome}** | {r.evidence} |" for r in results]
    return "\n".join(rows)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", choices=["sim", "board"], default="sim")
    ap.add_argument("--profile", choices=[BASELINE, SECURE, "both"], default="both")
    ap.add_argument("--uart", help="board: the USB-to-UART adapter's port (protocol)")
    ap.add_argument("--usb", help="board: the board's own USB port (bootloader, EEPROM access)")
    ap.add_argument("--avrdude", help="path to avrdude (default: PlatformIO's)")
    ap.add_argument("--only", nargs="+", choices=list(ATTACKS), default=list(ATTACKS))
    ap.add_argument("--out", help="also write the results table (markdown) to this file")
    a = ap.parse_args()

    profiles = [BASELINE, SECURE] if a.profile == "both" else [a.profile]
    if a.target == "board" and (len(profiles) != 1 or not (a.uart and a.usb)):
        ap.error("--target board needs --uart, --usb and one --profile (flash that image first)")
    results = []
    for prof in profiles:
        t = SimTarget(prof) if a.target == "sim" else BoardTarget(prof, a.uart, a.usb, a.avrdude)
        results += run(t, a.only)
    md = table(results)
    print(md)
    if a.out:
        pathlib.Path(a.out).write_text(f"Target: {a.target}\n\n{md}\n")
    # Exit status: 0 only if the baseline fell to everything and the secure build to nothing
    # it claims to stop (the no-ledger rollback is the documented limit, expected BROKEN).
    bad = [r for r in results if (r.profile == BASELINE) != (r.outcome == BROKEN)
           and r.attack != "rollback (no ledger)"]
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
