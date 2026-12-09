#!/usr/bin/env python3
"""stress.py - 1,000 authenticated print jobs, a reset and an EEPROM audit every 100.

    python host/stress.py                                       # simulated cartridge (~2 s)
    python host/stress.py --target board --uart COM9 --usb COM7  # the board (~6 min)

Starts from a freshly erased cartridge provisioned as CartDev1 (used = 0) and runs full
print jobs of 1 unit (CHALLENGE -> AUTH -> CONSUME -> CONSUMED, every tag verified) until the
cartridge is exactly empty. Checked on every job:

  * the job succeeds and the counter moves by exactly 1 (printer.py's own checks, plus here);
  * no link timeout or retry was needed;
  * the cartridge nonce Nk was never seen before (over all jobs and all resets).

Every --check-every jobs (default 100) the EEPROM is dumped through the bootloader, which
also resets the board, and audited with an independent Python implementation of nv.c's
record format: the newest record with a valid MAC must hold the expected `used`, and the boot
count must have gone up by exactly one per reset. Then a genuine AUTH must report the same
`used`: the counter survived the reset.

At the end the cartridge holds used = 1000, and one more job must be refused with
ERROR RANGE (and change nothing). Then, unless --keep, the board is erased and provisioned
again as CartDev1 (used = 0), ready for normal use.

THE BOARD'S EEPROM IS WIPED at the start (as in attacks.py). Close any serial monitor on the
board's USB port first. Wear: 1,000 commits over 8 ring slots is ~125 writes per cell, out
of ~100,000.
"""
from __future__ import annotations

import argparse
import pathlib
import statistics
import struct
import sys
import time

import attacks as atk
import cartproto as cp


def audit(image: bytes, k_store: bytes) -> tuple[int, int, int]:
    """(seq, used, boot) of the newest record whose MAC verifies, or raise."""
    best = None
    for slot in range(cp.NV_SLOTS):
        a = cp.NV_RING_ADDR + slot * cp.NV_SLOT_SIZE
        rec = image[a:a + cp.NV_REC_LEN]
        seq, used, boot = struct.unpack(">III", rec[:12])
        if cp.nv_record(k_store, seq, used, boot) == (slot, rec):
            if best is None or seq > best[0]:
                best = (seq, used, boot)
    if best is None:
        raise AssertionError("no counter record in the EEPROM dump verifies")
    return best


def run(target, n: int, check_every: int, log=print) -> dict:
    cart_id = cp.DEV_CART_ID
    key = cp.diversify(cp.DEV_MASTER, cart_id)
    k_store = cp.Keys.from_cart_key(key).store
    target.fresh(cart_id, key)
    ledger: dict = {}
    p = cp.Printer(target.xfer, ledger=ledger)
    link = getattr(target, "link", None)

    seen_nk: set[bytes] = set()
    real_auth = p.authenticate

    def auth_and_record(*a, **kw):          # every session's Nk, including recovery re-auths
        s = real_auth(*a, **kw)
        if s.nk in seen_nk:
            raise AssertionError(f"cartridge nonce repeated: {s.nk.hex()}")
        seen_nk.add(s.nk)
        return s

    p.authenticate = auth_and_record

    lat, resets, boots = [], 0, []
    boots.append(audit(target.read_eeprom(), k_store)[2])
    _reboot(target)
    t0 = time.monotonic()
    for i in range(1, n + 1):
        t = time.monotonic()
        used = p.print_job(1)
        lat.append(time.monotonic() - t)
        if used != i:
            raise AssertionError(f"job {i}: used={used}, expected {i}")
        if link is not None and link.timeouts:
            raise AssertionError(f"job {i}: {link.timeouts} link timeout(s)")
        if check_every and i % check_every == 0:
            seq, ee_used, boot = audit(target.read_eeprom(), k_store)
            _reboot(target)
            resets += 1
            if ee_used != i:
                raise AssertionError(f"after job {i}: EEPROM says used={ee_used}")
            if boot != boots[-1] + 1:
                raise AssertionError(f"after job {i}: boot count {boots[-1]} -> {boot}, expected +1")
            boots.append(boot)
            s = p.authenticate()
            if s.used != i:
                raise AssertionError(f"after reset {resets}: AUTH says used={s.used}, expected {i}")
            log(f"  job {i:4d}: used={i}, EEPROM record seq={seq} boot={boot}, "
                f"reset + AUTH ok, median {1000 * statistics.median(lat):.0f} ms/job")
    dt = time.monotonic() - t0

    try:
        p.print_job(1)
        raise AssertionError("an empty cartridge accepted another job")
    except cp.CartError as e:
        if e.code != cp.E_RANGE:
            raise
    final = p.authenticate().used
    if final != n:
        raise AssertionError(f"refused job changed the counter: used={final}")
    lat_ms = sorted(1000 * x for x in lat)
    return {"jobs": n, "used": final, "resets": resets, "boots": boots, "nonces": len(seen_nk),
            "seconds": dt, "ms_min": lat_ms[0], "ms_median": statistics.median(lat_ms),
            "ms_p99": lat_ms[int(0.99 * (len(lat_ms) - 1))], "ms_max": lat_ms[-1],
            "timeouts": link.timeouts if link is not None else 0}


def _reboot(target) -> None:
    """The board resets when avrdude leaves the bootloader; the simulator needs telling."""
    if isinstance(target, atk.SimTarget):
        target.dev.boot()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", choices=["sim", "board"], default="sim")
    ap.add_argument("--uart", help="board: the USB-to-UART adapter's port (protocol)")
    ap.add_argument("--usb", help="board: the board's own USB port (bootloader, EEPROM)")
    ap.add_argument("--avrdude", help="path to avrdude (default: PlatformIO's)")
    ap.add_argument("-n", type=int, default=cp.CAPACITY, help="print jobs (default: until empty)")
    ap.add_argument("--check-every", type=int, default=100)
    ap.add_argument("--keep", action="store_true", help="board: leave it empty (used=1000)")
    ap.add_argument("--out", help="also write the report (markdown) to this file")
    a = ap.parse_args()
    if a.n != cp.CAPACITY:
        ap.error("the end-of-cartridge check needs -n equal to the capacity (1000)")
    if a.target == "board" and not (a.uart and a.usb):
        ap.error("--target board needs --uart and --usb")

    target = atk.SimTarget(atk.SECURE) if a.target == "sim" else \
        atk.BoardTarget(atk.SECURE, a.uart, a.usb, a.avrdude)
    try:
        r = run(target, a.n, a.check_every)
        ok, why = True, ""
    except (AssertionError, cp.CartError, cp.ProtocolError, cp.AuthFailed, cp.LinkTimeout) as e:
        ok, why, r = False, str(e), None
    finally:
        if a.target == "board" and not a.keep:
            target.fresh(cp.DEV_CART_ID, cp.diversify(cp.DEV_MASTER, cp.DEV_CART_ID))
            print("board erased and provisioned again as CartDev1 (used=0)")

    if not ok:
        md = f"Target: {a.target}\n\n**FAIL**: {why}"
    else:
        md = "\n".join([
            f"Target: {a.target}", "",
            "| Check | Result |", "|---|---|",
            f"| Authenticated print jobs | {r['jobs']} of {r['jobs']} succeeded, counter +1 each |",
            f"| Link timeouts / retries | {r['timeouts']} |",
            f"| Resets with EEPROM audit | {r['resets']}: newest MAC-valid record matched every time, "
            f"boot count {r['boots'][0]} -> {r['boots'][-1]} (+1 per reset) |",
            f"| Counter after each reset | matched (AUTH) |",
            f"| Cartridge nonces | {r['nonces']} sessions, {r['nonces']} distinct |",
            f"| Job 1001 on the empty cartridge | refused with ERROR RANGE, used stays {r['used']} |",
            f"| Time per job (ms) | min {r['ms_min']:.0f}, median {r['ms_median']:.0f}, "
            f"p99 {r['ms_p99']:.0f}, max {r['ms_max']:.0f} |",
            f"| Total | {r['seconds']:.1f} s |",
            "", "**PASS**"])
    print(md)
    if a.out:
        pathlib.Path(a.out).write_text(md + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
