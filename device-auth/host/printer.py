#!/usr/bin/env python3
"""printer.py - the "printer": talks to the cartridge over the USB-to-UART adapter.

    python host/printer.py --port /dev/ttyUSB0 provision CartDev1   # once per new board
    python host/printer.py --port /dev/ttyUSB0 ping
    python host/printer.py --port /dev/ttyUSB0 auth
    python host/printer.py --port /dev/ttyUSB0 print 5          # spend 5 units
    python host/printer.py --port /dev/ttyUSB0 loop 100         # 100 print jobs, report timing

Port names: Linux /dev/ttyUSB0 (FTDI/CP210x) or /dev/ttyACM*, macOS /dev/cu.usbserial-*,
Windows COM5. Pick the ADAPTER's port, not the Circuit Playground's own USB port.
List them with:  python -m serial.tools.list_ports -v
"""
from __future__ import annotations

import argparse
import sys
import time

import cartproto as cp
from link import open_serial


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", required=True)
    ap.add_argument("--baud", type=int, default=38400)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("provision", help="write cart_id + diversified dev key (blank board only)"
                   ).add_argument("cart_id", help="exactly 8 ASCII characters, e.g. CartDev1")
    sub.add_parser("ping")
    sub.add_parser("auth")
    sub.add_parser("print").add_argument("units", type=int)
    sub.add_parser("loop").add_argument("n", type=int)
    a = ap.parse_args()

    link = open_serial(a.port, a.baud)
    p = cp.Printer(link.xfer)
    try:
        if a.cmd == "provision":
            cid = a.cart_id.encode()
            if len(cid) != cp.ID_LEN:
                print("cart_id must be exactly 8 ASCII characters")
                return 1
            p.provision(cid, cp.diversify(p.master, cid))
            print(f"PROVISIONED cart_id={cid.hex()} ({a.cart_id}); the board is resetting")
            time.sleep(2.0)                    # watchdog reset + ~0.6 s boot
            s = p.authenticate()
            print(f"GENUINE cart_id={s.cart_id.hex()} used={s.used}/{cp.CAPACITY}")
        elif a.cmd == "ping":
            ver, cid = p.ping()
            print(f"PONG version={ver} cart_id={cid.hex()} ({cid.decode(errors='replace')})")
        elif a.cmd == "auth":
            s = p.authenticate()
            print(f"GENUINE cart_id={s.cart_id.hex()} used={s.used}/{cp.CAPACITY} Nk={s.nk.hex()}")
        elif a.cmd == "print":
            print(f"OK used={p.print_job(a.units)}/{cp.CAPACITY}")
        elif a.cmd == "loop":
            t0 = time.monotonic()
            for i in range(a.n):
                used = p.print_job(1)
            dt = time.monotonic() - t0
            print(f"{a.n} jobs in {dt:.2f}s ({1000 * dt / a.n:.0f} ms/job), used={used}, "
                  f"timeouts={link.timeouts}")
    except cp.AuthFailed as e:
        print(f"REJECTED: not a genuine cartridge ({e})")
        return 2
    except (cp.CartError, cp.ProtocolError, cp.LinkTimeout) as e:
        print(f"ERROR: {e}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
