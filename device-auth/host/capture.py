#!/usr/bin/env python3
"""capture.py - drive the four H5 scenarios while a logic analyzer records the UART (M7).

    python host/capture.py --uart COM9 --out h5.json              # the board, analyzer recording
    python host/la_decode.py capture.csv --expect h5.json --out h5_report.md

    python host/capture.py --target sim --out h5.json --wave sim.csv   # rehearsal, no hardware
    python host/la_decode.py sim.csv --expect h5.json

Scenarios (TEST_PLAN.md H5), each separated by 300 ms of idle line so they stand apart on the
analyzer's screen:

    ping      PING -> PONG
    job       CHALLENGE -> AUTH, CONSUME(1) -> CONSUMED          (spends 1 unit)
    replay    the job's CONSUME bytes sent again -> ERROR NO_SESSION
    framing   a PING with its last CRC byte flipped -> no reply; then a genuine PING -> PONG

Every byte the printer sends and receives is written to the --out transcript, so la_decode.py
can check that the analyzer saw exactly those bytes on the wire. The cartridge must be the
design image (PONG version 1), provisioned from DEV_MASTER (printer.py provision CartDev1).

--target sim runs the same scenarios against the real C core (coresim.CFirmware) and, with
--wave, writes a synthetic capture (Saleae-style CSV, or VCD if the name ends in .vcd) with the
cartridge's measured compute times from PROTOCOL.md §4, so the decoder can be tried before the
bench session. The synthetic wave is not evidence of anything about the board.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cartproto as cp  # noqa: E402
import devproto as dp   # noqa: E402
from link import Link   # noqa: E402

GAP = 0.3                                   # idle line between scenarios
BAD_PING = bytearray(dp.encode(cp.T_PING))
BAD_PING[-1] ^= 0x01                        # a5 00 00 1d 0e: CRC error, no reply allowed
BAD_PING = bytes(BAD_PING)


class RecordingPort:
    """Wraps a serial port; records each write (one request) and what is read back after it."""

    def __init__(self, port):
        self.port = port
        self.scenario = ""
        self.exchanges: list[dict] = []
        self.t0 = time.monotonic()

    def write(self, data: bytes):
        self.exchanges.append({"scenario": self.scenario, "t": round(time.monotonic() - self.t0, 4),
                               "request": data.hex(" "), "reply": ""})
        return self.port.write(data)

    def read(self, n: int) -> bytes:
        b = self.port.read(n)
        if b and self.exchanges:
            e = self.exchanges[-1]
            e["reply"] = (e["reply"] + " " + b.hex(" ")).strip()
        return b

    def reset_input_buffer(self) -> None:
        self.port.reset_input_buffer()


class SimPort:
    """The C core behind a port interface: bytes written go through main.cpp's receive loop."""

    def __init__(self):
        import coresim
        lib = coresim.load_core()
        dev = coresim.CDevice(lib, c_heap=True)
        p = cp.Printer(dev.xfer)
        p.provision(cp.DEV_CART_ID, p.cart_key(cp.DEV_CART_ID))
        dev.boot()
        self.fw = coresim.CFirmware(lib, dev)
        self.pending = b""

    def write(self, data: bytes):
        self.pending += self.fw.rx(data)
        return len(data)

    def read(self, n: int) -> bytes:
        out, self.pending = self.pending[:n], self.pending[n:]
        if not out:
            self.fw.idle(20)
            time.sleep(0.001)
        return out

    def reset_input_buffer(self) -> None:
        self.pending = b""


def listen(port, seconds: float) -> bytes:
    got, end = b"", time.monotonic() + seconds
    while time.monotonic() < end:
        got += port.read(64)
    return got


def run(rec: RecordingPort, link: Link, idle) -> list[str]:
    """The four scenarios. Returns a list of problems seen from the printer's side."""
    p = cp.Printer(link.xfer)
    problems = []

    rec.scenario = "ping"
    ver, cid = p.ping()
    if ver != cp.VERSION:
        problems.append(f"PONG version {ver}: flash the design image (pio run -e device)")
    idle(GAP)

    rec.scenario = "job"
    s = p.authenticate()
    req = cp.Printer.consume_request(s, 1)
    used = p.consume(s, 1)
    idle(GAP)

    rec.scenario = "replay"
    rt, rp = link.xfer(cp.T_CONSUME, req)
    if (rt, rp) != (cp.T_ERROR, bytes([cp.E_NO_SESSION])):
        problems.append(f"replayed CONSUME answered {rt:#04x} {rp.hex()} (expected ERROR NO_SESSION)")
    idle(GAP)

    rec.scenario = "framing"
    rec.reset_input_buffer()
    rec.write(BAD_PING)
    if listen(rec, 0.5):
        problems.append("the cartridge answered a frame with a bad CRC")
    p.ping()

    print(f"cartridge {cid.decode(errors='replace')}, version {ver}, used {s.used} -> {used}")
    return problems


def synth(exchanges: list[dict], path: pathlib.Path) -> None:
    """A synthetic two-channel capture of the transcript (rehearsal only)."""
    import la_decode as la
    compute = {cp.T_AUTH: 0.118, cp.T_CONSUMED: 0.095 + 28 * 0.0034}   # PROTOCOL §4
    p2c, c2p = [], []
    t = 0.010
    cart_baud = 8e6 / (8 * 26)                        # U2X, UBRR = 25: 38461.5 baud
    for i, e in enumerate(exchanges):
        req, rep = bytes.fromhex(e["request"]), bytes.fromhex(e["reply"])
        p2c.append((t, req))
        t += len(req) * 10 / la.BAUD
        if rep:
            t += compute.get(rep[1], 0.0005)
            c2p.append((t, rep))
            t += len(rep) * 10 / cart_baud
        nxt = exchanges[i + 1] if i + 1 < len(exchanges) else None
        t += GAP if nxt and nxt["scenario"] != e["scenario"] else (0.5 if not rep else 0.002)
    chans = {"Channel 0": la.synth_edges(p2c, la.BAUD), "Channel 1": la.synth_edges(c2p, cart_baud)}
    (la.write_vcd if path.suffix.lower() == ".vcd" else la.write_transitions_csv)(path, chans)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", choices=["board", "sim"], default="board")
    ap.add_argument("--uart", help="the USB-to-UART adapter's port (board)")
    ap.add_argument("--out", type=pathlib.Path, default=pathlib.Path("h5_transcript.json"))
    ap.add_argument("--wave", type=pathlib.Path, help="sim only: also write a synthetic capture")
    a = ap.parse_args(argv)

    if a.target == "board":
        if not a.uart:
            ap.error("--uart is required with --target board")
        import serial
        port = serial.Serial(a.uart, 38400, timeout=0.02)
        idle = time.sleep
        print("Start the analyzer recording (CH0 = adapter TX / pad #0, CH1 = pad #1 / adapter RX,"
              " async serial 38400 8N1), then press Enter.")
        input()
    else:
        port = SimPort()

        def idle(s):
            port.fw.idle(s * 1000)

    rec = RecordingPort(port)
    link = Link(rec)
    try:
        problems = run(rec, link, idle)
    except (cp.CartError, cp.ProtocolError, cp.AuthFailed, cp.LinkTimeout) as e:
        problems = [f"{type(e).__name__}: {e}"]
    transcript = {"target": a.target, "baud": 38400, "date": time.strftime("%Y-%m-%d %H:%M"),
                  "timeouts": link.timeouts, "exchanges": rec.exchanges}
    a.out.write_text(json.dumps(transcript, indent=1) + "\n")
    print(f"{len(rec.exchanges)} exchanges, {link.timeouts} timeouts -> {a.out}")
    for e in rec.exchanges:
        print(f"  {e['scenario']:<8} > {e['request']}\n           < {e['reply'] or '(no reply)'}")
    if a.wave:
        if a.target != "sim":
            print("--wave is for --target sim; on the board the analyzer makes the capture")
        else:
            synth(rec.exchanges, a.wave)
            print(f"synthetic capture -> {a.wave}")
    for p in problems:
        print(f"PROBLEM: {p}")
    if a.target == "board" and not problems:
        print("Stop the analyzer, export the digital channels as CSV (or VCD), then run:\n"
              f"  python host/la_decode.py <capture.csv> --expect {a.out} --out h5_report.md")
    return 1 if problems or link.timeouts else 0


if __name__ == "__main__":
    sys.exit(main())
