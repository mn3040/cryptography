"""la_synth.py - synthetic logic-analyzer capture of the golden transcript (M7).

Draws the two UART lines (printer TX = channel 0, cartridge TX = channel 1) for the
exchanges in docs/spec_vectors.json, with the reply latencies measured on the simulated
ATmega32u4, and writes them in the formats la_decode.py reads. It exists so the decoder is
tested in CI without hardware, and so a real capture can be diffed against what the spec says
the wire should look like.

    python host/la_synth.py --out capture.vcd                # sigrok / PulseView format
    python host/la_synth.py --out capture.csv                # Saleae Logic 2 digital CSV
    python host/la_synth.py --out capture.sr                 # PulseView session, 2 MS/s
    python host/la_synth.py --out c.vcd --baud-error 1.5     # cartridge clock 1.5 % fast
"""
from __future__ import annotations

import argparse
import pathlib
import random

import spec_vectors as sv

BAUD = 38400
# Reply latency (end of request -> start of reply), seconds. CHALLENGE and CONSUME are the
# simulator's cycle counts at 8 MHz (README "Protocol"); the rest is loop overhead.
LATENCY = {"provision": 0.030, "ping": 0.0005, "challenge": 0.118, "consume": 0.095,
           "replay": 0.0005}
GAP = 0.020                      # printer think time between exchanges


class Line:
    """One UART line as a list of transitions (time, level). Idle high."""

    def __init__(self) -> None:
        self.edges: list[tuple[float, int]] = []
        self.level = 1

    def set(self, t: float, level: int) -> None:
        if level != self.level:
            self.edges.append((t, level))
            self.level = level

    def send(self, t: float, data: bytes, baud: float, byte_gap: float = 0.0,
             jitter: random.Random | None = None) -> float:
        """Draw 8N1 bytes from time t; returns the time the last stop bit ends."""
        bit = 1.0 / baud
        for b in data:
            levels = [0] + [(b >> i) & 1 for i in range(8)] + [1]
            for i, lv in enumerate(levels):
                self.set(t + i * bit, lv)
            t += 10 * bit + byte_gap
            if jitter:
                t += jitter.uniform(0, bit / 4)
        return t


def build(baud_error_pct: float = 0.0, byte_gap: float = 0.0, seed: int | None = None,
          steps: list[str] | None = None) -> tuple[Line, Line, float]:
    """Returns (printer TX, cartridge TX, end time). baud_error_pct skews the cartridge's
    clock only, as a real 8 MHz resonator would against the adapter's crystal."""
    v = sv.build()
    rng = random.Random(seed) if seed is not None else None
    p, c = Line(), Line()
    t = 0.010
    for ex in v["transcript"]:
        if steps and ex["step"] not in steps:
            continue
        t = p.send(t, bytes.fromhex(ex["request"]), BAUD, byte_gap, rng)
        t += LATENCY[ex["step"]]
        t = c.send(t, bytes.fromhex(ex["response"]), BAUD * (1 + baud_error_pct / 100), 0.0, rng)
        t += GAP
    return p, c, t


def write_vcd(path: pathlib.Path, lines: list[Line], names: list[str], end: float) -> None:
    ids = "!\"#$%"
    events: dict[int, list[str]] = {}
    for i, ln in enumerate(lines):
        for t, lv in ln.edges:
            events.setdefault(round(t * 1e9), []).append(f"{lv}{ids[i]}")
    out = ["$timescale 1 ns $end", "$scope module la_synth $end"]
    out += [f"$var wire 1 {ids[i]} {n} $end" for i, n in enumerate(names)]
    out += ["$upscope $end", "$enddefinitions $end", "#0",
            "$dumpvars", *[f"1{ids[i]}" for i in range(len(lines))], "$end"]
    for ts in sorted(events):
        out.append(f"#{ts}")
        out += events[ts]
    out.append(f"#{round(end * 1e9)}")
    path.write_text("\n".join(out) + "\n")


def write_csv(path: pathlib.Path, lines: list[Line], names: list[str]) -> None:
    """Saleae Logic 2 'Export Data -> CSV' layout: one row per change, every channel's level."""
    times = sorted({t for ln in lines for t, _ in ln.edges})
    state = [1] * len(lines)
    idx = [0] * len(lines)
    rows = ["Time [s]," + ",".join(names), "0.000000000," + ",".join("1" for _ in lines)]
    for t in times:
        for i, ln in enumerate(lines):
            while idx[i] < len(ln.edges) and ln.edges[idx[i]][0] <= t:
                state[i] = ln.edges[idx[i]][1]
                idx[i] += 1
        rows.append(f"{t:.9f}," + ",".join(map(str, state)))
    path.write_text("\n".join(rows) + "\n")


def write_sr(path: pathlib.Path, lines: list[Line], names: list[str], end: float,
             rate: float = 2e6) -> None:
    """A sigrok session file as PulseView saves it, sampled at `rate` (8 probes, 1 byte each)."""
    import zipfile
    n = int(end * rate) + 1
    buf = bytearray(n)
    for i, ln in enumerate(lines):
        level, k = 1, 0
        for t, lv in ln.edges + [(end + 1, 1)]:
            stop = min(n, int(t * rate) + 1)        # samples taken at or before the edge
            if level:
                for j in range(k, stop):
                    buf[j] |= 1 << i
            k, level = max(k, stop), lv
    meta = ["[global]", "sigrok version=0.5.2", "", "[device 1]", "capturefile=logic-1",
            f"total probes={len(lines)}", f"samplerate={rate / 1e6:g} MHz", "total analog=0"]
    meta += [f"probe{i + 1}={nm}" for i, nm in enumerate(names)] + ["unitsize=1", ""]
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("version", "2")
        z.writestr("metadata", "\n".join(meta))
        z.writestr("logic-1-1", bytes(buf))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--out", required=True, type=pathlib.Path, help=".vcd, .csv or .sr")
    ap.add_argument("--baud-error", type=float, default=0.0, help="cartridge clock error, %%")
    ap.add_argument("--seed", type=int, help="add random gaps between bytes")
    a = ap.parse_args()
    p, c, end = build(a.baud_error, seed=a.seed)
    names = ["Printer TX", "Cartridge TX"]
    if a.out.suffix.lower() == ".csv":
        write_csv(a.out, [p, c], names)
    elif a.out.suffix.lower() == ".sr":
        write_sr(a.out, [p, c], ["D0", "D1"], end)
    else:
        write_vcd(a.out, [p, c], names, end)
    print(f"wrote {a.out} ({len(p.edges) + len(c.edges)} edges, {end:.3f} s)")


if __name__ == "__main__":
    main()
