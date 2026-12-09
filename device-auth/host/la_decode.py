"""la_decode.py - decode a logic-analyzer capture of the cartridge UART and check it (M7).

Reads the raw edges of the two lines (it does its own 8N1 UART decoding, so it trusts nothing
the analyzer software decoded), rebuilds the frames, names every field, measures the timing,
and checks the wire against docs/PROTOCOL.md:

  baud within +-2 % of 38400, no stop-bit errors, every frame's CRC good, no stray bytes,
  no gap over 50 ms inside a frame, one reply per request before the next request, every
  reply within the printer's 0.5 s timeout, no nonce ever repeated, and (with the master
  secret) every tag verifies and the counter moves by exactly delta.

Input formats (any analyzer that can export one of them):
  .sr   sigrok / PulseView session file, as saved (File > Save)
  .vcd  sigrok-cli / PulseView ("-O vcd", or File > Save As > VCD); also most other tools
  .csv  Saleae Logic 2 "Export Data > CSV" of the digital channels (a time column in
        seconds, then one 0/1 column per channel, one row per change)

    python host/la_decode.py capture.vcd                       # channels 0 and 1 (auto-swapped
                                                               # if the printer is on 1)
    python host/la_decode.py capture.csv --printer D2 --cart D3 --master dev
    python host/la_decode.py capture.vcd --out la_report.md

Exit status 0 if every check passes, 1 otherwise.
"""
from __future__ import annotations

import argparse
import bisect
import csv
import hmac
import pathlib
import statistics
import struct
import sys
from dataclasses import dataclass, field

import cartproto as cp
import devproto as dp

BAUD = 38400
LOAD_INFO: dict = {}         # set by the loaders: capture length
BAUD_TOL = 0.02              # 8N1 tolerates about +-2 % between both ends in total
INTRA_FRAME_TIMEOUT = 0.050  # frame.h FRAME_TIMEOUT_MS
LINK_TIMEOUT = 0.5           # link.py: the printer gives up after 0.5 s


# ----------------------------------------------------------------------------- loading

@dataclass
class Channel:
    name: str
    initial: int
    edges: list[tuple[float, int]]       # (time s, new level), time ascending


def load_vcd(path: pathlib.Path) -> list[Channel]:
    scale = 1e-9
    ids: dict[str, str] = {}
    order: list[str] = []
    init: dict[str, int] = {}
    edges: dict[str, list[tuple[float, int]]] = {}
    t = 0.0
    tokens = path.read_text().split()
    i = 0
    units = {"s": 1.0, "ms": 1e-3, "us": 1e-6, "ns": 1e-9, "ps": 1e-12, "fs": 1e-15}
    while i < len(tokens):
        tok = tokens[i]
        if tok == "$timescale":
            j = tokens.index("$end", i)
            spec = "".join(tokens[i + 1:j])
            num = "".join(ch for ch in spec if ch.isdigit()) or "1"
            scale = int(num) * units[spec[len(num):]]
            i = j + 1
        elif tok == "$var":
            j = tokens.index("$end", i)
            code, name = tokens[i + 3], " ".join(tokens[i + 4:j])
            if code not in ids:
                ids[code] = name
                order.append(code)
                edges[code] = []
            i = j + 1
        elif tok in ("$dumpvars", "$end", "$dumpall", "$dumpon", "$dumpoff"):
            i += 1
        elif tok.startswith("$"):
            i = tokens.index("$end", i) + 1
        elif tok.startswith("#"):
            t = int(tok[1:]) * scale
            i += 1
        else:
            if tok[0] in "01xXzZ" and tok[1:] in ids:
                code, v = tok[1:], 1 if tok[0] == "1" else 0
            elif tok[0] in "bB" and i + 1 < len(tokens) and tokens[i + 1] in ids:
                code, v = tokens[i + 1], 1 if tok[-1] == "1" else 0
                i += 1
            else:
                i += 1
                continue
            if code not in init:
                init[code] = v
            elif (edges[code][-1][1] if edges[code] else init[code]) != v:
                edges[code].append((t, v))
            i += 1
    return [Channel(ids[c], init.get(c, 1), edges[c]) for c in order]


def load_csv(path: pathlib.Path) -> list[Channel]:
    with path.open(newline="") as f:
        rows = [r for r in csv.reader(f) if r and not r[0].startswith((";", "#"))]
    head, rows = rows[0], rows[1:]
    names = [h.strip() for h in head[1:]]
    chans = [Channel(n, int(rows[0][k + 1]), []) for k, n in enumerate(names)]
    for r in rows[1:]:
        t = float(r[0])
        for k, ch in enumerate(chans):
            v = int(float(r[k + 1]))
            if v != (ch.edges[-1][1] if ch.edges else ch.initial):
                ch.edges.append((t, v))
    return chans


def load_sr(path: pathlib.Path) -> list[Channel]:
    """A sigrok session file (PulseView's File > Save): a zip holding 'metadata' and the
    samples in logic-1-1, logic-1-2, ... (unitsize bytes per sample)."""
    import configparser
    import re
    import zipfile
    with zipfile.ZipFile(path) as z:
        meta = configparser.ConfigParser()
        meta.read_string(z.read("metadata").decode())
        dev = meta["device 1"]
        rate = dev["samplerate"].split()
        mult = {"hz": 1, "khz": 1e3, "mhz": 1e6, "ghz": 1e9}[(rate[1] if len(rate) > 1 else "Hz").lower()]
        dt = 1 / (float(rate[0]) * mult)
        unit = int(dev.get("unitsize", "1"))
        base = dev.get("capturefile", "logic-1")
        names = sorted((n for n in z.namelist() if re.fullmatch(re.escape(base) + r"(-\d+)?", n)),
                       key=lambda n: int(n.rsplit("-", 1)[1]) if n != base else 0)
        data = b"".join(z.read(n) for n in names)
    # Only enabled channels are listed (probeN, N = pin number + 1), and their samples are
    # packed: the k-th listed channel is bit k, whatever its pin. That is how sigrok's own
    # reader maps them (checked with sigrok-cli 0.7.2 and channel subsets such as D1,D3).
    listed = sorted((int(k[5:]), v) for k, v in dev.items() if re.fullmatch(r"probe\d+", k))
    probes = {bit: name for bit, (_, name) in enumerate(listed)}
    n = len(data) // unit
    LOAD_INFO["duration"] = n * dt
    # Walk the runs of identical samples (a regex runs in C, so 10 M samples take well under
    # a second), and look at each bit only where the sample value changes.
    if unit == 1:
        runs = ((m.start(), data[m.start()]) for m in re.finditer(rb"(.)\1*", data, re.S))
    else:
        words = memoryview(data)[: n * unit].cast({2: "H", 4: "I"}[unit])
        runs = ((k, w) for k, w in enumerate(words) if k == 0 or w != words[k - 1])
    nbits = unit * 8
    init: list[int] | None = None
    edges: list[list[tuple[float, int]]] = [[] for _ in range(nbits)]
    last = 0
    for k, w in runs:
        if init is None:
            init = [(w >> b) & 1 for b in range(nbits)]
        else:
            ch = w ^ last
            while ch:
                b = (ch & -ch).bit_length() - 1
                edges[b].append((k * dt, (w >> b) & 1))
                ch &= ch - 1
        last = w
    init = init or [1] * nbits
    # Every named probe, plus any unnamed bit that has activity (in case a tool numbers the
    # bits differently from the probe list).
    return [Channel(probes.get(b, f"bit{b}"), init[b], edges[b])
            for b in range(nbits) if b in probes or edges[b]]


def load(path: pathlib.Path) -> list[Channel]:
    ext = path.suffix.lower()
    return load_csv(path) if ext == ".csv" else load_sr(path) if ext == ".sr" else load_vcd(path)


# ----------------------------------------------------------------------------- UART

@dataclass
class UByte:
    t0: float          # start of the start bit
    t1: float          # end of the stop bit
    value: int
    stop_ok: bool


def estimate_baud(ch: Channel, bs: list["UByte"], nominal: float = BAUD) -> float | None:
    """Fit the bit time to the edges INSIDE each decoded byte: each lies a whole number of bit
    times after its start edge. Idle time between bytes is not a multiple of anything, so it
    is left out."""
    times = [t for t, _ in ch.edges]
    bit = 1 / nominal
    tot_off = tot_k = 0.0
    for b in bs:
        lo = bisect.bisect_right(times, b.t0)
        hi = bisect.bisect_right(times, b.t0 + 9.5 * bit)
        for t in times[lo:hi]:
            k = round((t - b.t0) / bit)
            if 1 <= k <= 9:
                tot_off += t - b.t0
                tot_k += k
    return tot_k / tot_off if tot_k else None


def uart_decode(ch: Channel, baud: float) -> list[UByte]:
    times = [t for t, _ in ch.edges]
    levels = [v for _, v in ch.edges]

    def level(t: float) -> int:
        i = bisect.bisect_right(times, t) - 1
        return ch.initial if i < 0 else levels[i]

    bit = 1 / baud
    out: list[UByte] = []
    i = 0
    while i < len(times):
        if levels[i] != 0:                 # look for a falling edge (start bit)
            i += 1
            continue
        t0 = times[i]
        if level(t0 + 0.5 * bit) != 0:     # glitch, not a start bit
            i += 1
            continue
        v = 0
        for k in range(8):
            v |= level(t0 + (1.5 + k) * bit) << k
        stop_ok = level(t0 + 9.5 * bit) == 1
        out.append(UByte(t0, t0 + 10 * bit, v, stop_ok))
        i = bisect.bisect_right(times, t0 + 9.5 * bit)
    return out


# ----------------------------------------------------------------------------- frames

@dataclass
class WFrame:
    t0: float
    t1: float
    type: int
    payload: bytes
    max_gap: float


@dataclass
class Stream:
    frames: list[WFrame] = field(default_factory=list)
    crc_errors: int = 0
    len_errors: int = 0
    junk: int = 0


def frame_decode(bs: list[UByte]) -> Stream:
    """Spec section 3 framing, resynchronising on the next SOF after anything bad."""
    s = Stream()
    i = 0
    while i < len(bs):
        if bs[i].value != dp.SOF:
            s.junk += 1
            i += 1
            continue
        if i + 2 >= len(bs):
            s.junk += len(bs) - i
            break
        n = bs[i + 2].value
        if n > dp.MAX_PAYLOAD:
            s.len_errors += 1
            i += 1
            continue
        end = i + n + dp.OVERHEAD
        if end > len(bs):
            s.junk += len(bs) - i
            break
        raw = bytes(b.value for b in bs[i:end])
        if dp.crc16(raw[1:3 + n]) != int.from_bytes(raw[3 + n:], "big"):
            s.crc_errors += 1
            i += 1
            continue
        gap = max((bs[k + 1].t0 - bs[k].t1 for k in range(i, end - 1)), default=0.0)
        s.frames.append(WFrame(bs[i].t0, bs[end - 1].t1, raw[1], raw[3:3 + n], gap))
        i = end
    return s


# ----------------------------------------------------------------------------- protocol

NAMES = {cp.T_PING: "PING", cp.T_PONG: "PONG", cp.T_CHALLENGE: "CHALLENGE", cp.T_AUTH: "AUTH",
         cp.T_CONSUME: "CONSUME", cp.T_CONSUMED: "CONSUMED", cp.T_PROVISION: "PROVISION",
         cp.T_PROVISIONED: "PROVISIONED", cp.T_ERROR: "ERROR"}


def fields(t: int, p: bytes) -> str:
    """One-line description of a frame's payload, field by field (spec section 4)."""
    def cid(b: bytes) -> str:
        txt = b.decode("ascii", "replace")
        return f'"{txt}"' if txt.isprintable() else b.hex()
    if t == cp.T_CHALLENGE and len(p) == 16:
        return f"Np={p.hex()}"
    if t == cp.T_AUTH and len(p) == 44:
        return (f"cart_id={cid(p[:8])} used={struct.unpack('>I', p[8:12])[0]} "
                f"Nk={p[12:28].hex()} tag1={p[28:].hex()}")
    if t == cp.T_CONSUME and len(p) == 18:
        return f"delta={struct.unpack('>H', p[:2])[0]} tag2={p[2:].hex()}"
    if t == cp.T_CONSUMED and len(p) == 20:
        return f"used'={struct.unpack('>I', p[:4])[0]} tag3={p[4:].hex()}"
    if t == cp.T_PONG and len(p) == 9:
        return f"version={p[0]} cart_id={cid(p[1:])}"
    if t == cp.T_PROVISION and len(p) == 40:
        return f"cart_id={cid(p[:8])} KEY={p[8:].hex()}  <-- secret key in clear"
    if t == cp.T_PROVISIONED and len(p) == 8:
        return f"cart_id={cid(p)}"
    if t == cp.T_ERROR and len(p) == 1:
        return f"code={p[0]} ({cp.ERR_NAMES.get(p[0], '?')})"
    return p.hex() if p else ""


@dataclass
class Check:
    name: str
    ok: bool
    detail: str


def analyze(chans: list[Channel], printer: str | None, cart: str | None,
            master: bytes | None) -> dict:
    def find(sel: str | None, default: int) -> Channel:
        if sel is None:
            return chans[default]
        for k, ch in enumerate(chans):
            if ch.name == sel or str(k) == sel:
                return ch
        raise SystemExit(f"no channel {sel!r}; have {[c.name for c in chans]}")

    if len(chans) < 2:
        raise SystemExit("need two channels (printer TX and cartridge TX)")
    notes: list[str] = []
    activity = ", ".join(f"{c.name}: {len(c.edges)}" for c in chans)
    notes.append(f"edges per channel: {activity}"
                 + (f"; capture {LOAD_INFO['duration']:.2f} s" if "duration" in LOAD_INFO else ""))
    if printer is None and cart is None:
        # The two busiest channels, in channel order: works whichever pins the clips are on.
        busiest = sorted(sorted(range(len(chans)), key=lambda k: -len(chans[k].edges))[:2])
        pch, cch = chans[busiest[0]], chans[busiest[1]]
    else:
        pch, cch = find(printer, 0), find(cart, 1)

    def decode(ch: Channel) -> tuple[float | None, list[UByte], Stream]:
        est = estimate_baud(ch, uart_decode(ch, BAUD))
        if est and abs(est / BAUD - 1) < 0.05:
            est = estimate_baud(ch, uart_decode(ch, est))   # refine with better byte starts
        bs = uart_decode(ch, est if est and abs(est / BAUD - 1) < 0.05 else BAUD)
        return est, bs, frame_decode(bs)

    pe, pb, ps = decode(pch)
    ce, cb, cs = decode(cch)
    if printer is None and cart is None and \
            sum(f.type & 0x80 or f.type == cp.T_ERROR for f in ps.frames) > \
            sum(f.type & 0x80 or f.type == cp.T_ERROR for f in cs.frames):
        pch, cch, pe, pb, ps, ce, cb, cs = cch, pch, ce, cb, cs, pe, pb, ps
        notes.append(f"channels swapped: responses were on {cch.name!r}, so it is the cartridge")

    checks: list[Check] = []

    def check(name: str, ok: bool, detail: str) -> None:
        checks.append(Check(name, ok, detail))

    check("Traffic on both lines", bool(pb) and bool(cb),
          f"{len(pb)} bytes printer → cartridge, {len(cb)} bytes cartridge → printer")
    if not pb or not cb:
        notes.append("no UART traffic on one or both lines. If no channel above has edges, the "
                     "capture did not overlap the printer command, or the probes or GND are not "
                     "connected. If other channels have edges, pass them with --printer and --cart.")

    for label, est in (("printer", pe), ("cartridge", ce)):
        ok = est is not None and abs(est / BAUD - 1) <= BAUD_TOL
        check(f"Baud rate, {label} TX (38400 +-2 %)", ok,
              f"{est:.0f} baud ({(est / BAUD - 1) * 100:+.2f} %)" if est else "no traffic")
    bad_stop = sum(not b.stop_ok for b in pb + cb)
    check("Stop bits (8N1)", bad_stop == 0, f"{len(pb) + len(cb)} bytes, {bad_stop} framing errors")
    errs = {k: getattr(ps, k) + getattr(cs, k) for k in ("crc_errors", "len_errors", "junk")}
    check("Framing: CRC, LEN, stray bytes", not any(errs.values()),
          f"{len(ps.frames)} + {len(cs.frames)} frames; CRC errors {errs['crc_errors']}, "
          f"LEN > 64 {errs['len_errors']}, stray bytes {errs['junk']}")
    gap = max((f.max_gap for f in ps.frames + cs.frames), default=0.0)
    check("Inter-byte gap inside a frame (< 50 ms)", gap < INTRA_FRAME_TIMEOUT,
          f"max {gap * 1e3:.3f} ms")

    # Merge both directions on one timeline and pair each request with its reply.
    events = sorted([("P", f) for f in ps.frames] + [("C", f) for f in cs.frames],
                    key=lambda e: e[1].t0)
    rows, pairs = [], []
    half_duplex_ok = True
    pending: WFrame | None = None
    for d, f in events:
        rows.append((d, f))
        if d == "P":
            if pending is not None:
                half_duplex_ok = False      # a second request before the reply
            pending = f
        else:
            if pending is None:
                half_duplex_ok = False      # a reply nobody asked for
            else:
                pairs.append((pending, f))
                pending = None
    if pending is not None:
        notes.append(f"last {NAMES.get(pending.type, hex(pending.type))} got no reply in the capture")
    check("Half duplex: one reply per request, before the next request", half_duplex_ok,
          f"{len(pairs)} request/reply pairs")
    lat = [(q, r, r.t0 - q.t1) for q, r in pairs]
    worst = max((x for _, _, x in lat), default=0.0)
    check("Reply within the printer's 0.5 s timeout", worst < LINK_TIMEOUT,
          f"slowest {worst * 1e3:.1f} ms")

    # Nonces and (optionally) tags.
    nps = [f.payload for d, f in rows if d == "P" and f.type == cp.T_CHALLENGE]
    nks = [f.payload[12:28] for d, f in rows if d == "C" and f.type == cp.T_AUTH and len(f.payload) == 44]
    check("No repeated nonce (Np and Nk)", len(set(nps)) == len(nps) and len(set(nks)) == len(nks),
          f"{len(nps)} Np, {len(nks)} Nk")
    if any(f.type == cp.T_PROVISION for d, f in rows if d == "P"):
        notes.append("PROVISION on the wire: the cartridge key is readable in this capture "
                     "(threat T-I3; factory bench only)")

    tagnotes = verify_tags(pairs, master) if master else None
    if tagnotes is not None:
        bad = [n for n in tagnotes if not n.startswith("ok")]
        check("Tags verify, counter moves by exactly delta", not bad,
              f"{len(tagnotes)} tags checked" + (f"; {'; '.join(bad[:3])}" if bad else ""))

    timing: dict[str, list[float]] = {}
    for q, r, x in lat:
        timing.setdefault(NAMES.get(q.type, hex(q.type)), []).append(x)
    return {"printer": pch.name, "cart": cch.name, "rows": rows, "checks": checks,
            "notes": notes, "timing": timing,
            "bytes": len(pb) + len(cb)}


def verify_tags(pairs: list[tuple[WFrame, WFrame]], master: bytes) -> list[str]:
    out: list[str] = []
    sess = None           # (cart_id, used, np, nk, keys) of the latest AUTH
    for q, r in pairs:
        if q.type == cp.T_CHALLENGE and r.type == cp.T_AUTH and len(r.payload) == 44:
            np, p = q.payload, r.payload
            cid, used_b, nk, t1 = p[:8], p[8:12], p[12:28], p[28:]
            keys = cp.Keys.from_cart_key(cp.diversify(master, cid))
            ok = hmac.compare_digest(t1, cp.tag(keys.auth, 1, np, cid, used_b, nk))
            out.append("ok AUTH" if ok else f"AUTH tag bad at {r.t0:.3f}s")
            sess = (cid, used_b, np, nk, keys) if ok else None
        elif q.type == cp.T_CONSUME and len(q.payload) == 18:
            if r.type == cp.T_ERROR:
                # A refused CONSUME is fine (replay, burned nonce, forged tag).
                out.append("ok CONSUME refused")
            elif r.type == cp.T_CONSUMED and len(r.payload) == 20 and sess is None:
                out.append(f"CONSUME at {q.t0:.3f}s accepted without a live verified session")
            elif r.type == cp.T_CONSUMED and len(r.payload) == 20:
                cid, used_b, np, nk, keys = sess
                d, t2 = q.payload[:2], q.payload[2:]
                ok2 = hmac.compare_digest(t2, cp.tag(keys.write, 2, nk, cid, used_b, d))
                out.append("ok CONSUME" if ok2 else f"CONSUME tag bad at {q.t0:.3f}s, yet accepted")
                nu, t3 = r.payload[:4], r.payload[4:]
                ok3 = hmac.compare_digest(t3, cp.tag(keys.auth, 3, np, cid, nu))
                moved = struct.unpack(">I", nu)[0] - struct.unpack(">I", used_b)[0]
                delta = struct.unpack(">H", d)[0]
                out.append("ok CONSUMED" if ok3 and moved == delta else
                           f"CONSUMED at {r.t0:.3f}s: tag {'ok' if ok3 else 'bad'}, moved {moved} for delta {delta}")
            sess = None                      # Nk is single use either way
    return out


# ----------------------------------------------------------------------------- report

def report(res: dict, src: str) -> str:
    L = [f"# Logic-analyzer capture: `{src}`", "",
         f"Printer TX: `{res['printer']}` · Cartridge TX: `{res['cart']}` · "
         f"{res['bytes']} bytes, {len(res['rows'])} frames", "",
         "| Check | Result | Detail |", "|---|---|---|"]
    L += [f"| {c.name} | {'PASS' if c.ok else '**FAIL**'} | {c.detail} |" for c in res["checks"]]
    if res["timing"]:
        L += ["", "| Request | n | Reply latency, median | min | max |", "|---|---|---|---|---|"]
        for k, xs in res["timing"].items():
            L.append(f"| {k} | {len(xs)} | {statistics.median(xs) * 1e3:.2f} ms | "
                     f"{min(xs) * 1e3:.2f} ms | {max(xs) * 1e3:.2f} ms |")
    if res["notes"]:
        L += [""] + [f"* {n}" for n in res["notes"]]
    L += ["", "| t (s) | Dir | Type | Fields |", "|---|---|---|---|"]
    for d, f in res["rows"]:
        arrow = "P → C" if d == "P" else "C → P"
        L.append(f"| {f.t0:.6f} | {arrow} | {NAMES.get(f.type, f'{f.type:#04x}')} | "
                 f"{fields(f.type, f.payload)} |")
    return "\n".join(L) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("capture", type=pathlib.Path)
    ap.add_argument("--printer", help="channel name or index carrying printer TX (default 0)")
    ap.add_argument("--cart", help="channel name or index carrying cartridge TX (default 1)")
    ap.add_argument("--master", help="'dev' or 64 hex digits: also verify every tag")
    ap.add_argument("--out", type=pathlib.Path, help="also write the report to this file")
    a = ap.parse_args()
    master = None
    if a.master:
        master = cp.DEV_MASTER if a.master == "dev" else bytes.fromhex(a.master)
    res = analyze(load(a.capture), a.printer, a.cart, master)
    text = report(res, a.capture.name)
    sys.stdout.write(text)
    if a.out:
        a.out.write_text(text)
    return 0 if all(c.ok for c in res["checks"]) else 1


if __name__ == "__main__":
    sys.exit(main())
