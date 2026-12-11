#!/usr/bin/env python3
"""la_decode.py - decode a logic-analyzer capture of the UART link and check it (M7, H5).

    python host/la_decode.py capture.csv                         # Saleae Logic digital export
    python host/la_decode.py capture.vcd                         # PulseView / sigrok VCD
    python host/la_decode.py capture.csv --expect h5.json --out h5_report.md

Probe the two UART lines plus GND:
    channel 0  printer -> cartridge   adapter TX = board pad #0 (RX)
    channel 1  cartridge -> printer   board pad #1 (TX) = adapter RX
Other channel numbers or names: --p2c / --c2p. If the two are swapped, this script notices
(requests have TYPE < 0x80, responses >= 0x80) and swaps them back.

The input is the raw signal, not the analyzer's own UART decoder: this script decodes the
bits itself, so it can also MEASURE each line's real bit rate (the cartridge's 8 MHz clock
cannot make 38400 exactly; PROTOCOL.md §1 predicts +0.16%). Accepted formats:

* CSV with a time column and one column per channel, one row per transition
  (Saleae Logic 1 and 2: File > Export Data > CSV, digital channels).
* VCD (PulseView: File > Export > Value Change Dump; sigrok-cli -O vcd).
* CSV of bytes already decoded by the analyzer: columns for start time, data, and a channel or
  analyzer name (Saleae "Export table" of two Async Serial analyzers). Bit rates are then not
  measured. Name the analyzers so --p2c / --c2p can tell them apart.

What it checks (TEST_PLAN H5): every frame is parsed exactly as the firmware's frame.c does;
each request is answered by exactly one response of the right TYPE and LEN (PROTOCOL §3),
and a request with a framing error by none (§2); AUTH, CONSUME and CONSUMED tags verify under
the development keys (§3.1, so the bytes on the wire are the protocol, not just its shape);
CONSUMED reports used + delta; a CONSUME sent a second time is answered ERROR NO_SESSION.
It measures byte time, inter-byte gaps, frame duration and request-to-reply latency (§4).
With --expect (the transcript capture.py writes), the decoded bytes must also equal what the
printer sent and received, exchange for exchange.
"""
from __future__ import annotations

import argparse
import bisect
import csv
import hmac
import json
import pathlib
import re
import statistics
import struct
import sys
from dataclasses import dataclass, field

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cartproto as cp  # noqa: E402
import devproto as dp   # noqa: E402

BAUD = 38400
FRAME_TIMEOUT_S = 0.050          # frame.h FRAME_TIMEOUT_MS
MIN_SAMPLE_RATE = 1e6            # at least ~26 samples per bit at 38400 baud
NO_REPLY_WINDOW_S = 0.5          # link.py timeout: a reply later than this does not count

TYPE_NAMES = {cp.T_PING: "PING", cp.T_PONG: "PONG", cp.T_CHALLENGE: "CHALLENGE",
              cp.T_AUTH: "AUTH", cp.T_CONSUME: "CONSUME", cp.T_CONSUMED: "CONSUMED",
              cp.T_PROVISION: "PROVISION", cp.T_PROVISIONED: "PROVISIONED",
              cp.T_ERROR: "ERROR"}
# PROTOCOL §3: payload length of every message type
LENGTHS = {cp.T_PING: 0, cp.T_PONG: 9, cp.T_CHALLENGE: 16, cp.T_AUTH: 44, cp.T_CONSUME: 18,
           cp.T_CONSUMED: 20, cp.T_PROVISION: 40, cp.T_PROVISIONED: 8, cp.T_ERROR: 1}
REPLY_TO = {cp.T_PING: cp.T_PONG, cp.T_CHALLENGE: cp.T_AUTH, cp.T_CONSUME: cp.T_CONSUMED,
            cp.T_PROVISION: cp.T_PROVISIONED}
# field layout for the annotated listing: (name, length)
FIELDS = {cp.T_PONG: [("version", 1), ("cart_id", 8)],
          cp.T_CHALLENGE: [("Np", 16)],
          cp.T_AUTH: [("cart_id", 8), ("used", 4), ("Nk", 16), ("tag1", 16)],
          cp.T_CONSUME: [("delta", 2), ("tag2", 16)],
          cp.T_CONSUMED: [("used'", 4), ("tag3", 16)],
          cp.T_PROVISION: [("cart_id", 8), ("key", 32)],
          cp.T_PROVISIONED: [("cart_id", 8)],
          cp.T_ERROR: [("code", 1)]}


# --------------------------------------------------------------------------- input

class InputError(Exception):
    pass


@dataclass
class Signal:
    """One digital line: level `init` until the first transition, then (time, level) pairs."""
    name: str
    init: int
    times: list[float]
    levels: list[int]
    t_start: float = 0.0         # first sample of the recording

    def level(self, t: float) -> int:
        i = bisect.bisect_right(self.times, t) - 1
        return self.init if i < 0 else self.levels[i]


@dataclass
class Byte:
    t0: float          # leading edge of the start bit
    t1: float          # end of the stop bit
    value: int
    framing_error: bool = False


def _num(s: str) -> float:
    return float(s.strip().strip('"'))


def read_transitions_csv(path: pathlib.Path) -> dict[str, Signal]:
    with path.open(newline="") as f:
        rows = list(csv.reader(f))
    if not rows:
        raise InputError(f"{path}: empty file")
    head = [h.strip() for h in rows[0]]
    if not head or not re.search(r"time", head[0], re.I):
        raise InputError(f"{path}: first column is not a time column: {head[:3]}")
    names = head[1:]
    data = [r for r in rows[1:] if r and r[0].strip()]
    if not data:
        raise InputError(f"{path}: no samples")
    sigs = {}
    for c, name in enumerate(names, start=1):
        init = int(_num(data[0][c]))
        times, levels, cur = [], [], init
        for r in data[1:]:
            v = int(_num(r[c]))
            if v != cur:
                times.append(_num(r[0]))
                levels.append(v)
                cur = v
        sigs[name] = Signal(name, init, times, levels, _num(data[0][0]))
    return sigs


def read_vcd(path: pathlib.Path) -> dict[str, Signal]:
    scale = 1e-9
    ids: dict[str, str] = {}
    init: dict[str, int] = {}
    times: dict[str, list[float]] = {}
    levels: dict[str, list[int]] = {}
    now = 0.0
    t_first: float | None = None
    units = {"s": 1.0, "ms": 1e-3, "us": 1e-6, "ns": 1e-9, "ps": 1e-12, "fs": 1e-15}
    text = path.read_text(errors="replace")
    m = re.search(r"at ([\d.]+) ?([kMG]?)Hz", text.split("$enddefinitions", 1)[0])
    if m:                                    # sigrok/PulseView: "Acquisition with 2/8 channels at 4 MHz"
        rate = float(m.group(1)) * {"": 1, "k": 1e3, "M": 1e6, "G": 1e9}[m.group(2)]
        if rate < MIN_SAMPLE_RATE:
            raise InputError(f"{path}: recorded at {m.group(1)} {m.group(2)}Hz. A bit at 38400 baud "
                             f"lasts 26 µs, so that is too slow to decode: record again at 4 MHz "
                             f"(at least 1 MHz)")
    m = re.search(r"\$timescale\s+(\d+)\s*([a-z]+)\s+\$end", text)
    if m:
        scale = int(m.group(1)) * units[m.group(2)]
    for m in re.finditer(r"\$var\s+\S+\s+1\s+(\S+)\s+(\S+)(?:\s+\[\d+\])?\s+\$end", text):
        ids[m.group(1)] = m.group(2)
    if not ids:
        raise InputError(f"{path}: no 1-bit $var in the VCD header")
    body = text.split("$enddefinitions", 1)[-1].split("$end", 1)[-1]
    for tok in body.split():
        if tok[0] == "#":
            now = int(tok[1:]) * scale
            t_first = now if t_first is None else t_first
        elif tok[0] in "01" and tok[1:] in ids:
            sid, v = tok[1:], int(tok[0])
            if sid not in init:
                init[sid] = v
                times[sid], levels[sid] = [], []
            elif v != (levels[sid][-1] if levels[sid] else init[sid]):
                times[sid].append(now)
                levels[sid].append(v)
    return {ids[s]: Signal(ids[s], init[s], times[s], levels[s], t_first or 0.0) for s in init}


def read_bytes_csv(path: pathlib.Path) -> dict[str, list[Byte]]:
    """Bytes decoded by the analyzer: a time column, a data column, a name/channel column."""
    with path.open(newline="") as f:
        rows = list(csv.reader(f))
    head = [h.strip().lower() for h in rows[0]]

    def col(*keys: str) -> int | None:
        for k in keys:
            for i, h in enumerate(head):
                if k in h:
                    return i
        return None

    ct, cd, cn = col("start", "time"), col("data", "value"), col("name", "channel", "analyzer")
    if ct is None or cd is None:
        raise InputError(f"{path}: need a time and a data column, got {rows[0]}")
    out: dict[str, list[Byte]] = {}
    for r in rows[1:]:
        if not r or not r[cd].strip():
            continue
        if cn is not None and len(head) > 1 and "type" in head and r[head.index("type")].strip() \
                .lower() not in ("data", ""):
            continue
        s = r[cd].strip().strip('"')
        if s.lower().startswith("0x"):
            v = int(s, 16)
        elif s.startswith("\\x"):
            v = int(s[2:], 16)
        elif re.fullmatch(r"[0-9A-Fa-f]{2}", s):
            v = int(s, 16)
        elif s.isdigit():
            v = int(s)
        elif len(s) == 1:
            v = ord(s)
        else:
            raise InputError(f"{path}: cannot read byte value {s!r}")
        t = _num(r[ct])
        name = r[cn].strip() if cn is not None else "0"
        out.setdefault(name, []).append(Byte(t, t + 10 / BAUD, v))
    return out


# ------------------------------------------------------------------------ UART decode

def uart_decode(sig: Signal, baud: float = BAUD) -> list[Byte]:
    """8N1, idle high, LSB first: the bytes on one line, sampled mid-bit from each start edge."""
    T = 1.0 / baud
    out: list[Byte] = []
    falls = [t for t, v in zip(sig.times, sig.levels) if v == 0]
    if sig.init == 0:
        # The recording starts with the line low: an analyzer triggered on a falling edge
        # starts inside that start bit, so the first sample is the start edge.
        falls.insert(0, sig.t_start)
    i, after = 0, float("-inf")
    while i < len(falls):
        s = falls[i]
        i += 1
        if s < after:
            continue
        if sig.level(s + 0.5 * T) != 0:          # glitch, not a start bit
            continue
        v = 0
        for b in range(8):
            v |= sig.level(s + (1.5 + b) * T) << b
        stop_ok = sig.level(s + 9.5 * T) == 1
        out.append(Byte(s, s + 10 * T, v, not stop_ok))
        after = s + 9.5 * T
    return out


def measure_bit_time(sig: Signal, bytes_: list[Byte], baud: float = BAUD) -> float | None:
    """Least-squares bit time from every edge inside every byte: edge - start = k * T."""
    T0 = 1.0 / baud
    num = den = 0.0
    for b in bytes_:
        lo = bisect.bisect_right(sig.times, b.t0)
        hi = bisect.bisect_left(sig.times, b.t0 + 9.75 * T0)
        for t in sig.times[lo:hi]:
            k = round((t - b.t0) / T0)
            if 1 <= k <= 9:
                num += k * (t - b.t0)
                den += k * k
    return num / den if den else None


# ------------------------------------------------------------------------- framing

@dataclass
class Frame:
    line: str                    # "P>C" or "C>P"
    bytes: list[Byte]
    status: str                  # "ok", "crc", "len", "timeout", "junk"
    type: int | None = None
    payload: bytes = b""

    @property
    def t0(self) -> float:
        return self.bytes[0].t0

    @property
    def t1(self) -> float:
        return self.bytes[-1].t1

    @property
    def raw(self) -> bytes:
        return bytes(b.value for b in self.bytes)

    @property
    def name(self) -> str:
        return TYPE_NAMES.get(self.type, f"type {self.type:#04x}") if self.type is not None else "?"


def frames(line: str, bytes_: list[Byte]) -> list[Frame]:
    """frame.c's state machine, byte for byte, with the 50 ms inter-byte timeout. Bytes
    outside a frame are grouped into one "junk" pseudo-frame per run."""
    out: list[Frame] = []
    cur: list[Byte] = []
    junk: list[Byte] = []
    st, need, last = "sof", 0, None

    def flush_junk():
        nonlocal junk
        if junk:
            out.append(Frame(line, junk, "junk"))
            junk = []

    for b in bytes_:
        if st != "sof" and last is not None and b.t0 - last > FRAME_TIMEOUT_S:
            out.append(Frame(line, cur, "timeout"))
            cur, st = [], "sof"
        last = b.t1
        if st == "sof":
            if b.value == dp.SOF:
                flush_junk()
                cur, st = [b], "type"
            else:
                junk.append(b)
            continue
        cur.append(b)
        if st == "type":
            st = "len"
        elif st == "len":
            if b.value > dp.MAX_PAYLOAD:
                out.append(Frame(line, cur, "len"))
                cur, st = [], "sof"
            else:
                need, st = b.value + 2, "rest"
        else:
            need -= 1
            if need == 0:
                raw = bytes(x.value for x in cur)
                n = raw[2]
                ok = dp.crc16(raw[1:3 + n]) == int.from_bytes(raw[3 + n:], "big")
                out.append(Frame(line, cur, "ok" if ok else "crc", raw[1], raw[3:3 + n]))
                cur, st = [], "sof"
    flush_junk()
    if cur:
        out.append(Frame(line, cur, "timeout"))   # capture ended mid-frame
    return out


# ------------------------------------------------------------------------ exchanges

@dataclass
class Exchange:
    req: Frame
    replies: list[Frame] = field(default_factory=list)
    scenario: str = ""
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def latency(self) -> float | None:
        return self.replies[0].t0 - self.req.t1 if self.replies else None


def pair(p2c: list[Frame], c2p: list[Frame]) -> tuple[list[Exchange], list[Frame]]:
    """Each P>C frame (good or damaged) with the C>P frames that start after it ends and
    before the next P>C frame starts. C>P frames before the first request are returned apart."""
    reqs = [f for f in p2c if f.status != "junk"]
    ex = [Exchange(r) for r in reqs]
    orphans = []
    for f in c2p:
        i = bisect.bisect_right([r.t1 for r in reqs], f.t0) - 1
        if i < 0 or (i + 1 < len(reqs) and f.t0 >= reqs[i + 1].t0):
            orphans.append(f)
        else:
            ex[i].replies.append(f)
    return ex, orphans


class Checker:
    """Walks the exchanges like a printer would and checks each against PROTOCOL.md."""

    def __init__(self, master: bytes | None):
        self.master = master
        self.np: bytes | None = None
        self.session: cp.Session | None = None
        self.consumes: dict[bytes, int] = {}   # CONSUME payload -> exchange index

    def keys(self, cart_id: bytes) -> cp.Keys | None:
        if self.master is None:
            return None
        return cp.Keys.from_cart_key(cp.diversify(self.master, cart_id))

    def check(self, i: int, e: Exchange) -> None:
        r = e.req
        good = [f for f in e.replies if f.status == "ok"]
        for f in e.replies:
            if f.status != "ok":
                e.errors.append(f"damaged reply frame ({f.status}): {f.raw.hex(' ')}")
        if r.status != "ok":
            e.notes.append(f"request has a framing error ({r.status}): no reply expected (§2)")
            late = [f for f in e.replies if f.t0 - r.t1 <= NO_REPLY_WINDOW_S]
            if late:
                e.errors.append("the cartridge answered a frame with a framing error")
            return
        if len(good) != 1:
            e.errors.append(f"expected exactly one reply, got {len(good)}")
            if not good:
                return
        a = good[0]
        if r.type is not None and r.type >= 0x80:
            e.errors.append("request TYPE has the high bit set (response type on the P>C line)")
        exp_len = LENGTHS.get(r.type)
        if exp_len is not None and len(r.payload) != exp_len:
            e.notes.append(f"request LEN {len(r.payload)} != {exp_len}: expect ERROR BAD_LEN")
        if a.type == cp.T_ERROR:
            if len(a.payload) != 1:
                e.errors.append(f"ERROR with LEN {len(a.payload)} (expected 1)")
            else:
                e.notes.append(f"ERROR {cp.ERR_NAMES.get(a.payload[0], '?')}")
        elif a.type != REPLY_TO.get(r.type):
            e.errors.append(f"{r.name} answered by {a.name}")
        elif len(a.payload) != LENGTHS[a.type]:
            e.errors.append(f"{a.name} LEN {len(a.payload)} != {LENGTHS[a.type]} (§3)")

        if r.type == cp.T_CHALLENGE and len(r.payload) == 16:
            self.np, self.session = r.payload, None
            if a.type == cp.T_AUTH and len(a.payload) == 44:
                cid, used_b, nk, t1 = a.payload[:8], a.payload[8:12], a.payload[12:28], a.payload[28:]
                k = self.keys(cid)
                used = struct.unpack(">I", used_b)[0]
                if k is None:
                    e.notes.append("tags not checked (--no-verify)")
                elif hmac.compare_digest(t1, cp.tag(k.auth, 1, self.np, cid, used_b, nk)):
                    e.notes.append(f"tag1 verifies (cart {cid.decode(errors='replace')}, used={used})")
                    self.session = cp.Session(cid, used, self.np, nk, k)
                else:
                    e.errors.append("tag1 does not verify under the development keys")
        elif r.type == cp.T_CONSUME:
            s, self.session = self.session, None          # any CONSUME ends the session
            prev = self.consumes.get(r.payload)
            self.consumes.setdefault(r.payload, i)
            if prev is not None:
                e.notes.append(f"replay of the CONSUME in exchange {prev + 1}")
                if not (a.type == cp.T_ERROR and a.payload == bytes([cp.E_NO_SESSION])):
                    e.errors.append("a replayed CONSUME was not answered ERROR NO_SESSION")
                return
            if s is not None and len(r.payload) == 18:
                delta = struct.unpack(">H", r.payload[:2])[0]
                if hmac.compare_digest(r.payload[2:], cp.Printer.consume_request(s, delta)[2:]):
                    e.notes.append(f"tag2 verifies (delta={delta})")
                else:
                    e.notes.append("tag2 does not verify: expect ERROR BAD_TAG")
                if a.type == cp.T_CONSUMED and len(a.payload) == 20:
                    new_b, t3 = a.payload[:4], a.payload[4:]
                    new = struct.unpack(">I", new_b)[0]
                    if not hmac.compare_digest(t3, cp.tag(s.keys.auth, 3, s.np, s.cart_id, new_b)):
                        e.errors.append("tag3 does not verify")
                    elif new != s.used + delta:
                        e.errors.append(f"CONSUMED used'={new}, expected {s.used + delta}")
                    else:
                        e.notes.append(f"tag3 verifies, used' = {s.used} + {delta} = {new}")
        elif r.type == cp.T_PING and a.type == cp.T_PONG and len(a.payload) == 9:
            e.notes.append(f"version {a.payload[0]}, cart {a.payload[1:].decode(errors='replace')}")


# ------------------------------------------------------------------------ analysis

@dataclass
class LineStats:
    name: str
    channel: str
    n_bytes: int
    framing_errors: int
    baud: float | None
    gaps: list[float]            # idle time between consecutive bytes inside good frames


@dataclass
class Result:
    exchanges: list[Exchange]
    orphans: list[Frame]
    lines: dict[str, LineStats]
    errors: list[str]
    swapped: bool = False

    @property
    def ok(self) -> bool:
        return not self.errors and all(not e.errors for e in self.exchanges)


def analyse(p2c_bytes: list[Byte], c2p_bytes: list[Byte], lines: dict[str, LineStats],
            master: bytes | None, expect: dict | None) -> Result:
    p2c, c2p = frames("P>C", p2c_bytes), frames("C>P", c2p_bytes)
    swapped = False
    first = next((f for f in p2c + c2p if f.status == "ok"), None)
    if first is not None and first.line == "P>C" and first.type is not None and first.type >= 0x80 \
            and first.type != cp.T_ERROR or first is not None and first.line == "C>P" and \
            first.type is not None and first.type < 0x80 and first.type != cp.T_ERROR:
        swapped = True
        p2c, c2p = frames("P>C", c2p_bytes), frames("C>P", p2c_bytes)
        lines = {"P>C": lines["C>P"], "C>P": lines["P>C"]}
        for k, ls in lines.items():
            ls.name = k
    ex, orphans = pair(p2c, c2p)
    errors = []
    for f in p2c + c2p:
        if f.status == "junk":
            errors.append(f"{f.line}: {len(f.bytes)} byte(s) outside any frame at "
                          f"{f.t0 * 1e3:.3f} ms: {f.raw.hex(' ')}")
    for f in orphans:
        errors.append(f"C>P frame with no request before it at {f.t0 * 1e3:.3f} ms: {f.raw.hex(' ')}")
    for ls in lines.values():
        if ls.baud and abs(ls.baud / BAUD - 1) > 0.025:
            errors.append(f"{ls.name}: measured {ls.baud:.0f} baud, {(ls.baud / BAUD - 1) * 100:+.1f}% "
                          f"off 38400: far more than any UART clock error. Most likely the analyzer's "
                          f"sample rate is too low; record at 4 MHz (at least 1 MHz)")
        if ls.framing_errors:
            errors.append(f"{ls.name}: {ls.framing_errors} UART framing error(s) (stop bit low)")
    for ls in lines.values():
        ls.gaps = [b.t0 - a.t1 for f in (p2c if ls.name == "P>C" else c2p) if f.status == "ok"
                   for a, b in zip(f.bytes, f.bytes[1:])]
    chk = Checker(master)
    for i, e in enumerate(ex):
        chk.check(i, e)
    if expect is not None:
        errors += compare_expected(ex, expect)
    return Result(ex, orphans, lines, errors, swapped)


def compare_expected(ex: list[Exchange], expect: dict) -> list[str]:
    """The capture must contain the transcript's exchanges in order, byte for byte."""
    want = expect["exchanges"]
    if not want:
        return []
    # Line the transcript up with the capture where the most requests agree byte for byte.
    # (Anchoring on the first request alone fails when that one is lost: PING is sent twice.)
    reqs = [bytes.fromhex(w["request"]) for w in want]
    best, start = 0, None
    for off in range(-len(want) + 1, len(ex)):
        n = sum(1 for k, r in enumerate(reqs) if 0 <= off + k < len(ex) and ex[off + k].req.raw == r)
        if n > best:
            best, start = n, off
    if start is None:
        return ["--expect: none of the transcript's requests is in the capture "
                "(was the analyzer recording when capture.py ran?)"]
    errs = []
    for k, w in enumerate(want):
        i = start + k
        if i < 0:
            errs.append(f"--expect: exchange {k + 1} ({w['scenario']}) is not in the capture "
                        f"(the recording started after it)")
            continue
        if i >= len(ex):
            errs.append(f"--expect: capture ends before exchange {k + 1} ({w['scenario']})")
            break
        e = ex[i]
        e.scenario = w["scenario"]
        got_rep = b"".join(f.raw for f in e.replies)
        if e.req.raw != bytes.fromhex(w["request"]):
            errs.append(f"--expect: exchange {k + 1} ({w['scenario']}) request differs: "
                        f"wire {e.req.raw.hex(' ')} vs printer {w['request']}")
        if got_rep != bytes.fromhex(w["reply"]):
            errs.append(f"--expect: exchange {k + 1} ({w['scenario']}) reply differs: "
                        f"wire {got_rep.hex(' ') or '(none)'} vs printer {w['reply'] or '(none)'}")
    return errs


def load(path: pathlib.Path, p2c: str, c2p: str) -> tuple[list[Byte], list[Byte], dict[str, LineStats]]:
    def pick(names: list[str], want: str) -> str:
        if want in names:
            return want
        if want.isdigit():
            for n in names:                               # "Channel 0", "D0", "0", "CH0" ...
                if re.fullmatch(rf"\D*{want}", n.strip()):
                    return n
            if int(want) < len(names):
                return names[int(want)]
        raise InputError(f"no channel {want!r} in the capture (it has: {', '.join(names)})")

    text_head = path.read_text(errors="replace")[:4096]
    if path.suffix.lower() == ".vcd" or "$timescale" in text_head or "$var" in text_head:
        sigs = read_vcd(path)
    else:
        head = text_head.splitlines()[0].lower() if text_head else ""
        if "data" in head or "value" in head:
            by = read_bytes_csv(path)
            names = list(by)
            a, b = pick(names, p2c), pick(names, c2p)
            return by[a], by[b], {"P>C": LineStats("P>C", a, len(by[a]), 0, None, []),
                                  "C>P": LineStats("C>P", b, len(by[b]), 0, None, [])}
        sigs = read_transitions_csv(path)
    names = list(sigs)
    a, b = pick(names, p2c), pick(names, c2p)
    out = []
    stats = {}
    for key, n in (("P>C", a), ("C>P", b)):
        by = uart_decode(sigs[n])
        T = measure_bit_time(sigs[n], by)
        if T:
            for x in by:                       # end of the stop bit at the line's real rate
                x.t1 = x.t0 + 10 * T
        stats[key] = LineStats(key, n, len(by), sum(x.framing_error for x in by),
                               1 / T if T else None, [])
        out.append(by)
    return out[0], out[1], stats


# ------------------------------------------------------------------------- report

def annotate(f: Frame) -> list[str]:
    """The frame in PROTOCOL.md §7's layout: header, one line per field, CRC."""
    raw = f.raw
    hx = lambda b: " ".join(f"{x:02x}" for x in b)  # noqa: E731
    if f.status != "ok" or f.type not in FIELDS or len(f.payload) != LENGTHS.get(f.type, -1):
        return [f"{hx(raw)}"]
    lines = [f"{hx(raw[:3])}"]
    off = 3
    for name, n in FIELDS[f.type]:
        v = raw[off:off + n]
        extra = ""
        if name in ("used", "used'"):
            extra = f" = {struct.unpack('>I', v)[0]}"
        elif name == "delta":
            extra = f" = {struct.unpack('>H', v)[0]}"
        elif name == "cart_id":
            extra = f' "{v.decode(errors="replace")}"'
        elif name == "code":
            extra = f" {cp.ERR_NAMES.get(v[0], '?')}"
        elif name == "version":
            extra = f" = {v[0]}"
        lines.append(f"{hx(v):<48}  {name}{extra}")
        off += n
    lines.append(f"{hx(raw[off:]):<48}  CRC")
    return lines


def ms(x: float | None) -> str:
    return "—" if x is None else f"{x * 1e3:.2f}"


def report(res: Result, source: str) -> str:
    L = [f"# H5 logic-analyzer capture: `{source}`", ""]
    L.append(f"**Result: {'PASS' if res.ok else 'FAIL'}**"
             + ("  (channels were swapped in the capture; corrected)" if res.swapped else ""))
    L += ["", "## Lines", "",
          "| Line | Channel | Bytes | UART framing errors | Measured bit rate | vs. 38400 | Byte time | "
          "Gap between bytes in a frame (max) |",
          "|---|---|---:|---:|---:|---:|---:|---:|"]
    for ls in res.lines.values():
        rate = f"{ls.baud:.0f} baud" if ls.baud else "not measured"
        err = f"{(ls.baud / BAUD - 1) * 100:+.2f}%" if ls.baud else "—"
        bt = f"{10e6 / ls.baud:.1f} µs" if ls.baud else "—"
        gap = f"{max(0.0, max(ls.gaps)) * 1e6:.0f} µs" if ls.gaps else "—"
        L.append(f"| {ls.name} | {ls.channel} | {ls.n_bytes} | {ls.framing_errors} | {rate} | {err} | "
                 f"{bt} | {gap} |")

    L += ["", "## Exchanges", "",
          "| # | Scenario | Request | Reply | Request on wire (ms) | Latency (ms) | Reply on wire (ms) | Checks |",
          "|---:|---|---|---|---:|---:|---:|---|"]
    for i, e in enumerate(res.exchanges, 1):
        req = e.req.name if e.req.status == "ok" else f"{e.req.name if e.req.type is not None else '?'} ({e.req.status} error)"
        rep = ", ".join(f.name + (f" {cp.ERR_NAMES.get(f.payload[0], '?')}" if f.type == cp.T_ERROR and f.payload else "")
                        for f in e.replies) or "none"
        rep_wire = ms(e.replies[0].t1 - e.replies[0].t0) if e.replies else "—"
        checks = "; ".join(["**" + x + "**" for x in e.errors] + e.notes) or "ok"
        L.append(f"| {i} | {e.scenario or ''} | {req} | {rep} | {ms(e.req.t1 - e.req.t0)} | "
                 f"{ms(e.latency)} | {rep_wire} | {checks} |")

    lat: dict[str, list[float]] = {}
    for e in res.exchanges:
        if e.latency is not None and e.req.status == "ok" and e.replies[0].status == "ok":
            lat.setdefault(f"{e.req.name} → {e.replies[0].name}", []).append(e.latency)
    if lat:
        L += ["", "## Latency (end of request's stop bit → reply's start bit)", "",
              "| Exchange | n | min (ms) | median (ms) | max (ms) |", "|---|---:|---:|---:|---:|"]
        for k, v in lat.items():
            L.append(f"| {k} | {len(v)} | {min(v) * 1e3:.2f} | {statistics.median(v) * 1e3:.2f} | "
                     f"{max(v) * 1e3:.2f} |")

    if res.errors:
        L += ["", "## Problems", ""] + [f"* {x}" for x in res.errors]

    L += ["", "## Decoded frames (layout of PROTOCOL.md §7)", "", "```"]
    for i, e in enumerate(res.exchanges, 1):
        title = f"#{i}" + (f" {e.scenario}" if e.scenario else "")
        for f in [e.req, *e.replies]:
            tag = f.name if f.status == "ok" else f"{f.name} [{f.status.upper()} ERROR]"
            body = annotate(f)
            L.append(f"{title:<10} {f.line} {f.t0 * 1e3:10.3f} ms  {tag}")
            L += [" " * 12 + x for x in body]
            title = ""
        L.append("")
    L.append("```")
    return "\n".join(L) + "\n"


# ------------------------------------------------------------------- synthesis (tests)

def synth_edges(stream: list[tuple[float, bytes]], baud: float, gap: float = 0.0) -> list[tuple[float, int]]:
    """Transitions of an idle-high 8N1 line sending each (start time, bytes) burst back to back
    (plus `gap` seconds between bytes). Used by the tests and by capture.py --target sim to
    produce a capture without hardware."""
    T = 1 / baud
    edges: list[tuple[float, int]] = []
    level = 1
    for t, data in stream:
        for b in data:
            bits = [0] + [(b >> i) & 1 for i in range(8)] + [1]
            for k, v in enumerate(bits):
                if v != level:
                    edges.append((t + k * T, v))
                    level = v
            t += 10 * T + gap
    return edges


def write_transitions_csv(path: pathlib.Path, chans: dict[str, list[tuple[float, int]]]) -> None:
    names = list(chans)
    ev = sorted((t, n, v) for n in names for t, v in chans[n])
    cur = {n: 1 for n in names}
    with path.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Time [s]", *names])
        w.writerow(["0.000000000", *(cur[n] for n in names)])
        for t, n, v in ev:
            cur[n] = v
            w.writerow([f"{t:.9f}", *(cur[n] for n in names)])


def write_vcd(path: pathlib.Path, chans: dict[str, list[tuple[float, int]]]) -> None:
    ids = {n: chr(33 + i) for i, n in enumerate(chans)}
    ev = sorted((round(t * 1e9), ids[n], v) for n in chans for t, v in chans[n])
    out = ["$timescale 1 ns $end", "$scope module la $end"]
    out += [f"$var wire 1 {ids[n]} {n.replace(' ', '_')} $end" for n in chans]
    out += ["$upscope $end", "$enddefinitions $end", "#0"] + [f"1{i}" for i in ids.values()]
    last = None
    for t, i, v in ev:
        if t != last:
            out.append(f"#{t}")
            last = t
        out.append(f"{v}{i}")
    path.write_text("\n".join(out) + "\n")


# ---------------------------------------------------------------------------- main

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("capture", type=pathlib.Path)
    ap.add_argument("--p2c", default="0", help="printer->cartridge channel: index or name (default 0)")
    ap.add_argument("--c2p", default="1", help="cartridge->printer channel: index or name (default 1)")
    ap.add_argument("--expect", type=pathlib.Path, help="transcript JSON written by capture.py")
    ap.add_argument("--no-verify", action="store_true",
                    help="do not check tags (a cartridge keyed from something other than DEV_MASTER)")
    ap.add_argument("--out", type=pathlib.Path, help="write the Markdown report here")
    a = ap.parse_args(argv)
    try:
        p2c, c2p, lines = load(a.capture, a.p2c, a.c2p)
    except (InputError, OSError, ValueError) as e:
        print(f"la_decode: {e}", file=sys.stderr)
        return 2
    expect = json.loads(a.expect.read_text(encoding="utf-8")) if a.expect else None
    res = analyse(p2c, c2p, lines, None if a.no_verify else cp.DEV_MASTER, expect)
    text = report(res, a.capture.name)
    if a.out:
        a.out.write_text(text, encoding="utf-8")
    print(text)
    return 0 if res.ok else 1


if __name__ == "__main__":
    sys.exit(main())
