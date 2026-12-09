#!/usr/bin/env python3
"""fuzz.py - frame fuzzer: 2,000 corrupted messages at the cartridge, every reply checked.

    python host/fuzz.py                                  # simulated cartridge (~10 s)
    python host/fuzz.py --sanitize                       # ... with ASan/UBSan in the C core
    python host/fuzz.py --target board --uart COM9 [--usb COM7]     # ~14 min

Each case takes a genuine request (PING, CHALLENGE, or a CONSUME with a valid tag for a live
session), corrupts it with one of the mutators below, and sends the raw bytes. The same
seed gives the same mutations on the simulator and on the board, so a failure on the board
can be replayed on the PC under the sanitizers.

The oracle is a small reference model written from the spec (frame.h, cart.h), not from
the C code: a frame parser (SOF, LEN check up front, CRC, 50 ms inter-byte timeout, no
backtracking) and the cartridge's answer to each frame that gets through. After every case:

  1. the cartridge's replies are exactly what the model predicts (no reply to a damaged frame,
     the right ERROR code for a malformed or forged request, a correct AUTH for a CHALLENGE);
  2. no corrupted message is ever accepted as a CONSUME: the counter never moves;
  3. the cartridge still answers a genuine PING (the parser resynchronised; no lock-up);
  4. every --deep-every cases, a genuine CHALLENGE proves `used` is still where it started.

At the end, `used` must equal its starting value (2,000 attacks, 0 units of ink spent). With
--usb, the board's debug line is read before and after: the boot count must not change (no
watchdog reset or crash) and the parser's error counters must match the model.

On the simulator, --sanitize compiles the C core with AddressSanitizer + UBSan, so any
out-of-bounds access or undefined behaviour on these inputs aborts the run.

Leaves the board as it found it (no units spent). Needs a provisioned board running the
secure image (`pio run -e device -t upload`, then `printer.py provision CartDev1`).
"""
from __future__ import annotations

import argparse
import collections
import hmac
import pathlib
import random
import re
import sys
import time
from dataclasses import dataclass, field

import cartproto as cp
import devproto as dp

TIMEOUT_MS = 50          # frame.h FRAME_TIMEOUT_MS
GAP_MS = 80              # a "stall" inside a case: longer than the timeout
SETTLE_MS = 70           # quiet time after a case, so the next one starts with an idle parser


# ---- reference model --------------------------------------------------------------------

class RefParser:
    """frame.h's receive state machine, written from the spec. On any error it returns to
    hunting for SOF at the NEXT byte; it never re-scans bytes it already consumed."""

    def __init__(self):
        self.st, self.buf, self.need, self.last = "sof", bytearray(), 0, 0.0
        self.stats = collections.Counter()

    def feed(self, b: int, now: float):
        if self.st != "sof" and int(now) - int(self.last) > TIMEOUT_MS:
            self.stats["err_timeout"] += 1
            self.st = "sof"
        self.last = now
        if self.st == "sof":
            if b == dp.SOF:
                self.st, self.buf = "type", bytearray()
            else:
                self.stats["bytes_dropped"] += 1
        elif self.st == "type":
            self.buf.append(b)
            self.st = "len"
        elif self.st == "len":
            if b > dp.MAX_PAYLOAD:
                self.stats["err_len"] += 1
                self.st = "sof"
            else:
                self.buf.append(b)
                self.need = b + 2
                self.st = "body"
        else:
            self.buf.append(b)
            self.need -= 1
            if self.need == 0:
                self.st = "sof"
                body, crc = bytes(self.buf[:-2]), int.from_bytes(self.buf[-2:], "big")
                if dp.crc16(body) != crc:
                    self.stats["err_crc"] += 1
                    return None
                self.stats["frames_ok"] += 1
                return body[0], body[2:]
        return None

    def poll(self, now: float):
        if self.st != "sof" and int(now) - int(self.last) > TIMEOUT_MS:
            self.stats["err_timeout"] += 1
            self.st = "sof"


@dataclass
class Expect:
    """One predicted reply. AUTH replies carry a nonce we cannot predict: they are checked by
    verifying the tag over the Np that was actually sent."""
    type: int
    payload: bytes | None = None
    np: bytes | None = None


class RefCart:
    """cart.h's answer to each request, for a provisioned cartridge in the READY state."""

    def __init__(self, cart_id: bytes, used: int, keys: cp.Keys):
        self.cart_id, self.used, self.keys = cart_id, used, keys
        self.session = False
        self.genuine_consume: bytes | None = None   # the one CONSUME payload that would be valid

    def handle(self, t: int, p: bytes) -> Expect:
        def error(code):
            return Expect(cp.T_ERROR, bytes([code]))

        if t == cp.T_PROVISION:
            return error(cp.E_PROVISIONED)
        if t == cp.T_PING:
            return error(cp.E_BAD_LEN) if p else Expect(cp.T_PONG, bytes([cp.VERSION]) + self.cart_id)
        if t == cp.T_CHALLENGE:
            if len(p) != cp.NONCE_LEN:
                return error(cp.E_BAD_LEN)                 # an old session stays alive
            self.session, self.genuine_consume = True, None
            return Expect(cp.T_AUTH, np=p)
        if t == cp.T_CONSUME:
            live, self.session = self.session, False       # any CONSUME attempt burns Nk
            if len(p) != 2 + cp.TAG_LEN:
                return error(cp.E_BAD_LEN)
            if not live:
                return error(cp.E_NO_SESSION)
            if p == self.genuine_consume:
                raise AssertionError("fuzzer generated an intact CONSUME")
            return error(cp.E_BAD_TAG)
        return error(cp.E_UNKNOWN)

    def check(self, exp: Expect, got: dp.Frame) -> str | None:
        """None if `got` is the reply the model expects, else what is wrong."""
        if got.type != exp.type:
            return f"type {got.type:#04x}, expected {exp.type:#04x}"
        if exp.payload is not None:
            return None if got.payload == exp.payload else \
                f"payload {got.payload.hex()}, expected {exp.payload.hex()}"
        p = got.payload                                     # AUTH
        if len(p) != 44 or p[:8] != self.cart_id or int.from_bytes(p[8:12], "big") != self.used:
            return f"AUTH fields wrong: {p.hex()}"
        if not hmac.compare_digest(p[28:], cp.tag(self.keys.auth, 1, exp.np, p[:28])):
            return "AUTH tag does not verify over the Np that was sent"
        return None


# ---- mutators ---------------------------------------------------------------------------
# Each takes (rng, genuine encoded frame) and returns a list of chunks: bytes are sent back
# to back within a chunk, with a GAP_MS stall between chunks.

def _xor(rng) -> int:
    return rng.randrange(1, 256)          # never 0: a "mutation" must change the byte


def _fix(t: int, payload: bytes) -> bytes:
    return dp.encode(t, payload)          # recompute LEN and CRC: reaches the protocol logic


def m_bitflip(rng, f):
    b = bytearray(f)
    for _ in range(rng.randint(1, 4)):
        b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
    return [bytes(b)] if bytes(b) != f else [bytes(b[:-1])]


def m_byte(rng, f):
    b = bytearray(f)
    b[rng.randrange(len(b))] ^= _xor(rng)
    return [bytes(b)]


def m_truncate(rng, f):
    return [f[:rng.randrange(1, len(f))]]          # sender dies mid-frame: timeout


def m_extend(rng, f):
    return [f + rng.randbytes(rng.randint(1, 24))]


def m_len(rng, f):
    b = bytearray(f)
    b[2] = rng.choice([v for v in range(256) if v != f[2]])
    return [bytes(b)]


def m_oversize(rng, f):
    n = rng.randint(dp.MAX_PAYLOAD + 1, 255)       # claims more than the 64-byte buffer
    return [bytes([dp.SOF, f[1], n]) + rng.randbytes(rng.randint(n // 2, n + 4))]


def m_crc(rng, f):
    b = bytearray(f)
    b[rng.choice([-1, -2])] ^= _xor(rng)
    return [bytes(b)]


def m_payload_fixcrc(rng, f):
    t, p = f[1], bytearray(f[3:-2])
    if not p:
        return [_fix(t, rng.randbytes(rng.randint(1, dp.MAX_PAYLOAD)))]
    for _ in range(rng.randint(1, 3)):
        p[rng.randrange(len(p))] ^= _xor(rng)
    return [_fix(t, bytes(p))]


def m_resize_fixcrc(rng, f):
    t, p = f[1], f[3:-2]
    n = rng.choice([v for v in range(dp.MAX_PAYLOAD + 1) if v != len(p)])
    return [_fix(t, (p + rng.randbytes(dp.MAX_PAYLOAD))[:n])]


def m_type_fixcrc(rng, f):
    return [_fix(rng.choice([v for v in range(256) if v != f[1]]), f[3:-2])]


def m_garbage(rng, f):
    return [rng.randbytes(rng.randint(1, 120))]


def m_noise_then_frame(rng, f):
    """Line noise, then an intact frame: the parser must resync. Only used with PING and
    CHALLENGE (an intact CONSUME would really spend ink)."""
    noise = bytes(b for b in rng.randbytes(rng.randint(1, 40)) if b != dp.SOF) or b"\x00"
    return [noise + f]


def m_sof_storm(rng, f):
    return [bytes([dp.SOF]) * rng.randint(1, 6) + f[1:]]


def m_stall(rng, f):
    """First part, a stall longer than the timeout, then the rest: the rest is junk now."""
    cut = rng.randrange(1, len(f))
    return [f[:cut], f[cut:]]


def m_glued(rng, f):
    """A damaged frame glued to the front of the real one. Only the LAST frame of a case may
    make the cartridge do slow work (see README: the UART receive buffer is 64 bytes)."""
    junk = bytearray(dp.encode(rng.randrange(256), rng.randbytes(rng.randint(0, 20))))
    junk[-1] ^= _xor(rng)                                  # bad CRC: no reply, no work
    return [bytes(junk) + f]


MUTATORS = {
    "bitflip": m_bitflip, "byte": m_byte, "truncate": m_truncate, "extend": m_extend,
    "len": m_len, "oversize": m_oversize, "crc": m_crc, "payload+crc": m_payload_fixcrc,
    "resize+crc": m_resize_fixcrc, "type+crc": m_type_fixcrc, "garbage": m_garbage,
    "noise+frame": m_noise_then_frame, "sof-storm": m_sof_storm, "stall": m_stall,
    "glued": m_glued,
}
INTACT_OK = {"extend", "noise+frame", "sof-storm", "glued", "stall"}   # may deliver the real frame
BASES = [("ping", 2), ("challenge", 3), ("consume", 5)]          # weights


@dataclass
class Case:
    i: int
    base: str
    mutator: str
    chunks: list[bytes]
    expected: list[Expect] = field(default_factory=list)
    got: list[dp.Frame] = field(default_factory=list)
    problem: str | None = None


# ---- targets ----------------------------------------------------------------------------

class SimTarget:
    """CFirmware: the C frame parser + device core on the PC, with a fake clock."""

    def __init__(self, sanitize: bool):
        import coresim
        self.lib = coresim.load_core(sanitize=sanitize)
        dev = coresim.CDevice(self.lib, c_heap=True)
        cp.Printer(dev.xfer).provision(cp.DEV_CART_ID, cp.diversify(cp.DEV_MASTER, cp.DEV_CART_ID))
        dev.boot()
        self.fw = coresim.CFirmware(self.lib, dev)
        cp.Printer(self.xfer).print_job(110)        # start from a non-zero counter
        self.boot_before = dev.boot_count

    def xfer(self, t: int, payload: bytes):
        frames = dp.Decoder().feed(self.fw.rx(dp.encode(t, payload)))
        self.fw.idle(SETTLE_MS)
        if len(frames) != 1:
            raise cp.LinkTimeout(f"{len(frames)} replies to a genuine request")
        return frames[0].type, frames[0].payload

    def send(self, chunks: list[bytes], n_expected: int) -> list[dp.Frame]:
        dec, out = dp.Decoder(), []
        for k, c in enumerate(chunks):
            if k:
                self.fw.idle(GAP_MS)
            out += dec.feed(self.fw.rx(c))
        self.fw.idle(SETTLE_MS)
        return out

    def now(self) -> float:
        return self.fw.now

    def parser_stats(self) -> dict:
        return self.fw.stats

    def boot_count(self) -> int:
        return self.fw.dev.boot_count


class BoardTarget:
    def __init__(self, uart: str, usb: str | None):
        from link import open_serial
        self.link = open_serial(uart)
        self.link.retries = 0                # strict: a genuine request must work first time
        self.usb = usb
        self._status0 = read_status(usb) if usb else None

    def xfer(self, t: int, payload: bytes):
        return self.link.xfer(t, payload)

    def send(self, chunks: list[bytes], n_expected: int) -> list[dp.Frame]:
        port = self.link.port
        port.reset_input_buffer()
        dec, out = dp.Decoder(), []
        for k, c in enumerate(chunks):
            if k:
                time.sleep(GAP_MS / 1000)
            port.write(c)
        # Wait for the predicted replies (HMAC takes ~120 ms), or long enough to be sure that
        # nothing comes when none is predicted; then stay quiet so the parser is idle again.
        deadline = time.monotonic() + (0.6 if n_expected else 0.25)
        while time.monotonic() < deadline and len(out) < max(n_expected, 1):
            out += dec.feed(port.read(64))
        quiet = time.monotonic() + SETTLE_MS / 1000
        while time.monotonic() < quiet:
            out += dec.feed(port.read(64))
        return out

    def status(self) -> dict | None:
        return read_status(self.usb) if self.usb else None


def read_status(usb_port: str, timeout: float = 8.0) -> dict:
    """One line of main.cpp's debug status from the board's own USB port (every 3 s)."""
    import serial
    with serial.Serial(usb_port, 115200, timeout=0.2) as s:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            line = s.readline().decode(errors="replace")
            if "selftest=" in line:
                return {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", line)}
    raise RuntimeError(f"no status line on {usb_port} within {timeout} s")


# ---- the run ----------------------------------------------------------------------------

GENUINE_ERRORS = (cp.LinkTimeout, cp.CartError, cp.ProtocolError, cp.AuthFailed)


def recover(printer: cp.Printer, model: RefCart, seconds: float = 6.0) -> str:
    """After a genuine request went unanswered: PING until the cartridge answers again.
    Says how long it took. About 1.5 s or more looks like a reset (watchdog), not line noise."""
    model.session, model.genuine_consume = False, None
    t0 = time.monotonic()
    while time.monotonic() - t0 < seconds:
        try:
            printer.ping()
            return f"answered PING again after {time.monotonic() - t0:.1f} s"
        except GENUINE_ERRORS:
            time.sleep(0.2)
    return f"did not come back within {seconds:.0f} s"


def make_case(seed: int, i: int, printer: cp.Printer, model: RefCart) -> tuple[Case, random.Random]:
    rng = random.Random(f"device-auth-fuzz:{seed}:{i}")
    base = rng.choices([b for b, _ in BASES], [w for _, w in BASES])[0]
    names = [m for m in MUTATORS if not (base == "consume" and m in INTACT_OK)]
    mut = rng.choice(names)
    if base == "ping":
        frame = dp.encode(cp.T_PING)
    elif base == "challenge":
        frame = dp.encode(cp.T_CHALLENGE, rng.randbytes(cp.NONCE_LEN))
    else:
        s = printer.authenticate()               # a genuine, live session to attack
        model.session = True
        model.genuine_consume = cp.Printer.consume_request(s, rng.randint(1, 5))
        frame = dp.encode(cp.T_CONSUME, model.genuine_consume)
    return Case(i, base, mut, MUTATORS[mut](rng, frame)), rng


def run(target, n: int, seed: int, deep_every: int, verbose: bool = False) -> tuple[list[Case], dict]:
    printer = cp.Printer(target.xfer)
    # Parser counters are compared from here on: the simulator's snapshot is taken now, the
    # board's before run() starts (BoardTarget.__init__). Both come before this first CHALLENGE,
    # so it is counted like every other genuine frame.
    stats0 = target.parser_stats() if isinstance(target, SimTarget) else None
    s0 = printer.authenticate()
    genuine_frames = 1
    used0 = s0.used
    model = RefCart(s0.cart_id, used0, s0.keys)
    ref = RefParser()
    cases = []
    t_start = time.monotonic()
    for i in range(n):
        if i and i % 100 == 0 and not verbose:
            fails = sum(bool(c.problem) for c in cases)
            print(f"  {i:4d}/{n} cases, {fails} failure(s), {time.monotonic() - t_start:.0f} s",
                  flush=True)
        try:
            case, _ = make_case(seed, i, printer, model)
        except GENUINE_ERRORS as e:
            # The genuine CHALLENGE that sets up a CONSUME case went unanswered: the problem is
            # in what happened BEFORE this case. Record it, see whether the cartridge comes
            # back, and go on (or stop, if it is gone).
            case = Case(i, "consume", "-", [], problem=f"genuine CHALLENGE (setup) failed: {e}; "
                        + recover(printer, model))
            cases.append(case)
            print(f"[FAIL] #{i:4d} {case.problem}\n        previous case: "
                  + (f"#{cases[-2].i} {cases[-2].base} {cases[-2].mutator} "
                     f"{' | '.join(c.hex() for c in cases[-2].chunks)[:100]}" if len(cases) > 1 else "none"))
            if "did not come back" in case.problem:
                break
            continue
        if case.base == "consume":
            genuine_frames += 1
        # model: what the parser makes of the bytes, and what the cartridge says to each frame
        now = 0.0
        for k, chunk in enumerate(case.chunks):
            if k:
                now += GAP_MS
                ref.poll(now)
            for b in chunk:
                now += 10 / 38400 * 1000
                fr = ref.feed(b, now)
                if fr is not None:
                    case.expected.append(model.handle(*fr))
        now += SETTLE_MS
        ref.poll(now)
        case.got = target.send(case.chunks, len(case.expected))
        if len(case.got) != len(case.expected):
            case.problem = (f"{len(case.got)} replies, model predicts {len(case.expected)}: "
                            + " ".join(f"{f.type:#04x}:{f.payload.hex()}" for f in case.got))
        else:
            for e, g in zip(case.expected, case.got):
                case.problem = case.problem or model.check(e, g)
        if any(g.type == cp.T_CONSUMED for g in case.got):
            case.problem = "a corrupted message was ACCEPTED as a CONSUME"
        # the cartridge must still talk: genuine PING (and periodically the counter itself)
        try:
            ver, cid = printer.ping()
            genuine_frames += 1
            if (ver, cid) != (cp.VERSION, model.cart_id):
                case.problem = case.problem or f"PING after the case: version={ver} id={cid.hex()}"
            if deep_every and (i + 1) % deep_every == 0:
                s = printer.authenticate()
                genuine_frames += 1
                model.session, model.genuine_consume = True, None
                if s.used != used0:
                    case.problem = case.problem or f"counter moved: used={s.used}, was {used0}"
        except GENUINE_ERRORS as e:
            case.problem = case.problem or (f"genuine request failed after the case: {e}; "
                                            + recover(printer, model))
        cases.append(case)
        if verbose or case.problem:
            tag = "FAIL" if case.problem else "ok  "
            print(f"[{tag}] #{i:4d} {case.base:9s} {case.mutator:12s} "
                  f"{' | '.join(c.hex() for c in case.chunks)[:100]}"
                  + (f"\n        -> {case.problem}" if case.problem else ""))
    end = printer.authenticate()
    genuine_frames += 1
    summary = {"used_before": used0, "used_after": end.used, "genuine_frames": genuine_frames,
               "model_stats": dict(ref.stats)}
    if isinstance(target, SimTarget):
        st1 = target.parser_stats()
        summary["parser_delta"] = {k: st1[k] - stats0[k] for k in st1}
    return cases, summary


def report(cases: list[Case], summary: dict, target_name: str, seed: int, extra: list[str]) -> str:
    by = collections.defaultdict(lambda: collections.Counter())
    for c in cases:
        r = by[c.mutator]
        r["cases"] += 1
        r["frames"] += len(c.expected)
        for g in c.got:
            r["ERROR" if g.type == cp.T_ERROR else {cp.T_PONG: "PONG", cp.T_AUTH: "AUTH"}.get(g.type, "other")] += 1
        r["fail"] += bool(c.problem)
    rows = ["| Mutator | Cases | Frames that passed CRC | ERROR replies | PONG/AUTH replies | Failures |",
            "|---|---:|---:|---:|---:|---:|"]
    for m in MUTATORS:
        r = by[m]
        rows.append(f"| {m} | {r['cases']} | {r['frames']} | {r['ERROR']} | "
                    f"{r['PONG'] + r['AUTH']} | {r['fail']} |")
    tot = collections.Counter()
    for r in by.values():
        tot.update(r)
    rows.append(f"| **total** | **{tot['cases']}** | **{tot['frames']}** | **{tot['ERROR']}** | "
                f"**{tot['PONG'] + tot['AUTH']}** | **{tot['fail']}** |")
    consumed = sum(g.type == cp.T_CONSUMED for c in cases for g in c.got)
    lines = [f"Target: {target_name}, seed {seed}, {len(cases)} corrupted messages", "",
             *rows, "",
             f"- Accepted as CONSUME: **{consumed}**",
             f"- Counter: used={summary['used_before']} before, used={summary['used_after']} after",
             *extra]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", choices=["sim", "board"], default="sim")
    ap.add_argument("-n", type=int, default=2000, help="number of corrupted messages")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--sanitize", action="store_true", help="sim: ASan + UBSan in the C core")
    ap.add_argument("--uart", help="board: the USB-to-UART adapter's port")
    ap.add_argument("--usb", help="board (optional): the board's own USB port, for the debug "
                    "line (boot count and parser counters before and after)")
    ap.add_argument("--deep-every", type=int, default=None,
                    help="authenticate and check the counter every N cases "
                    "(default: every case on sim, every 50 on the board)")
    ap.add_argument("-v", action="store_true", help="print every case")
    ap.add_argument("--out", help="also write the report (markdown) to this file")
    a = ap.parse_args()

    if a.target == "sim":
        if a.sanitize:
            import coresim
            coresim.use_sanitizer_runtime()
        target, deep = SimTarget(a.sanitize), a.deep_every or 1
    else:
        if not a.uart:
            ap.error("--target board needs --uart")
        target, deep = BoardTarget(a.uart, a.usb), a.deep_every or 50

    t0 = time.monotonic()
    cases, summary = run(target, a.n, a.seed, deep, a.v)
    dt = time.monotonic() - t0
    fails = [c for c in cases if c.problem]
    extra = [f"- Genuine PING after every case: {len(cases) - sum('genuine request' in (c.problem or '') for c in cases)}"
             f"/{len(cases)} answered",
             f"- Run time: {dt:.1f} s"]
    if summary["used_after"] != summary["used_before"]:
        fails.append(Case(-1, "-", "-", [], problem="counter changed over the run"))
    want = {**{k: 0 for k in ("frames_ok", "err_crc", "err_len", "err_timeout", "bytes_dropped")},
            **summary["model_stats"]}
    want["frames_ok"] += summary["genuine_frames"]
    if "parser_delta" in summary:
        ok = summary["parser_delta"] == want
        extra.append(f"- Parser counters match the model: {'yes' if ok else 'NO'} "
                     f"({summary['parser_delta']})")
        if not ok:
            fails.append(Case(-1, "-", "-", [], problem=f"parser counters {summary['parser_delta']} != model {want}"))
        if a.sanitize:
            extra.append("- C core built with AddressSanitizer + UBSan: no reports")
    if isinstance(target, BoardTarget) and a.usb:
        st0, st1 = target._status0, target.status()
        delta = {k: (st1[k] - st0[k]) % 65536 for k in
                 ("frames", "crc", "len", "timeout", "junk")}
        model = {"frames": want["frames_ok"], "crc": want["err_crc"], "len": want["err_len"],
                 "timeout": want["err_timeout"], "junk": want["bytes_dropped"]}
        extra.append(f"- Boot count: {st0['boot']} before, {st1['boot']} after "
                     f"({'no reset' if st0['boot'] == st1['boot'] else 'THE BOARD RESET'})")
        extra.append(f"- Parser counters on the board: {delta}; model: {model}")
        if st0["boot"] != st1["boot"]:
            fails.append(Case(-1, "-", "-", [], problem="board reset during the run"))
        if delta != model:
            fails.append(Case(-1, "-", "-", [], problem="board parser counters differ from the model"))
    md = report(cases, summary, a.target + (" (ASan+UBSan)" if a.sanitize else ""), a.seed, extra)
    md += f"\n\n**{'PASS' if not fails else f'FAIL: {len(fails)} problem(s)'}**"
    print(md)
    if a.out:
        pathlib.Path(a.out).write_text(md + "\n")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
