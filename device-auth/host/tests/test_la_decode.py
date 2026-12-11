"""M7 (H5): the logic-analyzer decoder, on synthetic captures of the simulated cartridge.

capture.py --target sim runs the four H5 scenarios against the real C core and writes the
printer's transcript plus a synthetic two-channel waveform. The decoder must read the bits back
into exactly those bytes, check every frame against PROTOCOL.md, measure each line's bit rate,
and FAIL when the wire breaks a rule (a reply to a bad frame, a replay accepted, a bad tag)."""
import json

import pytest

import capture
import cartproto as cp
import devproto as dp
import la_decode as la

CART_BAUD = 8e6 / (8 * 26)          # ATmega32u4 at 8 MHz, U2X, UBRR 25


@pytest.fixture(scope="module")
def sim(tmp_path_factory, lib):
    d = tmp_path_factory.mktemp("h5")
    rc = capture.main(["--target", "sim", "--out", str(d / "h5.json"), "--wave", str(d / "w.csv")])
    assert rc == 0
    return d, json.loads((d / "h5.json").read_text())


def decode(path, expect=None, **kw):
    p2c, c2p, lines = la.load(path, kw.get("p2c", "0"), kw.get("c2p", "1"))
    return la.analyse(p2c, c2p, lines, cp.DEV_MASTER, expect)


def wave(path, p2c, c2p, fmt="csv", cart_baud=CART_BAUD):
    chans = {"Channel 0": la.synth_edges(p2c, la.BAUD), "Channel 1": la.synth_edges(c2p, cart_baud)}
    (la.write_vcd if fmt == "vcd" else la.write_transitions_csv)(path, chans)
    return path


def test_transcript_has_the_four_scenarios(sim):
    _, t = sim
    assert [e["scenario"] for e in t["exchanges"]] == ["ping", "job", "job", "replay", "framing", "framing"]
    replay, bad = t["exchanges"][3], t["exchanges"][4]
    assert replay["request"] == t["exchanges"][2]["request"]
    assert replay["reply"] == dp.encode(cp.T_ERROR, bytes([cp.E_NO_SESSION])).hex(" ")
    assert bad["reply"] == ""


def test_synthetic_capture_decodes_and_passes(sim):
    d, t = sim
    res = decode(d / "w.csv", t)
    assert res.ok, (res.errors, [e.errors for e in res.exchanges])
    assert [e.scenario for e in res.exchanges] == [e["scenario"] for e in t["exchanges"]]
    for e, w in zip(res.exchanges, t["exchanges"]):
        assert e.req.raw.hex(" ") == w["request"]
        assert b"".join(f.raw for f in e.replies).hex(" ") == w["reply"]
    notes = " ".join(n for e in res.exchanges for n in e.notes)
    for want in ("tag1 verifies", "tag2 verifies", "tag3 verifies", "replay of the CONSUME",
                 "framing error (crc)"):
        assert want in notes


def test_bit_rate_and_latency_are_measured(sim):
    d, t = sim
    res = decode(d / "w.csv", t)
    assert res.lines["P>C"].baud == pytest.approx(38400, rel=1e-4)
    assert res.lines["C>P"].baud == pytest.approx(CART_BAUD, rel=1e-4)     # +0.16%
    auth = res.exchanges[1]
    assert auth.latency == pytest.approx(0.118, abs=1e-5)
    assert "PASS" in la.report(res, "w.csv")


def test_vcd_and_swapped_channels(sim, tmp_path):
    d, t = sim
    by = {"P>C": [], "C>P": []}
    p2c, c2p, _ = la.load(d / "w.csv", "0", "1")
    for k, bs in (("P>C", p2c), ("C>P", c2p)):
        by[k] = [(b.t0, bytes([b.value])) for b in bs]
    # the probes the wrong way round, in a VCD
    w = wave(tmp_path / "s.vcd", by["C>P"], by["P>C"], fmt="vcd")
    res = decode(w, t)
    assert res.swapped and res.ok


def test_analyzer_byte_table(sim, tmp_path):
    """Bytes already decoded by the analyzer (Saleae 'Export table' of two serial analyzers)."""
    d, t = sim
    p2c, c2p, _ = la.load(d / "w.csv", "0", "1")
    rows = sorted([(b.t0, "TX", b.value) for b in p2c] + [(b.t0, "RX", b.value) for b in c2p])
    f = tmp_path / "table.csv"
    f.write_text("name,type,start_time,duration,data\n" +
                 "".join(f"{n},data,{t0:.9f},0.00026,0x{v:02X}\n" for t0, n, v in rows))
    res = decode(f, t, p2c="TX", c2p="RX")
    assert res.ok, res.errors
    assert res.lines["C>P"].baud is None


def _job(tmp_path, mangle):
    """One CHALLENGE/AUTH/CONSUME/CONSUMED from the C core, passed through mangle()."""
    import coresim
    dev = coresim.CDevice(coresim.load_core())
    p = cp.Printer(dev.xfer)
    p.provision(cp.DEV_CART_ID, p.cart_key(cp.DEV_CART_ID))
    dev.boot()
    log = []

    def xfer(ty, pl):
        r = dev.xfer(ty, pl)
        log.append((dp.encode(ty, pl), dp.encode(*r)))
        return r

    p.xfer = xfer
    s = p.authenticate()
    p.consume(s, 3)
    p2c, c2p, t = [], [], 0.01
    for req, rep in mangle(log):
        p2c.append((t, req))
        t += len(req) * 10 / la.BAUD + 0.05
        if rep:
            c2p.append((t, rep))
            t += len(rep) * 10 / CART_BAUD + 0.05
    return decode(wave(tmp_path / "j.csv", p2c, c2p))


def test_clean_job_passes(tmp_path, lib):
    res = _job(tmp_path, lambda log: log)
    assert res.ok, (res.errors, [e.errors for e in res.exchanges])


def test_reply_to_a_bad_frame_fails(tmp_path, lib):
    def m(log):
        (req, rep), rest = log[0], log[1:]
        bad = bytearray(req)
        bad[-1] ^= 1
        return [(bytes(bad), rep), *rest]       # a cartridge that ignores the CRC
    res = _job(tmp_path, m)
    assert not res.ok
    assert any("answered a frame with a framing error" in x for e in res.exchanges for x in e.errors)


def test_forged_auth_tag_fails(tmp_path, lib):
    def m(log):
        (req, rep), rest = log[0], log[1:]
        f = bytearray(rep[1:-2])
        f[-1] ^= 0x80                              # tag1 changed, CRC recomputed
        return [(req, dp.encode(f[0], bytes(f[2:]))), *rest]
    res = _job(tmp_path, m)
    assert any("tag1 does not verify" in x for e in res.exchanges for x in e.errors)


def test_accepted_replay_fails(tmp_path, lib):
    res = _job(tmp_path, lambda log: [*log, log[1]])   # CONSUME replayed and accepted again
    assert any("replayed CONSUME was not answered ERROR NO_SESSION" in x
               for e in res.exchanges for x in e.errors)


def test_uart_framing_error_is_reported(tmp_path):
    """A stop bit held low (a UART framing error) on the reply line."""
    p2c, c2p = [(0.01, dp.encode(cp.T_PING))], [(0.02, bytes([0xA5]))]
    w = tmp_path / "fe.csv"
    chans = {"Channel 0": la.synth_edges(p2c, la.BAUD),
             "Channel 1": la.synth_edges(c2p, la.BAUD) + [(0.02 + 9 / la.BAUD, 0), (0.03, 1)]}
    la.write_transitions_csv(w, chans)
    res = decode(w)
    assert not res.ok
    assert res.lines["C>P"].framing_errors >= 1


def _pulseview_vcd(path, src, rate, comment=True):
    """src's capture re-sampled at `rate` and written as sigrok/PulseView writes a VCD."""
    sigs = la.read_transitions_csv(src)
    ids = dict(zip(sigs, '!"'))
    ev = sorted((int(t * rate), ids[n], v) for n, s in sigs.items() for t, v in zip(s.times, s.levels))
    head = ["$version libsigrok 0.5.2 $end"]
    if comment:
        head += ["$comment", f"  Acquisition with 2/8 channels at {rate / 1e3:g} kHz", "$end"]
    head += [f"$timescale {round(1e9 / rate)} ns $end", "$scope module libsigrok $end",
             '$var wire 1 ! D0 $end', '$var wire 1 " D1 $end', "$upscope $end",
             "$enddefinitions $end", '#0 1! 1"']
    lines, last = [], None
    for t, i, v in ev:
        if t != last:
            lines.append(f"#{t}")
            last = t
        lines[-1] += f" {v}{i}"
    path.write_text("\n".join(head + lines) + "\n")
    return path


def test_pulseview_vcd_at_4_mhz_passes(sim, tmp_path):
    d, t = sim
    res = decode(_pulseview_vcd(tmp_path / "pv.vcd", d / "w.csv", 4e6), t)
    assert res.ok, res.errors
    assert res.lines["C>P"].baud == pytest.approx(CART_BAUD, rel=1e-3)


def test_too_slow_sample_rate_is_named(sim, tmp_path):
    """40 kHz (one sample per 25 µs, about one per bit): the bench mistake H5 first hit."""
    d, _ = sim
    with pytest.raises(la.InputError, match="too slow"):
        decode(_pulseview_vcd(tmp_path / "slow.vcd", d / "w.csv", 40e3))
    res = decode(_pulseview_vcd(tmp_path / "slow2.vcd", d / "w.csv", 40e3, comment=False))
    assert not res.ok
    assert any("sample rate is too low" in x for x in res.errors)


def _triggered(path, src):
    """src's capture as an analyzer triggered on channel 0's first falling edge records it:
    the recording starts inside the first start bit, with channel 0 already low."""
    sigs = la.read_transitions_csv(src)
    t0 = sigs["Channel 0"].times[0]
    chans = {}
    for n, s in sigs.items():
        chans[n] = [(t - t0, v) for t, v in zip(s.times, s.levels) if t > t0]
    rows = sorted((t, n, v) for n in chans for t, v in chans[n])
    cur = {"Channel 0": 0, "Channel 1": 1}
    out = ["Time [s],Channel 0,Channel 1", "0.000000000,0,1"]
    for t, n, v in rows:
        cur[n] = v
        out.append(f"{t:.9f},{cur['Channel 0']},{cur['Channel 1']}")
    path.write_text("\n".join(out) + "\n")
    return path


def test_capture_triggered_on_the_first_byte(sim, tmp_path):
    """Found on the bench: PulseView triggered on D0's falling edge starts mid start bit."""
    d, t = sim
    res = decode(_triggered(tmp_path / "trig.csv", d / "w.csv"), t)
    assert res.ok, (res.errors, [e.errors for e in res.exchanges])
    assert res.exchanges[0].req.raw == dp.encode(cp.T_PING)


def test_expect_reports_exchanges_missed_at_the_start(sim, tmp_path):
    """A recording that starts late: the rest still lines up, and what is missing is named."""
    d, t = sim
    late = dict(t, exchanges=t["exchanges"])
    p2c, c2p, lines = la.load(d / "w.csv", "0", "1")
    cut = c2p[13].t1                                  # drop the first PING and its PONG
    res = la.analyse([b for b in p2c if b.t0 > cut], [b for b in c2p if b.t0 > cut], lines,
                     cp.DEV_MASTER, late)
    assert any("exchange 1 (ping) is not in the capture" in x for x in res.errors)
    assert [e.scenario for e in res.exchanges] == ["job", "job", "replay", "framing", "framing"]
