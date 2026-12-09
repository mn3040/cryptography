"""M7: the logic-analyzer decoder (la_decode.py) on synthetic captures (la_synth.py).

Every check must pass on a clean capture of the golden transcript, in both export formats,
with the cartridge clock off by up to 1.9 %; and each check must fail on a capture built to
break it, so a PASS on the real board's capture means something."""
import struct

import pytest

import cartproto as cp
import devproto as dp
import la_decode as la
import la_synth as ls
import spec_vectors as sv

NAMES = ["Printer TX", "Cartridge TX"]


def chans(p: ls.Line, c: ls.Line) -> list[la.Channel]:
    return [la.Channel(NAMES[0], 1, p.edges), la.Channel(NAMES[1], 1, c.edges)]


def failed(res) -> set[str]:
    return {c.name.split(" (")[0].split(",")[0] for c in res["checks"] if not c.ok}


def draw(exchanges, latency=0.1, req_gap=0.0):
    """exchanges: [(request frame bytes, response frame bytes)] -> two Lines."""
    p, c = ls.Line(), ls.Line()
    t = 0.01
    for q, r in exchanges:
        t = p.send(t, q, ls.BAUD, req_gap) + latency
        t = c.send(t, r, ls.BAUD) + 0.02
    return p, c


@pytest.mark.parametrize("fmt", ["vcd", "csv", "sr"])
def test_clean_capture_round_trip(tmp_path, fmt):
    p, c, end = ls.build(seed=7)
    f = tmp_path / f"cap.{fmt}"
    {"vcd": lambda: ls.write_vcd(f, [p, c], NAMES, end), "csv": lambda: ls.write_csv(f, [p, c], NAMES),
     "sr": lambda: ls.write_sr(f, [p, c], NAMES, end)}[fmt]()
    res = la.analyze(la.load(f), None, None, cp.DEV_MASTER)
    assert all(ch.ok for ch in res["checks"]), [ch for ch in res["checks"] if not ch.ok]
    wire = [dp.encode(fr.type, fr.payload).hex() for _, fr in res["rows"]]
    want = [x for ex in sv.build()["transcript"] for x in (ex["request"], ex["response"])]
    assert wire == want
    assert res["timing"]["CHALLENGE"][0] == pytest.approx(0.118, abs=1e-5)   # synthetic jitter after the last byte: < bit/4


@pytest.mark.parametrize("err", [-1.9, 1.9])
def test_clock_error_within_tolerance(err):
    p, c, _ = ls.build(baud_error_pct=err)
    res = la.analyze(chans(p, c), None, None, cp.DEV_MASTER)
    assert not failed(res)
    est = float(next(c for c in res["checks"] if c.name.startswith("Baud rate, cart")).detail.split()[0])
    assert est == pytest.approx(ls.BAUD * (1 + err / 100), rel=1e-3)


def test_clock_error_outside_tolerance_is_flagged():
    p, c, _ = ls.build(baud_error_pct=3.0)
    assert failed(la.analyze(chans(p, c), None, None, None)) == {"Baud rate"}


def test_channels_swapped_automatically():
    p, c, _ = ls.build(steps=["ping", "challenge"])
    res = la.analyze(chans(c, p), None, None, cp.DEV_MASTER)    # printer wired to channel 1
    assert not failed(res) and res["printer"] == NAMES[1]       # (whatever its label says)
    assert [d for d, _ in res["rows"]] == ["P", "C", "P", "C"]
    assert any("swapped" in n for n in res["notes"])


def test_glitch_on_idle_line_is_not_a_byte():
    p, c, _ = ls.build(steps=["ping"])
    c.edges = [(0.005, 0), (0.005 + 2e-6, 1)] + c.edges          # 2 us spike before traffic
    res = la.analyze(chans(p, c), None, None, None)
    assert not failed(res)


def test_bit_flip_is_a_crc_error():
    v = sv.build()["transcript"][1]                                   # PING / PONG
    bad = bytearray.fromhex(v["response"])
    bad[5] ^= 0x01
    p, c = draw([(bytes.fromhex(v["request"]), bytes(bad))])
    assert "Framing: CRC" in failed(la.analyze(chans(p, c), None, None, None))


def test_stall_inside_a_frame_is_flagged():
    v = sv.build()["transcript"][1]
    p, c = draw([(bytes.fromhex(v["request"]), bytes.fromhex(v["response"]))], req_gap=0.06)
    assert "Inter-byte gap inside a frame" in failed(la.analyze(chans(p, c), None, None, None))


def test_late_reply_and_missing_reply():
    v = sv.build()["transcript"][1]
    q, r = bytes.fromhex(v["request"]), bytes.fromhex(v["response"])
    p, c = draw([(q, r)], latency=0.6)
    assert "Reply within the printer's 0.5 s timeout" in failed(la.analyze(chans(p, c), None, None, None))
    p2 = ls.Line()
    t = p2.send(0.01, q, ls.BAUD)
    p2.send(t + 0.01, q, ls.BAUD)                                     # two requests, one reply
    _, c2 = draw([(q, r)], latency=0.05)
    assert "Half duplex: one reply per request" in failed(la.analyze(chans(p2, c2), None, None, None))


def test_forged_tags_and_wrong_count_are_flagged():
    t = sv.build()["transcript"]
    ch_q, ch_r = (bytes.fromhex(t[2][k]) for k in ("request", "response"))
    co_q, co_r = (bytes.fromhex(t[3][k]) for k in ("request", "response"))
    # 1. a CONSUMED that claims used' = 5 for delta 1 (tag recomputed honestly, count wrong)
    keys = cp.Keys.from_cart_key(cp.diversify(cp.DEV_MASTER, cp.DEV_CART_ID))
    wrong = dp.encode(cp.T_CONSUMED, struct.pack(">I", 5) +
                      cp.tag(keys.auth, 3, sv.NP, cp.DEV_CART_ID, struct.pack(">I", 5)))
    # 2. an AUTH from a cartridge with someone else's key
    fr = dp.Decoder().feed(ch_r)[0]
    forged = dp.encode(cp.T_AUTH, fr.payload[:28] + bytes(16))
    for q1, r1, q2, r2 in ((ch_q, ch_r, co_q, wrong), (ch_q, forged, co_q, co_r)):
        p, c = draw([(q1, r1), (q2, r2)])
        res = la.analyze(chans(p, c), None, None, cp.DEV_MASTER)
        assert failed(res) == {"Tags verify"}
        assert not failed(la.analyze(chans(p, c), None, None, None))   # without the master: no tag check


def test_repeated_nonce_is_flagged():
    t = sv.build()["transcript"][2]
    q, r = bytes.fromhex(t["request"]), bytes.fromhex(t["response"])
    p, c = draw([(q, r), (q, r)])                                       # same Np, same Nk twice
    assert "No repeated nonce" in failed(la.analyze(chans(p, c), None, None, None))


def test_sr_traffic_on_other_pins_is_found(tmp_path):
    """Clips on D2/D3 with D0/D1 idle: the decoder picks the two busy channels by itself."""
    p, c, end = ls.build(steps=["ping", "challenge"])
    f = tmp_path / "cap.sr"
    ls.write_sr(f, [ls.Line(), ls.Line(), p, c], ["D0", "D1", "D2", "D3"], end)
    res = la.analyze(la.load(f), None, None, cp.DEV_MASTER)
    assert not failed(res) and (res["printer"], res["cart"]) == ("D2", "D3")
    assert any("D0: 0" in n and "D2: " in n for n in res["notes"])


def test_empty_capture_says_so(tmp_path):
    f = tmp_path / "cap.sr"
    ls.write_sr(f, [ls.Line(), ls.Line()], ["D0", "D1"], 0.5)
    res = la.analyze(la.load(f), None, None, None)
    assert "Traffic on both lines" in failed(res)
    assert any("did not overlap" in n for n in res["notes"])


def test_sr_with_only_some_channels_enabled(tmp_path):
    """PulseView with D2-D7 disabled except two: sigrok lists only the enabled channels
    (probe3=D2, probe4=D3) and packs their samples into bits 0 and 1."""
    import zipfile
    p, c, end = ls.build(steps=["ping"])
    f = tmp_path / "cap.sr"
    ls.write_sr(f, [p, c], ["D2", "D3"], end)
    with zipfile.ZipFile(f) as z:
        files = {n: z.read(n) for n in z.namelist()}
    files["metadata"] = files["metadata"].replace(b"probe1=D2", b"probe3=D2").replace(b"probe2=D3", b"probe4=D3")
    with zipfile.ZipFile(f, "w") as z:
        for n, d in files.items():
            z.writestr(n, d)
    res = la.analyze(la.load(f), None, None, None)
    assert not failed(res) and (res["printer"], res["cart"]) == ("D2", "D3")
