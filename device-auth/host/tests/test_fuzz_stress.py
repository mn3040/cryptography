"""M6: the fuzzer and the stress test, run small against the simulated cartridge so pytest
pins them on every machine (scripts/test_all.sh runs the full 2,000 / 1,000 versions)."""
import attacks as atk
import cartproto as cp
import devproto as dp
import fuzz
import stress


def test_fuzz_finds_no_problem(lib):
    cases, summary = fuzz.run(fuzz.SimTarget(sanitize=False), n=400, seed=7, deep_every=1)
    assert [c for c in cases if c.problem] == []
    assert summary["used_after"] == summary["used_before"]
    want = {k: 0 for k in summary["parser_delta"]} | summary["model_stats"]
    want["frames_ok"] += summary["genuine_frames"]
    assert summary["parser_delta"] == want


def test_fuzz_reaches_the_protocol_logic(lib):
    """A fuzzer whose every message dies at the CRC tests only the CRC. Check that a good
    share of the cases get through framing and are answered by the cartridge."""
    cases, _ = fuzz.run(fuzz.SimTarget(sanitize=False), n=400, seed=7, deep_every=0)
    answered = sum(bool(c.got) for c in cases)
    assert answered > 100
    assert {fuzz.cp.T_ERROR, fuzz.cp.T_PONG, fuzz.cp.T_AUTH} <= {g.type for c in cases for g in c.got}


def test_fuzz_is_reproducible(lib):
    """Same seed, same messages: a failure on the board can be replayed on the PC."""
    def msgs():
        t = fuzz.SimTarget(sanitize=False)
        cases, _ = fuzz.run(t, n=60, seed=3, deep_every=0)
        return [(c.base, c.mutator, [len(x) for x in c.chunks]) for c in cases]
    assert msgs() == msgs()


def test_reference_parser_agrees_with_host_decoder_on_clean_streams():
    import random
    rng = random.Random(5)
    frames = [(rng.randrange(256), rng.randbytes(rng.randint(0, 64))) for _ in range(200)]
    stream = b"".join(dp.encode(t, p) for t, p in frames)
    ref = fuzz.RefParser()
    got = [f for b in stream if (f := ref.feed(b, 0.0)) is not None]
    assert got == frames == [(f.type, f.payload) for f in dp.Decoder().feed(stream)]


def test_stress_to_empty(lib):
    r = stress.run(atk.SimTarget(atk.SECURE), cp.CAPACITY, check_every=250, log=lambda *_: None)
    assert r["used"] == cp.CAPACITY
    assert r["resets"] == 4
    assert r["boots"] == list(range(r["boots"][0], r["boots"][0] + 5))
