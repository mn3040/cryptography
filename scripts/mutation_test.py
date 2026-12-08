#!/usr/bin/env python3
"""Mutation testing: "who tests the tests?"

Plants one deliberate bug at a time into a scratch copy of the C core and re-runs the
native unit tests. A good test suite must FAIL for every mutant. A mutant that survives
is either a missing test or an equivalent/unreachable change (explain it, don't ignore it).

    python3 scripts/mutation_test.py
"""
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]

# (file, original text, mutated text, description, expected_to_survive_reason or None)
MUTANTS = [
    ("sha256.c", "ROTR(x, 13)", "ROTR(x, 12)", "SHA-256: wrong rotation constant", None),
    ("sha256.c", "if (used > 56u)", "if (used > 57u)", "SHA-256: padding boundary off-by-one", None),
    ("sha256.c", "uint32_t bits_hi = c->total >> 29;", "uint32_t bits_hi = 0;",
     "SHA-256: drop high 32 bits of the length",
     "only differs for messages >= 512 MiB; unreachable on a 64-byte-frame device"),
    ("hmac.c", "k0[i] ^= (0x36 ^ 0x5c)", "k0[i] ^= 0x5c", "HMAC: wrong opad", None),
    ("hmac.c", "sha256(key, keylen, k0);", "memcpy(k0, key, 64);", "HMAC: long key not hashed", None),
    ("util.c", "diff |= (uint8_t)(a[i] ^ b[i]);", "diff = (uint8_t)(a[i] ^ b[i]);",
     "ct_equal: only the last byte counts", None),
    ("util.c", "for (i = 0; i < n; i++)", "for (i = 1; i < n; i++)", "ct_equal: first byte skipped", None),
    ("crc16.c", "0x1021u", "0x1023u", "CRC: wrong polynomial", None),
    ("frame.c", "if (byte > FRAME_MAX_PAYLOAD)", "if (byte > FRAME_MAX_PAYLOAD + 1)",
     "parser: LEN bound off-by-one (buffer overflow)", None),
    ("frame.c", "if (p->crc_rx != p->crc_calc) {", "if (0) {", "parser: CRC never checked", None),
    ("frame.c", "(uint32_t)(now_ms - p->last_ms) > FRAME_TIMEOUT_MS",
     "now_ms > p->last_ms + FRAME_TIMEOUT_MS", "parser: timeout breaks at millis() wrap", None),
    ("frame.c", "p->st = FP_WAIT_SOF;\n        if (p->crc_rx", "p->st = FP_CRC_LO;\n        if (p->crc_rx",
     "parser: never returns to WAIT_SOF", None),
]


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        fw = pathlib.Path(tmp) / "fw"
        shutil.copytree(ROOT / "firmware", fw, ignore=shutil.ignore_patterns(".pio"))
        core = fw / "lib" / "devcore"
        bad = 0
        for fname, old, new, desc, survive_reason in MUTANTS:
            path = core / fname
            orig = path.read_text()
            if orig.count(old) != 1:
                print(f"STALE    {desc}: pattern not found exactly once in {fname}")
                bad += 1
                continue
            path.write_text(orig.replace(old, new))
            r = subprocess.run(["pio", "test", "-e", "native"], cwd=fw, capture_output=True, text=True)
            path.write_text(orig)
            killed = r.returncode != 0
            if killed:
                print(f"KILLED   {desc}")
            elif survive_reason:
                print(f"SURVIVED {desc}  (expected: {survive_reason})")
            else:
                print(f"SURVIVED {desc}  <-- tests are missing something")
                bad += 1
        print(f"\n{len(MUTANTS) - bad}/{len(MUTANTS)} mutants handled as expected")
        return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
