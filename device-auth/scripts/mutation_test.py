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
    # cart.c: each mutant is a realistic security bug. If any survives, an attack goes untested.
    ("cart.c", "    c->session = 0;          /* Nk is single use", "    /* c->session = 0; */ /* Nk is single use",
     "cart: nonce not burned after CONSUME (replay)", None),
    ("cart.c", "ok = dc_ct_equal(expect, req + 2, CART_TAG_LEN);", "ok = dc_ct_equal(expect, req + 2, 4);",
     "cart: only 4 tag bytes checked (forgery)", None),
    ("cart.c", "if (!ok) return err(rtype, resp, CART_E_BAD_TAG);", "(void)ok;",
     "cart: CONSUME tag never checked", None),
    ("cart.c", "if (delta == 0 || c->used", "if (c->used", "cart: delta 0 accepted", None),
    ("cart.c", "if (c->commit && !c->commit(c->commit_user, next)) return err(rtype, resp, CART_E_STORAGE);\n    c->used = next;",
     "c->used = next;\n    if (c->commit && !c->commit(c->commit_user, next)) return err(rtype, resp, CART_E_STORAGE);",
     "cart: RAM updated before the commit succeeded", None),
    ("cart.c", "hmac_sha256_update(&h, c->np, CART_NONCE_LEN);\n    hmac_sha256_update(&h, resp, CART_ID_LEN",
     "hmac_sha256_update(&h, resp, CART_ID_LEN", "cart: AUTH tag not bound to the printer nonce", None),
    ("cart.c", "tag_start(&h, &c->k_write, DIR_WRITE);", "tag_start(&h, &c->k_auth, DIR_WRITE);",
     "cart: write tag keyed with K_auth (no key separation)", None),
    ("cart.c", "update_u32(&h, c->boot_count);", "", "cart: nonce ignores boot count (repeats after reboot)", None),
    ("cart.c", "if (c->nonce_seq == 0xFFFFFFFFul) return 0;", "", "cart: nonce counter may wrap", None),
    # nv.c / device.c (M4): each is a realistic storage bug that loses ink or refills it.
    ("nv.c", "    for (i = 0; i < n; i++) diff |= (uint8_t)(o->read(o->user, (uint16_t)(addr + i)) ^ src[i]);\n",
     "", "nv: no read-back after write (worn cell / unfinished write unnoticed)", None),
    ("nv.c", "    ok = dc_ct_equal(got + 12, exp + 12, NV_REC_TAG_LEN);\n    return ok;",
     "    ok = dc_ct_equal(got + 12, exp + 12, NV_REC_TAG_LEN);\n    return 1;",
     "nv: record MAC never checked (edit used in EEPROM)", None),
    ("nv.c", "seq > best_seq", "seq < best_seq || best_seq == 0", "nv: oldest record used instead of newest", None),
    ("nv.c", "    hmac_sha256_update(&h, &slot, 1);", "", "nv: MAC not bound to the slot",
     None),
    ("nv.c", "        if (best == 0xFF) return 0;", "        if (best == 0xFF) { s->seq = 0; s->used = 0; s->boot = 0; return 1; }",
     "nv: empty ring treated as used = 0 (erase = refill)", None),
    ("nv.c", "(uint8_t)(i ^ 1u)", "(uint8_t)~ops->read(ops->user, (uint16_t)(slot_addr(i) + 3u))",
     "nv: format flips a byte (second format resurrects old records)", None),
    ("nv.c", "    if (ok) {                       /* only now is the new state real */", "    if (1) {",
     "nv: RAM state updated even when the write failed", None),
    ("device.c", "ok = nv_format(&d->nv, d->ops, &ks, 0, 0) &&                     /* counter first */\n         nv_write_identity(d->ops, req, req + CART_ID_LEN);          /* identity last */",
     "ok = nv_write_identity(d->ops, req, req + CART_ID_LEN) &&\n         nv_format(&d->nv, d->ops, &ks, 0, 0);",
     "device: identity written before the counter (cut leaves key but no counter)", None),
    ("device.c", "        !nv_write(&d->nv, d->nv.used, d->nv.boot + 1u)) {",
     "        (nv_write(&d->nv, d->nv.used, d->nv.boot + 1u) && 0)) {",
     "device: boot count bump failure ignored (nonce can repeat)", None),
    ("device.c", "        if (type == CART_T_PROVISION) return err(rtype, resp, CART_E_PROVISIONED);\n", "",
     "device: PROVISION accepted again after provisioning", None),
    ("frame.c", "if (p->crc_rx != p->crc_calc) {", "if (0) {", "parser: CRC never checked", None),
    ("frame.c", "(uint32_t)(now_ms - p->last_ms) > FRAME_TIMEOUT_MS",
     "now_ms > p->last_ms + FRAME_TIMEOUT_MS", "parser: timeout breaks at millis() wrap", None),
    ("frame.c", "p->st = FP_WAIT_SOF;\n        if (p->crc_rx", "p->st = FP_CRC_LO;\n        if (p->crc_rx",
     "parser: never returns to WAIT_SOF", None),
    # nv_flash.c (RP2040 port): run against `pio test -e native_flash` (fake NOR flash with
    # power cuts at every programmed byte and inside every erase).
    ("nv_flash.c", "    ok = dc_ct_equal(got, src, n);", "    ok = 1;",
     "flash: no read-back after program (worn page unnoticed)", None),
    ("nv_flash.c", "    return dc_ct_equal(got + 12, exp + 12, NV_REC_TAG_LEN);", "    return 1;",
     "flash: record MAC never checked (edit used in a flash dump)", None),
    ("nv_flash.c", "seq > best_seq", "(seq < best_seq || best_seq == 0)",
     "flash: oldest record used instead of newest", None),
    ("nv_flash.c", "    hmac_sha256_update(&h, pg, 2);                 /* a record copied to another page fails */\n",
     "", "flash: MAC not bound to the page", None),
    ("nv_flash.c", "        if (best == 0xFFFF) return 0;",
     "        if (best == 0xFFFF) { s->seq = 0; s->used = 0; s->boot = 0; s->page = 0; return 1; }",
     "flash: empty log treated as used = 0 (erase = refill)", None),
    ("nv_flash.c", "        if (!page_blank(s->ops, p)) continue;", "",
     "flash: commit programs a page without checking it is blank", None),
    ("nv_flash.c", "            s->ops->erase(s->ops->user, NVF_LOG_OFF + (uint32_t)sector_of(p) * NVF_SECTOR_SIZE);\n",
     "", "flash: sector not erased when the log enters it", None),
    ("nv_flash.c", "    for (step = 1; step < NVF_PAGES; step++) {", "    for (step = 1; step <= NVF_MAX_TRIES; step++) {",
     "flash: commit gives up after 3 non-blank pages (3 cuts in a row brick it)", None),
    ("nv_flash.c", "sector_of(p) == sector_of(s->page) || ", "",
     "flash: no guard against erasing the newest record's sector",
     "unreachable: NVF_MAX_ERASES (2) stops a commit long before it could lap the 8-sector log"),
    ("nv_flash.c", "        ops->erase(ops->user, NVF_LOG_OFF + (uint32_t)i * NVF_SECTOR_SIZE);\n", "        (void)i;\n",
     "flash: format does not erase the log (old records outrank the new one)", None),
    ("nv_flash.c", "    if (ok) {                       /* only now is the new state real */", "    if (1) {",
     "flash: RAM state updated even when the program failed", None),
    ("nv_flash.c", "    ops->erase(ops->user, NVF_ID_OFF);\n", "",
     "flash: identity programmed without erasing its sector", None),
]

# M6: the same idea for the frame fuzzer (host/fuzz.py --sanitize, 2,000 corrupted messages):
# each bug below must make it fail, either through its reference model or through ASan/UBSan.
# The last one changes no visible byte (the reply is still correct): only the sanitizer sees it.
FUZZ_MUTANTS = [
    ("frame.c", "if (byte > FRAME_MAX_PAYLOAD)", "if (byte > FRAME_MAX_PAYLOAD + 1)",
     "fuzz: LEN bound off by one"),
    ("frame.c", "if (byte > FRAME_MAX_PAYLOAD)", "if (byte > 255)",
     "fuzz: LEN never checked (payload buffer overflow)"),
    ("frame.c", "if (p->crc_rx != p->crc_calc) {", "if (0) {", "fuzz: CRC never checked"),
    ("frame.c", "(uint32_t)(now_ms - p->last_ms) > FRAME_TIMEOUT_MS", "0",
     "fuzz: no inter-byte timeout"),
    ("cart.c", "if (!ok) return err(rtype, resp, CART_E_BAD_TAG);", "(void)ok;",
     "fuzz: CONSUME tag never checked"),
    ("cart.c", "        if (len != CART_CONSUME_LEN) {", "        if (0) {",
     "fuzz: CONSUME length not checked"),
    ("cart.c", "memcpy(resp + 1, c->cart_id, CART_ID_LEN);",
     "memcpy(resp + 1, c->cart_id, CART_ID_LEN + 36u);",
     "fuzz: PONG writes past the response buffer (reply still correct)"),
]


def run_fuzz_mutants() -> int:
    """Each mutant: a scratch copy of host/ + the C core, mutated, fuzzed under ASan/UBSan."""
    bad = 0
    for fname, old, new, desc in FUZZ_MUTANTS:
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            shutil.copytree(ROOT / "host", t / "host",
                            ignore=shutil.ignore_patterns(".build", "__pycache__"))
            shutil.copytree(ROOT / "firmware" / "lib", t / "firmware" / "lib")
            path = t / "firmware" / "lib" / "devcore" / fname
            orig = path.read_text()
            if orig.count(old) != 1:
                print(f"STALE    {desc}: pattern not found exactly once in {fname}")
                bad += 1
                continue
            path.write_text(orig.replace(old, new))
            r = subprocess.run([sys.executable, str(t / "host" / "fuzz.py"), "--sanitize"],
                               capture_output=True, text=True)
            out = r.stdout + r.stderr
            how = "sanitizer" if ("ERROR: AddressSanitizer" in out or "runtime error:" in out) else "reference model"
            if r.returncode != 0:
                print(f"KILLED   {desc}  (by the {how})")
            else:
                print(f"SURVIVED {desc}  <-- the fuzzer is missing something")
                bad += 1
    return bad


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
            env = "native_flash" if fname == "nv_flash.c" else "native"
            r = subprocess.run(["pio", "test", "-e", env], cwd=fw, capture_output=True, text=True)
            path.write_text(orig)
            killed = r.returncode != 0
            if killed:
                print(f"KILLED   {desc}")
            elif survive_reason:
                print(f"SURVIVED {desc}  (expected: {survive_reason})")
            else:
                print(f"SURVIVED {desc}  <-- tests are missing something")
                bad += 1
    fbad = run_fuzz_mutants() if sys.platform == "linux" else 0
    total = len(MUTANTS) + (len(FUZZ_MUTANTS) if sys.platform == "linux" else 0)
    print(f"\n{total - bad - fbad}/{total} mutants handled as expected")
    return 1 if bad or fbad else 0


if __name__ == "__main__":
    sys.exit(main())
