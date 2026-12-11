# device-auth test plan

This is what is tested, at which level, where it runs, and what counts as a pass. Results are
in [`TEST_REPORT.md`](../TEST_REPORT.md). Each test traces back to a requirement below or a
threat in [`THREAT_MODEL.md`](THREAT_MODEL.md).

**Status:** final for M7. Reviewed against the code on 2026-12-11: test counts, commands and
test names below are the ones in the repository.

## 1. Requirements under test

| ID | Requirement | Spec |
|---|---|---|
| RQ1 | SHA-256 and HMAC-SHA-256 match FIPS 180-4 and RFC 4231 | — |
| RQ2 | Framing: CRC-16/CCITT-FALSE, LEN ≤ 64, 50 ms inter-byte timeout, resync after errors, no reply to framing errors | PROTOCOL §2 |
| RQ3 | Every message, tag and key derivation is byte-exact with an independent implementation | PROTOCOL §3, §5 |
| RQ4 | Nk never repeats (including across reboots and power cuts) and each Nk accepts at most one CONSUME | PROTOCOL §3.2–3.3 |
| RQ5 | The counter changes only on an authenticated CONSUME, by exactly delta, never past capacity | PROTOCOL §3.3 |
| RQ6 | The counter is durable once CONSUMED is sent, and a power cut at any byte leaves the old or new value | PROTOCOL §6 |
| RQ7 | An edited or erased counter fails closed | PROTOCOL §6 |
| RQ8 | Provisioning is atomic and write-once | PROTOCOL §6 |
| RQ9 | Each M5 attack breaks the baseline and fails against the design | THREAT_MODEL §4 |
| RQ10 | No memory errors or undefined behaviour on any input | THREAT_MODEL E1 |
| RQ11 | Long-run reliability: no timeouts, no resets, no drift over a full cartridge | THREAT_MODEL R1, D2 |
| RQ12 | Fits the ATmega32u4 and meets its timing (16-bit `int`, PROGMEM, stack, watchdog) | PROTOCOL §4 |

## 2. Test levels

| # | Level | Requirements | Runs on | Pass criterion | Command |
|---|---|---|---|---|---|
| L1 | Unity on the host, ASan + UBSan (51 tests: crypto 14, frame 11, cart 11, nv 8, device 7) | RQ1, 2, 4–8, 10 | PC, CI | All pass, no sanitizer report | `cd firmware && pio test -e native` |
| L2 | Unity in simavr: the same tests as AVR machine code, cycle accurate, plus 3 AVR-only ones (HMAC and handshake cycle counts, the chip's real EEPROM); 54 in all, `test_sha256_million_a` skipped as host only | RQ1, 2, 4–8, 12 | PC, CI | All pass | `cd firmware && pio test -e avrsim` |
| L3 | Firmware builds (design and insecure baseline) | RQ12 | PC, CI | Both build, within flash and RAM | `pio run -e device`, `pio run -e device_insecure` |
| L4 | pytest: C core via ctypes against the independent Python printer, plus the H5 decoder on synthetic captures (91 cases) | RQ3–8 | PC, CI | All pass | `python -m pytest host/tests` |
| L5 | Attack suite, simulated cartridge | RQ9 | PC, CI | Every baseline attack BROKEN, every design attack BLOCKED/DETECTED | `python host/attacks.py` |
| L6 | Frame fuzzer, simulated: 2,000 cases, 15 mutators, seed 1 | RQ2, 4, 5, 10 | PC, CI | See §3 | `python host/fuzz.py --sanitize` |
| L7 | Stress, simulated: 1,000 jobs, audit every 100 | RQ4–6, 11 | PC, CI | See §3 | `python host/stress.py` |
| L8 | Mutation testing: 50 planted bugs (12 in the flash backend, run against L1f) | Tests themselves | CI | Every mutant caught (killed) by L1 or L6 | `python scripts/mutation_test.py` |
| H1 | Smoke test on the board: provision, ping, auth, print, `loop 100` | RQ3, 5, 12 | Bench | All jobs succeed, 0 timeouts | `printer.py` |
| H2 | Attack suite on the board (baseline and design) | RQ9 | Bench | Same table as L5 | `attacks.py --target board` |
| H3 | Frame fuzzer on the board | RQ2, 10, 11 | Bench | See §3, plus the debug-line checks | `fuzz.py --target board --usb …` |
| H4 | Stress on the board | RQ4–6, 11 | Bench | See §3 | `stress.py --target board` |
| H5 | Logic-analyzer captures (M7) | RQ2, 3, 12 | Bench | See §3 | `capture.py --uart …`, then `la_decode.py <export> --expect …` |
| L1f | Unity on the host, flash backend of the RP2040 port (22 tests: nvflash 15, device_flash 7), power cuts at every programmed byte and inside every erase | RQ4–8 | PC, CI | All pass, no sanitizer report, no page programmed twice | `cd firmware && pio test -e native_flash` |
| L3f | RP2040 firmware builds (design and baseline), Pico SDK | RQ12 | PC, CI | Both link with the storage region outside FLASH | `cmake --build firmware-rp2040/build` |
| L4f–L7f | L4–L7 on the core built with `-DDC_NV_FLASH` | as L4–L7 | PC, CI | as L4–L7 | `--storage flash` on `attacks.py`, `fuzz.py`, `stress.py`; `host/tests/test_flash_store.py` |
| P1–P4 | H1–H4 on the Raspberry Pi Pico (flash read and written with picotool in BOOTSEL) | as H1–H4 | Bench | as H1–H4 | `--target pico --uart … --usb …` |

`scripts/test_all.sh` runs L1–L7 and L1f–L7f (L3f when `PICO_SDK_PATH` is set). CI ([`device-auth.yml`](../../.github/workflows/device-auth.yml))
runs it plus L8 on every push that touches `device-auth/`.

## 3. Pass criteria for the long-running tests

**Frame fuzzer (L6, H3)**, after every case:
* the replies are exactly what the reference model predicts;
* no case is accepted as a CONSUME;
* a genuine PING gets its PONG;
* a genuine CHALLENGE shows `used` unchanged (every case in simulation, every 50 on the board).

At the end:
* `used` is unchanged;
* the parser's counters (frames_ok, crc, len, timeout, junk) equal the model's;
* in simulation, no ASan/UBSan report;
* on the board with `--usb`, the boot count is unchanged (no watchdog reset) and the board's
  debug-line counters match the model.

**Stress (L7, H4):**
* 1,000 of 1,000 jobs succeed, each moving the counter by exactly 1;
* 0 link timeouts and 0 retries;
* at each of the 10 audits, the newest MAC-valid EEPROM record holds the expected `used`, the
  boot count went up by exactly 1, and AUTH reports the same `used`;
* every session's Nk is distinct;
* job 1,001 is refused with ERROR RANGE and changes nothing.

**Logic-analyzer captures (H5)**, decoded from the raw signal by `la_decode.py`:
* the capture holds the four scenarios `capture.py` drives: PING; a full print job (CHALLENGE →
  AUTH → CONSUME → CONSUMED); the same CONSUME again; a PING with a bad CRC followed by a
  genuine PING;
* the bytes on the wire equal the printer's transcript, exchange for exchange (`--expect`);
* 0 UART framing errors and no bytes outside a frame on either line;
* every frame has the TYPE and LEN of PROTOCOL §3, each good request has exactly one reply of
  the right type, and the bad-CRC PING has none (§2);
* tag1, tag2 and tag3 verify under the development keys and CONSUMED reports used + 1;
* the replayed CONSUME is answered ERROR NO_SESSION;
* measured and recorded: each line's bit rate (both inside the ±2% UART budget), the largest
  gap between bytes inside a frame, and the latency of each reply. `TEST_REPORT.md` §8 compares
  them with what PROTOCOL §4 predicted before the run.

## 4. Bench setup and procedure

Equipment: Circuit Playground Classic, a CP2102 USB-to-UART adapter set to 3.3 V, two USB
cables, a PC with PlatformIO and `host/requirements.txt`. For H5, a logic analyzer with two
channels that samples at 1 MS/s or more (a 24 MHz Saleae-compatible one is plenty; 4 MS/s or
more for a bit-rate measurement good to 0.1%).

1. Wire it as in the README (adapter TX → pad #0, adapter RX ← pad #1, GND to GND).
2. Find the two ports with `python -m serial.tools.list_ports -v`. The adapter (10C4:EA60) is
   `--uart` and the board (239A:8011) is `--usb`.
3. Flash the design image: `cd firmware && pio run -e device -t upload`.
4. Close any serial monitor on the board's USB port: the scripts need it for avrdude and the
   debug line. Slide the mute switch for the fuzzer.
5. Run H1 → H4 in order, each with `--out` to save its table.
6. Record the commit hash, the PONG version, and the debug line before and after each run in
   `TEST_REPORT.md`.
7. **H5:** probe channel 0 on the adapter's TX (= pad #0), channel 1 on pad #1 (= adapter RX),
   and the analyzer's ground on GND. Sample at 4 MS/s or more for about 5 s, triggered on channel 0's falling edge (the
   recording then starts at the first byte, whenever Enter is pressed). Run
   `python host/capture.py --uart COM9 --out h5_transcript.json`, start the recording when it
   asks, press Enter, and stop the recording when it finishes (about 2 s). Export the two
   digital channels: Saleae Logic 2, File → Export Data → CSV; PulseView, File → Export →
   Value Change Dump. Then
   `python host/la_decode.py capture.csv --expect h5_transcript.json --out h5_report.md`.
   Keep a screenshot of the full print job and of the replay with the analyzer's own
   async-serial decoder on, for the report. Rehearse without hardware:
   `python host/capture.py --target sim --out h5.json --wave sim.csv`.

**Destructive steps:** H2 and H4 wipe EEPROM. Both leave the board provisioned as `CartDev1`
(H4 unless `--keep`).

## 5. Exit criteria

* **M6 done:** L1–L8 green in CI on the milestone commit, H3 and H4 pass on the board, and
  `TEST_REPORT.md` holds both board results.
* **M7 done:** H5 captures for PING, a full print job (CHALLENGE → CONSUMED), a replayed CONSUME
  (ERROR NO_SESSION) and a framing error (no reply), annotated against PROTOCOL §7 by
  `la_decode.py` with a PASS, and the report in `TEST_REPORT.md`; this plan, the protocol spec
  and the threat model reviewed against the final code. **Met on 2026-12-11.**

## 6. Known gaps in coverage

| Gap | Why | Mitigation |
|---|---|---|
| No power-cut test on the board itself | Needs a controllable supply | Every-byte power cuts on the host and in simavr use the same `nv.c` |
| No side-channel or glitch testing | Out of scope (THREAT_MODEL §1) | Listed as residual |
| No test against a second, independent printer implementation in another language | — | The Python printer is independent of the C code |
| Fuzzing is mutation-based from valid requests, not coverage-guided | Simple and deterministic, works the same on the board | Mutation testing checks that it finds the planted bugs |
