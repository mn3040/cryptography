# device-auth test report (M6, M7, M8)

These are the results for the levels in [`docs/TEST_PLAN.md`](docs/TEST_PLAN.md). The
simulation levels run in CI on every push. The board levels (H1–H5) are run by hand on the
bench.

**Status: M6 and M7 complete. Every level passes, in simulation and on the board, including the logic-analyzer captures (H5).**
**M8 (RP2040 port): the simulation levels pass for the flash build (§9); the Pico board runs (P1–P4) are next.**

| Level | Where | Date | Result |
|---|---|---|---|
| L1 Unity, host, ASan + UBSan | CI | every push | pass (see the latest [CI run](https://github.com/mn3040/cryptography/actions/workflows/device-auth.yml)) |
| L2 Unity, simavr | CI | every push | pass (CI) |
| L3 Firmware builds (design + baseline) | CI | every push | pass: 20,950 B flash, 1,046 B RAM |
| L4 pytest (91 cases, including the H5 decoder) | Linux, Python 3.13 | 2026-12-11 | **91 passed** |
| L5 Attack suite, simulated | Linux | 2026-12-11 | **pass**: §2 |
| L6 Frame fuzzer, simulated, ASan + UBSan | Linux, gcc 13.3 | 2026-12-11 | **pass**: §3 |
| L7 Stress, simulated | Linux | 2026-12-11 | **pass**: §4 |
| L8 Mutation testing (50 mutants, 12 of them in the flash backend) | CI | every push | pass: all caught except one documented equivalent mutant (§9) |
| L1f Unity, flash backend, ASan + UBSan (22 tests) | CI | 2026-12-11 | **pass**: §9 |
| L3f RP2040 builds (design + baseline), Pico SDK 2.1.1 | CI | 2026-12-11 | **pass**: 41,004 B flash, 5,604 B RAM (bss) |
| L4f–L7f pytest, attacks, fuzzer, stress on the flash build | CI | 2026-12-11 | **pass**: §9 |
| H1 Board smoke test, `loop 100` | Bench | M3/M4 | pass, 0 timeouts |
| H2 Attack suite, board | Bench | 2026-12-09 | pass: same table as §2 |
| H3 Frame fuzzer, board | Bench | 2026-12-11 | **pass**: §5 (after fixing defects 1 and 2) |
| H4 Stress, board | Bench | 2026-12-11 | **pass**: §6 |
| H5 Logic-analyzer captures | Bench | 2026-12-11 | **pass**: §8 |
| P1–P4 Pico: smoke test, attacks, fuzzer, stress | Bench | — | not run yet |

Commit under test for the 2026-12-11 simulation runs: `3d441a9` (main), firmware unchanged
since.

## 1. Environment

| | Simulation | Board |
|---|---|---|
| Host | Linux x86-64, Python 3.13, gcc 13.3 (CI: ubuntu-latest, Python 3.12) | Windows, Python 3.14, PlatformIO avrdude 6.3 |
| Target | C core via ctypes (`coresim.CFirmware`), ASan + UBSan | Circuit Playground Classic, ATmega32u4 @ 8 MHz |
| Link | in-process, fake clock | CP2102 at 38400 8N1, 3.3 V |
| Firmware | — | `pio run -e device` at `fa38b5f` (20,950 B flash), PONG version 1, fuses E:CB H:D0 L:FF |

## 2. Attack suite (L5, simulated)

| Attack | Build | Outcome | Evidence |
|---|---|---|---|
| replay | baseline | **BROKEN** | 5 print jobs accepted from one recorded transcript; the cartridge stays at used=110 |
| clone | baseline | **BROKEN** | new cart_id CLONE001 built from one stolen key accepted as genuine with used=0 |
| tamper | baseline | **BROKEN** | cartridge refilled from used=640 to used=0 |
| rollback | baseline | **BROKEN** | counter rolled back from used=900 to used=200 |
| replay | secure | **BLOCKED** | replayed AUTH rejected (AUTH tag mismatch): the tag covers the printer's fresh nonce |
| clone | secure | **BLOCKED** | new cart_id rejected (diversified keys); a copy of the victim's own identity was caught by the ledger (reports used=0, printer already saw used=300) |
| tamper | secure | **BLOCKED** | no counter record verifies: device refuses to work (ERROR STORAGE), fail closed |
| rollback | secure | **DETECTED** | printer refused the cartridge: reports used=200, printer already saw used=900 |
| rollback (no ledger) | secure | **BROKEN** | known limit: a MAC proves who wrote a record, not when |

The board run (H2, 2026-12-09) gave the same outcome for every row.

## 3. Frame fuzzer (L6, simulated)

`python host/fuzz.py --sanitize`: seed 1, 2,000 corrupted messages.

| Mutator | Cases | Passed CRC | ERROR replies | PONG/AUTH replies | Failures |
|---|---:|---:|---:|---:|---:|
| bitflip | 168 | 0 | 0 | 0 | 0 |
| byte | 172 | 0 | 0 | 0 | 0 |
| truncate | 167 | 0 | 0 | 0 | 0 |
| extend | 63 | 63 | 0 | 63 | 0 |
| len | 170 | 0 | 0 | 0 | 0 |
| oversize | 175 | 0 | 0 | 0 | 0 |
| crc | 169 | 0 | 0 | 0 | 0 |
| payload+crc | 172 | 172 | 141 | 31 | 0 |
| resize+crc | 171 | 171 | 171 | 0 | 0 |
| type+crc | 155 | 155 | 155 | 0 | 0 |
| garbage | 166 | 0 | 0 | 0 | 0 |
| noise+frame | 61 | 61 | 0 | 61 | 0 |
| sof-storm | 56 | 15 | 0 | 15 | 0 |
| stall | 71 | 0 | 0 | 0 | 0 |
| glued | 64 | 64 | 0 | 64 | 0 |
| **total** | **2000** | **701** | **467** | **234** | **0** |

* Accepted as CONSUME: **0**. Counter: used=110 before and after.
* Genuine PING after every case: 2000 / 2000 answered.
* Parser counters match the model: frames_ok 5725 (including the initial genuine CHALLENGE), err_crc 563, err_len 454, err_timeout 299,
  bytes_dropped 36073.
* AddressSanitizer + UBSan: no reports. Run time 0.4 s.
* **PASS**

## 4. Stress (L7, simulated)

`python host/stress.py`

| Check | Result |
|---|---|
| Authenticated print jobs | 1000 of 1000 succeeded, counter +1 each |
| Link timeouts / retries | 0 |
| Resets with EEPROM audit | 10: newest MAC-valid record matched every time, boot count 1 → 11 (+1 per reset) |
| Counter after each reset | matched (AUTH) |
| Cartridge nonces | 1012 sessions, 1012 distinct |
| Job 1001 on the empty cartridge | refused with ERROR RANGE, used stays 1000 |

**PASS**

## 5. Frame fuzzer on the board (H3)

`python host/fuzz.py --target board --uart COM10 --usb COM11 --out fuzz_board.md`:
seed 1, 2,000 corrupted messages, firmware `fa38b5f`.

| Mutator | Cases | Passed CRC | ERROR replies | PONG/AUTH replies | Failures |
|---|---:|---:|---:|---:|---:|
| bitflip | 168 | 0 | 0 | 0 | 0 |
| byte | 172 | 0 | 0 | 0 | 0 |
| truncate | 167 | 0 | 0 | 0 | 0 |
| extend | 63 | 63 | 0 | 63 | 0 |
| len | 170 | 0 | 0 | 0 | 0 |
| oversize | 175 | 0 | 0 | 0 | 0 |
| crc | 169 | 0 | 0 | 0 | 0 |
| payload+crc | 172 | 172 | 141 | 31 | 0 |
| resize+crc | 171 | 171 | 171 | 0 | 0 |
| type+crc | 155 | 155 | 155 | 0 | 0 |
| garbage | 166 | 0 | 0 | 0 | 0 |
| noise+frame | 61 | 61 | 0 | 61 | 0 |
| sof-storm | 56 | 15 | 0 | 15 | 0 |
| stall | 71 | 0 | 0 | 0 | 0 |
| glued | 64 | 64 | 0 | 64 | 0 |
| **total** | **2000** | **701** | **467** | **234** | **0** |

| Check | Result |
|---|---|
| Accepted as CONSUME | **0** |
| `used` before / after | 3 / 3 |
| Genuine PING after every case | 2000 / 2000 |
| Boot count before / after | 10 / 10 (no watchdog reset) |
| Parser counters on the board vs. model | **equal**: frames 3765, crc 563, len 455, timeout 299, junk 36084 |
| Run time | 1712 s (28.5 min) |
| Result | **PASS** |

The per-mutator table is identical to the simulator's (§3) case for case: the same seed gave
the same 701 frames through framing and the same 467 ERROR / 234 PONG/AUTH replies on the real
ATmega32u4 as on the C core under the sanitizers.

## 6. Stress on the board (H4)

`python host/stress.py --target board --uart COM10 --usb COM11 --out stress_board.md`

| Check | Result |
|---|---|
| Authenticated print jobs | 1000 of 1000 succeeded, counter +1 each |
| Link timeouts / retries | 0 |
| Resets with EEPROM audit | 10: newest MAC-valid record matched every time, boot count 1 → 11 (+1 per reset) |
| Counter after each reset | matched (AUTH) |
| Cartridge nonces | 1012 sessions, 1012 distinct |
| Job 1001 on the empty cartridge | refused with ERROR RANGE, used stays 1000 |
| Time per job | min 374 ms, median 415 ms, p99 425 ms, max 450 ms |
| Total | 473 s |
| Result | **PASS** |

At each audit the EEPROM record's seq was used + boot + 1 (for example seq 1012 at
used 1000, boot 11): one record per consume and one per boot, nothing else written. Afterwards
the board was erased and provisioned again as CartDev1 (used = 0).

A print job (CHALLENGE → AUTH → CONSUME → CONSUMED) takes about 415 ms on the board, against
118 + 95 ms of computation measured in simavr. The rest is the EEPROM commit (~28 byte writes at
~3.4 ms, about 95 ms), the wire time, and the CP2102's USB latency on Windows.

## 7. Defects found

| # | Found by | Description | Status |
|---|---|---|---|
| 1 | board fuzzer (H3, first attempt, 2026-12-11) | **Watchdog reset from the USB debug line.** Seed 1, case #7 (and #8): no reply, boot count 7 → 8. After the fuzzer read the debug line on the board's USB port and closed it, Windows left DTR set. Three seconds later `debug_status()` printed the next line one character per `USB_Send()` call. Each call waits up to 250 ms for a host that was no longer reading, so loop() stalled past the 1 s watchdog. The simulator cannot see this: it has no USB stack. The same run also showed that `fuzz.py` aborted instead of recording a failure when the genuine CHALLENGE before a CONSUME case went unanswered | Fixed in `main.cpp`: the line is built in RAM and sent only as fast as the endpoint has room, never waiting; a line not taken within 500 ms is dropped. `fuzz.py` now records that case as a failure and continues. **Fixed and re-tested on the board: seed 1, 20 cases, no reset (boot 10 → 10), 20/20 PINGs answered** |
| 2 | board fuzzer (H3, re-test) | **Fuzzer accounting:** board parser counters off by one (frames 34 vs. model 33; every other counter equal). The board's "before" status line is read when the target opens, before the run's first genuine CHALLENGE, and that CHALLENGE was never counted. The simulator took its baseline after it, so it never showed | Fixed in `fuzz.py`: baseline taken before the first CHALLENGE on both targets, and that frame is counted. Full board run: counters equal |
| — | fuzzer (M6) | No backtracking after a bad LEN/CRC: a good frame right behind a stray SOF is lost and recovered by the printer's retry | As specified (PROTOCOL §2), documented |
| — | fuzzer (M6) | Half duplex: the 64-byte RX buffer overflows if the printer pipelines requests during ~120 ms of HMAC work | As specified (PROTOCOL §4), documented |

| 3 | M7 doc review | TEST_PLAN listed 54 Unity tests on the host; the host runs 51 (3 are AVR only), simavr 54 with 1 skipped. PROTOCOL §4 said only PING and CHALLENGE are retried; `link.py` retries PROVISION too. `main.cpp` named a `host/provision.py` that does not exist | Docs corrected; no code change |

| 4 | H5, first captures | **Decoder: sample rate too low not named.** Captures at 20 kHz (PulseView's setting) decoded into junk bytes and framing errors with no hint why | `la_decode.py` reads the rate from the VCD header and refuses < 1 MHz; a line more than 2.5% off 38400 is flagged as a likely sample-rate problem. Report written as UTF-8 (Windows cp1252 could not encode it) |
| 5 | H5, triggered capture | **Decoder: capture starting on the trigger.** Triggered on D0's falling edge, the recording starts inside the first start bit; the decoder lost that byte, slipped on the rest of the PING, and `--expect` then anchored the transcript on the wrong PING | A line that starts low starts a byte at the first sample; `--expect` aligns where the most requests agree and names exchanges missed at the start. Both cases are pytest regressions. Re-decoded: PASS |
| — | H5 | Predictions in PROTOCOL §4 were low: CONSUMED 190 ms predicted, 251 ms measured (the record's HMAC was left out); PONG < 1 ms predicted, up to 7.2 ms measured (main-loop latency) | PROTOCOL §4 corrected; no defect: the printer's timeout is 500 ms |

| 6 | random power-cut test, flash backend (L1f, before any hardware) | **Flash log bricked by three power cuts in a row.** Each power cut during a commit leaves one torn (non-blank) page. The first `nv_write` looked at most 3 pages ahead for a blank one, so three cuts in a row filled the window and every later commit, including the boot-count bump, failed with ERROR STORAGE for good. Found by `test_random_power_cuts_over_many_laps`: 4 of 3,000 commits landed | Fixed in `nv_flash.c`: the commit walks past any number of non-blank pages (a read each; the next sector erase reclaims them) and bounds only program attempts (3) and erases (2). Regression tests `test_long_run_of_torn_pages_is_skipped` and `test_consecutive_power_cuts_never_brick_the_log`; mutant "commit gives up after 3 non-blank pages" is killed |

_Add any failure from H3, H4 or H5 here with its seed and case number. The same seed replays the
case on the PC under the sanitizers: `python host/fuzz.py --sanitize --seed <S> -v`._

## 8. Logic-analyzer captures (H5)

`python host/capture.py --uart COM10 --out h5_transcript.json`, recorded by a 24 MHz FX2
logic analyzer in PulseView (fx2lafw, WinUSB via Zadig) at 4 MHz, D0 = adapter TX / pad #0,
D1 = pad #1 / adapter RX, triggered on D0's falling edge; exported as VCD and decoded with
`python host/la_decode.py capture.vcd --expect h5_transcript.json`. Firmware as in §1
(`fa38b5f`, PONG version 1), cartridge CartDev1 at used = 3.

**Result: PASS.**

| Check | Result |
|---|---|
| Bytes decoded, P→C / C→P | 82 / 108, 0 UART framing errors, 0 bytes outside a frame |
| Bytes on the wire = printer transcript | yes, all 6 exchanges |
| Frame TYPE and LEN (PROTOCOL §3) | all correct, one reply per good request |
| tag1, tag2, tag3 under the development keys | all verify; CONSUMED reports used' = 3 + 1 = 4 |
| Replayed CONSUME | ERROR NO_SESSION (`a5 7f 01 03 3b f7`) |
| PING with a bad CRC | no reply; the next PING gets its PONG |

| Measurement | Predicted before the run | Board |
|---|---|---|
| Adapter (P→C) bit rate | 38,400 baud | 38,446 (+0.12%) |
| Cartridge (C→P) bit rate | 38,462 (+0.16%) | 38,361 (−0.10%) |
| Largest gap between bytes inside a frame | 0, or ~300 µs if an LED refresh lands in a reply | 0 µs on both lines |
| PING → PONG | < 1 ms | 7.20 and 3.30 ms |
| CHALLENGE → AUTH | ~118 ms | 127.28 ms |
| CONSUME → CONSUMED | ~190 ms | 251.09 ms |
| Replayed CONSUME → ERROR | < 1 ms | 0.65 ms |

**Bit rates.** The two lines are 0.22% apart, a tenth of the ±2% budget two UARTs share. The
prediction (the cartridge 0.16% fast, the adapter exact) did not hold: the cartridge measured
slower than the adapter. Absolute rates include the analyzer's own clock error, but the
difference between the lines does not, so it comes from the two ends' clocks: the board's 8 MHz
source and the CP2102's baud generator, neither of which is exact. Either way the link has wide
margin, as the fuzzer's and stress test's 0 timeouts already showed.

**Latency.** Both HMAC requests take longer on the board than simavr's figures, for reasons
the code accounts for:
* AUTH: 118 ms of HMAC (5 SHA-256 blocks at ~23.6 ms) plus up to ~7 ms of main-loop latency.
* CONSUMED: simavr's 95 ms covers only tag2 and tag3; its test stubs out the counter commit.
  On the board the commit adds the record's HMAC under K_store (2 blocks, ~47 ms) and the
  EEPROM writes (~28 bytes at ~3.4 ms, ~95 ms): 95 + 47 + 95 = 237 ms, plus loop latency.
* PONG and ERROR need no HMAC. `loop()` redraws the LED ring every 25 ms (`fb_poll`), and a
  request that arrives during a redraw waits for it: 0.65–7.2 ms.

None of this affects the protocol: the printer waits 500 ms. PROTOCOL §4 now gives the board
figures.

The print job as decoded from the wire:

```
#2 job     P>C    320.620 ms  CHALLENGE
            a5 01 10
            14 31 1a 46 28 66 42 5d ca 84 35 16 db de d2 18   Np
            92 a6                                             CRC
           C>P    453.358 ms  AUTH
            a5 81 2c
            43 61 72 74 44 65 76 31                           cart_id "CartDev1"
            00 00 00 03                                       used = 3
            fa 21 5c de 32 73 6f 12 3e 29 6d c3 f4 67 f9 8b   Nk
            34 21 14 8d ac c6 d4 54 2c 35 9c e4 d1 83 90 dc   tag1
            f3 d9                                             CRC

#3 job     P>C    481.757 ms  CONSUME
            a5 02 12
            00 01                                             delta = 1
            20 4b 4f ae b6 4f 0d f7 be a3 79 21 8d 21 fd 71   tag2
            c6 61                                             CRC
           C>P    738.834 ms  CONSUMED
            a5 82 14
            00 00 00 04                                       used' = 4
            a1 68 c5 13 8c 4c a5 65 cf d8 9e da d0 f8 0f 6a   tag3
            9a 3a                                             CRC

#4 replay  P>C   1068.892 ms  CONSUME
            a5 02 12
            00 01                                             delta = 1
            20 4b 4f ae b6 4f 0d f7 be a3 79 21 8d 21 fd 71   tag2
            c6 61                                             CRC
           C>P   1075.522 ms  ERROR
            a5 7f 01
            03                                                code NO_SESSION
            3b f7                                             CRC
```

The full report is [`docs/h5_report.md`](docs/h5_report.md).

Rehearsal on the simulated cartridge (`capture.py --target sim --wave sim.csv`), which runs in
pytest: PASS, the synthetic waveform decodes to the transcript's exact bytes.

## 9. RP2040 port: the flash build in simulation (M8)

The C core built with `-DDC_NV_FLASH` (`nv_flash.c`), on a fake NOR flash that ANDs programmed
bytes into a page, erases 4 KB sectors, and loses power after any programmed byte or inside
any erase (the interrupted erase leaves the sector untouched, or half erased with bits set at
random). It fails a test outright if a page that is not blank is ever programmed.

| Test | Result |
|---|---|
| `pio test -e native_flash` (ASan + UBSan) | **22/22 pass**: 15 storage tests (`test_nvflash`), 7 device tests (`test_device_flash`) |
| Power cut at every unit of a commit: inside a sector, entering a new sector (erase first), wrapping to page 0; torn and clean | pass: always the old value or the new one, acknowledged = durable, keeps working |
| 3,000 commits with random cuts over 6 laps of the log | pass (after defect 6) |
| Power cut at every unit of provisioning, from a blank or a previously used chip | pass: unprovisioned or fully provisioned with used = 0 |
| pytest on the flash build (`test_flash_store.py`, 17 cases; the attack matrix in `test_attacks.py` now runs on both builds) | pass: image byte for byte equal to the independent Python, power cuts during print jobs and boots, no nonce repeats over 600 random cuts, 400 jobs + 400 reboots with only fresh pages programmed |
| Attack suite (`attacks.py --storage flash`) | **same table as §2**, except the tamper run uses 130 jobs (used=520) so the log wraps past its provisioning records |
| Frame fuzzer (`fuzz.py --storage flash --sanitize`, seed 1) | **pass**: 2,000 cases, 0 accepted, 2,000/2,000 PINGs, parser counters equal the model, no sanitizer report |
| Stress (`stress.py --storage flash`) | **pass**: 1,000 jobs, 10 resets with flash audit, boot 1 → 11, 1,012 distinct nonces, job 1,001 refused |
| `--target pico` host path against a simulated Pico (picotool emulated) | pass: attack table and stress audits as above; every `picotool save` reads 0x101F0000–0x101F9000 |
| Mutation testing, 12 flash mutants | 11 killed. The survivor removes the guard against erasing the newest record's sector, which cannot be reached: a commit stops after 2 erases, long before it could go round the 8-sector log. It stays as defence in depth |

Not covered without the board: the RP2040 glue itself (`firmware-rp2040/src`): UART interrupt
and ring buffer, flash program and erase with interrupts off, the watchdog, the USB debug
line, and BOOTSEL access with the real picotool. P1–P4 on the bench cover them.
