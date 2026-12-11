# device-auth test report (M6, M7)

These are the results for the levels in [`docs/TEST_PLAN.md`](docs/TEST_PLAN.md). The
simulation levels run in CI on every push. The board levels (H3, H4) are run by hand on the
bench.

**Status: M6 complete: every level passes, in simulation and on the board. M7: docs reviewed, H5 (logic-analyzer captures) pending the bench run.**

| Level | Where | Date | Result |
|---|---|---|---|
| L1 Unity, host, ASan + UBSan | CI | every push | pass (see the latest [CI run](https://github.com/mn3040/cryptography/actions/workflows/device-auth.yml)) |
| L2 Unity, simavr | CI | every push | pass (CI) |
| L3 Firmware builds (design + baseline) | CI | every push | pass: 20,950 B flash, 1,046 B RAM |
| L4 pytest (91 cases, including the H5 decoder) | Linux, Python 3.13 | 2026-12-11 | **91 passed** |
| L5 Attack suite, simulated | Linux | 2026-12-11 | **pass**: §2 |
| L6 Frame fuzzer, simulated, ASan + UBSan | Linux, gcc 13.3 | 2026-12-11 | **pass**: §3 |
| L7 Stress, simulated | Linux | 2026-12-11 | **pass**: §4 |
| L8 Mutation testing (38 mutants) | CI | every push | pass (CI): all caught |
| H1 Board smoke test, `loop 100` | Bench | M3/M4 | pass, 0 timeouts |
| H2 Attack suite, board | Bench | 2026-12-09 | pass: same table as §2 |
| H3 Frame fuzzer, board | Bench | 2026-12-11 | **pass**: §5 (after fixing defects 1 and 2) |
| H4 Stress, board | Bench | 2026-12-11 | **pass**: §6 |
| H5 Logic-analyzer captures | Bench | — | **pending**: §8 (tooling ready and tested on synthetic captures) |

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

_Add any failure from H3, H4 or H5 here with its seed and case number. The same seed replays the
case on the PC under the sanitizers: `python host/fuzz.py --sanitize --seed <S> -v`._

## 8. Logic-analyzer captures (H5)

**Pending the bench run.** Procedure: TEST_PLAN §4 step 7; pass criteria: TEST_PLAN §3.

Rehearsal on the simulated cartridge (`capture.py --target sim --wave sim.csv`, then
`la_decode.py sim.csv --expect h5.json`): PASS. That run checks the tooling, not the board: the
waveform is synthesized with the timing PROTOCOL §4 predicts, and the decoder reads it back to the
exact bytes of the transcript (6 exchanges, all tags verified, the replay answered NO_SESSION,
no reply to the bad-CRC PING) and recovers the bit rates it was built with (38,400 and 38,462).

| Measurement | Predicted | Board |
|---|---|---|
| Adapter (P→C) bit rate | 38,400 baud | |
| Cartridge (C→P) bit rate | 38,462 baud (+0.16%) | |
| Largest gap between bytes inside a reply | 0 (or ~300 µs if the NeoPixel refresh lands in a reply) | |
| PING → PONG latency | < 1 ms | |
| CHALLENGE → AUTH latency | ~118 ms | |
| CONSUME → CONSUMED latency | ~190 ms (95 ms HMAC + ~95 ms EEPROM) | |
| Replayed CONSUME → ERROR NO_SESSION | < 1 ms, no state change | |
| Bad-CRC PING | no reply | |
| Bytes on the wire = printer transcript | yes | |
| `la_decode.py` result | PASS | |
