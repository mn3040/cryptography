# device-auth test plan

How the cartridge-authentication system is tested: what each level checks, how every
requirement in [PROTOCOL.md](PROTOCOL.md) and every threat in
[THREAT_MODEL.md](THREAT_MODEL.md) maps to a test, the hardware procedures (including the
logic-analyzer captures), and when a build counts as passing.

**Contents:** [Scope](#1-scope) · [Levels](#2-test-levels) ·
[Requirements traceability](#3-requirements-traceability) ·
[Threat traceability](#4-threat-traceability) · [Hardware procedures](#5-hardware-procedures) ·
[Logic-analyzer procedures](#logic-analyzer-procedures) · [Pass criteria](#6-entry-and-exit-criteria) ·
[Status](#7-status-and-known-gaps)

## 1. Scope

In scope: the portable C core (`firmware/lib/devcore`), the board glue (`firmware/src`), the
printer side (`host/`), the wire protocol, and the attack resistance claimed in the README.
Out of scope: the NeoPixel and buzzer feedback beyond "does not disturb the protocol", lab
attacks (fault injection, side channels), and production provisioning.

## 2. Test levels

| # | Level | Runs on | What it shows | Command | In CI |
|---|---|---|---|---|---|
| U1 | Unity, host | x86, ASan + UBSan | the C core is correct and memory safe: FIPS 180-4 / RFC 4231 vectors, framing, protocol, power cuts at every EEPROM byte (54 tests) | `pio test -e native` | yes |
| U2 | Unity, simavr | ATmega32u4 machine code, cycle accurate | the same tests with 16-bit `int`, PROGMEM, the real stack; cycle counts | `pio test -e avrsim` | yes |
| B1 | Firmware builds | avr-gcc | the design and the insecure baseline both build and fit | `pio run -e device`, `-e device_insecure` | yes |
| H1 | pytest | C core via ctypes | the C code against an independent Python printer, byte for byte; EEPROM images; link retries; spec vectors; logic-analyzer decoder | `python -m pytest host/tests` | yes |
| A1 | Attack suite | simulated cartridge | the baseline falls to replay, clone, tamper and rollback; the design blocks or detects each | `python host/attacks.py` | yes |
| Z1 | Frame fuzzer | parser + core, ASan + UBSan | 2,000 corrupted messages, every reply checked against a model written from the spec | `python host/fuzz.py --sanitize` | yes |
| S1 | Stress | simulated cartridge | 1,000 jobs to empty, resets with EEPROM audit, nonce uniqueness | `python host/stress.py` | yes |
| M1 | Mutation testing | U1 + Z1 | 38 planted bugs (31 for the unit tests, 7 for the fuzzer) are each caught | `python scripts/mutation_test.py` | yes |
| HW | Hardware | the board over the CP2102 | the same commands as A1, Z1 and S1 against the real chip | `--target board` | no (local) |
| LA | Logic analyzer | the two UART wires | the bytes on the wire match the spec, with the timing the board really has | `host/la_decode.py` | decoder: yes (synthetic captures); captures: local |

`bash scripts/test_all.sh` runs U1, U2, B1, H1, A1, Z1 and S1; CI runs it and M1 on every push.

## 3. Requirements traceability

| Req. | Requirement (short) | Tests |
|---|---|---|
| L1 | 38400 8N1, 3.3 V | LA-2 (measured baud), HW `printer.py` |
| L2 | half duplex, one request at a time | `link.py` by design; Z1 (only the last frame of a case does slow work); LA-2 "half duplex" check |
| L3 | the cartridge never transmits on its own | LA-1, LA-5 |
| L4 | retry rules; CONSUME never auto-resent | H1 `test_link.py` (`test_lost_challenge_is_retried`, `test_consume_is_never_auto_resent_by_link`) |
| F1 | frame format, CRC-16/CCITT-FALSE | U1 `test_crc16_check_value`, `test_roundtrip_all_lengths`; H1 `test_framing.py`, `test_spec_vectors.py` |
| F2 | LEN > 64 rejected before buffering | U1 `test_oversized_len_rejected_without_buffering`; Z1; M1 |
| F3 | bad CRC discarded | U1 `test_bad_crc_rejected_then_resync`; Z1; M1 |
| F4 | 50 ms inter-byte timeout | U1 `test_truncated_frame_times_out`, `test_late_byte_starts_fresh_even_without_poll`, `test_timeout_survives_clock_wrap`; Z1 stall mutator; M1 |
| F5 | resync on next SOF, no backtracking | U1 `test_garbage_before_frame_is_skipped`, `test_random_fuzz_never_breaks_invariants`; Z1 (parser counters equal the model's) |
| F6 | no reply to a framing error | Z1 (no reply to any damaged frame); LA-5 |
| P1 | exactly one reply per frame | Z1; LA-2 |
| P2 | PING / PONG | U1 `test_ping`; H1 `test_ping`; spec vectors |
| P3 | CHALLENGE / AUTH, session replaced | U1 `test_kat_full_exchange`; H1 `test_auth_response_bound_to_challenge`; spec vectors |
| P4 | CONSUME rules: session, burn first, constant time, range after auth, commit first | U1 `test_consume_without_challenge`, `test_replayed_consume_rejected`, `test_wrong_tag_burns_nonce`, `test_authentic_but_out_of_range`, `test_storage_failure_keeps_ram_and_flash_in_step`; H1 `test_bad_tag_burns_session`, `test_malformed_consume_burns_session`, `test_range_checks`, `test_storage_failure_changes_nothing`; M1 |
| P5 | error codes and their order | U1 `test_length_checks`, `test_disabled_device_refuses_everything`; H1 `test_malformed_requests`; Z1 (every ERROR code checked) |
| P6 | nonce counter never wraps | U1 `test_nonce_sequence_never_wraps`; M1 "nonce counter may wrap" |
| §5.1 | SHA-256, HMAC-SHA-256 | U1 FIPS 180-4 and RFC 4231 TC1–7; U2 the same on AVR; H1 `test_sha256_every_length_0_to_300`, `test_hmac_random_10000`; power-on self-test |
| §5.2 | key hierarchy | H1 `test_eeprom_image_matches_independent_python`, `test_spec_vectors.py` |
| §5.3 | Nk derivation and uniqueness | H1 `test_nonces_unique_and_boot_count_bound`, `test_random_power_cuts_never_repeat_a_nonce`; S1 (1,012 distinct); spec vectors |
| §5.4 | domain separation | H1 `test_reflection_auth_tag_is_not_a_write_tag`; M1 "write tag keyed with K_auth" |
| D1 | boot sequence, FAILED state | U1 `test_selftest_failure_disables_device`, `test_erased_ring_disables_device`; H1 `test_tampered_or_erased_counter` |
| D2 | boot count durable before the first nonce | U1 `test_power_cut_during_boot_never_repeats_boot_count`; H1 `test_random_power_cuts_never_repeat_a_nonce`; S1 audit |
| D3 | provisioning order, power-cut safe | U1 `test_power_cut_during_provisioning`, `test_unprovisioned_accepts_only_provision` |
| D4 | write-once provisioning | H1 `test_blank_device_only_accepts_provision`; M1 |
| D5 | watchdog; debug port never delays a reply | HW-3 (boot count unchanged over 2,000 fuzz messages) |
| S1–S2 | ring, newest valid record, read-back | U1 `test_nv.c` (8 tests); H1 `test_power_cut_at_every_byte_of_a_print_job`; S1 audit every 100 jobs; M1 |
| S3 | fail closed | U1 `test_empty_ring_fails_closed`, `test_tampered_newest_record_is_never_used`; H1 `test_tampered_or_erased_counter`; A1 tamper |
| S4 | identity CRC | U1 `test_identity_blank_ok_corrupt` |
| S5 | ack only after durable | U1 `test_power_cut_during_consume`; H1 `test_power_cut_at_every_byte_of_a_print_job` |
| V1–V4 | verifier rules | H1 `test_cart_protocol.py`; A1 |
| V5 | lost CONSUMED recovery | H1 `test_lost_ack_does_not_double_count`, `test_lost_consume_request_is_resent_once_nothing_happened` |
| V6 | ledger | H1 `test_ledger_tracks_every_acknowledged_job`; A1 rollback |
| V7 | refuse version ≠ 1 | **gap**: not implemented (see §7) |

## 4. Threat traceability

| Threat | Status | Tests |
|---|---|---|
| T-S1 replay AUTH | Mitigated | A1 replay; HW-2; H1 `test_auth_response_bound_to_challenge` |
| T-S2 clone, new cart_id | Mitigated | A1 clone; H1 `test_clone_with_guessed_key_fails`, `test_identity_copied_to_another_board_with_other_id_fails` |
| T-S3 exact copy | Detected (ledger) / Accepted | A1 clone, same-id case |
| T-S4 reflection | Mitigated | H1 `test_reflection_auth_tag_is_not_a_write_tag` |
| T-S5 fake printer spends ink | Mitigated | H1 `test_any_bit_flip_in_consume_rejected`; Z1 (0 accepted) |
| T-S6 baseline image | Mitigated | A1 `test_ping_tells_the_builds_apart`, `test_each_baseline_flaw_is_needed` |
| T-T1 edit counter | Mitigated | A1 tamper; HW-2 |
| T-T2 erase counter | Mitigated | H1 `test_tampered_or_erased_counter`; U1 `test_empty_ring_fails_closed` |
| T-T3 rollback | Detected / Accepted | A1 rollback (with and without ledger); HW-2 |
| T-T4 interposer edits fields | Mitigated | H1 `test_tampered_delta_from_mitm`; Z1 (payload mutations with recomputed CRC); LA-2 with `--master` |
| T-T5 replay CONSUME | Mitigated | U1 `test_replayed_consume_rejected`; H1 `test_consume_replay_rejected`; spec vectors (replay → NO_SESSION); LA-3 |
| T-T6 guess tag2 | Mitigated | H1 `test_bad_tag_burns_session`; M1 "only 4 tag bytes checked" |
| T-T7 power cut during commit | Mitigated | U1 power-cut tests; H1 `test_power_cut_at_every_byte_of_a_print_job`, `test_random_power_cuts_never_repeat_a_nonce` |
| T-R1 lost acknowledgement | Mitigated | H1 `test_lost_ack_does_not_double_count`; S1 |
| T-I3 key in clear at provisioning | Accepted | LA-4 (demonstration) |
| T-I4 timing of tag compare | Mitigated | M1 "ct_equal" mutants; code review |
| T-I6 error codes | Mitigated | Z1 |
| T-I7 predictable Nk | Mitigated | S1 (1,012 distinct); H1 nonce tests |
| T-D1 noise | Mitigated | Z1 sim and HW-3; H1 `test_noise_before_reply_is_skipped` |
| T-D2 stall mid-frame | Mitigated | U1 timeout tests; Z1 stall mutator |
| T-D3 oversized LEN | Mitigated | U1; Z1 under ASan; M1 |
| T-D4 / T-D5 hang, blocked debug port | Mitigated | HW-3 (boot count unchanged) |
| T-D8 nonce exhaustion | Mitigated | U1 `test_nonce_sequence_never_wraps` |
| T-D9 dropped replies | Mitigated | H1 `test_link.py` |
| T-E1 re-provision | Mitigated | H1 `test_blank_device_only_accepts_provision` |
| T-E2 own-key provisioning | Mitigated | A1 clone (new cart_id) |
| T-E3 memory safety | Mitigated | U1 and Z1 under ASan/UBSan; M1 "PONG writes past the response buffer" |

Threats marked Accepted or Out of scope in the threat model (T-T8, T-T9, T-R2, T-R3, T-I1,
T-I2, T-I5, T-D6, T-D7, T-E4) have no test that could pass: they are limits of the hardware,
listed in the README's "Known limits".

## 5. Hardware procedures

Setup for all: secure image flashed (`pio run -e device -t upload`), board provisioned, the
CP2102 adapter on the protocol pads at 3.3 V, any serial monitor on the board's own USB port
closed. `--uart` is the adapter, `--usb` the board's port.

| ID | Procedure | Pass when | Last run |
|---|---|---|---|
| HW-1 | `printer.py ping`, `auth`, `print 5`, `loop 100` | every job verifies, no timeouts | 2026-12-09: pass |
| HW-2 | `attacks.py --target board` with `--profile baseline`, then `--profile secure` | table identical to the simulated one | 2026-12-09: pass |
| HW-3 | `fuzz.py --target board --uart … --usb …` | no failed case; used unchanged; boot count unchanged; parser counters equal the model's | 2026-12-09: pass (701 reached the cartridge, 0 accepted as CONSUME) |
| HW-4 | `stress.py --target board --uart … --usb …` | 1,000 jobs, 10 audited resets, all nonces distinct, job 1,001 refused | 2026-12-09: pass (median job 413 ms) |
| HW-5 | Power-on with the slide switch, 10 times, then `printer.py auth` | boot count +1 each time, `used` unchanged | |

### Logic-analyzer procedures

Any analyzer with two digital inputs at **≥ 1 MS/s** (a bit is 26 µs) works if it can save a
sigrok `.sr` session, a VCD, or a Saleae Logic 2 digital CSV. `la_decode.py` reads all three
and swaps the two channels by itself if they are the wrong way round. Before a real capture,
check the toolchain on a synthetic one:
`python host/la_synth.py --out synth.sr && python host/la_decode.py synth.sr --master dev`.

#### Setup: HiLetgo 24 MHz 8-channel analyzer (Cypress FX2 clone) on Windows

This board is a Cypress CY7C68013A (FX2LP). It works with the free **PulseView** (sigrok)
through its `fx2lafw` driver. Saleae's own Logic software does not support clones; do not use it.
Its inputs switch at about 1.4 V and tolerate 5 V, so 3.3 V logic is fine as it is.

1. **Install** PulseView from sigrok.org (Downloads → Windows installer; the nightly build
   is the most up to date). The sigrok-cli installer on the same page is optional, for
   scripted captures. Both come with **Zadig**.
2. **Driver** (once): plug in the analyzer, open *Zadig* from the Start menu, Options →
   *List All Devices*, pick the analyzer (it may show as "Unknown Device", "Cypress FX2" or
   "Saleae Logic"; USB ID `0925 3881` or `04B4 8613`), choose **WinUSB**, *Install Driver*.
3. **Connect in PulseView:** the device drop-down → *fx2lafw (generic driver for FX2 based
   LAs)* → interface USB → *Scan for devices* → select it → OK. PulseView loads firmware
   into the analyzer each time. If it is found but then fails to open, run Zadig once more
   for the device it re-enumerated as (USB ID `1D50 608C`, "fx2lafw").
4. **Wire it** (power the board as usual; the analyzer shares the PC's ground, but clip GND
   anyway). PulseView's D0–D7 are the header pins CH0–CH7 (if yours are labelled CH1–CH8,
   CH1 is D0). Leave the analyzer's own VCC pin unconnected.

   ```
   Analyzer  CH0 (D0) ──► board pad #0 RX (= adapter TX wire)   printer → cartridge
             CH1 (D1) ──► board pad #1 TX (= adapter RX wire)   cartridge → printer
             GND      ──► board GND
   ```
5. **Settings:** sample rate **2 MHz** (77 samples per bit; higher rates make the FX2
   drop samples over USB and shorten the capture), samples **10 M** (5 s); in the channel
   menu, disable D2–D7. Optional, to see the bytes on screen: *Add protocol decoder* →
   UART, RX = D0, TX = D1, 38400 baud, 8 data bits, no parity, 1 stop bit. Optional: click
   the D0 label and set a falling-edge trigger, so the capture starts at the first byte.
6. **Capture:** click *Run*, then within 5 s run the printer command in PowerShell. Save
   with File → Save As (`.sr`).
7. **Check:** `python host/la_decode.py LA-2.sr --master dev --out docs/captures/LA-2.md`

Scripted alternative (two PowerShell windows; start the capture, then the printer command):

```powershell
sigrok-cli -d fx2lafw --config samplerate=2m --channels D0,D1 --time 5s -o LA-2.sr
python host/printer.py --port COM9 auth
python host/la_decode.py LA-2.sr --master dev
```

| ID | Capture while running | Pass when | Shows |
|---|---|---|---|
| LA-1 | Press reset; capture 3 s from power-on with no printer traffic | both lines idle high; nothing on channel 1 | L3: the cartridge never transmits on its own (a boot banner would break the protocol) |
| LA-2 | `printer.py auth`, then `print 3` | `la_decode.py --master dev`: every check PASS; baud within ±2 %; CHALLENGE → AUTH and CONSUME → CONSUMED latencies recorded | L1, P1, P3, P4, T-T4 on the real wire; board latencies for §9 of the spec |
| LA-3 | `attacks.py --target board --profile secure` (replay step) with `-v` | the replayed CONSUME gets ERROR NO_SESSION or BAD_TAG; nothing is CONSUMED | T-T5 on the real wire |
| LA-4 | `printer.py provision` on an erased board | the report shows PROVISION with `KEY=` in clear | T-I3: why provisioning must happen on a trusted bench |
| LA-5 | 20 s of `fuzz.py --target board` | framing checks FAIL on channel 0 only (by design: damaged frames); channel 1 has no CRC errors, no stray bytes, and no reply to a damaged frame | F6 and L3 under attack |
| LA-6 | `printer.py loop 20` | median CHALLENGE → AUTH and CONSUME → CONSUMED latency within 10 % of the simulator's 118 ms and 95 ms; no gap over 50 ms inside a frame | that the simulator's cycle counts hold on the chip |

Save each report (`--out`) as `docs/captures/LA-n.md` together with the `.sr` file.

## 6. Entry and exit criteria

* **Every push:** CI green: all of U1, U2, B1, H1, A1, Z1, S1 pass, and M1 catches every
  mutant. A new requirement or threat needs a line in §3 or §4 with at least one test.
* **A firmware change that touches the protocol, storage or board glue:** also HW-1 to HW-4
  on the board before merging.
* **A protocol version change:** regenerate `docs/spec_vectors.json`, update PROTOCOL.md and
  THREAT_MODEL.md, and run LA-2.
* **Defects:** a failing hardware run is reproduced on the simulator with the same seed
  (`fuzz.py --seed`), fixed, and pinned by a test before the board run is repeated.

## 7. Status and known gaps

| | |
|---|---|
| Automated (U1–M1) | all pass in CI |
| Hardware (HW-1 to HW-4) | pass on 2026-12-09; HW-5 not yet run |
| Logic analyzer | decoder done and tested on synthetic captures (16 tests: clean capture in all three formats, ±1.9 % clock error, channel subsets and empty captures, and one capture built to fail each check); LA-1 to LA-6 waiting for captures (HiLetgo FX2 analyzer, PulseView) |
| Gap: V7 | `printer.py` reads the PONG version but does not refuse version 0 |
| Gap: brown-out fuse | not checked on this board (README "Known limits") |
