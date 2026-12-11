# device-auth threat model (STRIDE)

This applies STRIDE to the cartridge-authentication design in [`PROTOCOL.md`](PROTOCOL.md).
Each threat is either mitigated (with the code and the test that show it), detected, or listed
as a residual risk with what would close it. Background reasoning: Session 1 of
[`LEARNING_LOG.md`](../LEARNING_LOG.md).

**Status:** final for M7. Reviewed against the code on 2026-12-11: every test cited as
evidence exists under the name given, and every mitigation is in the code where stated.

## 1. System and scope

```
     trusted                     │ attacker-controlled                          │ trusted (factory)
                                 │                                              │
  ┌───────────────┐   UART 38400 │ ┌──────────────────────────────┐             │ ┌──────────────┐
  │ Printer (PC)  │◄─────────────┼►│ Cartridge (ATmega32u4)       │◄─ USB ──────┼─│ Provisioning │
  │ K_master      │   TB1        │ │ RAM: K_auth/K_write/K_nonce  │   bootloader│ │ bench        │
  │ ledger        │              │ │ EEPROM: K_cart, counter ring │   TB2       │ └──────────────┘
  └───────────────┘              │ │ flash: firmware              │             │
                                 │ └──────────────────────────────┘             │
```

| Trust boundary | Crossing it |
|---|---|
| **TB1: printer ↔ cartridge UART** | The attacker can sniff, inject, replay, delay and drop any byte, and can put an emulator or an interposer in place of the cartridge |
| **TB2: cartridge USB / bootloader / ISP** | The attacker can read and write all of EEPROM and reflash the firmware. The cartridge is in their hands. On the RP2040 port the same holds for flash: BOOTSEL (the ROM bootloader) lets picotool read and write the whole chip |
| TB3: provisioning | Assumed trusted (a factory step). PROVISION carries K_cart in clear |

**In scope:** a cloner or refiller who owns genuine cartridges and a printer, has unlimited time,
a logic analyzer, an MCU to build emulators, and the bootloader.

**Out of scope (named so the limits are honest):** extracting K_master from the printer, and
lab attacks on the chip (decapping, glitching, power or EM analysis). Both need a secure
element, which this project stands in for. See §5.

## 2. Assets

| Asset | Where | Why it matters |
|---|---|---|
| A1 K_master | Printer only | Derives every K_cart: losing it means break once, run everywhere |
| A2 K_cart and its purpose keys | Cartridge EEPROM, RAM midstates | Lets you impersonate that one cartridge |
| A3 Usage counter `used` | Cartridge EEPROM ring | Resetting it is a free refill |
| A4 Nonce uniqueness (boot_count, seq) | EEPROM ring, RAM | A repeated Nk lets a recorded CONSUME verify again |
| A5 Protocol message integrity | The wire | The ink level and delta must be the ones the parties sent |
| A6 Availability of a genuine cartridge | Device | A genuine customer's cartridge must keep working |

## 3. STRIDE

Status: **M** = mitigated, **D** = detected (by the printer), **R** = residual risk.

### Spoofing

| # | Threat | Status | Mitigation | Evidence |
|---|---|---|---|---|
| S1 | Emulator replays a recorded AUTH to pass as genuine | M | tag1 covers the printer's fresh 128-bit Np | `attacks.py` replay: baseline BROKEN, design BLOCKED (board + CI); on the wire, a replayed CONSUME is answered NO_SESSION (H5 capture) |
| S2 | Clone a new cartridge from a key read out of one cartridge | M | K_cart is diversified per cart_id, so a stolen key only works for its own cart_id | `attacks.py` clone: new cart_id rejected |
| S3 | Many clones all reusing one stolen cart_id | D / R | The printer's ledger rejects a clone that reports a lower `used` than this printer already saw. A printer that has never seen that cart_id accepts it | `attacks.py` clone (copy of same id caught by ledger). Closing it needs server-side duplicate detection or revocation |
| S4 | Forge a printer CONSUME without K_write | M | 128-bit tag2 over Nk. Each guess burns the session (one try per CHALLENGE) | `test_wrong_tag_burns_nonce` (Unity), `test_bad_tag_burns_session` (pytest); fuzzer: 0 CONSUMEs accepted in 2,000 |
| S5 | Reflect a cartridge tag back as a printer tag | M | Direction byte (0x01/0x02/0x03), label, and separate K_auth / K_write | `test_reflection_auth_tag_is_not_a_write_tag` (pytest) |
| S6 | Provision a blank cartridge with the attacker's own key | M (irrelevant) | The printer derives K_cart from K_master, so a self-keyed cartridge fails AUTH | Follows from S2 |

### Tampering

| # | Threat | Status | Mitigation | Evidence |
|---|---|---|---|---|
| T1 | Interposer rewrites `used` in AUTH, `delta` in CONSUME, or `used'` in CONSUMED | M | All three are inside their tags | `test_tampered_delta_from_mitm`, `test_any_bit_flip_in_consume_rejected`, `test_auth_response_bound_to_challenge` (pytest); fuzzer (payload changes with CRC recomputed → BAD_TAG or no accept) |
| T2 | Edit `used` in an EEPROM dump | M | Each record carries an rtag under K_store. If no record verifies, the device fails closed (STORAGE) | `attacks.py` tamper: baseline refilled 640 → 0, design refuses to work |
| T3 | Copy records between slots or between cartridges | M | rtag covers the slot number, and K_store differs per cartridge | `test_record_moved_or_from_other_key_rejected` (Unity) |
| T4 | **Rollback:** write back an older genuine EEPROM image | **D / R** | A MAC proves who wrote a record, not when. The printer's ledger detects it. A printer without the ledger, or one new to that cartridge, accepts it | `attacks.py` rollback: DETECTED with ledger, BROKEN without. Closing it needs a monotonic counter the attacker cannot rewind (secure-element counter or OTP fuses) |
| T5 | Corrupt the newest records so an older one is used | D / R | Same as T4 | As T4 |
| T6 | Power cut mid-write to tear a record | M | Append-only ring with read-back. The old value survives until the new one is durable | `test_power_cut_at_every_byte_of_a_commit`, `..._during_boot_never_repeats_boot_count`, `..._during_provisioning` (Unity); 400 random cuts (`test_device.py`) |
| T7 | Reflash the cartridge with attacker firmware | R | The bootloader accepts any image. The attacker gains nothing beyond reading K_cart (I1) | Known limit |

### Repudiation

| # | Threat | Status | Mitigation | Evidence |
|---|---|---|---|---|
| R1 | Printer and cartridge disagree about whether ink was spent | M | CONSUMED is sent only after the counter is durable, and tag3 under K_auth gives the printer an authenticated receipt of `used'` | `stress.py`: 1,000 jobs, counter +1 each, EEPROM audit every 100 |
| R2 | No audit trail beyond the current counter | R (accepted) | Out of scope for a consumable. The ring holds only the last 8 records | — |

### Information disclosure

| # | Threat | Status | Mitigation | Evidence |
|---|---|---|---|---|
| I1 | Read K_cart out of EEPROM via bootloader or ISP | **R** | Contained by diversification (S2). Production needs a secure element | Known limit |
| I2 | Timing oracle on tag comparison | M | `dc_ct_equal` (constant time). The tag is also fresh per session | Code review (`cart.c`), mutation testing |
| I3 | Power or EM side channel on HMAC-SHA-256 | R (out of scope) | None on this MCU | — |
| I4 | Key material left in RAM or buffers | M | K_cart wiped after boot. Intermediate digests and the response buffer are zeroed (`dc_secure_zero`) | Code review |
| I5 | Error codes or debug line leak secrets | M | Coarse error codes. The USB debug line prints only counters and state | `main.cpp` `debug_status` |
| I6 | K_cart sniffed during provisioning | R (accepted) | A factory step on a trusted bench, write-once | Known limit |
| I7 | Predictable Nk (no TRNG) | M | Nk = HMAC(K_nonce, boot \| seq): unpredictable without the key | `test_nonces_unique_and_boot_count_bound` (pytest), `stress.py`: 1,012 distinct nonces |

### Denial of service

| # | Threat | Status | Mitigation | Evidence |
|---|---|---|---|---|
| D1 | Garbage, truncated, oversized or stalled frames | M | LEN checked before buffering, CRC, 50 ms inter-byte timeout, resync on SOF, no reply to framing errors | Fuzzer: 2,000 cases, genuine PING answered after every one, ASan/UBSan clean; H5 capture: a bad-CRC frame gets no reply on the wire |
| D2 | Request that hangs the firmware | M | 1 s watchdog | Board fuzzer with `--usb`: 2,000 cases, boot count 10 → 10 |
| D2a | Debug channel stalls the protocol (host stops reading the USB port) | M | Debug line built in RAM and sent only as fast as the endpoint has room; never waits | Found by the board fuzzer (watchdog reset), fixed in `main.cpp`, TEST_REPORT defect 1 |
| D3 | Flooding faster than the cartridge reads | M / R | 64-byte RX buffer, bytes dropped. The printer is half duplex and retries | Documented in `PROTOCOL.md` §4 |
| D4 | Wear out EEPROM with repeated boots or consumes | R (accepted) | 8-slot ring gives about 800k commits and boots. `eeprom_update_byte` skips unchanged cells | Wear arithmetic in `nv.h` |
| D5 | Exhaust the 32-bit nonce counter | M | Refuse (RANGE) rather than wrap | `test_nonce_sequence_never_wraps` (Unity) |
| D6 | Erase or corrupt the ring to brick a cartridge | M (by design) | Fail closed: the attacker only bricks a cartridge they own | `attacks.py` tamper |
| D7 | Brown-out corrupting EEPROM | M / R | MAC and read-back catch a bad record. The BOD fuse should be on (check with avrdude) | Known limit |

### Elevation of privilege

| # | Threat | Status | Mitigation | Evidence |
|---|---|---|---|---|
| E1 | Memory corruption from a malformed frame | M | Fixed buffers, LEN ≤ 64 checked at the LEN byte, exact payload length per type | Fuzzer under ASan/UBSan; mutation testing plants a PONG buffer overrun and the sanitizer catches it |
| E2 | Unauthenticated input reaching the counter logic | M | Range check only after tag2 verifies. Overflow-safe comparison order | `test_authentic_but_out_of_range`, `test_counter_corrupted_above_capacity` (Unity), `test_range_checks` (pytest) |
| E3 | Re-provision a provisioned cartridge to change its identity | M | PROVISION refused in READY (PROVISIONED) | `test_device.c` and `test_device.py` (ERROR PROVISIONED) |
| E4 | Use the cartridge before it is provisioned or after the self-test failed | M | State machine: UNPROVISIONED and FAILED answer only errors | `test_unprovisioned_accepts_only_provision`, `test_selftest_failure_disables_device`, power-on KAT (RFC 4231 case 2) |
| E5 | Rollback also repeats nonces, so a CONSUME recorded after the snapshot verifies again | R | It only spends ink, so a refiller gains nothing. Closed by the same monotonic counter as T4 | `attacks.py -v` shows repeated Nk |

## 4. Attack matrix (from M5)

| Attack | Insecure baseline | This design | Threats |
|---|---|---|---|
| Replay a recorded print job | Broken | **Blocked** | S1, T1 |
| Clone from a stolen key | Broken | **Blocked** | S2, S3 |
| Edit the counter in EEPROM | Broken | **Blocked** (fails closed) | T2 |
| Restore an old EEPROM image | Broken | **Detected** by the ledger | T4 |

Verified on the board on 2026-12-09 and pinned in CI by `host/tests/test_attacks.py`.

## 5. Residual risks and what closes them

| Residual | Closed by |
|---|---|
| I1 key readable from EEPROM, T7 reflash, I3 side channels | A secure element (for example ATECC608B) holding K_cart, with a locked config |
| T4/T5/E5 rollback | A monotonic hardware counter (secure element or OTP fuses), planned with the RP2040 work |
| S3 one stolen cart_id cloned many times | Online duplicate detection or a revocation list |
| A1 K_master in the printer | A secure element on the printer side too, or asymmetric authentication (ECDSA) so the printer holds no secret |
| I6 provisioning in clear | Key injection inside a secure element, or provisioning over an authenticated, encrypted channel |
