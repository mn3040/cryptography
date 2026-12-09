# device-auth threat model (STRIDE)

What an attacker can do to the cartridge-authentication system, what stops each threat,
and what is left. Method: a data-flow diagram, then STRIDE (Spoofing, Tampering,
Repudiation, Information disclosure, Denial of service, Elevation of privilege) applied to
each element that crosses a trust boundary. Every mitigation names the test that shows it
works; [TEST_PLAN.md](TEST_PLAN.md) has the full traceability. Requirement IDs (P3, S3, ...)
refer to [PROTOCOL.md](PROTOCOL.md).

**Status** values: **Mitigated** (the design stops it, and a test shows that), **Detected**
(the attack works but the printer notices), **Accepted** (a known limit of a general-purpose
MCU, listed in the README), **Out of scope**.

## 1. System and assets

```
            TB3 factory bench                    TB1 cartridge connector (UART, 38400 8N1)
       ┌───────────────────────┐                ┌──────────────────────────────────────┐
       │ provisioning station  │── PROVISION ──►│                                      │
       │ (master, K_cart)      │   (key in clear)                                      │
       └───────────────────────┘                │                                      │
 ┌─ TB4 printer ────────────────┐               │   ┌─ TB2 cartridge package ────────┐ │
 │ printer.py / cartproto.py    │ CHALLENGE,    │   │ firmware (devcore + main.cpp)  │ │
 │  master secret      [A1]     │ CONSUME ─────────►│  RAM: purpose keys, session    │ │
 │  ledger             [A6]     │◄──────── AUTH, │   │                                │ │
 │  CSPRNG (Np)                 │ CONSUMED, ERROR│   │ EEPROM: K_cart [A2],           │ │
 └──────────────────────────────┘               │   │   counter ring [A3]            │ │
                                                │   │ USB: Caterina bootloader,      │ │
                                                │   │   debug line                   │ │
                                                │   │ ISP header                     │ │
                                                │   └────────────────────────────────┘ │
                                                └──────────────────────────────────────┘
```

| ID | Asset | Why it matters |
|---|---|---|
| A1 | Printer master secret | derives every cartridge key: whoever has it can make any cartridge (BORE) |
| A2 | `K_cart` of one cartridge | lets its holder answer as that cartridge |
| A3 | Usage counter (`used`) | the thing a refiller wants to reset |
| A4 | Authenticity decision | the printer must accept genuine cartridges and only those |
| A5 | Availability of a genuine cartridge | a genuine cartridge must keep working for its owner |
| A6 | Printer ledger (highest `used` per cart_id) | the only rollback detector |

| Boundary | Between | Crossed by |
|---|---|---|
| TB1 | printer and cartridge | the UART: anyone can listen, inject, drop, or sit in the middle (interposer) |
| TB2 | cartridge firmware and the person holding it | EEPROM and flash through the USB bootloader or ISP; power; probes |
| TB3 | factory and the field | PROVISION, which carries the key |
| TB4 | printer software and the printer owner | firmware dump of the printer |

## 2. Attackers

| ID | Attacker | Capabilities | Goal |
|---|---|---|---|
| AT1 | Refiller | owns cartridges and a printer; logic analyzer, USB-UART adapter, avrdude, a spare MCU; unlimited time | reuse a genuine cartridge (reset or roll back `used`) |
| AT2 | Cloner | AT1, plus a lab (decapping, fault injection, power analysis) and volume production | sell cartridges that were never genuine |
| AT3 | Printer reverse-engineer | dumps the printer's firmware | A1, then everything |
| AT4 | Line noise / faulty hardware | not malicious: noise, brown-out, dropped bytes, power cuts | |

The design aims to stop AT1 and AT4 on this hardware. AT2 and AT3 need a secure element
(on the cartridge and in the printer) or asymmetric cryptography; this prototype documents
where those would go rather than pretending a general-purpose MCU stops them.

## 3. Threats

### S: Spoofing

| ID | Threat | Mitigation | Status | Evidence |
|---|---|---|---|---|
| T-S1 | An emulator replays a recorded AUTH (and CONSUMED) | tag1 and tag3 cover the printer's fresh random Np (P3, V1) | Mitigated | `attacks.py` replay (baseline broken, design blocked, also on the board); `test_cart_protocol.py` |
| T-S2 | A clone built from a key read out of one cartridge claims a new cart_id | keys diversified per cart_id (§5.2): the key only fits its own cart_id | Mitigated | `attacks.py` clone; `test_attacks.py` |
| T-S3 | Many clones with an exact copy of one cartridge's EEPROM (same cart_id, same key) | per-printer ledger flags a copy that reports less than seen (V6); nothing stops a copy on a printer that never saw the original | Detected (partly) / Accepted | `attacks.py` clone, same-id case. Production: key in a secure element, server-side duplicate-serial reporting |
| T-S4 | A reflected tag: the cartridge's own tag sent back as a printer tag, or a tag from one message used as another | label, direction byte and separate K_auth / K_write (§5.4) | Mitigated | `test_cart_protocol.py` (cross-message tags rejected) |
| T-S5 | A fake printer talks to a genuine cartridge to spend its ink | CONSUME needs tag2 under K_write, derived from the master (P4.3) | Mitigated | `test_cart_protocol.py`; fuzzer (0 of 2,000 accepted as CONSUME) |
| T-S6 | The insecure baseline image is flashed onto a cartridge with a genuine key | its tag1 omits Np, so a secure printer rejects it; PONG reports version 0 (V7) | Mitigated (printer does not yet check the version, V7 is a *should*) | `attacks.py --profile baseline` |

### T: Tampering

| ID | Threat | Mitigation | Status | Evidence |
|---|---|---|---|---|
| T-T1 | Edit `used` in an EEPROM dump | records MAC'd under K_store (S1); none valid → fail closed (S3) | Mitigated | `attacks.py` tamper; `test_device.py` |
| T-T2 | Erase the counter ring to start from 0 | fail closed: no valid record means FAILED, never used = 0 (S3) | Mitigated | `test_device.py`; Unity `test_nv.c` |
| T-T3 | Roll back: write an older genuine EEPROM image, or corrupt the newest records so an older one wins | a MAC proves who wrote a record, not when; the printer ledger (V6) notices | Detected / Accepted | `attacks.py` rollback (detected with ledger, broken without). Production: monotonic counter in a secure element or OTP |
| T-T4 | Interposer rewrites `used` in AUTH, `delta` in CONSUME or `used'` in CONSUMED | every field is inside a tag (§4) | Mitigated | fuzzer: payload changes with recomputed CRC all rejected; `la_decode.py --master` on captures |
| T-T5 | Replay a recorded CONSUME | Nk single use, burned before the tag check (P4.2) | Mitigated | golden transcript (§10: replay → NO_SESSION); `test_cart_protocol.py`; fuzzer |
| T-T6 | Guess tag2 online | 128-bit tag, one guess per CHALLENGE (~118 ms each), constant-time compare | Mitigated | `test_cart_protocol.py`; mutation test "unchecked MAC" caught |
| T-T7 | Cut power during a commit to get a unit without it being counted | commit durable before the reply (S5); new slot, read-back (S2) | Mitigated | power cut at every EEPROM byte of commit, boot and provisioning; 400 random cuts (`test_device.py`) |
| T-T8 | Reflash the cartridge with firmware that reports any `used` | the replacement firmware still needs K_cart to sign, which means T-I1 | Accepted (as T-I1) | Production: secure element; locked bootloader |
| T-T9 | Fault injection (voltage or clock glitch) to skip the tag check or the counter write | none on this MCU | Out of scope | Production: secure element with glitch detectors |

### R: Repudiation

| ID | Threat | Mitigation | Status | Evidence |
|---|---|---|---|---|
| T-R1 | Disagreement over whether a unit was counted when CONSUMED is lost | the counter is authoritative and readable with tag1; the printer re-authenticates to settle it (V5) | Mitigated | `test_link.py` (lost-reply recovery); stress test: 1,000 jobs, each moved the counter by exactly 1 |
| T-R2 | Proof to a third party (e.g. a warranty dispute) of what a cartridge reported | none: HMAC tags convince only key holders, and the printer could have made them itself | Accepted | Asymmetric signatures (planned ML-DSA work) would give non-repudiation |
| T-R3 | No audit trail on the cartridge beyond the counter and boot count | the debug line shows request and error counts, unauthenticated | Accepted | |

### I: Information disclosure

| ID | Threat | Mitigation | Status | Evidence |
|---|---|---|---|---|
| T-I1 | Read K_cart out of EEPROM through the bootloader or ISP | key per device, not in firmware or git; diversification limits the damage to one cart_id (T-S2) | Accepted | M5 attacks read it with avrdude. Production: secure element |
| T-I2 | Extract the master secret from the printer (AT3) | none in this prototype: the development master is public | Accepted | Production: master in a printer-side secure element, or asymmetric authentication so the printer holds no secret |
| T-I3 | Sniff PROVISION, which carries K_cart in clear | factory-only step, write-once (D3, D4) | Accepted | `la_decode.py` flags it; LA-4 in the test plan shows it on a capture |
| T-I4 | Timing of the tag comparison leaks how many bytes matched | `dc_ct_equal` (constant time) | Mitigated | code review; Nk burned per guess makes the oracle useless anyway |
| T-I5 | Power or EM analysis of HMAC to recover the key | none | Out of scope | Production: secure element |
| T-I6 | Error codes or timing reveal key-derived data | codes are coarse (P5); response time depends only on which check failed | Mitigated | fuzzer checks every ERROR code against the model |
| T-I7 | Predict Nk (no hardware RNG) | Nk is a keyed PRF of a never-repeating input (§5.3, D2) | Mitigated | stress test: 1,012 sessions, 1,012 distinct Nk across 10 resets |
| T-I8 | Key material left in RAM, or printed on the debug port | derived midstates only; key and temporaries wiped; debug line prints counts only | Mitigated | code review (`dc_secure_zero`) |

### D: Denial of service

| ID | Threat | Mitigation | Status | Evidence |
|---|---|---|---|---|
| T-D1 | Noise or garbage on the line | framing errors are dropped silently and the parser resynchronises (F3, F5, F6) | Mitigated | fuzzer, 2,000 messages: genuine PING answered after every one, sim and board |
| T-D2 | A sender that stalls mid-frame | 50 ms inter-byte timeout (F4) | Mitigated | fuzzer "stall" mutator; Unity `test_truncated_frame_times_out`, `test_timeout_survives_clock_wrap` |
| T-D3 | LEN over 64 to overflow the buffer | rejected at the LEN byte (F2); invariant `idx ≤ len ≤ 64` | Mitigated | fuzzer under ASan/UBSan; mutation test "LEN bound off by one" caught |
| T-D4 | Firmware hang | 1 s watchdog (D5) | Mitigated | board fuzz run: boot count unchanged across 2,000 messages, so no reset was needed |
| T-D5 | Debug USB port blocks the protocol (terminal open but not reading) | non-blocking debug line, dropped if the host stops reading | Mitigated | board fuzz run on the fixed firmware |
| T-D6 | Requests sent faster than the cartridge can answer | half duplex is the printer's job (L2) | Accepted (by design) | fuzzer only lets the last frame of a case do slow work |
| T-D7 | Wear out the EEPROM by forcing reboots or commits | 8-slot ring: ~800k commits plus boots; a commit failure answers STORAGE without changing anything | Accepted | only harms the attacker's own cartridge |
| T-D8 | Exhaust the nonce counter | 2³² nonces per boot, then RANGE (P6) | Mitigated | would take ~16 years at 118 ms each |
| T-D9 | An interposer drops replies | the printer times out and retries (L4, V5); no state is lost | Mitigated | `test_link.py` |

### E: Elevation of privilege

| ID | Threat | Mitigation | Status | Evidence |
|---|---|---|---|---|
| T-E1 | Re-provision a genuine cartridge over the UART with a new identity | PROVISION is write-once (D4) | Mitigated | `test_device.py` (`test_blank_device_only_accepts_provision`) |
| T-E2 | Provision a blank chip with an attacker's own key | the printer derives the key from the master, so it will not verify | Mitigated | `attacks.py` clone (new cart_id case) |
| T-E3 | Memory-safety bug in the parser or protocol → code execution | fixed buffers, length checked before copying, no malloc; fuzzed under ASan/UBSan | Mitigated | fuzzer; mutation test "PONG writes past the response buffer" caught only by the sanitizer |
| T-E4 | Bootloader access gives full control of the cartridge MCU | none on this board: the Caterina bootloader reads and writes flash and EEPROM | Accepted | Production: no field-accessible bootloader; lock bits; secure element holds the key |

## 4. Residual risk

What an attacker with the cartridge in hand (AT1) can still do on this hardware, and what
closes it:

| Residual | Root cause | Closed by |
|---|---|---|
| Roll back the counter on a printer that has never seen the cartridge (T-T3) | EEPROM can be rewritten from outside | monotonic counter in a secure element or OTP; the planned RP2040 work |
| Copy one cartridge onto many chips (T-S3) | key readable (T-I1) | secure element; server-side duplicate cart_id detection |
| Break the product line from one printer (T-I2) | symmetric design: the verifier holds the master | secure element in the printer, or signatures so the printer holds only a public key (planned ML-DSA work) |
| Lab attacks (T-T9, T-I5) | general-purpose MCU | certified secure element (Common Criteria PP-0084, EAL5+) |

None of these stop a cheap attacker from the attacks this project set out to block: replay,
key reuse across cartridges, counter editing and erasing, and wire-level tampering are all
blocked, and rollback is detected by a printer that keeps its ledger.

## 5. Review

Revisit this model when the protocol version changes (§11 of the spec), when the
key-storage hardware changes (RP2040 port), or when the asymmetric (ML-KEM / ML-DSA) work
replaces the printer's master secret.
