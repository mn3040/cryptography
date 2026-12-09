# device-auth protocol specification, version 1

This document is the normative description of the wire protocol, the cartridge's states and
its persistent storage. The C headers (`firmware/lib/devcore/frame.h`, `cart.h`, `device.h`,
`nv.h`) carry the same definitions next to the code; where they disagree, it is a bug in one
of them. Requirements are numbered (**F**raming, **L**ink, **P**rotocol, **D**evice,
**S**torage, **V**erifier) so [TEST_PLAN.md](TEST_PLAN.md) can trace each one to its tests.

"Must" is a requirement; "should" is a recommendation. P is the printer (verifier), C is the
cartridge (prover). `|` is concatenation. All integers are unsigned big-endian. All fields
have a fixed width, so no byte string can be parsed two ways.

**Contents:** [1 Roles](#1-roles-and-scope) · [2 Physical link](#2-physical-link) ·
[3 Framing](#3-framing) · [4 Messages](#4-messages) · [5 Cryptography](#5-cryptography) ·
[6 Cartridge states](#6-cartridge-states) · [7 Persistent storage](#7-persistent-storage) ·
[8 Verifier](#8-verifier-printer-rules) · [9 Timing](#9-timing) ·
[10 Test vectors](#10-test-vectors) · [11 Versioning](#11-versioning)

## 1. Roles and scope

| | |
|---|---|
| Prover | the cartridge: an ATmega32u4 holding one 32-byte key `K_cart` and a usage counter |
| Verifier | the printer: holds the master secret, derives each cartridge's key from its `cart_id` |
| Goal | P accepts only genuine cartridges, and ink usage is recorded only when P authorises it |
| Not covered | confidentiality of the traffic (nothing on the wire is secret, except PROVISION) |

The threats and what the design does about each are in [THREAT_MODEL.md](THREAT_MODEL.md).

## 2. Physical link

* **L1.** Asynchronous serial, 38400 baud, 8 data bits, no parity, 1 stop bit, LSB first,
  idle high, 3.3 V logic. P's TX drives C's RXD1 (PD2); C's TXD1 (PD3) drives P's RX; common GND.
  At 8 MHz the ATmega32u4 makes 38400 within 0.2 % (U2X); the total error both ends may
  have is about ±2 %.
* **L2.** Half duplex by convention: P sends one request and must wait for its reply, or for
  its 0.5 s timeout, before sending another. C does not buffer requests: its UART receive
  buffer is 64 bytes and a request that needs HMAC keeps it busy for about 120 ms.
* **L3.** C never transmits on its own. Every byte C sends is part of a reply to a frame.
* **L4.** P may resend PING or CHALLENGE after a timeout (up to 2 retries). P must not resend
  CONSUME: its nonce is burned on receipt (P4.2). After a lost CONSUMED, P re-authenticates and
  reads the counter to learn whether the unit was counted (§8, V5).

## 3. Framing

```
+------+------+-----+-----------------+----------+
| SOF  | TYPE | LEN | PAYLOAD[LEN]    | CRC16    |
| 0xA5 |  1B  | 1B  | 0..64 bytes     | 2B, BE   |
+------+------+-----+-----------------+----------+
CRC16 = CRC-16/CCITT-FALSE over TYPE | LEN | PAYLOAD
        (poly 0x1021, init 0xFFFF, not reflected, no final XOR; check("123456789") = 0x29B1)
```

* **F1.** A frame is exactly `5 + LEN` bytes as above. The CRC detects line noise only; it is
  not a security mechanism.
* **F2.** `LEN > 64` is rejected when the LEN byte arrives, before any payload is buffered.
* **F3.** A frame whose CRC does not match is discarded.
* **F4.** If more than **50 ms** pass between two bytes of one frame, the partial frame is
  discarded (inter-byte timeout), so a sender that dies mid-frame cannot glue stale bytes onto
  the next frame.
* **F5.** Bytes received while waiting for SOF are dropped. After any framing error the
  receiver looks for SOF in the bytes that follow; it does not rescan bytes already taken
  (so a good frame directly behind a stray `0xA5` can be lost; P's retry recovers it).
* **F6.** A framing error (F2–F5) never produces a reply.

## 4. Messages

Requests have the high bit of TYPE clear; replies have it set. ERROR is `0x7F`.

| TYPE | Name | Dir | LEN | Payload |
|---|---|---|---|---|
| `0x00` | PING | P → C | 0 | |
| `0x80` | PONG | C → P | 9 | `version(1) \| cart_id(8)` |
| `0x01` | CHALLENGE | P → C | 16 | `Np(16)` |
| `0x81` | AUTH | C → P | 44 | `cart_id(8) \| used(4) \| Nk(16) \| tag1(16)` |
| `0x02` | CONSUME | P → C | 18 | `delta(2) \| tag2(16)` |
| `0x82` | CONSUMED | C → P | 20 | `used'(4) \| tag3(16)` |
| `0x03` | PROVISION | P → C | 40 | `cart_id(8) \| K_cart(32)` (factory only) |
| `0x83` | PROVISIONED | C → P | 8 | `cart_id(8)` |
| `0x7F` | ERROR | C → P | 1 | `code(1)` |

```
tag1 = HMAC-SHA-256(K_auth,  "CART-AUTH-v1" | 0x01 | Np | cart_id | used | Nk)[:16]
tag2 = HMAC-SHA-256(K_write, "CART-AUTH-v1" | 0x02 | Nk | cart_id | used | delta)[:16]
tag3 = HMAC-SHA-256(K_auth,  "CART-AUTH-v1" | 0x03 | Np | cart_id | used')[:16]
```

`used` in tag2 is the value C reported in the AUTH of the same session.

* **P1.** Every frame that passes F1–F5 gets exactly one reply frame.
* **P2. PING.** LEN must be 0. Reply PONG with the protocol version (§11) and cart_id.
* **P3. CHALLENGE.** LEN must be 16.
  1. Any live session ends (a new CHALLENGE replaces it).
  2. C takes the next nonce Nk (§5.3) and stores Np.
  3. C replies AUTH with its current `used` and tag1, and a session is live.
* **P4. CONSUME.** LEN must be 18.
  1. With no live session: ERROR NO_SESSION.
  2. The session ends **before** the tag is checked, and also when LEN is wrong: any CONSUME,
     valid or not, burns Nk, so a wrong guess cannot be retried against it.
  3. tag2 is compared in constant time. Mismatch: ERROR BAD_TAG.
  4. Only after the tag verifies: `delta = 0`, or `used + delta > 1000` (capacity): ERROR RANGE.
  5. C makes `used + delta` durable (S5) **before** updating RAM or replying. If that fails:
     ERROR STORAGE and nothing changed.
  6. Reply CONSUMED with the new value and tag3.
* **P5. Errors.** Error codes are coarse: they say what kind of request failed, never anything
  derived from a key. The first rule that applies wins, in this order:

| Order | Condition | Code |
|---|---|---|
| 1 | Device failed its power-on self-test | `0x07` SELFTEST |
| 1 | Device failed at boot because no counter record verified or the boot write failed | `0x06` STORAGE |
| 2 | Unprovisioned (or provisioned and awaiting reset), request is not PROVISION | `0x09` NOT_PROVISIONED |
| 2 | Provisioned, request is PROVISION | `0x08` PROVISIONED |
| 3 | Unknown TYPE | `0x02` UNKNOWN |
| 4 | LEN wrong for TYPE | `0x01` BAD_LEN |
| 5 | CONSUME with no live session | `0x03` NO_SESSION |
| 6 | CONSUME tag2 does not verify | `0x04` BAD_TAG |
| 7 | `delta = 0`, not enough ink, or nonce counter exhausted | `0x05` RANGE |
| 8 | Writing the counter failed (worn or faulty EEPROM) | `0x06` STORAGE |

## 5. Cryptography

### 5.1 Primitives

SHA-256 (FIPS 180-4) and HMAC-SHA-256 (RFC 2104, FIPS 198-1), written in C in
`firmware/lib/devcore`. Tags are truncated to 128 bits (NIST SP 800-107r1 §5.3.3). Tag
comparisons must be constant time.

### 5.2 Keys

```
K_cart  = HMAC(master, "CART-DIV-v1" | cart_id)            per cartridge (diversification)
K_auth  = HMAC(K_cart, "CART-KDF-v1" | 0x01)               cartridge -> printer tags (tag1, tag3)
K_write = HMAC(K_cart, "CART-KDF-v1" | 0x02)               printer -> cartridge tags (tag2)
K_nonce = HMAC(K_cart, "CART-KDF-v1" | 0x03)               cartridge nonces
K_store = HMAC(K_cart, "CART-KDF-v1" | 0x04)               EEPROM counter records
```

Only P holds `master`; C holds only its own `K_cart`. Each purpose key has one job
(NIST SP 800-108r1). The development master in `host/cartproto.py` is public: every key in
this repository is a toy.

### 5.3 Nonces

* **Np** is chosen by P: 16 bytes from a cryptographically secure random generator, new for
  every CHALLENGE (V1).
* **Nk** is made by C, which has no hardware random generator:
  `Nk = HMAC(K_nonce, boot(4) | seq(4))[:16]`, where `boot` is the persisted boot count and
  `seq` counts nonces since boot, from 0. Nk only has to be unique (and unpredictable to anyone
  without the key); uniqueness rests on D2 step 4. **P6.** When `seq` would wrap, C answers
  ERROR RANGE instead of repeating a nonce.

### 5.4 Domain separation

Every tag starts with the label `"CART-AUTH-v1"` and a direction byte (`0x01` AUTH, `0x02`
CONSUME, `0x03` CONSUMED); EEPROM records use `"CART-NV-v1"`; key derivation uses
`"CART-KDF-v1"` and `"CART-DIV-v1"`. So a tag made for one message is never valid for another,
and C's tags (K_auth) can never authorise a write (K_write).

## 6. Cartridge states

```
             power-on
                │
          self-test (RFC 4231 #2) ── fail ──────────────────────────────┐
                │ pass                                                  │
       identity block valid? ── no ──► UNPROVISIONED                    │
                │ yes                       │ PROVISION ok              ▼
       newest valid counter record? ─ no ───┼──────────────────────► FAILED
                │ yes                       ▼                   (every request:
       write record with boot + 1 ─ fail ───────────────────────►  ERROR SELFTEST
                │ ok                     REBOOT ── watchdog ──►      or STORAGE)
              READY                   (reset in ~0.7 s)   power-on
```

* **D1.** Boot runs the steps above in order. In FAILED every request gets the same ERROR
  (P5 row 1) and all key material in RAM is wiped.
* **D2.** Step 4 (write a record with `boot + 1`) is durable before any nonce exists, so a
  `(boot, seq)` pair can never repeat, even across power cuts.
* **D3.** UNPROVISIONED accepts only PROVISION (LEN 40). C writes a fresh counter ring
  (used 0, boot 0) **first** and the identity block **last**, replies PROVISIONED, and resets.
  A power cut at any byte leaves C unprovisioned or fully provisioned, never a key without a
  counter. If a write fails: ERROR STORAGE, still unprovisioned.
* **D4.** PROVISION is write-once over the UART: a provisioned C answers ERROR PROVISIONED.
  Re-provisioning needs an EEPROM erase through the bootloader or ISP.
* **D5.** A watchdog resets C if its main loop stalls for 1 s. Nothing that C prints on its
  USB debug port may delay a reply.

## 7. Persistent storage

ATmega32u4 EEPROM, 1024 bytes, erased cells read `0xFF`.

```
0x000  identity  "CPv1"(4) | cart_id(8) | K_cart(32) | CRC16(2)          46 bytes
0x040  ring      8 slots of 32 bytes; slot = seq mod 8; each slot holds one record:
                 seq(4) | used(4) | boot(4) | rtag(16) | unused(4)
                 rtag = HMAC(K_store, "CART-NV-v1" | slot(1) | seq | used | boot)[:16]
```

* **S1.** A record is valid when its rtag verifies. The newest record is the valid one with
  the highest `seq`.
* **S2.** A commit writes `seq + 1` to the next slot and reads it back; it never overwrites
  the newest record. After any power cut the counter holds the old value or the new one.
* **S3. Fail closed.** If no record verifies (ring erased, edited, or copied from another
  cartridge), C goes to FAILED with ERROR STORAGE. It never assumes `used = 0`.
* **S4.** The identity block's CRC detects a torn or blank identity (→ UNPROVISIONED); it is
  not integrity protection. The key in it is readable by anyone with bootloader or ISP access.
* **S5.** A CONSUME is acknowledged only after its record is durable (P4.5).

## 8. Verifier (printer) rules

* **V1.** Np must come from a CSPRNG and be new for every CHALLENGE.
* **V2.** On AUTH: derive `K_cart` from cart_id, verify tag1 in constant time, and require
  `used ≤ 1000`. Otherwise the cartridge is not genuine.
* **V3.** On CONSUMED: verify tag3 in constant time and require `used' = used + delta`.
* **V4.** A session is single use: authenticate again before the next CONSUME.
* **V5.** After a timeout on CONSUME, P authenticates again: if `used` moved by `delta`, the
  unit was counted and only the reply was lost; if it did not move, P may try again with the
  new session.
* **V6.** *Should* keep a ledger: the highest `used` seen per cart_id, persisted, and refuse a
  cartridge that reports less. This is the only defence against EEPROM rollback on this
  hardware (`printer.py --ledger`).
* **V7.** *Should* refuse a PONG version other than 1 (the insecure baseline reports 0).

## 9. Timing

| Quantity | Value | Source |
|---|---|---|
| Bit time / byte time at 38400 8N1 | 26.0 µs / 260 µs | |
| Longest frame (69 bytes) on the wire | 18 ms | |
| CHALLENGE → AUTH (compute) | 946k cycles = 118 ms | cycle-accurate simulator, 8 MHz |
| CONSUME → CONSUMED (compute + EEPROM commit) | 761k cycles = 95 ms | simulator |
| Print job on the board (CHALLENGE..CONSUMED, PC round trips included) | median 413 ms | `stress.py --target board` |
| Inter-byte timeout inside a frame (F4) | 50 ms | `frame.h` |
| Printer reply timeout, retries (L4) | 0.5 s, 2 (none for CONSUME) | `link.py` |
| Watchdog (D5) | 1 s | `main.cpp` |

The board-side latencies can be measured directly with a logic analyzer: see
[TEST_PLAN.md, LA tests](TEST_PLAN.md#logic-analyzer-procedures).

## 10. Test vectors

Inputs: the development master
`6465762d6f6e6c792d6d61737465722d6b65792d646f2d6e6f742d73686970`, cart_id `"CartDev1"`
(`4361727444657631`), a blank EEPROM, Np = `000102030405060708090a0b0c0d0e0f`, delta = 1.
The full set, including every key and EEPROM record, is
[`spec_vectors.json`](spec_vectors.json), generated by `host/spec_vectors.py` from the
formulas above with Python's `hmac` only. `host/tests/test_spec_vectors.py` fails if the JSON
is stale, and checks that the C core, given these requests, sends exactly these replies and
writes exactly these EEPROM bytes.

```
K_cart   91827743a486a97d0e2be3e6a55b0f19dcca612b015093605de716b8ea29962d
K_auth   f7ef9f66a7ab18b96816432617f3583fd68aad31a61b50478dc39459c1b67528
K_write  33e38680a0600f3b920e5f563994193c854663bfc3c1deecf81c157d9cb7ce92
K_nonce  a58d35a131008787fa04c2b33544cc2c047a2c9fefc9dec2715ee194901fe23d
K_store  9da6d300f84d07d4d6da07948a3c75d1fc5d7ffc9e2421b2f0b514fb4858ab1e
Nk (boot 1, seq 0)  ffffb77f496113520d18e1b3e8acd0ed
```

Golden transcript (whole frames, as on the wire):

```
P → C  PROVISION    a5 03 28 4361727444657631 91827743a486a97d0e2be3e6a55b0f19dcca612b015093605de716b8ea29962d be1d
C → P  PROVISIONED  a5 83 08 4361727444657631 a2c4
       (C resets: boot 0 → 1)
P → C  PING         a5 00 00 1d0f
C → P  PONG         a5 80 09 01 4361727444657631 ac71
P → C  CHALLENGE    a5 01 10 000102030405060708090a0b0c0d0e0f faa6
C → P  AUTH         a5 81 2c 4361727444657631 00000000 ffffb77f496113520d18e1b3e8acd0ed
                         fb1ede41a0a6ac1ecbd4f789b4f88f4f c3dd
P → C  CONSUME      a5 02 12 0001 4bf6517340aef486033e57601abc2ffc 3b00
C → P  CONSUMED     a5 82 14 00000001 00081b770ff49501c384c0f983025e6d 3a28
P → C  CONSUME      a5 02 12 0001 4bf6517340aef486033e57601abc2ffc 3b00     (same bytes again)
C → P  ERROR        a5 7f 01 03 3bf7                                        (NO_SESSION)
```

EEPROM records written along the way:

```
0x060  seq 1 used 0 boot 0  000000010000000000000000b8ac66f49e16360f0bcc15b2e197fd64   (PROVISION)
0x080  seq 2 used 0 boot 1  000000020000000000000001e66a5e8894c7f29b2564fe7356f7b67e   (boot)
0x0a0  seq 3 used 1 boot 1  000000030000000100000001d73a0c866f1098287506c63028dd5e35   (CONSUME)
```

## 11. Versioning

PONG carries the protocol version: `1` for this specification, `0` for the deliberately
insecure baseline build (`-DDC_INSECURE`, see the README). A change to any message layout,
tag input or key derivation must change the version and the label strings (`-v2`), so a tag
from one version can never verify under another.
