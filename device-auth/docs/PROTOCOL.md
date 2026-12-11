# device-auth protocol specification (version 1)

This is the reference for the bytes on the wire between the printer (P) and the cartridge (C),
and for what the cartridge stores in EEPROM. The C headers are the source of truth:
[`frame.h`](../firmware/lib/devcore/frame.h), [`cart.h`](../firmware/lib/devcore/cart.h),
[`device.h`](../firmware/lib/devcore/device.h) and [`nv.h`](../firmware/lib/devcore/nv.h). The
printer side ([`host/cartproto.py`](../host/cartproto.py)) was written from this spec on its
own, and pytest checks the two against each other byte for byte.

**Status:** final for M7. Reviewed against the firmware and host code on 2026-12-11: every
value, length, label and error code below matches the code, and the worked example in §7 was
regenerated from the C core and is unchanged.

Conventions: all integers are big-endian and unsigned, all fields are fixed width, `|` means
concatenation and `X[:16]` means the first 16 bytes of X.

## 1. Physical link

| | |
|---|---|
| Interface | ATmega32u4 USART1: pad #0 = RX (PD2), pad #1 = TX (PD3), plus GND |
| Levels | 3.3 V CMOS. Never drive 5 V into the board's RX pad |
| Format | 38400 baud, 8 data bits, no parity, 1 stop bit (8N1), no flow control |
| Byte time | 260 µs (10 bits) |
| Duplex | Half duplex in practice: the printer sends one request and waits for its reply (§4) |

Why 38400: at 8 MHz with U2X the USART divides the clock by 8 × (UBRR + 1). For 38400, UBRR = 25
gives 38,462 baud, +0.16% off nominal; for 115200, UBRR = 8 gives 111,111 baud, −3.5% off,
outside the roughly ±2% budget that two UARTs share. Measured on the board with a logic
analyzer (H5): the adapter sends at 38,446 baud and the cartridge at 38,361, 0.22% apart. The
absolute figures carry the analyzer's own clock error; the difference between the two lines
does not, and it is a tenth of the budget.

The board's own USB port carries power, firmware uploads and a debug status line. It is not
part of the protocol.

## 2. Framing

```
+------+------+-----+----------------+---------+
| SOF  | TYPE | LEN | PAYLOAD[LEN]   | CRC16   |
| 0xA5 |  1B  | 1B  | 0..64 bytes    | 2B (BE) |
+------+------+-----+----------------+---------+
```

* **CRC:** CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF, no reflection, no final XOR) over
  TYPE, LEN and PAYLOAD. It only detects line noise. All security comes from the MACs in §3.
* **LEN > 64:** the parser rejects the frame as soon as it reads LEN (`err_len`) and goes back
  to looking for SOF. It buffers nothing.
* **Bad CRC:** the frame is dropped (`err_crc`).
* **Inter-byte timeout:** a gap of more than **50 ms** inside a frame abandons it
  (`err_timeout`), so a sender that dies mid-frame cannot glue stale bytes onto the next one.
* **Bytes outside a frame** are dropped until SOF (`bytes_dropped`, shown as `junk` in the
  debug line).
* **No backtracking:** after a bad LEN or CRC, the parser resumes after the bad frame. It does
  not rescan bytes it already consumed. A good frame directly behind a stray `A5` can be lost,
  and the printer's retry recovers it.
* **Framing errors get no reply.** Only a frame with a good CRC reaches the protocol, and every
  such frame gets exactly one reply.

## 3. Messages

Responses have the high bit of TYPE set. `ERROR` (0x7F) can answer any request.

| TYPE | Name | Dir | Payload | LEN |
|---|---|---|---|---|
| 0x00 | PING | P→C | (empty) | 0 |
| 0x80 | PONG | C→P | version(1) \| cart_id(8) | 9 |
| 0x01 | CHALLENGE | P→C | Np(16) | 16 |
| 0x81 | AUTH | C→P | cart_id(8) \| used(4) \| Nk(16) \| tag1(16) | 44 |
| 0x02 | CONSUME | P→C | delta(2) \| tag2(16) | 18 |
| 0x82 | CONSUMED | C→P | used'(4) \| tag3(16) | 20 |
| 0x03 | PROVISION | P→C | cart_id(8) \| key(32) | 40 |
| 0x83 | PROVISIONED | C→P | cart_id(8) | 8 |
| 0x7F | ERROR | C→P | code(1) | 1 |

`version` is 1 for this design and 0 for the deliberately insecure M5 baseline, so a test run
can tell which image is flashed.

### 3.1 Tags

```
LABEL = "CART-AUTH-v1"  (12 ASCII bytes)

tag1 = HMAC-SHA-256(K_auth,  LABEL | 0x01 | Np | cart_id | used  | Nk)    [:16]
tag2 = HMAC-SHA-256(K_write, LABEL | 0x02 | Nk | cart_id | used  | delta) [:16]
tag3 = HMAC-SHA-256(K_auth,  LABEL | 0x03 | Np | cart_id | used')        [:16]
```

| Field | Purpose |
|---|---|
| Np (printer nonce, 16 B, random) | Makes tag1 and tag3 fresh: a recorded AUTH or CONSUMED is useless |
| Nk (cartridge nonce, 16 B) | Makes tag2 fresh and single use |
| LABEL + direction byte | Domain separation: a tag made for one message never verifies as another, including a cartridge tag reflected back as a printer tag |
| cart_id, used in every tag | Binds the data to the authentication, so an interposer cannot rewrite the ink level |
| K_auth vs. K_write | A party that can verify cartridges cannot by that alone authorise writes |
| 128-bit truncation | NIST SP 800-107r1 §5.3.3. Each forgery attempt costs a fresh challenge |

Tags are compared in constant time (`dc_ct_equal`).

### 3.2 Cartridge nonce

The ATmega32u4 has no TRNG, so Nk is a keyed PRF of a value that never repeats:

```
Nk = HMAC-SHA-256(K_nonce, boot_count(4) | seq(4)) [:16]
```

`boot_count` is durably incremented at every boot before the first nonce exists (§6), and
`seq` counts up from 0 within a boot. When `seq` reaches 0xFFFFFFFF the cartridge answers
CHALLENGE with ERROR RANGE rather than wrap.

### 3.3 Sequence and session rules

```
P → C  CHALLENGE  Np
C → P  AUTH       cart_id | used | Nk | tag1          printer verifies tag1 (and its ledger, §5)
P → C  CONSUME    delta | tag2
C → P  CONSUMED   used' | tag3                        printer verifies tag3 and used' = used + delta
```

1. A CHALLENGE opens a new session and replaces any open one. The cartridge stores Np and Nk.
2. **Any** CONSUME ends the session before anything is checked: valid, forged, or with the wrong
   length. A wrong guess can't be retried against the same Nk.
3. The cartridge checks tag2 first and the range second, so unauthenticated input never reaches
   the counter logic. ERROR RANGE if `delta = 0` or `used + delta > 1000`.
4. The cartridge **persists** `used' = used + delta` (§6) and only then updates RAM and sends
   CONSUMED. If power fails before the write is durable, nothing changed and the printer got
   no CONSUMED.
5. PING needs no session and leaves the session alone.

### 3.4 Error codes

Deliberately coarse: an error says what kind of request failed, never anything derived from a
key.

| Code | Name | Meaning |
|---|---|---|
| 0x01 | BAD_LEN | Payload length wrong for this type (on CONSUME, it also ends the session) |
| 0x02 | UNKNOWN | Unknown request type |
| 0x03 | NO_SESSION | CONSUME with no open session (none was opened, or Nk was already used) |
| 0x04 | BAD_TAG | tag2 did not verify |
| 0x05 | RANGE | delta = 0, not enough ink left, or the nonce counter is exhausted |
| 0x06 | STORAGE | Persisting the counter failed (nothing changed), or no counter record verified at boot (device disabled) |
| 0x07 | SELFTEST | Power-on known-answer test failed: device disabled |
| 0x08 | PROVISIONED | PROVISION sent to a device that already has an identity |
| 0x09 | NOT_PROVISIONED | Anything but PROVISION before the device has a key, or any request between PROVISIONED and the reset |

### 3.5 Device states

| State | Accepts | Every other request gets |
|---|---|---|
| UNPROVISIONED (identity block blank or corrupt) | PROVISION with LEN = 40 | NOT_PROVISIONED (BAD_LEN for a short PROVISION) |
| READY | PING, CHALLENGE, CONSUME | PROVISIONED for PROVISION, UNKNOWN for other types |
| REBOOT (just provisioned) | nothing: the watchdog resets the chip within about 0.7 s | NOT_PROVISIONED |
| FAILED (self-test or storage) | nothing | SELFTEST or STORAGE |

## 4. Timing

| | |
|---|---|
| CHALLENGE → AUTH | 946k cycles = **118 ms** of HMAC at 8 MHz (simavr, cycle accurate; about 23.6 ms per SHA-256 block). **127 ms** on the board, end of request to start of reply (H5) |
| CONSUME → CONSUMED | 761k cycles = **95 ms** for tag2 and tag3 (simavr, counter commit stubbed out). On the board **251 ms** (H5): the commit adds the record's HMAC under K_store (2 blocks, ~47 ms) and about 28 EEPROM byte writes at ~3.4 ms each |
| Reply latency of the main loop | 0.65–7.2 ms on the board (H5): requests are handled between LED-ring redraws (every 25 ms), so a request that arrives during one waits for it to finish. PONG and ERROR need no HMAC and are sent within that time |
| Printer reply timeout | 0.5 s (`link.py`) |
| Printer retries | Every request but CONSUME (PING, CHALLENGE, PROVISION): 2 retries. **CONSUME: never retried automatically.** It changes state and burns Nk, so the printer starts a new session instead. A retried PROVISION whose first reply was lost gets NOT_PROVISIONED (the device is in REBOOT) or PROVISIONED (it has reset): check with PING |
| Cartridge watchdog | 1 s |
| Boot to ready | about 0.6 s of HMAC (key derivation, counter scan, boot-count write) before the watchdog is armed |

The Arduino core's UART receive buffer holds 64 bytes, and the CPU is busy for about 120 ms on
a request that needs HMAC. A printer must wait for each reply before sending the next request.

## 5. Keys and printer state

```
K_master (printer only)
   └─ K_cart  = HMAC(K_master, "CART-DIV-v1" | cart_id)          one per cartridge, stored in its EEPROM
        ├─ K_auth  = HMAC(K_cart, "CART-KDF-v1" | 0x01)          tag1, tag3
        ├─ K_write = HMAC(K_cart, "CART-KDF-v1" | 0x02)          tag2
        ├─ K_nonce = HMAC(K_cart, "CART-KDF-v1" | 0x03)          Nk
        └─ K_store = HMAC(K_cart, "CART-KDF-v1" | 0x04)          EEPROM counter records, never on the wire
```

The cartridge keeps only the prepared HMAC midstates of the derived keys in RAM and wipes
K_cart after boot.

**Ledger (printer, optional, `--ledger`):** for each cart_id, the printer remembers the highest
`used` it has ever verified. It refuses an AUTH or CONSUMED whose `used` is lower. This is what
detects EEPROM rollback (see the threat model).

**Development keys:** `DEV_MASTER` in `cartproto.py` is public, so every key in this repository
is a toy.

## 6. Persistent state (EEPROM, 1 KB, erased = 0xFF)

```
0x000  identity  "CPv1"(4) | cart_id(8) | K_cart(32) | crc16(2)                     46 bytes
0x040  ring      8 slots × 32 bytes, slot = seq mod 8:
                 seq(4) | used(4) | boot(4) | rtag(16) | unused(4)
                 rtag = HMAC(K_store, "CART-NV-v1" | slot(1) | seq | used | boot)[:16]
```

* **Open (boot):** the newest record (highest seq) whose rtag verifies wins. If none verifies,
  the device goes to FAILED / STORAGE. It never assumes `used = 0`.
* **Write:** append `seq + 1` to the next slot and read it back. The newest record is never
  overwritten, so a power cut at any byte leaves either the old value or the new one.
* **Boot:** append a record with `boot + 1` before the first nonce can be generated.
* **Provision:** write a fresh ring (seq 1, used 0, boot 0) first and the identity block last,
  so a power cut leaves the device unprovisioned or fully provisioned, never half of each.
* **Write-once identity:** PROVISION is refused once the identity block is valid. Changing it
  takes an EEPROM erase through the bootloader or ISP.

## 7. Worked example

Generated by the real C core (`coresim.CCart`) and checked against `cartproto.py`. Cartridge
`CartDev1` (`43 61 72 74 44 65 76 31`) keyed from `DEV_MASTER`, `used = 0`, `boot_count = 1`,
first session of the boot (`seq = 0`). Np = `00 01 02 … 0f`. Frames are shown whole, including
SOF and CRC.

```
K_cart      91827743a486a97d0e2be3e6a55b0f19dcca612b015093605de716b8ea29962d

PING        a5 00 00 1d 0f
PONG        a5 80 09 01 43 61 72 74 44 65 76 31 ac 71

CHALLENGE   a5 01 10 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f fa a6

AUTH        a5 81 2c
            43 61 72 74 44 65 76 31                              cart_id "CartDev1"
            00 00 00 00                                          used = 0
            ff ff b7 7f 49 61 13 52 0d 18 e1 b3 e8 ac d0 ed      Nk
            fb 1e de 41 a0 a6 ac 1e cb d4 f7 89 b4 f8 8f 4f      tag1
            c3 dd                                                CRC

CONSUME     a5 02 12
            00 05                                                delta = 5
            8e 08 6a c8 c1 55 71 53 cf e5 e8 37 7c ce ed f4      tag2
            39 89

CONSUMED    a5 82 14
            00 00 00 05                                          used' = 5
            e3 12 f7 49 e8 ef a7 6e 3f 8d 65 03 22 5b fe 62      tag3
            ae 93

CONSUME (same bytes again)
ERROR       a5 7f 01 03 3b f7                                    NO_SESSION: Nk already used
```

These are the bytes a logic analyzer should decode on the TX and RX lines during
`printer.py auth` and `printer.py print 5`. The Np and Nk on the wire will differ, because
the printer draws a random Np and the board's boot count is not 1.

`host/capture.py` sends exactly this sequence (plus a replayed CONSUME and a frame with a bad
CRC) while the analyzer records, and `host/la_decode.py` decodes the capture from the raw
signal, prints every frame in the layout above, checks each one against §2 and §3 (lengths,
reply types, tags under the development keys, `used' = used + delta`, no reply to a framing
error, ERROR NO_SESSION for the replay) and measures the timing in §1 and §4. See TEST_PLAN H5.
