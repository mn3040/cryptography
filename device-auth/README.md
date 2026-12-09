# device-auth: cartridge authentication on an ATmega32u4

An Adafruit Circuit Playground Classic plays a printer cartridge. A PC plays the printer and
talks to it over a real UART through a USB-to-UART adapter. The cartridge proves it is
genuine with HMAC-SHA-256 challenge-response, and ink usage is only recorded when the printer
sends an authenticated, single-use request.

## Wiring

```
USB-to-UART adapter (3.3 V logic!)        Circuit Playground Classic
    TX  ─────────────────────────────►  pad #0 RX   (PD2 / RXD1)
    RX  ◄─────────────────────────────  pad #1 TX   (PD3 / TXD1)
    GND ──────────────────────────────  GND
    (VCC not connected)                 USB: power, firmware upload, debug log
```

* Set the adapter's jumper to **3.3 V**. The board runs at 3.3 V, and 5 V on its RX pad is
  over the ATmega32u4's absolute maximum rating (VCC + 0.5 V).
* TX goes to RX. Connecting TX to TX is the most common wiring mistake.
* Logic analyzer: probe the same two lines plus GND. Decode as async serial, 38400 8N1.

## Quick start

```bash
pip install platformio -r host/requirements.txt
cd firmware && pio run -e device -t upload && cd ..   # double-tap reset first if the port is missing
python -m serial.tools.list_ports -v                  # find the ADAPTER's port
python host/printer.py --port /dev/ttyUSB0 provision CartDev1   # once per board (LED blinks slowly until then)
python host/printer.py --port /dev/ttyUSB0 ping
python host/printer.py --port /dev/ttyUSB0 auth
python host/printer.py --port /dev/ttyUSB0 print 5
python host/printer.py --port /dev/ttyUSB0 loop 100
pio device monitor -d firmware                        # debug status on the board's own USB port
```

On Windows PowerShell, run the commands one at a time (no `&&`), use `python -m platformio`
if `pio` is not on the PATH, and use COM ports (`--port COM9`). A CP2102 adapter needs the
Silicon Labs CP210x driver before it shows up as a COM port.

`bash scripts/test_all.sh` runs every test level that needs no hardware: Unity on the host
under ASan/UBSan, the same Unity tests as AVR machine code in simavr, both firmware builds,
pytest, the attack suite, the 2,000-message fuzzer (under ASan/UBSan) and the 1,000-job
stress test on the simulated cartridge. CI
([`.github/workflows/device-auth.yml`](../.github/workflows/device-auth.yml)) runs it, plus
mutation testing, on every push, and puts the attack, fuzz and stress tables in the run summary.

## Protocol

See `firmware/lib/devcore/cart.h` for the field-by-field definition and the reason for each field.

```
P → C  CHALLENGE  Np(16)
C → P  AUTH       cart_id(8) | used(4) | Nk(16) | HMAC(K_auth,  "CART-AUTH-v1"|01|Np|cart_id|used|Nk)[:16]
P → C  CONSUME    delta(2)   | HMAC(K_write, "CART-AUTH-v1"|02|Nk|cart_id|used|delta)[:16]
C → P  CONSUMED   used'(4)   | HMAC(K_auth,  "CART-AUTH-v1"|03|Np|cart_id|used')[:16]
```

Measured on the simulated ATmega32u4 at 8 MHz (cycle accurate): CHALLENGE→AUTH takes
946k cycles (118 ms), and CONSUME→CONSUMED takes 761k cycles (95 ms).

Provisioning: the firmware image holds no key and is the same for every board. `provision`
sends the cart_id and its diversified key (derived from the dev master on the PC) once; the
board stores them in EEPROM, refuses any later PROVISION, and resets. Firmware uploads do not
erase EEPROM, so the identity and the usage counter survive updates.

LED: off = ready, slow blink = waiting to be provisioned, fast blink = failed (self-test or
storage: every request then gets ERROR SELFTEST / STORAGE).

## Persistent state (M4)

See `firmware/lib/devcore/nv.h` for the layout and `device.h` for the boot sequence.

```
EEPROM 0x000  identity  "CPv1" | cart_id(8) | key(32) | crc16
       0x040  ring      8 slots x 32 B:  seq | used | boot | HMAC(K_store, "CART-NV-v1"|slot|seq|used|boot)[:16]
```

* **Power-loss safe.** A commit writes the next slot and reads it back; the newest record is
  never overwritten. A cut at any byte leaves the old value or the new one, and an acknowledged
  CONSUME is always durable. Tested by cutting power at every byte of a commit, a boot and
  provisioning (`test_nv`, `test_device.py`), plus 400 random cuts checking that no cartridge
  nonce ever repeats.
* **MAC-verified.** Records are keyed with K_store = KDF(K, 4), so `used` cannot be edited in
  a dump, and records cannot be copied between cartridges.
* **Fail closed.** If no record verifies (ring erased or tampered), the device refuses to work:
  erasing the counter must not be a refill.
* **Nonce uniqueness.** Boot durably writes boot + 1 before the first nonce exists.
* **Wear.** ~100k cycles per cell x 8 slots: ~800k commits and boots. Each commit adds about
  28 EEPROM byte writes (~3.4 ms each, under 0.1 s) to CONSUME.

### Known limits (by design, for a general-purpose MCU)

* **Rollback.** A MAC proves who wrote a record, not when. Anyone who can write EEPROM (the
  Caterina bootloader can, so can ISP) can restore an older image, or corrupt the newest
  records so an older genuine one is used. Only monotonic storage the attacker cannot rewrite
  (secure-element counter, OTP fuses) stops this; a printer remembering the highest `used`
  per cart_id is a partial mitigation: `printer.py --ledger`. M5 demonstrates both the
  attack and the mitigation.
* **Key readable.** The key is now per device and out of the firmware and git, but EEPROM is
  readable through the bootloader and ISP. Production keeps it in a secure element.
* **Provisioning in clear.** PROVISION carries the key unencrypted: a factory step on a trusted
  bench. It is write-once over the UART; re-provisioning needs an EEPROM erase (bootloader/ISP).
* **Brown-out.** Writing EEPROM below the rated voltage can corrupt it; the brown-out detector
  fuse should be on (check with avrdude; the bootloader cannot change fuses). The MAC and
  read-back catch a corrupted record either way.

## Attacks: insecure baseline vs. this design (M5)

To show the defences do something, the repo also builds a deliberately **insecure baseline**
(`-DDC_INSECURE`; firmware env `device_insecure`, PONG version 0). It is the same product with
four classic mistakes, each marked `BASELINE FLAW` in the code:

| # | Baseline flaw | Where | Defence in this design |
|---|---|---|---|
| 1 | AUTH and CONSUMED tags do not cover the printer nonce Np | `cart.c` | Np in every cartridge tag |
| 2 | Counter records' MAC is never checked | `nv.c` | record MAC, fail closed |
| 3 | One global key in every cartridge | factory (`cartproto.global_key`) | key diversified per cart_id |
| 4 | Printer remembers nothing about cartridges | printer | per-cartridge high-water mark (`--ledger`) |

`host/attacks.py` runs four attacks against either build, on the simulated C core or on the
board. Attacker model: the cartridge is in the attacker's hands (EEPROM readable and writable
through the bootloader, as an attacker with the cartridge really can), they can record and inject
anything on the UART and build an emulator, and they do not have the printer's master secret.

| Attack | What the attacker does | Baseline | This design |
|---|---|---|---|
| Replay | Records one genuine print job, replays it from an emulator | **Broken**: 5 jobs from one recording, the real counter never moves | **Blocked**: AUTH tag covers the fresh Np |
| Clone | Reads the key out of one cartridge's EEPROM and builds new cartridges | **Broken**: a new cart_id with used = 0 is accepted | **Blocked**: a new cart_id fails (diversified keys); a copy of the same cart_id is caught by the ledger |
| Tamper | Sets `used` to 0 in every counter record with a hex editor | **Broken**: refilled 640 → 0 | **Blocked**: no record verifies, cartridge refuses to work |
| Rollback | Writes back a genuine EEPROM image taken when the cartridge was fuller | **Broken**: 900 → 200 | **Detected** by the printer's ledger |
| Rollback, printer without ledger | same | | **Broken** (known limit, below) |

`host/tests/test_attacks.py` pins this whole table in CI: every attack must break the baseline
(so the attack is real) and must fail against the design.

Rollback is *detected*, not *blocked*: every record in the old image is genuine, so the
cartridge cannot tell, and a printer that has never seen this cartridge accepts it. Blocking it
needs a counter the attacker cannot rewind (secure-element counter, OTP fuses); this is part of
the planned RP2040 work.

```bash
python host/attacks.py                     # simulated cartridge, both builds (~1 s)
# On the board (wipes its EEPROM; close any serial monitor on the board's USB port first):
cd firmware && pio run -e device_insecure -t upload && cd ..
python host/attacks.py --target board --profile baseline --uart COM9 --usb COM7
cd firmware && pio run -e device -t upload && cd ..
python host/attacks.py --target board --profile secure --uart COM9 --usb COM7
python host/printer.py --port COM9 provision CartDev1     # give the board its identity back
```

`--uart` is the adapter (protocol), `--usb` is the board's own port: the script resets the
board into the bootloader there and reads/writes EEPROM with PlatformIO's avrdude. `--out FILE`
saves the results table.

**Board run, 2026-12-09:** both images flashed in turn to the Circuit Playground Classic and
attacked over the CP2102 link, with EEPROM read and written through the bootloader. The board
gave the same matrix as the simulator: the baseline fell to all four attacks (5 jobs from one
recording; a new cartridge from one stolen key; refilled 640 → 0; rolled back 900 → 200), and
the design blocked replay, clone and tamper, detected rollback with the ledger, and fell to
rollback without it (the known limit).

## Fuzzing and stress testing (M6)

### Frame fuzzer: `host/fuzz.py`

2,000 corrupted messages, each one a genuine request (PING, CHALLENGE, or a CONSUME with a
valid tag for a live session) damaged by one of 15 mutators: bit flips, byte changes,
truncation, extra bytes, a wrong LEN, LEN over 64 with the bytes to match, a bad CRC,
payload/length/type changes **with the CRC recomputed** (so they get past framing and reach
the protocol logic), random garbage, noise before a good frame, repeated SOF bytes, a stall
in mid-frame, and a damaged frame glued in front of a good one.

The oracle is a reference model written from the spec (`frame.h`, `cart.h`), not from the C
code: a frame parser and the cartridge's answer to each frame that gets through. After every
message, the fuzzer checks:

* the replies are exactly what the model predicts (no reply to a damaged frame, the right
  ERROR code for a malformed or forged request, an AUTH whose tag verifies for a CHALLENGE);
* nothing is ever accepted as a CONSUME;
* a genuine PING still gets its PONG (the parser resynchronised);
* a genuine CHALLENGE shows `used` unchanged (every case on the simulator, every 50 on the board).

At the end, `used` must equal its starting value (2,000 attacks, 0 units spent), and the
parser's own error counters (CRC, LEN, timeout, junk bytes) must equal the model's.

On the simulator the bytes go through the real C parser and device core (`coresim.CFirmware`,
the receive loop of `main.cpp` with a fake clock), and `--sanitize` builds them with
AddressSanitizer + UBSan. The parser, the device context and the response buffer sit in
malloc'd memory there, so one byte past any of them aborts the run. Seeded: the same seed sends
the same mutations to the board, so a board failure can be replayed on the PC.

| Simulator, seed 1 (CI) | |
|---|---|
| Corrupted messages | 2,000 |
| Got through framing to the cartridge | 701 (467 answered ERROR, 234 PONG/AUTH as the model predicted) |
| Accepted as CONSUME | 0 (used 110 before and after) |
| Genuine PING after each message | 2,000 / 2,000 |
| Parser counters vs. model | equal |
| ASan / UBSan reports | none |

`scripts/mutation_test.py` also plants 7 bugs for the fuzzer to find (LEN bound off by one,
LEN never checked, CRC never checked, no timeout, CONSUME tag or length never checked, PONG
writing past the response buffer). It finds all 7. The last one leaves every reply byte
correct, and only the sanitizer catches it.

What the fuzzer showed about the design (both match the spec, so they are documented here,
not fixed):

* **No backtracking.** After a bad LEN or CRC the parser looks for SOF after the bad frame;
  it does not rescan bytes it has already taken. So a good frame that arrives right behind a
  repeated SOF byte (`A5 A5 ...`) is lost, and the printer's retry recovers it.
* **Half duplex.** The Arduino core's UART receive buffer is 64 bytes, and a request that needs
  HMAC keeps the CPU busy for ~120 ms. A printer must wait for each reply before it sends the
  next request. `link.py` does that; the fuzzer only lets the last frame of a case do slow work.

### Stress test: `host/stress.py`

Erases the cartridge, provisions it as CartDev1 and runs **1,000 full print jobs** of 1 unit
(CHALLENGE → AUTH → CONSUME → CONSUMED, every tag verified) until it is exactly empty. Every
job must move the counter by exactly 1 with no link timeout, and every session's Nk must be
new. Every 100 jobs the EEPROM is dumped through the bootloader, which also resets the board.
The dump is audited with an independent Python reading of `nv.c`'s record format: the newest
MAC-valid record holds the expected `used`, and the boot count went up by exactly 1. Then a
genuine AUTH must report the same `used`. At the end, job 1,001 must be refused with ERROR
RANGE without changing anything. Afterwards the board is erased and provisioned again as
CartDev1 (used = 0) unless `--keep` is given.

On the simulator (CI) it passes: 1,000 jobs, 10 resets with audit (boot 1 → 11), 1,012
sessions with 1,012 distinct nonces, job 1,001 refused. It catches a nonce that ignores the
boot count (a repeat after the first reset) and a boot that loads the oldest record instead
of the newest.

```bash
python host/fuzz.py --sanitize                    # simulator, ASan + UBSan (~1 s)
python host/stress.py                             # simulator (~1 s)
# On the board (secure image, provisioned; close any serial monitor on the USB port first):
python host/fuzz.py --target board --uart COM9 --usb COM7 --out fuzz_board.md     # ~10-15 min
python host/stress.py --target board --uart COM9 --usb COM7 --out stress_board.md # ~6 min, wipes EEPROM
```

With `--usb`, the fuzzer also reads the board's debug line before and after: the boot count
must not change (no watchdog reset during the 2,000 messages), and the board's parser
counters must match the model. Without `--usb` those two checks are skipped.

## Milestones

| | | |
|---|---|---|
| M1 | SHA-256 + HMAC-SHA-256, RFC 4231 / FIPS 180-4 tests | ✅ |
| M2 | CRC-16 framing, state-machine parser with timeouts | ✅ |
| M3 | Challenge-response protocol over hardware UART, watchdog, power-on self-test | ✅ verified on the board |
| M4 | MAC-verified, power-loss-safe EEPROM usage counter; key provisioned into EEPROM | ✅ verified on the board |
| M5 | Insecure baseline + replay/clone/tamper/rollback attack suite | ✅ verified on the board |
| M6 | CI ✅, frame fuzzer (2,000 messages) ✅ and 1,000-job stress test ✅ in simulation and CI; board runs pending; TEST_REPORT.md | partly |
| M7 | Logic-analyzer captures, protocol spec, STRIDE threat model, test plan | |

**Hardware check (M3/M4), 2026-12-09:** firmware flashed to a Circuit Playground Classic
(14,576 B flash, 810 B RAM); power-on self-test PASS; over a CP2102 USB-to-UART adapter at
38400 8N1, `provision`, `auth`, `print 5` and `loop 100` all succeeded.

M4 fixed the M3 limits: the usage counter survives power-up, the key is no longer compiled
into flash, and the boot counter can no longer be torn by a power cut.

## Learning log

[`LEARNING_LOG.md`](LEARNING_LOG.md) records the concept sessions (threat model, HMAC vs. ECDSA,
and so on) behind the design decisions, with the sources for each.
