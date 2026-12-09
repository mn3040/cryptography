# device-auth: cartridge authentication on an ATmega32u4

[![device-auth CI](https://github.com/mn3040/cryptography/actions/workflows/device-auth.yml/badge.svg)](https://github.com/mn3040/cryptography/actions/workflows/device-auth.yml)

An Adafruit Circuit Playground Classic plays a printer cartridge. A PC plays the printer and
talks to it over a real UART through a USB-to-UART adapter. The cartridge proves it is
genuine with HMAC-SHA-256 challenge-response, and ink usage is only recorded when the printer
sends an authenticated, single-use request. A deliberately insecure build of the same product
shows what each defence is for: four attacks break it, and the real design stops them.

## At a glance

| | |
|---|---|
| Hardware | ATmega32u4 @ 8 MHz (2.5 KB RAM, 28 KB flash, 1 KB EEPROM), CP2102 UART adapter, 38400 8N1 |
| Crypto | SHA-256 and HMAC-SHA-256 written in C; 128-bit nonces and tags; per-cartridge keys |
| Speed (cycle-accurate simulator) | authenticate 118 ms, record usage 95 ms |
| Firmware size | 20.8 KB flash, 918 B RAM (including the LED ring and buzzer feedback) |
| Verified on the board | provisioning, authentication, 100-job runs, all four attacks (below) |
| Tests | Unity on the host (ASan/UBSan) and in simavr, pytest against an independent Python implementation, power cuts at every EEPROM byte, mutation testing, attack suite: all in CI |

| Attack (attacker holds the cartridge) | Insecure baseline | This design |
|---|---|---|
| Replay a recorded print job | Broken | **Blocked** |
| Clone from a key read out of EEPROM | Broken | **Blocked** |
| Edit the usage counter in EEPROM | Broken | **Blocked** (fails closed) |
| Write back an old EEPROM image (rollback) | Broken | **Detected** by the printer |

**Contents:** [Hardware](#hardware-and-wiring) ·
[Quick start](#quick-start) · [Testing](#testing) · [Design](#design) ·
[Attacks](#attacks-insecure-baseline-vs-this-design-m5) · [Known limits](#known-limits) ·
[Layout](#repository-layout) · [Milestones](#milestones)

## Hardware and wiring

```
USB-to-UART adapter (3.3 V logic!)        Circuit Playground Classic
    TX  ─────────────────────────────►  pad #0 RX   (PD2 / RXD1)
    RX  ◄─────────────────────────────  pad #1 TX   (PD3 / TXD1)
    GND ──────────────────────────────  GND
    (VCC not connected)                 USB: power, firmware upload, debug log
```

* Set the adapter's jumper to **3.3 V**, if it has one. The board runs at 3.3 V, and 5 V on
  its RX pad is over the ATmega32u4's absolute maximum rating (VCC + 0.5 V).
* TX goes to RX. Connecting TX to TX is the most common wiring mistake. If the board's debug
  line shows `junk=0` while the printer times out, no bytes are arriving: check the TX wire.
* The board has two serial ports: the **adapter** carries the protocol (`--port`), and the
  board's **own USB port** carries uploads and the debug log.
* Logic analyzer: probe the same two lines plus GND and decode as async serial, 38400 8N1.

## Quick start

**Linux / macOS**

```bash
pip install platformio -r host/requirements.txt
cd firmware && pio run -e device -t upload && cd ..   # double-tap reset first if the port is missing
python -m serial.tools.list_ports -v                  # find the ADAPTER's port
python host/printer.py --port /dev/ttyUSB0 provision CartDev1   # once per board
python host/printer.py --port /dev/ttyUSB0 ping
python host/printer.py --port /dev/ttyUSB0 auth
python host/printer.py --port /dev/ttyUSB0 print 5
python host/printer.py --port /dev/ttyUSB0 loop 100
pio device monitor -d firmware                        # debug status on the board's own USB port
```

**Windows (PowerShell)**: run the commands one at a time (PowerShell 5 has no `&&`), use
`python -m platformio` if `pio` is not on the PATH, and use COM ports. A CP2102 adapter needs
the Silicon Labs CP210x driver before it shows up as a COM port.

```powershell
python -m pip install platformio -r host/requirements.txt
cd firmware; python -m platformio run -e device -t upload; cd ..
python -m serial.tools.list_ports -v              # adapter: VID:PID 10C4:EA60, board: 239A:8011
python host/printer.py --port COM9 provision CartDev1
python host/printer.py --port COM9 auth
python host/printer.py --port COM9 loop 100
python -m platformio device monitor -p COM7 -b 115200
```

`printer.py` options: `--ledger FILE` remembers the highest usage seen per cartridge and
refuses a cartridge whose counter went backwards; `--baseline` talks to the insecure image.

## Testing

`bash scripts/test_all.sh` runs every level that needs no hardware;
[CI](../.github/workflows/device-auth.yml) runs it, plus mutation testing, on every push.

| Level | What it checks | Command |
|---|---|---|
| Unity, host | C core under ASan/UBSan: RFC 4231 / FIPS 180-4 vectors, framing, protocol, power cuts at every EEPROM byte | `pio test -e native` |
| Unity, simavr | the same tests as ATmega32u4 machine code, cycle accurate (16-bit `int`, PROGMEM, stack size) | `pio test -e avrsim` |
| Firmware builds | the design and the insecure baseline both build for the board | `pio run -e device` / `-e device_insecure` |
| pytest | the C core (via ctypes) against an independent Python printer: every byte of every MAC and EEPROM record | `python -m pytest host/tests` |
| Attack suite | the attack matrix below, on the simulated cartridge | `python host/attacks.py` |
| Mutation testing | 31 planted bugs (skipped nonce burn, unchecked MAC, ...) must each fail a test | `python scripts/mutation_test.py` |
| Hardware | the same commands against the board | `printer.py`, `attacks.py --target board` |

## Design

### Protocol

`firmware/lib/devcore/cart.h` has the field-by-field definition and the reason for each field.

```
P → C  CHALLENGE  Np(16)
C → P  AUTH       cart_id(8) | used(4) | Nk(16) | HMAC(K_auth,  "CART-AUTH-v1"|01|Np|cart_id|used|Nk)[:16]
P → C  CONSUME    delta(2)   | HMAC(K_write, "CART-AUTH-v1"|02|Nk|cart_id|used|delta)[:16]
C → P  CONSUMED   used'(4)   | HMAC(K_auth,  "CART-AUTH-v1"|03|Np|cart_id|used')[:16]
```

* **Np** (printer nonce, random) makes the cartridge's answers fresh: a recording is useless.
* **Nk** (cartridge nonce) makes each CONSUME single use: any CONSUME, valid or not, burns it.
* The **label and direction byte** stop a tag made for one message from passing as another.
* Frames: `SOF 0xA5 | type | len | payload | CRC-16`. The CRC only catches line noise.

Measured on the simulated ATmega32u4 at 8 MHz (cycle accurate): CHALLENGE → AUTH takes 946k
cycles (118 ms) and CONSUME → CONSUMED takes 761k cycles (95 ms).

### Keys

```
master (printer only)  ──HMAC "CART-DIV-v1" | cart_id──►  K_cart (one per cartridge)
K_cart  ──HMAC "CART-KDF-v1" | purpose──►  K_auth (1), K_write (2), K_nonce (3), K_store (4)
```

Diversification means a key pulled out of one cartridge clones that cartridge only, not the
product line. Purpose keys mean no key does two jobs (NIST SP 800-108r1). The development
master is in git, so every key in this repo is a toy.

**Provisioning:** the firmware image holds no key and is the same for every board.
`provision` sends the cart_id and its diversified key once; the board stores them in EEPROM,
refuses any later PROVISION and resets. Firmware uploads do not erase EEPROM, so the identity
and the usage counter survive updates.

### Persistent state

`firmware/lib/devcore/nv.h` has the layout; `device.h` has the boot sequence.

```
EEPROM 0x000  identity  "CPv1" | cart_id(8) | key(32) | crc16
       0x040  ring      8 slots x 32 B:  seq | used | boot | HMAC(K_store, "CART-NV-v1"|slot|seq|used|boot)[:16]
```

* **Power-loss safe.** A commit writes the next slot and reads it back; the newest record is
  never overwritten. A cut at any byte leaves the old value or the new one, and an acknowledged
  CONSUME is always durable. Tested by cutting power at every byte of a commit, a boot and
  provisioning, plus 400 random cuts checking that no cartridge nonce ever repeats.
* **MAC-verified.** `used` cannot be edited in a dump, and records cannot be copied between
  cartridges or slots.
* **Fail closed.** If no record verifies (ring erased or tampered), the device refuses to work:
  erasing the counter must not be a refill.
* **Nonce uniqueness.** Boot durably writes boot + 1 before the first nonce exists.
* **Wear.** ~100k cycles per cell x 8 slots: ~800k commits and boots. Each commit adds about
  28 EEPROM byte writes (~3.4 ms each) to CONSUME.

### Lights and sound

The NeoPixel ring and buzzer show what the cartridge is doing (`firmware/src/feedback.cpp`):

| Event | Ring | Sound |
|---|---|---|
| Boot, self-test passed | cyan comet, two laps | rising chime |
| Waiting to be provisioned | amber breathing | |
| Provisioned | green spiral, then the board resets | major chord |
| Ready | **ink gauge**: one pixel per 10% left, green → amber → red; top pixel breathes | |
| Authenticated | soft blue pulse | |
| Ink used | white glint where the ink went | tick |
| Request rejected (bad tag, replayed or burned nonce, bad length, ...) | red double flash | two low buzzes |
| Cartridge empty | first pixel blinks red | falling two-note |
| Failed (self-test or storage, e.g. tampered counter) | slow red pulse | descending three-note |

The slide switch mutes the buzzer (flip it if the board is silent). The red LED next to the
USB port: off = ready, slow blink = waiting to be provisioned, fast blink = failed.

The ring is only redrawn while no frame is arriving, because `show()` blocks interrupts for
about 300 µs, close to the 260 µs a byte takes at 38400 baud. `loop 100` on the board runs with
no timeouts.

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

**Attacker model:** the cartridge is in the attacker's hands, so its EEPROM is readable and
writable through the bootloader. They can record and inject anything on the UART and build an
emulator. They do not have the printer's master secret.

| Attack | What the attacker does | Baseline | This design |
|---|---|---|---|
| Replay | Records one genuine print job, replays it from an emulator | **Broken**: 5 jobs from one recording, the real counter never moves | **Blocked**: the AUTH tag covers the fresh Np |
| Clone | Reads the key out of one cartridge's EEPROM and builds new cartridges | **Broken**: a new cart_id with used = 0 is accepted | **Blocked**: a new cart_id fails (diversified keys); a copy of the same cart_id is caught by the ledger |
| Tamper | Sets `used` to 0 in every counter record with a hex editor | **Broken**: refilled 640 → 0 | **Blocked**: no record verifies, the cartridge refuses to work |
| Rollback | Writes back a genuine EEPROM image taken when the cartridge was fuller | **Broken**: 900 → 200 | **Detected** by the printer's ledger |
| Rollback, printer without ledger | same | | **Broken** (known limit) |

**On the board (2026-12-09):** run against the real ATmega32u4 over the CP2102 link, with
EEPROM read and written through the bootloader by avrdude, the results were identical to the
simulated ones above. `host/tests/test_attacks.py` pins the whole table in CI: every attack
must break the baseline (so the attack is real) and must fail against the design.

```bash
python host/attacks.py                     # simulated cartridge, both builds (~1 s)
# On the board (wipes its EEPROM; close any serial monitor on the board's USB port first):
cd firmware && pio run -e device_insecure -t upload && cd ..
python host/attacks.py --target board --profile baseline --uart COM9 --usb COM7
cd firmware && pio run -e device -t upload && cd ..
python host/attacks.py --target board --profile secure --uart COM9 --usb COM7
```

`--uart` is the adapter (protocol); `--usb` is the board's own port, where the script resets
the board into the bootloader and reads or writes EEPROM with PlatformIO's avrdude. Each step
is printed as it happens; `-v` also shows every frame on the wire, `-q` only the table, and
`--out FILE` saves the table. A board run ends with the board provisioned as `CartDev1` under
whichever build ran last.

## Known limits

These are limits of a general-purpose MCU, not bugs; production hardware closes them with a
secure element.

* **Rollback is detected, not blocked.** A MAC proves who wrote a record, not when. Anyone who
  can write EEPROM (the Caterina bootloader can, so can ISP) can restore an older genuine image,
  or corrupt the newest records so an older one is used. The printer's ledger catches it, but
  only on a printer that has seen the cartridge before. Blocking it needs a counter the
  attacker cannot rewind (secure-element counter, OTP fuses): part of the planned RP2040 work.
* **Rollback also repeats nonces.** It rolls back the boot count, so the cartridge hands out
  the same Nk values again (visible with `attacks.py -v`) and a CONSUME recorded after the
  snapshot verifies a second time. That only spends ink, so it gains a refiller nothing, but it
  is another reason for monotonic storage.
* **The key is readable.** It is per device and out of the firmware and git, but EEPROM is
  readable through the bootloader and ISP.
* **Provisioning is in clear.** PROVISION carries the key unencrypted: a factory step on a
  trusted bench. It is write-once over the UART; re-provisioning needs an EEPROM erase.
* **Brown-out.** Writing EEPROM below the rated voltage can corrupt it, so the brown-out
  detector fuse should be on (check with avrdude; the bootloader cannot change fuses). The MAC
  and read-back catch a corrupted record either way.

## Repository layout

```
firmware/
  lib/devcore/     portable C core: sha256, hmac, crc16, frame (parser), cart (protocol),
                   nv (EEPROM), device (boot, provisioning); runs on the host, in simavr, on the chip
  src/main.cpp     board glue: UART, EEPROM, watchdog, self-test, debug line
  src/feedback.*   NeoPixel ring and buzzer
  test/            Unity tests (host and simavr)
host/
  cartproto.py     printer side of the protocol, written independently of the C code
  devproto.py      framing;  link.py: request/response over pyserial
  printer.py       command-line printer
  attacks.py       M5 attack suite (simulated or on the board)
  coresim.py       the C core via ctypes, on a power-cuttable fake EEPROM
  tests/           pytest suite
scripts/           test_all.sh, mutation_test.py
```

## Milestones

| | | |
|---|---|---|
| M1 | SHA-256 + HMAC-SHA-256, RFC 4231 / FIPS 180-4 tests | ✅ |
| M2 | CRC-16 framing, state-machine parser with timeouts | ✅ |
| M3 | Challenge-response protocol over hardware UART, watchdog, power-on self-test | ✅ verified on the board |
| M4 | MAC-verified, power-loss-safe EEPROM usage counter; key provisioned into EEPROM | ✅ verified on the board |
| M5 | Insecure baseline + replay/clone/tamper/rollback attack suite | ✅ verified on the board, pinned in CI |
| M6 | CI ✅, frame fuzzing, hardware-in-the-loop stress and fault injection, TEST_REPORT.md | in progress |
| M7 | Logic-analyzer captures, protocol spec, STRIDE threat model, test plan | |

## Learning log

[`LEARNING_LOG.md`](LEARNING_LOG.md) records the concept sessions (threat model, HMAC vs. ECDSA,
and so on) behind the design decisions, with the sources for each.
