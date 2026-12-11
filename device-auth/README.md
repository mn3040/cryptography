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
| Speed | simulator (cycle accurate): authenticate 118 ms, record usage 95 ms of HMAC. On the board, measured on the wire: 127 ms and 251 ms (the second includes the EEPROM commit) |
| Firmware size | 20.9 KB flash, 1,046 B RAM (including the LED ring and buzzer feedback) |
| Verified on the board | provisioning, authentication, 100-job runs, all four attacks, fuzzer, stress test, logic-analyzer captures of every message type |
| Tests | Unity on the host (ASan/UBSan) and in simavr, pytest against an independent Python implementation, power cuts at every EEPROM byte, mutation testing, attack suite, 2,000-message frame fuzzer, 1,000-job stress test: all in CI |

| Attack (attacker holds the cartridge) | Insecure baseline | This design |
|---|---|---|
| Replay a recorded print job | Broken | **Blocked** |
| Clone from a key read out of EEPROM | Broken | **Blocked** |
| Edit the usage counter in EEPROM | Broken | **Blocked** (fails closed) |
| Write back an old EEPROM image (rollback) | Broken | **Detected** by the printer |

**Contents:** [Hardware](#hardware-and-wiring) ·
[Quick start](#quick-start) · [Testing](#testing) · [Design](#design) ·
[Attacks](#attacks-insecure-baseline-vs-this-design-m5) ·
[Fuzzing and stress](#fuzzing-and-stress-testing-m6) ·
[Logic analyzer](#logic-analyzer-captures-m7) · [RP2040 port](#rp2040-port-m8) ·
[Known limits](#known-limits) ·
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
* Logic analyzer: channel 0 on adapter TX (pad #0), channel 1 on pad #1 (adapter RX), plus GND;
  async serial, 38400 8N1. See [Logic-analyzer captures](#logic-analyzer-captures-m7).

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
| Frame fuzzer | 2,000 corrupted messages through the C parser and core under ASan/UBSan, every reply checked against a reference model | `python host/fuzz.py --sanitize` |
| Stress | 1,000 print jobs to empty, reset and EEPROM audit every 100 | `python host/stress.py` |
| Unity, flash backend | the RP2040 port's storage (`nv_flash.c`) and the device on it, ASan/UBSan, power cuts at every programmed byte and inside every sector erase | `pio test -e native_flash` |
| RP2040 build | the Pico SDK images (design and baseline) link with the storage region fenced off | `cmake --build firmware-rp2040/build` |
| Mutation testing | 50 planted bugs (skipped nonce burn, unchecked MAC, buffer overrun, a flash log that bricks after 3 power cuts, ...) must each fail a test or the fuzzer | `python scripts/mutation_test.py` |
| Capture decoder | the H5 logic-analyzer decoder on synthetic captures of the simulated cartridge (part of pytest) | `python host/capture.py --target sim --wave sim.csv` |
| Hardware | the same commands against the board | `printer.py`, `attacks.py`, `fuzz.py`, `stress.py` with `--target board` (or `--target pico`) |
| Logic analyzer | the bytes on the real wires, decoded from the raw signal and checked against the spec | `capture.py --uart …`, then `la_decode.py` |

## Design

### Protocol

[`docs/PROTOCOL.md`](docs/PROTOCOL.md) is the full specification, with a worked example of every
frame; `firmware/lib/devcore/cart.h` has the field-by-field definition in the code.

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

**On the board (2026-12-11):** the same 2,000 cases gave the same table: 0 accepted, 2,000/2,000
PINGs answered, no reset (boot count unchanged), and the board's own parser counters equal to
the model's. The first board run found a bug the simulator could not: the USB debug line could
block long enough to trip the watchdog when the PC stopped reading the port. It is fixed in
`main.cpp` ([TEST_REPORT.md](TEST_REPORT.md), defect 1).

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

On the simulator (CI) and on the board (2026-12-11) it passes: 1,000 jobs, 10 resets with
audit (boot 1 → 11), 1,012 sessions with 1,012 distinct nonces, job 1,001 refused. On the board
a job takes 415 ms (median; p99 425 ms) and the run 8 minutes. It catches a nonce that ignores the
boot count (a repeat after the first reset) and a boot that loads the oldest record instead
of the newest.

```bash
python host/fuzz.py --sanitize                    # simulator, ASan + UBSan (~1 s)
python host/stress.py                             # simulator (~1 s)
# On the board (secure image, provisioned; close any serial monitor on the USB port first;
# slide the mute switch unless you want ~470 rejection buzzes):
python host/fuzz.py --target board --uart COM9 --usb COM7 --out fuzz_board.md     # ~10-15 min
python host/stress.py --target board --uart COM9 --usb COM7 --out stress_board.md # ~6 min, wipes EEPROM
```

With `--usb`, the fuzzer also reads the board's debug line before and after: the boot count
must not change (no watchdog reset during the 2,000 messages), and the board's parser
counters must match the model. Without `--usb` those two checks are skipped.

## Logic-analyzer captures (M7)

`host/capture.py` drives four scenarios on the board while a logic analyzer records both UART
lines: PING; a full print job (CHALLENGE → AUTH → CONSUME → CONSUMED); the same CONSUME sent
again; and a PING with a broken CRC, then a genuine one. It saves every byte the printer sent
and received.

`host/la_decode.py` reads the analyzer's export of the **raw** signal (Saleae CSV or a VCD from
PulseView/sigrok) and decodes the UART bits itself rather than trusting the analyzer's decoder,
so it can also measure each line's real bit rate. It then:

* parses the bytes with the same state machine as `frame.c` and prints every frame field by
  field, in the layout of the worked example ([PROTOCOL.md §7](docs/PROTOCOL.md#7-worked-example));
* checks every frame against the spec: TYPE and LEN, one reply per good request, **no** reply to
  the bad-CRC frame, tag1/tag2/tag3 verified under the development keys, `used' = used + delta`,
  and ERROR NO_SESSION for the replayed CONSUME;
* with `--expect`, checks that the bytes on the wire are exactly the printer's transcript;
* measures bit rates, gaps between bytes inside a frame, frame durations and reply latency.

**On the board (2026-12-11): PASS.** Captured with a 24 MHz FX2 analyzer in PulseView at 4 MHz,
triggered on the first byte. All 190 bytes decoded with no UART errors and equal the printer's
transcript; all three tags verify on the wire; the replayed CONSUME is answered ERROR
NO_SESSION and the bad-CRC PING gets no reply. Measured:

| | Board | Note |
|---|---|---|
| Bit rate, adapter / cartridge | 38,446 / 38,361 baud | 0.22% apart, far inside the ±2% budget |
| Gap between bytes inside any frame | 0 µs | the LED ring never interrupts a reply |
| CHALLENGE → AUTH | 127.3 ms | 118 ms of HMAC + main-loop latency |
| CONSUME → CONSUMED | 251.1 ms | 95 ms of tags + ~47 ms record MAC + ~95 ms EEPROM + loop latency |
| PING → PONG, CONSUME → ERROR | 0.65 – 7.2 ms | waits for an LED-ring redraw in progress (every 25 ms) |

Two predictions were wrong and are corrected in PROTOCOL §4: the CONSUMED estimate left out the
HMAC of the EEPROM record, and the main loop adds up to ~7 ms before any reply. Details:
[TEST_REPORT.md §8](TEST_REPORT.md#8-logic-analyzer-captures-h5).

```bash
python host/capture.py --target sim --out h5.json --wave sim.csv   # rehearsal, no hardware
python host/la_decode.py sim.csv --expect h5.json

# On the board (design image, provisioned as CartDev1; spends 1 unit):
python host/capture.py --uart COM9 --out h5_transcript.json        # start recording when asked
python host/la_decode.py capture.csv --expect h5_transcript.json --out h5_report.md
```

Channel 0 is printer → cartridge, channel 1 cartridge → printer (other names: `--p2c`,
`--c2p`; swapped probes are detected and corrected). `la_decode.py` also takes a table of bytes
already decoded by the analyzer, without the bit-rate measurement.

## RP2040 port (M8)

The same cartridge on a Raspberry Pi Pico (RP2040), built with the official
[Pico SDK](https://github.com/raspberrypi/pico-sdk) (2.1.1) rather than PlatformIO: the next
step needs a custom bootloader and linker scripts, which the SDK handles directly. The C core
(`firmware/lib/devcore`) is shared unchanged except for one compile-time switch,
`-DDC_NV_FLASH`, which keeps the identity and the counter in flash instead of EEPROM. The
protocol, the baud rate and the debug line are the same, so the same host scripts drive both
boards.

**Status:** the flash storage backend is written and power-cut tested in CI, both images build
in CI, and the host scripts have a `--target pico` path rehearsed against a simulated Pico.
The board runs (H1–H4 on the Pico) are next.

### Wiring

```
USB-to-UART adapter (3.3 V)          Raspberry Pi Pico
    TX  ───────────────────────────►  GP1  UART0 RX  (pin 2)
    RX  ◄───────────────────────────  GP0  UART0 TX  (pin 1)
    GND ────────────────────────────  GND            (pin 3)
                                      USB: power, firmware upload, debug line, BOOTSEL reset
```

The RP2040's pins are 3.3 V only (not 5 V tolerant): set the adapter to 3.3 V. The onboard
LED (GP25) lights while a request is handled, blinks slowly while unprovisioned and fast when
failed. The NeoPixel ring and buzzer feedback stay on the Circuit Playground build.

### Build, flash, run

```bash
git clone --branch 2.1.1 https://github.com/raspberrypi/pico-sdk
git -C pico-sdk submodule update --init lib/tinyusb
export PICO_SDK_PATH=$PWD/pico-sdk                 # plus: arm-none-eabi-gcc, cmake
cmake -S firmware-rp2040 -B firmware-rp2040/build
cmake --build firmware-rp2040/build -j             # cartridge.uf2 + cartridge_insecure.uf2
# hold BOOTSEL while plugging the Pico in, then copy the image to the RPI-RP2 drive:
cp firmware-rp2040/build/cartridge.uf2 /media/$USER/RPI-RP2/
python host/printer.py --port /dev/ttyUSB0 provision CartDev1   # once per board
python host/printer.py --port /dev/ttyUSB0 loop 100

# The board-level tests, unchanged except for the target (--usb is the Pico's own USB port):
python host/attacks.py --target pico --profile secure --uart /dev/ttyUSB0 --usb /dev/ttyACM0
python host/fuzz.py    --target pico --uart /dev/ttyUSB0 --usb /dev/ttyACM0 --out fuzz_pico.md
python host/stress.py  --target pico --uart /dev/ttyUSB0 --usb /dev/ttyACM0 --out stress_pico.md
```

`attacks.py` and `stress.py` read and write the cartridge's flash the way an attacker
holding it can: a 1200-baud touch on the Pico's USB port reboots it into BOOTSEL (the
RP2040's ROM bootloader), then `picotool save` / `picotool load` move the 36 KB storage
region, and `picotool reboot` starts the firmware again. picotool comes from the PATH, from
the build directory (the SDK builds one when none is installed) or from `--picotool`. On Linux,
picotool needs the udev rules from its repository to run without root.

### Flash storage: what changed from EEPROM

NOR flash cannot rewrite a byte: programming only turns 1 bits into 0, and only an erase of a
whole 4 KB sector turns them back. The EEPROM ring (rewrite slot `seq % 8`) therefore cannot
move over as it is. `firmware/lib/devcore/nv_flash.c` keeps the same API and guarantees:

```
flash 0x000000  firmware image (the linker script ends FLASH here, so the image cannot grow into storage)
      0x1F0000  identity sector   "CPv1" | cart_id(8) | key(32) | crc16
      0x1F1000  counter log       8 sectors x 16 pages; one record per page:
                                  seq | used | boot | HMAC(K_store, "CART-NVF-v1"|page|seq|used|boot)[:16]
      0x1F9000  reserved (28 KB)  for the hardware-counter work
```

* **Append to fresh pages.** A commit programs the first page after the newest record that
  reads all 0xFF; no byte is ever programmed twice between erases (the test fake fails any
  test that tries). A page torn by a power cut is skipped, never reused.
* **Erase ahead, never behind.** A sector is erased only when the log enters it, every time
  (so an erase cut short is redone), and never the sector holding the newest record.
* **Same rules as before:** newest record whose MAC verifies wins; nothing verifies → fail
  closed; boot durably bumps the boot count before the first nonce; provisioning writes the
  counter first and the identity last.
* **Wear:** each sector is erased once per 128 commits: ~12.8 million commits at 100,000 erase
  cycles, against ~800,000 for the EEPROM ring.
* **Firmware updates keep the counter:** UF2 and picotool only rewrite the sectors an image
  covers.

Tested in CI with no board (`pio test -e native_flash`, `host/tests/test_flash_store.py`):
power cut at every programmed byte and in the middle of every sector erase (left untouched or
half erased), at commits inside a sector, entering a new sector and wrapping to page 0;
thousands of random cuts over several laps of the log; and the attack suite, fuzzer and
stress test on the core built with `-DDC_NV_FLASH`, all with the same results as the EEPROM
build. The random power-cut test found one real bug before any hardware was involved: the
first version gave up after three non-blank pages, so three power cuts in a row left the
cartridge failing every commit for good ([TEST_REPORT.md](TEST_REPORT.md), defect 6).

## Known limits

These are limits of a general-purpose MCU, not bugs; production hardware closes them with a
secure element.

* **Rollback is detected, not blocked.** A MAC proves who wrote a record, not when. Anyone who
  can write EEPROM (the Caterina bootloader can, so can ISP) can restore an older genuine image,
  or corrupt the newest records so an older one is used. The printer's ledger catches it, but
  only on a printer that has seen the cartridge before. Blocking it needs a counter the
  attacker cannot rewind (secure-element counter, OTP fuses): part of the planned RP2040 work.
  The flash port alone does not change this: BOOTSEL and picotool read and write all of the
  Pico's flash, just as the Caterina bootloader does EEPROM.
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
                   nv (EEPROM) / nv_flash (flash, -DDC_NV_FLASH), device (boot, provisioning);
                   runs on the host, in simavr, on the ATmega32u4 and on the RP2040
  src/main.cpp     board glue: UART, EEPROM, watchdog, self-test, debug line
  src/feedback.*   NeoPixel ring and buzzer
  test/            Unity tests (host and simavr; fake_flash.h + *flash tests: native_flash)
firmware-rp2040/   Pico SDK project: src/main.c (UART0, watchdog, USB debug line),
                   src/flash_store.c (flash ops), CMakeLists.txt (flash map, linker script)
host/
  cartproto.py     printer side of the protocol, written independently of the C code
  devproto.py      framing;  link.py: request/response over pyserial
  printer.py       command-line printer
  attacks.py       M5 attack suite (simulated or on the board)
  fuzz.py          M6 frame fuzzer;  stress.py: M6 1,000-job stress test
  capture.py       M7 capture scenarios;  la_decode.py: logic-analyzer decoder and checker
  coresim.py       the C core via ctypes, on a power-cuttable fake EEPROM or flash; CFirmware = main.cpp's receive loop
  nvimage.py       EEPROM and flash images: audit the newest record, hex-edit the counter
  tests/           pytest suite
scripts/           test_all.sh, mutation_test.py
docs/              PROTOCOL.md, THREAT_MODEL.md (STRIDE), TEST_PLAN.md
TEST_REPORT.md     results of every test level, simulation and board
```

## Milestones

| | | |
|---|---|---|
| M1 | SHA-256 + HMAC-SHA-256, RFC 4231 / FIPS 180-4 tests | ✅ |
| M2 | CRC-16 framing, state-machine parser with timeouts | ✅ |
| M3 | Challenge-response protocol over hardware UART, watchdog, power-on self-test | ✅ verified on the board |
| M4 | MAC-verified, power-loss-safe EEPROM usage counter; key provisioned into EEPROM | ✅ verified on the board |
| M5 | Insecure baseline + replay/clone/tamper/rollback attack suite | ✅ verified on the board, pinned in CI |
| M6 | CI, frame fuzzer (2,000 messages) and 1,000-job stress test, in simulation and on the board; [TEST_REPORT.md](TEST_REPORT.md) | ✅ verified on the board |
| M7 | [Protocol spec](docs/PROTOCOL.md), [STRIDE threat model](docs/THREAT_MODEL.md) and [test plan](docs/TEST_PLAN.md) reviewed against the code; [logic-analyzer captures](#logic-analyzer-captures-m7) of every message type, decoded and checked against the spec | ✅ verified on the board |
| M8 | [RP2040 port](#rp2040-port-m8): Pico SDK board code, power-loss-safe flash storage backend, `--target pico` in the host tools | 🔶 flash backend power-cut tested and both images built in CI; board runs next |

## Learning log

[`LEARNING_LOG.md`](LEARNING_LOG.md) records the concept sessions (threat model, HMAC vs. ECDSA,
and so on) behind the design decisions, with the sources for each.
