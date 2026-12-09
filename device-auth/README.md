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

`bash scripts/test_all.sh` runs every test level that needs no hardware: Unity on the host
under ASan/UBSan, the same Unity tests as AVR machine code in simavr, the firmware build, and
pytest.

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
  per cart_id is a partial mitigation (M5 demonstrates the attack).
* **Key readable.** The key is now per device and out of the firmware and git, but EEPROM is
  readable through the bootloader and ISP. Production keeps it in a secure element.
* **Provisioning in clear.** PROVISION carries the key unencrypted: a factory step on a trusted
  bench. It is write-once over the UART; re-provisioning needs an EEPROM erase (bootloader/ISP).
* **Brown-out.** Writing EEPROM below the rated voltage can corrupt it; the brown-out detector
  fuse should be on (check with avrdude; the bootloader cannot change fuses). The MAC and
  read-back catch a corrupted record either way.

## Milestones

| | | |
|---|---|---|
| M1 | SHA-256 + HMAC-SHA-256, RFC 4231 / FIPS 180-4 tests | ✅ |
| M2 | CRC-16 framing, state-machine parser with timeouts | ✅ |
| M3 | Challenge-response protocol over hardware UART, watchdog, power-on self-test | ✅ (needs the board for the hardware check) |
| M4 | MAC-verified, power-loss-safe EEPROM usage counter; key provisioned into EEPROM | ✅ (needs the board for the hardware check) |
| M5 | Insecure baseline + replay/clone/rollback/tamper attack suite | |
| M6 | CI, frame fuzzing, hardware-in-the-loop stress and fault injection, TEST_REPORT.md | |
| M7 | Logic-analyzer captures, protocol spec, STRIDE threat model, test plan | |

M4 fixed the M3 limits: the usage counter survives power-up, the key is no longer compiled
into flash, and the boot counter can no longer be torn by a power cut.

## Learning log

[`LEARNING_LOG.md`](LEARNING_LOG.md) records the concept sessions (threat model, HMAC vs. ECDSA,
and so on) behind the design decisions, with the sources for each.
