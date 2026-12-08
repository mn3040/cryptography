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

## Milestones

| | | |
|---|---|---|
| M1 | SHA-256 + HMAC-SHA-256, RFC 4231 / FIPS 180-4 tests | ✅ |
| M2 | CRC-16 framing, state-machine parser with timeouts | ✅ |
| M3 | Challenge-response protocol over hardware UART, watchdog, power-on self-test | ✅ (needs the board for the hardware check) |
| M4 | MAC-verified, power-loss-safe EEPROM usage counter; key provisioned into EEPROM | |
| M5 | Insecure baseline + replay/clone/rollback/tamper attack suite | |
| M6 | CI, frame fuzzing, hardware-in-the-loop stress and fault injection, TEST_REPORT.md | |
| M7 | Logic-analyzer captures, protocol spec, STRIDE threat model, test plan | |

Known limits of M3, fixed in M4: the usage counter lives in RAM, so it resets at power-up. The
dev key is compiled into flash and is public. The boot counter that keeps nonces unique uses a
plain EEPROM write, which a power cut can tear.
