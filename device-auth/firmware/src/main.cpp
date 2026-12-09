// Cartridge firmware (milestone 4): the Circuit Playground Classic acts as the cartridge.
//
//   Printer (PC + USB-to-UART adapter)  <--- UART1, 38400 8N1, 3.3 V --->  ATmega32u4
//        adapter TX -> pad #0 RX (PD2/RXD1)     adapter RX <- pad #1 TX (PD3/TXD1)     GND-GND
//
// The protocol runs on the hardware UART: real wires a logic analyzer can decode. USB (CDC)
// carries only power, firmware uploads and a debug status line.
//
// Why 38400 baud: the USART divides the 8 MHz clock by an integer, so only some rates come
// out close. With U2X (double speed), 38400 is 0.2% off but 115200 is 3.5% off. UARTs tolerate
// about +-2% in total between both ends, so 115200 would be unreliable at 8 MHz.
// (ATmega32u4 datasheet, USART chapter, "Examples of Baud Rate Setting" table, f = 8 MHz.)
#include <Arduino.h>
#include <avr/eeprom.h>
#include <avr/wdt.h>
#include <string.h>

#include "device.h"
#include "feedback.h"
#include "frame.h"
#include "hmac.h"
#include "util.h"

static const uint32_t UART_BAUD = 38400;
static const uint8_t LED = 13;   // red LED next to the USB connector

// RFC 4231 test case 2: power-on known-answer test (FIPS 140-3 "pre-operational self-test").
// If the crypto is broken (bad build, flipped flash bit) the device refuses to operate
// instead of producing wrong MACs.
static const uint8_t TC2_KEY[] = {'J', 'e', 'f', 'e'};
static const char TC2_MSG[] PROGMEM = "what do ya want for nothing?";
static const uint8_t TC2_MAC[32] PROGMEM = {
    0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
    0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43};

// No key in this image: the same firmware runs on every cartridge. Each board gets its own
// identity (cart_id + diversified key) in EEPROM once, with `host/provision.py`. Uploading new
// firmware does not touch EEPROM, so the identity and the usage counter survive updates.

static frame_parser fp;
static device dev;
static bool kat_ok;
static uint16_t n_requests, n_auth, n_consumed, n_rejected;

static bool self_test()
{
    uint8_t got[32], exp[32], msg[28];
    memcpy_P(exp, TC2_MAC, 32);
    memcpy_P(msg, TC2_MSG, 28);
    hmac_sha256(TC2_KEY, sizeof TC2_KEY, msg, sizeof msg, got);
    return dc_ct_equal(got, exp, 32);
}

// EEPROM access for nv.c. avr-libc's eeprom_read_byte waits for any write in progress, so
// nv.c's read-back after a write also proves the write has finished (data is durable).
// eeprom_update_byte skips the erase/write when the cell already holds the value: less wear.
static uint8_t ee_read(void *, uint16_t a) { return eeprom_read_byte((const uint8_t *)a); }
static void ee_write(void *, uint16_t a, uint8_t v) { eeprom_update_byte((uint8_t *)a, v); }
static const nv_ops EE = {ee_read, ee_write, NULL};

// The watchdog resets the chip if loop() stops running for 1 s (a hang, a stuck peripheral,
// a corrupted stack). The worst-case request takes ~120 ms, so 1 s leaves a wide margin.
//
// Catch: the Arduino core uploads by opening the USB port at 1200 baud, which arms the
// watchdog for 120 ms so the chip resets into the bootloader. Feeding the watchdog here
// would cancel that reset and break uploads, so we stop feeding it once that happens.
static void feed_watchdog()
{
    if (Serial.baud() == 1200 && !Serial.dtr()) return;
    wdt_reset();
}

static void wdt_reset_fn() { wdt_reset(); }

static void send_frame(uint8_t type, const uint8_t *payload, uint8_t len)
{
    uint8_t out[FRAME_MAX_SIZE];
    size_t n = frame_encode(type, payload, len, out, sizeof out);
    if (n) Serial1.write(out, n);
}

static void handle_frame()
{
    uint8_t rtype, resp[CART_RESP_MAX];
    uint8_t n;
    digitalWrite(LED, HIGH);
    n = dev_handle(&dev, fp.type, fp.payload, fp.len, &rtype, resp);
    send_frame(rtype, resp, n);
    uint8_t code = (rtype == CART_T_ERROR) ? resp[0] : 0;
    dc_secure_zero(resp, sizeof resp);
    fb_event(fp.type, rtype, code, dev.state, dev_used(&dev));
    digitalWrite(LED, LOW);

    n_requests++;
    if (rtype == CART_T_AUTH) n_auth++;
    else if (rtype == CART_T_CONSUMED) n_consumed++;
    else if (rtype == CART_T_ERROR) n_rejected++;
}

// Debug status on USB. The debug channel must never be able to stall the protocol, and plain
// Serial.print() can: on the 32u4, every USB_Send() waits up to 250 ms for room in the
// 64-byte endpoint, so when a terminal has the port open but is not reading (or the PC
// left DTR set after closing it), one ~120-character line of ~26 print calls blocks for
// seconds: replies miss the printer's 0.5 s deadline and the 1 s watchdog resets the chip.
// So the line is built in RAM, then trickled out a few bytes per loop pass, never more
// than the endpoint has room for, and dropped if the host stops taking it.
// (Also: `if (!Serial)` hides a delay(10) in the Arduino core; Serial.dtr() does not.)
class LineBuf : public Print {
public:
    uint8_t buf[160];
    uint8_t len = 0, sent = 0;
    size_t write(uint8_t c) override
    {
        if (len >= sizeof buf) return 0;
        buf[len++] = c;
        return 1;
    }
};
static LineBuf dbg;
static uint32_t dbg_moved;

static void debug_pump()
{
    if (dbg.sent >= dbg.len) return;
    int room = Serial.dtr() ? Serial.availableForWrite() : 0;
    // Stay one byte short of a full endpoint: filling it makes USB_Send() wait to send a
    // zero-length packet after it.
    if (room > 1) {
        uint8_t n = dbg.len - dbg.sent;
        if (n > room - 1) n = (uint8_t)(room - 1);
        Serial.write(dbg.buf + dbg.sent, n);
        dbg.sent += n;
        dbg_moved = millis();
    } else if (millis() - dbg_moved > 250) {
        dbg.len = dbg.sent = 0;               // nobody is reading: drop the rest of the line
    }
}

static void debug_status()
{
    static uint32_t last;
    debug_pump();
    if (!Serial.dtr() || dbg.sent < dbg.len || millis() - last < 3000) return;
    last = dbg_moved = millis();
    dbg.len = dbg.sent = 0;
#ifdef DC_INSECURE
    dbg.print(F("INSECURE-BASELINE "));
#endif
    dbg.print(F("selftest=")); dbg.print(kat_ok ? F("PASS") : F("FAIL"));
    dbg.print(F(" state="));   dbg.print(dev.state);
    dbg.print(F(" boot="));    dbg.print(dev_boot_count(&dev));
    dbg.print(F(" used="));    dbg.print(dev_used(&dev));
    dbg.print(F(" req="));     dbg.print(n_requests);
    dbg.print(F(" auth="));    dbg.print(n_auth);
    dbg.print(F(" ok="));      dbg.print(n_consumed);
    dbg.print(F(" err="));     dbg.print(n_rejected);
    dbg.print(F(" | frames="));dbg.print(fp.stats.frames_ok);
    dbg.print(F(" crc="));     dbg.print(fp.stats.err_crc);
    dbg.print(F(" len="));     dbg.print(fp.stats.err_len);
    dbg.print(F(" timeout=")); dbg.print(fp.stats.err_timeout);
    dbg.print(F(" junk="));    dbg.println(fp.stats.bytes_dropped);
}

void setup()
{
    pinMode(LED, OUTPUT);
    fb_begin();                   // ring off, buzzer quiet, mute switch read
    Serial.begin(115200);         // USB CDC (debug only): the baud number is ignored
    Serial1.begin(UART_BAUD);     // the protocol link

    kat_ok = self_test();
    // Reads the identity, finds the newest valid counter record and durably bumps the boot
    // count, all before the first nonce can exist. ~0.6 s of HMAC at 8 MHz, so it runs
    // before the watchdog is armed.
    dev_boot(&dev, &EE, kat_ok);
    fb_boot(dev.state, dev_used(&dev));

    fp_init(&fp);
    wdt_enable(WDTO_1S);
}

void loop()
{
    feed_watchdog();

    // Drain the UART. Bytes go one at a time through the parser state machine; a frame is
    // handled as soon as its last CRC byte arrives. Framing errors get no reply: the sender
    // times out and retries, and garbage on the line never triggers any work.
    while (Serial1.available()) {
        if (fp_feed(&fp, (uint8_t)Serial1.read(), millis()) == FP_FRAME) handle_frame();
    }
    fp_poll(&fp, millis());   // abandon a half-received frame if the sender went silent

    // Just provisioned: let the watchdog reset the chip so the normal boot path loads the
    // new identity. Wait for the PROVISIONED reply to leave the UART first.
    if (dev.state == DEV_REBOOT) {
        Serial1.flush();
        fb_provisioned(wdt_reset_fn);    // ~0.7 s green spiral + chord, watchdog fed
        wdt_enable(WDTO_15MS);
        for (;;) {}
    }

    // LED: fast blink = failed (self-test or storage), slow blink = waiting to be provisioned.
    if (dev.state == DEV_FAILED) digitalWrite(LED, (millis() >> 7) & 1);
    else if (dev.state == DEV_UNPROVISIONED) digitalWrite(LED, (millis() >> 10) & 1);
    debug_status();
    // Lights and sound (feedback.h). Only redraw while no frame is half received.
    fb_poll(fp.st == FP_WAIT_SOF && !Serial1.available(), dev.state, dev_used(&dev));
}
