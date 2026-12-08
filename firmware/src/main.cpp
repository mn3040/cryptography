// Milestone 3 firmware: the Circuit Playground Classic acts as the cartridge.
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

#include "cart.h"
#include "dev_key.h"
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

// EEPROM layout (milestone 3: boot counter only, plain write; M4 makes storage power-safe).
static uint32_t *const EE_BOOT_COUNT = (uint32_t *)0;

static frame_parser fp;
static cart_ctx cart;
static bool kat_ok;
static uint32_t boot_count;
static uint16_t n_requests, n_auth, n_consumed, n_rejected;

static bool self_test()
{
    uint8_t got[32], exp[32], msg[28];
    memcpy_P(exp, TC2_MAC, 32);
    memcpy_P(msg, TC2_MSG, 28);
    hmac_sha256(TC2_KEY, sizeof TC2_KEY, msg, sizeof msg, got);
    return dc_ct_equal(got, exp, 32);
}

// The nonce generator needs a value that is different on every boot (see cart.c).
static uint32_t bump_boot_count()
{
    uint32_t n = eeprom_read_dword(EE_BOOT_COUNT);
    if (n == 0xFFFFFFFFul) n = 0;   // erased EEPROM reads as all ones
    n++;
    eeprom_update_dword(EE_BOOT_COUNT, n);   // "update" skips the write if unchanged: saves wear
    return n;
}

// Milestone 3: usage lives in RAM only and resets on power-up. M4 replaces this callback with
// a MAC-protected, two-slot EEPROM record that survives a power cut mid-write.
static uint8_t commit_used(void *, uint32_t) { return 1; }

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
    n = cart_handle(&cart, fp.type, fp.payload, fp.len, &rtype, resp);
    send_frame(rtype, resp, n);
    dc_secure_zero(resp, sizeof resp);
    digitalWrite(LED, LOW);

    n_requests++;
    if (rtype == CART_T_AUTH) n_auth++;
    else if (rtype == CART_T_CONSUMED) n_consumed++;
    else if (rtype == CART_T_ERROR) n_rejected++;
}

// Debug status on USB, only when a terminal is open and there is room: the debug channel
// must never be able to block the protocol.
static void debug_status()
{
    static uint32_t last;
    if (!Serial || Serial.availableForWrite() < 60 || millis() - last < 3000) return;
    last = millis();
    Serial.print(F("selftest=")); Serial.print(kat_ok ? F("PASS") : F("FAIL"));
    Serial.print(F(" boot="));    Serial.print(boot_count);
    Serial.print(F(" used="));    Serial.print(cart.used);
    Serial.print(F(" req="));     Serial.print(n_requests);
    Serial.print(F(" auth="));    Serial.print(n_auth);
    Serial.print(F(" ok="));      Serial.print(n_consumed);
    Serial.print(F(" err="));     Serial.print(n_rejected);
    Serial.print(F(" | frames="));Serial.print(fp.stats.frames_ok);
    Serial.print(F(" crc="));     Serial.print(fp.stats.err_crc);
    Serial.print(F(" len="));     Serial.print(fp.stats.err_len);
    Serial.print(F(" timeout=")); Serial.print(fp.stats.err_timeout);
    Serial.print(F(" junk="));    Serial.println(fp.stats.bytes_dropped);
}

void setup()
{
    uint8_t key[CART_KEY_LEN];

    pinMode(LED, OUTPUT);
    Serial.begin(115200);         // USB CDC (debug only): the baud number is ignored
    Serial1.begin(UART_BAUD);     // the protocol link

    kat_ok = self_test();
    boot_count = bump_boot_count();

    memcpy_P(key, DEV_CART_KEY, sizeof key);
    cart_init(&cart, key, DEV_CART_ID, 0, boot_count, commit_used, NULL);
    dc_secure_zero(key, sizeof key);   // only the derived midstates stay in RAM
    if (!kat_ok) cart_disable(&cart);  // still answers, but only with ERROR SELFTEST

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

    if (!kat_ok) digitalWrite(LED, (millis() >> 7) & 1);   // fast blink: self-test failed
    debug_status();
}
