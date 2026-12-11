// Cartridge firmware for the RP2040 (Raspberry Pi Pico), on the Pico SDK.
//
//   Printer (PC + USB-to-UART adapter)  <--- UART0, 38400 8N1, 3.3 V --->  RP2040
//        adapter TX -> GP1 (UART0 RX, pin 2)     adapter RX <- GP0 (UART0 TX, pin 1)     GND-GND
//
// The same portable core as the ATmega32u4 build (firmware/lib/devcore), with one compile-time
// difference: -DDC_NV_FLASH stores the identity and the counter in flash (nv_flash.c) instead
// of EEPROM (nv.c). Everything that decides something lives in the core; this file only moves
// bytes between the UART and dev_handle(), as firmware/src/main.cpp does on the AVR.
//
// The protocol is unchanged, including 38400 baud, so the same host scripts drive both boards.
// (The RP2040's fractional baud divider would allow far more; 38400 keeps the wire, the logic
// analyzer settings and every timeout in the host tools identical.)
//
// USB carries only the debug status line, and the 1200-baud / picotool reset into BOOTSEL
// that the host tools use to read and write flash (attacks.py, stress.py --target pico).
#include <stdio.h>
#include <string.h>

#include "hardware/gpio.h"
#include "hardware/irq.h"
#include "hardware/uart.h"
#include "hardware/watchdog.h"
#include "pico/stdio/driver.h"
#include "pico/stdio_usb.h"
#include "pico/stdlib.h"
#include "tusb.h"

#include "device.h"
#include "flash_store.h"
#include "frame.h"
#include "hmac.h"
#include "util.h"

#define PROTO_UART uart0
#define PROTO_UART_IRQ UART0_IRQ
#define PROTO_TX_PIN 0
#define PROTO_RX_PIN 1
#define PROTO_BAUD 38400
#define WATCHDOG_MS 1000

#ifdef PICO_DEFAULT_LED_PIN
#define LED_PIN PICO_DEFAULT_LED_PIN      // GP25 on the Pico (the Pico W's LED is on the radio chip)
#endif

// RFC 4231 test case 2: power-on known-answer test, as on the AVR. A broken build or a
// flipped flash bit makes the device refuse to operate instead of producing wrong MACs.
static const uint8_t TC2_KEY[] = {'J', 'e', 'f', 'e'};
static const char TC2_MSG[] = "what do ya want for nothing?";
static const uint8_t TC2_MAC[32] = {
    0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
    0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43};

// No key in this image: the same firmware runs on every cartridge. Each board gets its own
// identity once, with `host/printer.py provision`, into the flash storage region.

static frame_parser fp;
static device dev;
static bool kat_ok, wdt_timeout_boot;
static uint16_t n_requests, n_auth, n_consumed, n_rejected;

static uint32_t millis(void) { return to_ms_since_boot(get_absolute_time()); }

static bool self_test(void)
{
    uint8_t got[32];
    hmac_sha256(TC2_KEY, sizeof TC2_KEY, (const uint8_t *)TC2_MSG, sizeof TC2_MSG - 1, got);
    return dc_ct_equal(got, TC2_MAC, 32);
}

// ---- protocol UART ---------------------------------------------------------------------
// The RX interrupt moves bytes from the 32-byte hardware FIFO into a 256-byte ring, so a
// burst arriving while the main loop computes an HMAC is not lost. (During a flash erase
// interrupts are off and only the hardware FIFO buffers: see flash_store.c.)
static volatile uint8_t rx_buf[256];
static volatile uint8_t rx_head, rx_tail;    // uint8_t indices wrap at 256 by themselves
static volatile uint16_t rx_overrun;

static void on_uart_rx(void)
{
    while (uart_is_readable(PROTO_UART)) {
        uint8_t b = (uint8_t)uart_getc(PROTO_UART);
        if ((uint8_t)(rx_head + 1u) == rx_tail) {
            rx_overrun++;                    // ring full: drop (the parser's CRC sees it)
            continue;
        }
        rx_buf[rx_head] = b;
        rx_head = (uint8_t)(rx_head + 1u);
    }
}

static bool rx_pop(uint8_t *b)
{
    if (rx_tail == rx_head) return false;
    *b = rx_buf[rx_tail];
    rx_tail = (uint8_t)(rx_tail + 1u);
    return true;
}

static void proto_uart_init(void)
{
    uart_init(PROTO_UART, PROTO_BAUD);
    uart_set_format(PROTO_UART, 8, 1, UART_PARITY_NONE);
    uart_set_fifo_enabled(PROTO_UART, true);
    gpio_set_function(PROTO_TX_PIN, GPIO_FUNC_UART);
    gpio_set_function(PROTO_RX_PIN, GPIO_FUNC_UART);
    gpio_pull_up(PROTO_RX_PIN);              // an unconnected RX idles high, not as noise
    irq_set_exclusive_handler(PROTO_UART_IRQ, on_uart_rx);
    irq_set_enabled(PROTO_UART_IRQ, true);
    uart_set_irq_enables(PROTO_UART, true, false);
}

static void send_frame(uint8_t type, const uint8_t *payload, uint8_t len)
{
    uint8_t out[FRAME_MAX_SIZE];
    size_t n = frame_encode(type, payload, len, out, sizeof out);
    if (n) uart_write_blocking(PROTO_UART, out, n);
}

static void led(bool on)
{
#ifdef LED_PIN
    gpio_put(LED_PIN, on);
#else
    (void)on;
#endif
}

static void handle_frame(void)
{
    uint8_t rtype, resp[CART_RESP_MAX];
    uint8_t n;
    led(true);
    n = dev_handle(&dev, fp.type, fp.payload, fp.len, &rtype, resp);
    send_frame(rtype, resp, n);
    dc_secure_zero(resp, sizeof resp);
    led(false);

    n_requests++;
    if (rtype == CART_T_AUTH) n_auth++;
    else if (rtype == CART_T_CONSUMED) n_consumed++;
    else if (rtype == CART_T_ERROR) n_rejected++;
}

// ---- debug status on USB ---------------------------------------------------------------
// Same line as the AVR build, so fuzz.py --usb reads both. The debug channel must never be
// able to block the protocol: the M6 board fuzzer found that a USB write waiting for a host
// that stopped reading could trip the watchdog (TEST_REPORT.md, defect 1). The SDK's printf
// to USB waits up to PICO_STDIO_USB_STDOUT_TIMEOUT_US for room, so it is not used here:
// the line is built in RAM and handed to the USB driver only as fast as the endpoint FIFO
// has room right now. A line the host has not taken within 500 ms is dropped.
static char dbg[192];
static uint16_t dbg_len, dbg_pos;
static uint32_t dbg_last;

static void debug_status(void)
{
    uint32_t now = millis();
    if (dbg_pos < dbg_len) {                       // a line is still going out
        if (!stdio_usb_connected() || now - dbg_last > 500) {
            dbg_pos = dbg_len = 0;                 // port closed, or host not reading: drop it
            return;
        }
        uint32_t room = tud_cdc_write_available();
        if (room > 0) {
            uint16_t n = (uint16_t)(dbg_len - dbg_pos);
            if (n > room) n = (uint16_t)room;
            stdio_usb.out_chars(dbg + dbg_pos, n);
            dbg_pos += n;
        }
        return;
    }
    if (!stdio_usb_connected() || now - dbg_last < 3000) return;
    dbg_last = now;
    int n = snprintf(dbg, sizeof dbg,
                     "%sselftest=%s state=%u boot=%lu used=%lu req=%u auth=%u ok=%u err=%u"
                     " | frames=%u crc=%u len=%u timeout=%u junk=%u | rp2040 wdt=%u rxovr=%u\r\n",
#ifdef DC_INSECURE
                     "INSECURE-BASELINE ",
#else
                     "",
#endif
                     kat_ok ? "PASS" : "FAIL", dev.state, (unsigned long)dev_boot_count(&dev),
                     (unsigned long)dev_used(&dev), n_requests, n_auth, n_consumed, n_rejected,
                     fp.stats.frames_ok, fp.stats.err_crc, fp.stats.err_len, fp.stats.err_timeout,
                     fp.stats.bytes_dropped, wdt_timeout_boot ? 1u : 0u, rx_overrun);
    dbg_len = (n > 0 && (size_t)n < sizeof dbg) ? (uint16_t)n : 0;
    dbg_pos = 0;
}

int main(void)
{
    // A reset by the watchdog timing out (not by our own reboot after provisioning) is shown
    // on the debug line: a hang the board recovered from should not go unnoticed.
    wdt_timeout_boot = watchdog_enable_caused_reboot();
#ifdef LED_PIN
    gpio_init(LED_PIN);
    gpio_set_dir(LED_PIN, GPIO_OUT);
#endif
    stdio_usb_init();             // USB CDC: debug line + reset into BOOTSEL (1200 baud/picotool)
    proto_uart_init();

    kat_ok = self_test();
    // Reads the identity, finds the newest valid counter record and durably bumps the boot
    // count, all before the first nonce can exist. A few ms of HMAC at 125 MHz, plus a sector
    // erase if the boot record starts a new sector; runs before the watchdog is armed.
    dev_boot(&dev, &FLASH_STORE, kat_ok);

    fp_init(&fp);
    watchdog_enable(WATCHDOG_MS, true);    // paused while a debugger halts the core

    for (;;) {
        watchdog_update();

        // Drain the receive ring through the parser; a frame is handled as soon as its last
        // CRC byte arrives. Framing errors get no reply: the sender times out and retries.
        uint8_t b;
        while (rx_pop(&b)) {
            if (fp_feed(&fp, b, millis()) == FP_FRAME) handle_frame();
        }
        fp_poll(&fp, millis());   // abandon a half-received frame if the sender went silent

        // Just provisioned: reset so the normal boot path loads the new identity. Let the
        // PROVISIONED reply leave the UART first.
        if (dev.state == DEV_REBOOT) {
            uart_tx_wait_blocking(PROTO_UART);
            watchdog_reboot(0, 0, 10);
            for (;;) tight_loop_contents();
        }

        // LED: fast blink = failed (self-test or storage), slow blink = waiting to be
        // provisioned, off = ready (it lights while a request is handled).
        if (dev.state == DEV_FAILED) led((millis() >> 7) & 1);
        else if (dev.state == DEV_UNPROVISIONED) led((millis() >> 10) & 1);
        debug_status();
    }
}
