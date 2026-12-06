// Milestone 1 firmware: power-on self-test of the crypto core on the real ATmega32u4.
//
// Production crypto modules run a Known-Answer Test (KAT) at power-up before using an
// algorithm (FIPS 140-3 "pre-operational self-tests"): if the code, the compiler, or the
// flash is broken, the device refuses to operate instead of producing wrong MACs.
#include <Arduino.h>
#include <string.h>
#include "hmac.h"
#include "util.h"

// RFC 4231 test case 2. Strings in flash (F()/PROGMEM) so they do not eat SRAM.
static const uint8_t TC2_KEY[] = {'J', 'e', 'f', 'e'};
static const char TC2_MSG[] = "what do ya want for nothing?";
static const uint8_t TC2_MAC[32] PROGMEM = {
    0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
    0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43};

static bool kat_ok;
static uint32_t us_oneshot, us_prepared;

static void run_self_test()
{
    uint8_t got[32], exp[32];
    memcpy_P(exp, TC2_MAC, 32);

    uint32_t t0 = micros();
    hmac_sha256(TC2_KEY, sizeof TC2_KEY, (const uint8_t *)TC2_MSG, 28, got);
    us_oneshot = micros() - t0;
    kat_ok = dc_ct_equal(got, exp, 32);

    // The device-side fast path: key midstates computed once, then 2 compressions per MAC.
    static hmac_sha256_key k;
    hmac_sha256_ctx c;
    hmac_sha256_prepare(&k, TC2_KEY, sizeof TC2_KEY);
    t0 = micros();
    hmac_sha256_start(&c, &k);
    hmac_sha256_update(&c, (const uint8_t *)TC2_MSG, 28);
    hmac_sha256_finish(&c, got);
    us_prepared = micros() - t0;
    kat_ok = kat_ok && dc_ct_equal(got, exp, 32);
}

void setup()
{
    Serial.begin(115200);   // USB CDC: the baud rate is ignored, USB runs at full speed
    run_self_test();
}

void loop()
{
    static uint32_t last;
    if (Serial && millis() - last > 2000) {   // repeat so you see it whenever the monitor opens
        last = millis();
        Serial.print(F("RFC4231 TC2 self-test: "));
        Serial.println(kat_ok ? F("PASS") : F("FAIL"));
        Serial.print(F("HMAC one-shot (4 compressions): "));  Serial.print(us_oneshot);  Serial.println(F(" us"));
        Serial.print(F("HMAC prepared key (2 compressions): ")); Serial.print(us_prepared); Serial.println(F(" us"));
    }
}
