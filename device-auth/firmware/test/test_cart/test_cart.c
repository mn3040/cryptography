/* Unit tests for the cartridge protocol engine (cart.c).
 *
 * The known-answer vectors were computed by the independent Python printer (host/cartproto.py,
 * which uses Python's hmac/hashlib). The same tests run on the host under ASan/UBSan and as
 * real ATmega32u4 machine code in simavr, so 16-bit-int or byte-order bugs show up here. */
#include <unity.h>
#include <string.h>
#include "cart.h"

/* Dev key = HMAC(DEV_MASTER, "CART-DIV-v1" | "CartDev1"), see cartproto.py. */
static const uint8_t KEY[32] DC_PROGMEM = {
    0x91, 0x82, 0x77, 0x43, 0xa4, 0x86, 0xa9, 0x7d, 0x0e, 0x2b, 0xe3, 0xe6, 0xa5, 0x5b, 0x0f, 0x19,
    0xdc, 0xca, 0x61, 0x2b, 0x01, 0x50, 0x93, 0x60, 0x5d, 0xe7, 0x16, 0xb8, 0xea, 0x29, 0x96, 0x2d};
static const uint8_t ID[8] = {'C', 'a', 'r', 't', 'D', 'e', 'v', '1'};
/* used=7, boot_count=1, Np = 00 01 .. 0f */
static const uint8_t KAT_AUTH[44] DC_PROGMEM = {
    0x43, 0x61, 0x72, 0x74, 0x44, 0x65, 0x76, 0x31, 0x00, 0x00, 0x00, 0x07, 0xff, 0xff, 0xb7, 0x7f,
    0x49, 0x61, 0x13, 0x52, 0x0d, 0x18, 0xe1, 0xb3, 0xe8, 0xac, 0xd0, 0xed, 0x2e, 0xe6, 0x66, 0x91,
    0x03, 0xd3, 0xf7, 0x15, 0xb4, 0x13, 0xb8, 0xc9, 0x71, 0x4f, 0x40, 0xba};
static const uint8_t KAT_CONSUME[18] DC_PROGMEM = {       /* delta = 3 */
    0x00, 0x03, 0x54, 0xa0, 0x52, 0xb7, 0xec, 0xb7, 0x35, 0x7a, 0x3c, 0xe8, 0xfc, 0x5b, 0x47, 0x09,
    0x8b, 0x7c};
static const uint8_t KAT_ACK[20] DC_PROGMEM = {           /* used' = 10 */
    0x00, 0x00, 0x00, 0x0a, 0x4d, 0x3a, 0x57, 0x3f, 0x79, 0x6c, 0x8c, 0x2a, 0x68, 0xf3, 0x56, 0xbf,
    0xe5, 0xee, 0x6f, 0x82};

/* Validly signed (same session as KAT_AUTH) but out of range: delta = 0, and delta = 994
 * (7 + 994 = 1001 > CART_CAPACITY). Proves the range check runs even for authentic requests. */
static const uint8_t KAT_CONSUME_ZERO[18] DC_PROGMEM = {
    0x00, 0x00, 0xf9, 0x1b, 0x95, 0x86, 0x4a, 0x35, 0x3d, 0x27, 0xa5, 0xb9, 0x17, 0x97, 0xd1, 0xb1,
    0xe3, 0x3d};
static const uint8_t KAT_CONSUME_OVER[18] DC_PROGMEM = {
    0x03, 0xe2, 0xe9, 0x24, 0x07, 0x59, 0x71, 0xdf, 0xc3, 0xc1, 0x1a, 0x2d, 0xe7, 0xe1, 0xc3, 0xa8,
    0xf0, 0x5e};

static cart_ctx C;                 /* static: ~270 B, too big for comfort on a 2.5 KB stack */
static uint8_t resp[CART_RESP_MAX], rtype, rlen;
static uint32_t stored;
static uint8_t commit_ok;

static uint8_t commit(void *user, uint32_t v)
{
    (void)user;
    if (!commit_ok) return 0;
    stored = v;
    return 1;
}

static void req(uint8_t type, const uint8_t *p, uint8_t n)
{
    memset(resp, 0xEE, sizeof resp);
    rlen = cart_handle(&C, type, p, n, &rtype, resp);
}

static void expect_error(uint8_t code)
{
    TEST_ASSERT_EQUAL_HEX8(CART_T_ERROR, rtype);
    TEST_ASSERT_EQUAL_UINT8(1, rlen);
    TEST_ASSERT_EQUAL_HEX8(code, resp[0]);
}

static void challenge(void)
{
    uint8_t np[16];
    uint8_t i;
    for (i = 0; i < 16; i++) np[i] = i;
    req(CART_T_CHALLENGE, np, 16);
}

void setUp(void)
{
    uint8_t key[32];
    DC_MEMCPY_P(key, KEY, 32);
    stored = 7;
    commit_ok = 1;
    cart_init(&C, key, ID, 7, 1, commit, NULL);
    memset(key, 0, sizeof key);
}
void tearDown(void) { cart_wipe(&C); }

static void test_kat_full_exchange(void)
{
    uint8_t exp[44], m[18];
    challenge();
    DC_MEMCPY_P(exp, KAT_AUTH, 44);
    TEST_ASSERT_EQUAL_HEX8(CART_T_AUTH, rtype);
    TEST_ASSERT_EQUAL_UINT8(44, rlen);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(exp, resp, 44);

    DC_MEMCPY_P(m, KAT_CONSUME, 18);
    req(CART_T_CONSUME, m, 18);
    DC_MEMCPY_P(exp, KAT_ACK, 20);
    TEST_ASSERT_EQUAL_HEX8(CART_T_CONSUMED, rtype);
    TEST_ASSERT_EQUAL_UINT8(20, rlen);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(exp, resp, 20);
    TEST_ASSERT_EQUAL_UINT32(10, stored);
}

static void test_ping(void)
{
    req(CART_T_PING, NULL, 0);
    TEST_ASSERT_EQUAL_HEX8(CART_T_PONG, rtype);
    TEST_ASSERT_EQUAL_UINT8(9, rlen);
    TEST_ASSERT_EQUAL_UINT8(CART_PROTO_VERSION, resp[0]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ID, resp + 1, 8);
}

static void test_consume_without_challenge(void)
{
    uint8_t m[18];
    DC_MEMCPY_P(m, KAT_CONSUME, 18);
    req(CART_T_CONSUME, m, 18);
    expect_error(CART_E_NO_SESSION);
}

static void test_replayed_consume_rejected(void)
{
    uint8_t m[18];
    DC_MEMCPY_P(m, KAT_CONSUME, 18);
    challenge();
    req(CART_T_CONSUME, m, 18);
    TEST_ASSERT_EQUAL_HEX8(CART_T_CONSUMED, rtype);
    req(CART_T_CONSUME, m, 18);
    expect_error(CART_E_NO_SESSION);              /* Nk already spent */
    challenge();                                  /* same Np, but a NEW Nk */
    req(CART_T_CONSUME, m, 18);
    expect_error(CART_E_BAD_TAG);
    TEST_ASSERT_EQUAL_UINT32(10, stored);
}

static void test_wrong_tag_burns_nonce(void)
{
    uint8_t m[18];
    DC_MEMCPY_P(m, KAT_CONSUME, 18);
    challenge();
    m[17] ^= 1;
    req(CART_T_CONSUME, m, 18);
    expect_error(CART_E_BAD_TAG);
    m[17] ^= 1;                                   /* now correct, but the nonce is gone */
    req(CART_T_CONSUME, m, 18);
    expect_error(CART_E_NO_SESSION);
    TEST_ASSERT_EQUAL_UINT32(7, stored);
}

static void test_storage_failure_keeps_ram_and_flash_in_step(void)
{
    uint8_t m[18];
    DC_MEMCPY_P(m, KAT_CONSUME, 18);
    commit_ok = 0;
    challenge();
    req(CART_T_CONSUME, m, 18);
    expect_error(CART_E_STORAGE);
    TEST_ASSERT_EQUAL_UINT32(7, C.used);
    TEST_ASSERT_EQUAL_UINT32(7, stored);
}

static void signed_out_of_range(const uint8_t *vec)
{
    uint8_t m[18];
    DC_MEMCPY_P(m, vec, 18);
    challenge();
    req(CART_T_CONSUME, m, 18);
    expect_error(CART_E_RANGE);
    TEST_ASSERT_EQUAL_UINT32(7, stored);
    TEST_ASSERT_EQUAL_UINT32(7, C.used);
    setUp();                                       /* fresh context for the next vector */
}

static void test_authentic_but_out_of_range(void)
{
    signed_out_of_range(KAT_CONSUME_ZERO);
    signed_out_of_range(KAT_CONSUME_OVER);
}

static void test_length_checks(void)
{
    uint8_t z[20] = {0};
    req(CART_T_PING, z, 1);              expect_error(CART_E_BAD_LEN);
    req(CART_T_CHALLENGE, z, 15);        expect_error(CART_E_BAD_LEN);
    req(CART_T_CHALLENGE, z, 17);        expect_error(CART_E_BAD_LEN);
    req(CART_T_CONSUME, z, 19);          expect_error(CART_E_BAD_LEN);
    req(0x42, z, 0);                     expect_error(CART_E_UNKNOWN);
}

static void test_disabled_device_refuses_everything(void)
{
    cart_disable(&C);
    req(CART_T_PING, NULL, 0);
    expect_error(CART_E_SELFTEST);
    challenge();
    expect_error(CART_E_SELFTEST);
}

static void test_nonce_sequence_never_wraps(void)
{
    C.nonce_seq = 0xFFFFFFFFul;
    challenge();
    expect_error(CART_E_RANGE);
    TEST_ASSERT_EQUAL_UINT8(0, C.session);
}

static void test_counter_corrupted_above_capacity(void)
{
    C.used = CART_CAPACITY + 5;          /* must not underflow CART_CAPACITY - used */
    TEST_ASSERT_EQUAL_UINT8(0, C.session);
    challenge();
    TEST_ASSERT_EQUAL_HEX8(CART_T_AUTH, rtype);
}

#ifdef __AVR__
#include <avr/io.h>
#include <stdio.h>
/* Timer1 at clk/64: 1 tick = 64 CPU cycles, 16 bits -> up to 4.2 M cycles (0.5 s @ 8 MHz).
 * simavr is cycle-accurate, so this is the real chip's time minus interrupts. */
static void report(const char *what, uint16_t ticks)
{
    char line[72];
    uint32_t cyc = (uint32_t)ticks * 64u;
    snprintf(line, sizeof line, "%s: %lu cycles = %lu ms @ 8 MHz", what,
             (unsigned long)cyc, (unsigned long)(cyc / 8000u));
    TEST_MESSAGE(line);
}

static void test_avr_handshake_cycles(void)
{
    uint8_t m[18];
    uint16_t t;
    DC_MEMCPY_P(m, KAT_CONSUME, 18);
    TCCR1A = 0;
    TCNT1 = 0; TCCR1B = (1 << CS11) | (1 << CS10);
    challenge();
    t = TCNT1; TCCR1B = 0;
    TEST_ASSERT_EQUAL_HEX8(CART_T_AUTH, rtype);
    report("CHALLENGE->AUTH", t);
    TCNT1 = 0; TCCR1B = (1 << CS11) | (1 << CS10);
    req(CART_T_CONSUME, m, 18);
    t = TCNT1; TCCR1B = 0;
    TEST_ASSERT_EQUAL_HEX8(CART_T_CONSUMED, rtype);
    report("CONSUME->CONSUMED", t);
}
#endif

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_kat_full_exchange);
    RUN_TEST(test_ping);
    RUN_TEST(test_consume_without_challenge);
    RUN_TEST(test_replayed_consume_rejected);
    RUN_TEST(test_wrong_tag_burns_nonce);
    RUN_TEST(test_storage_failure_keeps_ram_and_flash_in_step);
    RUN_TEST(test_authentic_but_out_of_range);
    RUN_TEST(test_length_checks);
    RUN_TEST(test_disabled_device_refuses_everything);
    RUN_TEST(test_nonce_sequence_never_wraps);
    RUN_TEST(test_counter_corrupted_above_capacity);
#ifdef __AVR__
    RUN_TEST(test_avr_handshake_cycles);
#endif
    return UNITY_END();
}
