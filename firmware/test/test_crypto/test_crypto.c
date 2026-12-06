/* Unit tests for SHA-256 (FIPS 180-4) and HMAC-SHA-256 (RFC 4231), run on the host. */
#include <unity.h>
#include <stdio.h>
#include <string.h>
#include "sha256.h"
#include "hmac.h"
#include "util.h"

void setUp(void) {}
void tearDown(void) {}

static void hex2bin(const char *hex, uint8_t *out, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        unsigned v;
        sscanf(hex + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static void check_sha(const uint8_t *msg, size_t len, const char *hex)
{
    uint8_t exp[32], got[32];
    hex2bin(hex, exp, 32);
    sha256(msg, len, got);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(exp, got, 32);
}

/* ---- FIPS 180-4 / NIST CSRC example vectors ---- */
static void test_sha256_empty(void)
{
    check_sha((const uint8_t *)"", 0,
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}
static void test_sha256_abc(void)
{
    check_sha((const uint8_t *)"abc", 3,
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}
static void test_sha256_two_blocks(void)
{
    const char *m = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"; /* 448 bits */
    check_sha((const uint8_t *)m, strlen(m),
              "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
}
static void test_sha256_million_a(void)
{
    uint8_t chunk[1000], exp[32], got[32];
    sha256_ctx c;
    int i;
    memset(chunk, 'a', sizeof chunk);
    sha256_init(&c);
    for (i = 0; i < 1000; i++) sha256_update(&c, chunk, sizeof chunk);
    sha256_final(&c, got);
    hex2bin("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0", exp, 32);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(exp, got, 32);
}

/* Padding edge cases: lengths 55/56/63/64/65 cross the "is there room for the length" line.
 * Feeding byte-by-byte must equal one-shot for every split. */
static void test_sha256_incremental_equals_oneshot(void)
{
    uint8_t msg[200], a[32], b[32];
    size_t len, split;
    for (len = 0; len < sizeof msg; len++) msg[len] = (uint8_t)(len * 7 + 3);
    for (len = 0; len <= 130; len++) {
        sha256(msg, len, a);
        for (split = 0; split <= len; split++) {
            sha256_ctx c;
            sha256_init(&c);
            sha256_update(&c, msg, split);
            sha256_update(&c, msg + split, len - split);
            sha256_final(&c, b);
            TEST_ASSERT_EQUAL_HEX8_ARRAY(a, b, 32);
        }
    }
}

/* ---- RFC 4231 §4.2-4.8: HMAC-SHA-256 test cases 1-7 ---- */
typedef struct { const char *key_hex; size_t key_len; uint8_t key_fill; const char *data;
                 const char *data_hex; size_t data_len; uint8_t data_fill;
                 const char *mac_hex; size_t mac_len; } rfc4231_case;

static void run_case(const rfc4231_case *tc)
{
    uint8_t key[131], data[160], exp[32], got[32];
    if (tc->key_hex) hex2bin(tc->key_hex, key, tc->key_len); else memset(key, tc->key_fill, tc->key_len);
    if (tc->data) memcpy(data, tc->data, tc->data_len);
    else memset(data, tc->data_fill, tc->data_len);
    hex2bin(tc->mac_hex, exp, tc->mac_len);
    hmac_sha256(key, tc->key_len, data, tc->data_len, got);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(exp, got, tc->mac_len);  /* TC5: compare left-most 128 bits */
}

static void test_rfc4231_tc1(void)
{
    rfc4231_case tc = { NULL, 20, 0x0b, "Hi There", NULL, 8, 0,
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", 32 };
    run_case(&tc);
}
static void test_rfc4231_tc2(void)  /* key shorter than the output */
{
    rfc4231_case tc = { "4a656665", 4, 0, "what do ya want for nothing?", NULL, 28, 0,
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", 32 };
    run_case(&tc);
}
static void test_rfc4231_tc3(void)
{
    rfc4231_case tc = { NULL, 20, 0xaa, NULL, NULL, 50, 0xdd,
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe", 32 };
    run_case(&tc);
}
static void test_rfc4231_tc4(void)
{
    rfc4231_case tc = { "0102030405060708090a0b0c0d0e0f10111213141516171819", 25, 0, NULL, NULL, 50, 0xcd,
        "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b", 32 };
    run_case(&tc);
}
static void test_rfc4231_tc5_truncated(void)
{
    rfc4231_case tc = { NULL, 20, 0x0c, "Test With Truncation", NULL, 20, 0,
        "a3b6167473100ee06e0c796c2955552b", 16 };
    run_case(&tc);
}
static void test_rfc4231_tc6_long_key(void)  /* 131-byte key > block size: hashed first */
{
    const char *d = "Test Using Larger Than Block-Size Key - Hash Key First";
    rfc4231_case tc = { NULL, 131, 0xaa, d, NULL, 54, 0,
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54", 32 };
    run_case(&tc);
}
static void test_rfc4231_tc7_long_key_long_data(void)
{
    const char *d = "This is a test using a larger than block-size key and a larger than block-size "
                    "data. The key needs to be hashed before being used by the HMAC algorithm.";
    rfc4231_case tc = { NULL, 131, 0xaa, d, NULL, 152, 0,
        "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2", 32 };
    TEST_ASSERT_EQUAL_UINT(152, strlen(d));
    run_case(&tc);
}

/* The precomputed-midstate path used on the device must equal the one-shot path. */
static void test_hmac_prepared_key_reuse(void)
{
    const uint8_t key[] = "Jefe";
    const uint8_t msg[] = "what do ya want for nothing?";
    uint8_t a[32], b[32];
    hmac_sha256_key k;
    hmac_sha256_ctx c;
    int round;
    hmac_sha256(key, 4, msg, 28, a);
    hmac_sha256_prepare(&k, key, 4);
    for (round = 0; round < 3; round++) {     /* key state must survive repeated use */
        hmac_sha256_start(&c, &k);
        hmac_sha256_update(&c, msg, 10);
        hmac_sha256_update(&c, msg + 10, 18);
        hmac_sha256_finish(&c, b);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(a, b, 32);
    }
}

static void test_ct_equal(void)
{
    uint8_t a[32], b[32];
    int i;
    memset(a, 0x5a, 32); memcpy(b, a, 32);
    TEST_ASSERT_EQUAL_UINT8(1, dc_ct_equal(a, b, 32));
    TEST_ASSERT_EQUAL_UINT8(1, dc_ct_equal(a, b, 0));
    for (i = 0; i < 32; i++) {                 /* a single flipped bit anywhere is caught */
        b[i] ^= 0x01; TEST_ASSERT_EQUAL_UINT8(0, dc_ct_equal(a, b, 32)); b[i] ^= 0x01;
        b[i] ^= 0x80; TEST_ASSERT_EQUAL_UINT8(0, dc_ct_equal(a, b, 32)); b[i] ^= 0x80;
    }
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_sha256_empty);
    RUN_TEST(test_sha256_abc);
    RUN_TEST(test_sha256_two_blocks);
    RUN_TEST(test_sha256_million_a);
    RUN_TEST(test_sha256_incremental_equals_oneshot);
    RUN_TEST(test_rfc4231_tc1);
    RUN_TEST(test_rfc4231_tc2);
    RUN_TEST(test_rfc4231_tc3);
    RUN_TEST(test_rfc4231_tc4);
    RUN_TEST(test_rfc4231_tc5_truncated);
    RUN_TEST(test_rfc4231_tc6_long_key);
    RUN_TEST(test_rfc4231_tc7_long_key_long_data);
    RUN_TEST(test_hmac_prepared_key_reuse);
    RUN_TEST(test_ct_equal);
    return UNITY_END();
}
