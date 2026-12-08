/* Unit tests for CRC-16 and the frame parser state machine (run under ASan/UBSan). */
#include <unity.h>
#include <stdlib.h>
#include <string.h>
#include "crc16.h"
#include "frame.h"

#ifdef __AVR__
#define FUZZ_BYTES 200000L
#else
#define FUZZ_BYTES 2000000L
#endif

static frame_parser P;
static uint32_t now;

void setUp(void) { fp_init(&P); now = 1000; }
void tearDown(void) {}

/* Feed a buffer, 1 ms per byte; return the last non-NONE result (or FP_NONE). */
static fp_result feed(const uint8_t *b, size_t n)
{
    fp_result last = FP_NONE, r;
    size_t i;
    for (i = 0; i < n; i++) {
        r = fp_feed(&P, b[i], now++);
        if (r != FP_NONE) last = r;
    }
    return last;
}

static void test_crc16_check_value(void)
{
    TEST_ASSERT_EQUAL_HEX16(0x29B1, crc16((const uint8_t *)"123456789", 9));
    TEST_ASSERT_EQUAL_HEX16(0xFFFF, crc16(NULL, 0));
}

static void test_roundtrip_all_lengths(void)
{
    uint8_t pl[FRAME_MAX_PAYLOAD], fr[FRAME_MAX_SIZE];
    unsigned len;
    for (len = 0; len <= FRAME_MAX_PAYLOAD; len++) {
        size_t n;
        unsigned i;
        for (i = 0; i < len; i++) pl[i] = (uint8_t)(0xA5 ^ i);   /* payload full of SOF-like bytes */
        n = frame_encode(0x42, pl, (uint8_t)len, fr, sizeof fr);
        TEST_ASSERT_EQUAL_UINT(len + FRAME_OVERHEAD, n);
        TEST_ASSERT_EQUAL(FP_FRAME, feed(fr, n));
        TEST_ASSERT_EQUAL_HEX8(0x42, P.type);
        TEST_ASSERT_EQUAL_UINT8(len, P.len);
        if (len) TEST_ASSERT_EQUAL_HEX8_ARRAY(pl, P.payload, len);
    }
    TEST_ASSERT_EQUAL_UINT16(FRAME_MAX_PAYLOAD + 1, P.stats.frames_ok);
}

static void test_encode_rejects_oversize(void)
{
    uint8_t pl[FRAME_MAX_PAYLOAD + 1] = {0}, fr[FRAME_MAX_SIZE + 1];
    TEST_ASSERT_EQUAL_UINT(0, frame_encode(1, pl, FRAME_MAX_PAYLOAD + 1, fr, sizeof fr));
    TEST_ASSERT_EQUAL_UINT(0, frame_encode(1, pl, 10, fr, 14));   /* output buffer too small */
}

static void test_bad_crc_rejected_then_resync(void)
{
    uint8_t fr[FRAME_MAX_SIZE], pl[4] = {1, 2, 3, 4};
    size_t n = frame_encode(0x01, pl, 4, fr, sizeof fr);
    size_t i;
    unsigned bit;
    /* flip every single bit of TYPE/LEN-free region (payload + CRC): always detected */
    for (i = 3; i < n; i++) {
        for (bit = 0; bit < 8; bit++) {
            fp_init(&P);
            fr[i] ^= (uint8_t)(1u << bit);
            TEST_ASSERT_EQUAL(FP_ERR_CRC, feed(fr, n));
            fr[i] ^= (uint8_t)(1u << bit);
        }
    }
    /* parser is immediately usable again */
    TEST_ASSERT_EQUAL(FP_FRAME, feed(fr, n));
}

static void test_oversized_len_rejected_without_buffering(void)
{
    uint8_t hdr[3] = {FRAME_SOF, 0x01, FRAME_MAX_PAYLOAD + 1};
    uint8_t junk[300];
    memset(junk, 0x00, sizeof junk);                   /* the "payload" an attacker hoped to overflow with */
    TEST_ASSERT_EQUAL(FP_ERR_LEN, feed(hdr, 3));
    TEST_ASSERT_EQUAL(FP_WAIT_SOF, P.st);
    TEST_ASSERT_EQUAL(FP_NONE, feed(junk, sizeof junk)); /* all dropped as garbage */
    TEST_ASSERT_EQUAL_UINT16(1, P.stats.err_len);
    hdr[2] = 0xFF;
    fp_init(&P);
    TEST_ASSERT_EQUAL(FP_ERR_LEN, feed(hdr, 3));
}

static void test_garbage_before_frame_is_skipped(void)
{
    uint8_t buf[64], pl[2] = {9, 9};
    size_t n;
    memcpy(buf, "\x00\xFF\x13\x37garbage", 11);
    n = frame_encode(0x07, pl, 2, buf + 11, sizeof buf - 11);
    TEST_ASSERT_EQUAL(FP_FRAME, feed(buf, 11 + n));
    TEST_ASSERT_EQUAL_UINT16(11, P.stats.bytes_dropped);
}

static void test_truncated_frame_times_out(void)
{
    uint8_t fr[FRAME_MAX_SIZE], pl[10] = {0};
    size_t n = frame_encode(0x01, pl, 10, fr, sizeof fr);
    TEST_ASSERT_EQUAL(FP_NONE, feed(fr, 6));          /* sender dies mid-frame */
    TEST_ASSERT_EQUAL(FP_PAYLOAD, P.st);
    TEST_ASSERT_FALSE(fp_poll(&P, now + FRAME_TIMEOUT_MS - 1)); /* not yet */
    TEST_ASSERT_TRUE(fp_poll(&P, now + FRAME_TIMEOUT_MS + 1));  /* abandoned */
    TEST_ASSERT_EQUAL(FP_WAIT_SOF, P.st);
    now += 100;
    TEST_ASSERT_EQUAL(FP_FRAME, feed(fr, n));          /* next full frame is clean */
    TEST_ASSERT_EQUAL_UINT16(1, P.stats.err_timeout);
}

static void test_late_byte_starts_fresh_even_without_poll(void)
{
    uint8_t fr[FRAME_MAX_SIZE], pl[3] = {1, 2, 3};
    size_t n = frame_encode(0x01, pl, 3, fr, sizeof fr);
    feed(fr, 4);                     /* half a frame */
    now += FRAME_TIMEOUT_MS + 5;     /* long gap, nobody called fp_poll */
    TEST_ASSERT_EQUAL(FP_FRAME, feed(fr, n));
}

static void test_timeout_survives_clock_wrap(void)
{
    uint8_t fr[FRAME_MAX_SIZE], pl[3] = {1, 2, 3};
    size_t n = frame_encode(0x01, pl, 3, fr, sizeof fr);
    now = 0xFFFFFFF0u;               /* millis() wraps after 49.7 days */
    TEST_ASSERT_EQUAL(FP_FRAME, feed(fr, n));   /* spans the wrap with 1 ms gaps */
}

static void test_random_fuzz_never_breaks_invariants(void)
{
    uint8_t b;
    long i;
    srand(12345);
    for (i = 0; i < FUZZ_BYTES; i++) {
        int r = rand();
        /* bias toward interesting bytes so we reach deep states often */
        b = (r & 7) == 0 ? FRAME_SOF : (r & 7) == 1 ? (uint8_t)(r >> 8) % 70 : (uint8_t)(r >> 8);
        now += (r & 0x3F00) == 0 ? 60 : 1;        /* occasional timeout */
        fp_feed(&P, b, now);
        TEST_ASSERT_TRUE(P.len <= FRAME_MAX_PAYLOAD);
        TEST_ASSERT_TRUE(P.idx <= P.len);
        TEST_ASSERT_TRUE(P.st <= FP_CRC_LO);
    }
    /* prove the fuzzer actually reached every error path, not just WAIT_SOF */
    TEST_ASSERT_TRUE(P.stats.err_crc > 0);
    TEST_ASSERT_TRUE(P.stats.err_len > 0);
    TEST_ASSERT_TRUE(P.stats.err_timeout > 0);
}

static void test_corrupted_state_recovers(void)
{
    P.st = (fp_state)99;             /* e.g. a cosmic-ray bit flip in RAM */
    TEST_ASSERT_EQUAL(FP_NONE, fp_feed(&P, 0x00, now++));
    TEST_ASSERT_EQUAL(FP_WAIT_SOF, P.st);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_crc16_check_value);
    RUN_TEST(test_roundtrip_all_lengths);
    RUN_TEST(test_encode_rejects_oversize);
    RUN_TEST(test_bad_crc_rejected_then_resync);
    RUN_TEST(test_oversized_len_rejected_without_buffering);
    RUN_TEST(test_garbage_before_frame_is_skipped);
    RUN_TEST(test_truncated_frame_times_out);
    RUN_TEST(test_late_byte_starts_fresh_even_without_poll);
    RUN_TEST(test_timeout_survives_clock_wrap);
    RUN_TEST(test_random_fuzz_never_breaks_invariants);
    RUN_TEST(test_corrupted_state_recovers);
    return UNITY_END();
}
