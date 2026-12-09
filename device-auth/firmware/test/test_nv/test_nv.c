/* Unit tests for persistent storage (nv.c): identity block and the counter ring.
 * Power-cut harness and invariants: see ../fake_ee.h. Runs on the host (ASan/UBSan) and as
 * AVR code in simavr. Split from test_device so each AVR binary fits in 2.5 KB of RAM. */
#define FAKE_EE_RING_KEY
#include "../fake_ee.h"

#define S (D.nv)   /* borrow the device's store: one fewer 78-byte static */

/* ---- identity block --------------------------------------------------------------- */

static void test_identity_blank_ok_corrupt(void)
{
    uint8_t id[8], key[32], k[32];
    TEST_ASSERT_EQUAL_UINT8(NV_ID_BLANK, nv_read_identity(&OPS, id, key));
    DC_MEMCPY_P(k, KEY, 32);
    TEST_ASSERT_TRUE(nv_write_identity(&OPS, ID, k));
    TEST_ASSERT_EQUAL_UINT8(NV_ID_OK, nv_read_identity(&OPS, id, key));
    TEST_ASSERT_EQUAL_MEMORY(ID, id, 8);
    TEST_ASSERT_EQUAL_MEMORY(k, key, 32);
    raw_set(20, raw_get(20) ^ 0x01);                          /* one bit of the key flips */
    TEST_ASSERT_EQUAL_UINT8(NV_ID_CORRUPT, nv_read_identity(&OPS, id, key));
    TEST_ASSERT_EACH_EQUAL_HEX8(0, key, 32);  /* nothing half-valid leaks out */
}

/* ---- counter ring ----------------------------------------------------------------- */

static void test_empty_ring_fails_closed(void)
{
    TEST_ASSERT_FALSE(nv_open(&S, &OPS, &KS));
}

static void test_format_then_append_wraps_ring(void)
{
    uint32_t i;
    TEST_ASSERT_TRUE(nv_format(&S, &OPS, &KS, 0, 0));
    for (i = 1; i <= 3u * NV_SLOTS + 2u; i++) TEST_ASSERT_TRUE(nv_write(&S, i, 7));
    TEST_ASSERT_TRUE(nv_open(&S, &OPS, &KS));
    TEST_ASSERT_EQUAL_UINT32(3u * NV_SLOTS + 2u, S.used);
    TEST_ASSERT_EQUAL_UINT32(7, S.boot);
    TEST_ASSERT_EQUAL_UINT32(3u * NV_SLOTS + 3u, S.seq);
}

/* The core power-loss property, at every byte of a commit, with and without a torn byte. */
static void test_power_cut_at_every_byte_of_a_commit(void)
{
    int32_t cut;
    uint8_t t, ok;
    TEST_ASSERT_TRUE(nv_format(&S, &OPS, &KS, 0, 0));
    TEST_ASSERT_TRUE(nv_write(&S, 5, 1));
    snap_save();
    for (t = 0; t < 2; t++) {
        for (cut = 1; cut <= (int32_t)NV_REC_LEN + 1; cut++) {
            snap_restore();
            TEST_ASSERT_TRUE(nv_open(&S, &OPS, &KS));
            tear = t;
            garbage_on_cut = 0xA5;
            budget = cut;
            ok = nv_write(&S, 6, 1);
            power_ok();
            TEST_ASSERT_TRUE(nv_open(&S, &OPS, &KS));          /* "reboot" */
            TEST_ASSERT_TRUE(S.used == 5 || S.used == 6);
            if (ok) TEST_ASSERT_EQUAL_UINT32(6, S.used);         /* acknowledged = durable */
            if (cut <= (int32_t)NV_REC_LEN) TEST_ASSERT_FALSE(ok);
            TEST_ASSERT_TRUE(nv_write(&S, S.used + 1, 1));       /* and it keeps working */
            TEST_ASSERT_TRUE(nv_open(&S, &OPS, &KS));
        }
    }
}

static void test_tampered_newest_record_is_never_used(void)
{
    uint16_t a;
    TEST_ASSERT_TRUE(nv_format(&S, &OPS, &KS, 0, 0));
    TEST_ASSERT_TRUE(nv_write(&S, 40, 1));               /* seq 2, slot 2 */
    a = NV_RING_ADDR + 2u * NV_SLOT_SIZE + 7u;            /* low byte of `used` */
    raw_set(a, 0);                                        /* "refill": 40 -> 0 */
    TEST_ASSERT_TRUE(nv_open(&S, &OPS, &KS));
    /* The edited record fails its MAC; the older genuine record (used 0) is what remains.
     * This IS a one-step rollback: see README "Known limits". The edited value itself is
     * never accepted, and no MAC-only design can do better without monotonic hardware. */
    TEST_ASSERT_EQUAL_UINT32(0, S.used);
    TEST_ASSERT_EQUAL_UINT32(1, S.seq);
}

static void test_record_moved_or_from_other_key_rejected(void)
{
    uint8_t key2[32];
    hmac_sha256_key ks2;
    TEST_ASSERT_TRUE(nv_format(&S, &OPS, &KS, 0, 0));
    /* copy slot 1 into slot 2 with seq rewritten to 2: tag binds slot and seq */
    raw_copy(NV_RING_ADDR + 2u * NV_SLOT_SIZE, NV_RING_ADDR + NV_SLOT_SIZE, NV_REC_LEN);
    raw_set(NV_RING_ADDR + 2u * NV_SLOT_SIZE + 3u, 2);
    TEST_ASSERT_TRUE(nv_open(&S, &OPS, &KS));
    TEST_ASSERT_EQUAL_UINT32(1, S.seq);
    /* a ring written under another cartridge's key verifies under nobody else's */
    memset(key2, 0x42, sizeof key2);
    cart_kdf(&ks2, key2, CART_KEY_STORE);
    TEST_ASSERT_FALSE(nv_open(&S, &OPS, &ks2));
}

static void test_worn_cell_reported_and_state_unchanged(void)
{
    TEST_ASSERT_TRUE(nv_format(&S, &OPS, &KS, 0, 0));
    stuck_addr = NV_RING_ADDR + 2u * NV_SLOT_SIZE + 20u;  /* inside the next record's tag */
    TEST_ASSERT_FALSE(nv_write(&S, 9, 1));               /* read-back catches it */
    TEST_ASSERT_EQUAL_UINT32(0, S.used);
    TEST_ASSERT_EQUAL_UINT32(1, S.seq);
    TEST_ASSERT_TRUE(nv_open(&S, &OPS, &KS));
    TEST_ASSERT_EQUAL_UINT32(0, S.used);
}

static void test_format_twice_cannot_resurrect_old_records(void)
{
    uint8_t i;
    TEST_ASSERT_TRUE(nv_format(&S, &OPS, &KS, 0, 0));
    for (i = 0; i < 5; i++) TEST_ASSERT_TRUE(nv_write(&S, 100u + i, 1));
    TEST_ASSERT_TRUE(nv_format(&S, &OPS, &KS, 0, 0));
    TEST_ASSERT_TRUE(nv_format(&S, &OPS, &KS, 0, 0));
    TEST_ASSERT_TRUE(nv_open(&S, &OPS, &KS));
    TEST_ASSERT_EQUAL_UINT32(1, S.seq);
    TEST_ASSERT_EQUAL_UINT32(0, S.used);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_identity_blank_ok_corrupt);
    RUN_TEST(test_empty_ring_fails_closed);
    RUN_TEST(test_format_then_append_wraps_ring);
    RUN_TEST(test_power_cut_at_every_byte_of_a_commit);
    RUN_TEST(test_tampered_newest_record_is_never_used);
    RUN_TEST(test_record_moved_or_from_other_key_rejected);
    RUN_TEST(test_worn_cell_reported_and_state_unchanged);
    RUN_TEST(test_format_twice_cannot_resurrect_old_records);
    return UNITY_END();
}
