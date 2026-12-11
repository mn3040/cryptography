/* Unit tests for the flash storage backend (nv_flash.c, -DDC_NV_FLASH): identity sector and
 * the append-only counter log. Harness: ../fake_flash.h (power cuts at every programmed
 * byte and inside every erase; programming a page that is not blank fails the test).
 * Runs on the host under ASan/UBSan: pio test -e native_flash */
#include "../fake_flash.h"

#define S (D.nv)

static uint32_t page_addr(uint16_t p) { return NVF_LOG_OFF + (uint32_t)p * NVF_PAGE_SIZE; }

/* Commit until the next commit will be the one that writes `page` (0..NVF_PAGES-1). */
static void advance_to(uint16_t page)
{
    while ((uint16_t)((S.page + 1u) % NVF_PAGES) != page) TEST_ASSERT_TRUE(nv_write(&S, S.used + 1u, S.boot));
}

/* ---- identity sector -------------------------------------------------------------- */

static void test_identity_blank_ok_corrupt(void)
{
    uint8_t id[8], key[32];
    TEST_ASSERT_EQUAL_UINT8(NV_ID_BLANK, nv_read_identity(&OPS, id, key));
    TEST_ASSERT_TRUE(nv_write_identity(&OPS, ID, KEY));
    TEST_ASSERT_EQUAL_UINT8(NV_ID_OK, nv_read_identity(&OPS, id, key));
    TEST_ASSERT_EQUAL_MEMORY(ID, id, 8);
    TEST_ASSERT_EQUAL_MEMORY(KEY, key, 32);
    raw[NVF_ID_OFF + 20] ^= 0x01;                             /* one bit of the key flips */
    TEST_ASSERT_EQUAL_UINT8(NV_ID_CORRUPT, nv_read_identity(&OPS, id, key));
    TEST_ASSERT_EACH_EQUAL_HEX8(0, key, 32);
    TEST_ASSERT_TRUE(nv_write_identity(&OPS, ID, KEY));      /* rewrite erases first */
    TEST_ASSERT_EQUAL_UINT8(NV_ID_OK, nv_read_identity(&OPS, id, key));
}

static void test_identity_power_cut_never_half_valid(void)
{
    uint8_t id[8], key[32], r;
    int32_t cut;
    for (cut = 1; cut <= (int32_t)NV_ID_LEN + 2; cut++) {
        raw_fill(0, 0xFF, NVF_SIZE);
        tear = (uint8_t)(cut & 1);
        garbage_on_cut = 0x3C;
        budget = cut;
        r = nv_write_identity(&OPS, ID, KEY);
        power_ok();
        if (r) TEST_ASSERT_EQUAL_UINT8(NV_ID_OK, nv_read_identity(&OPS, id, key));
        if (nv_read_identity(&OPS, id, key) == NV_ID_OK) TEST_ASSERT_EQUAL_MEMORY(KEY, key, 32);
        else TEST_ASSERT_EACH_EQUAL_HEX8(0, key, 32);
    }
}

/* ---- counter log ------------------------------------------------------------------ */

static void test_empty_log_fails_closed(void)
{
    TEST_ASSERT_FALSE(nv_open(&S, &OPS, &KS));
}

static void test_record_layout(void)
{
    TEST_ASSERT_TRUE(nv_format(&S, &OPS, &KS, 0, 0));
    TEST_ASSERT_TRUE(nv_write(&S, 7, 1));
    TEST_ASSERT_EQUAL_UINT16(1, S.page);
    TEST_ASSERT_EQUAL_HEX8(2, raw[page_addr(1) + 3]);         /* seq 2, big endian */
    TEST_ASSERT_EQUAL_HEX8(7, raw[page_addr(1) + 7]);         /* used 7 */
    TEST_ASSERT_EQUAL_HEX8(1, raw[page_addr(1) + 11]);        /* boot 1 */
    TEST_ASSERT_EACH_EQUAL_HEX8(0xFF, raw + page_addr(1) + NV_REC_LEN, NVF_PAGE_SIZE - NV_REC_LEN);
    TEST_ASSERT_EACH_EQUAL_HEX8(0xFF, raw + page_addr(2), NVF_PAGE_SIZE);
}

/* Several laps of the log: every sector erased and reused, reopened after every commit. */
static void test_append_wraps_the_log_many_times(void)
{
    uint32_t i, n = 3u * NVF_PAGES + 5u;
    TEST_ASSERT_TRUE(nv_format(&S, &OPS, &KS, 0, 0));
    n_erases = 0;
    for (i = 1; i <= n; i++) {
        TEST_ASSERT_TRUE(nv_write(&S, i, 7));
        TEST_ASSERT_TRUE(nv_open(&S, &OPS, &KS));
        TEST_ASSERT_EQUAL_UINT32(i, S.used);
        TEST_ASSERT_EQUAL_UINT32(i + 1u, S.seq);
        TEST_ASSERT_EQUAL_UINT16(i % NVF_PAGES, S.page);
    }
    /* one erase per sector entered: wear is spread evenly */
    TEST_ASSERT_EQUAL_UINT32(n / NVF_PAGES_PER_SECTOR, n_erases);
}

/* The core power-loss property: a cut at every unit of a commit (every programmed byte, and
 * the sector erase when the commit enters a new sector), with and without torn data, at a
 * commit inside a sector, at one that enters the next sector, and at the wrap to page 0. */
static void test_power_cut_at_every_unit_of_a_commit(void)
{
    static const uint16_t targets[] = {5, NVF_PAGES_PER_SECTOR, 2u * NVF_PAGES_PER_SECTOR + 1u, 0};
    uint8_t ti, t, ok;
    int32_t cut, total;
    uint32_t before;

    for (ti = 0; ti < sizeof targets / sizeof targets[0]; ti++) {
        setUp();
        TEST_ASSERT_TRUE(nv_format(&S, &OPS, &KS, 0, 0));
        if (targets[ti] == 0) advance_to(NVF_PAGES - 1u);   /* fill the log once */
        advance_to(targets[ti]);
        before = S.used;
        snap_save();
        n_units = 0;
        TEST_ASSERT_TRUE(nv_write(&S, before + 1u, S.boot));
        total = (int32_t)n_units;
        for (t = 0; t < 2; t++) {
            for (cut = 1; cut <= total + 1; cut++) {
                snap_restore();
                TEST_ASSERT_TRUE(nv_open(&S, &OPS, &KS));
                tear = t;
                garbage_on_cut = (uint8_t)(0xA5 ^ cut);
                budget = cut;
                ok = nv_write(&S, before + 1u, S.boot);
                power_ok();
                TEST_ASSERT_TRUE(nv_open(&S, &OPS, &KS));             /* "reboot" */
                TEST_ASSERT_TRUE(S.used == before || S.used == before + 1u);
                if (ok) TEST_ASSERT_EQUAL_UINT32(before + 1u, S.used); /* acked = durable */
                if (cut <= total) TEST_ASSERT_FALSE(ok);
                /* and it keeps working: two more commits, past any torn page */
                TEST_ASSERT_TRUE(nv_write(&S, S.used + 1u, S.boot));
                TEST_ASSERT_TRUE(nv_write(&S, S.used + 1u, S.boot));
                TEST_ASSERT_TRUE(nv_open(&S, &OPS, &KS));
            }
        }
    }
}

/* Power keeps failing: random cuts over thousands of commits, a reboot after each. The
 * counter never goes back, never skips, and the store always opens. */
static void test_random_power_cuts_over_many_laps(void)
{
    uint32_t rng = 12345u, expect = 0, i;
    uint8_t ok;
    TEST_ASSERT_TRUE(nv_format(&S, &OPS, &KS, 0, 0));
    for (i = 0; i < 3000u; i++) {
        rng = rng * 1103515245u + 12345u;
        tear = (uint8_t)((rng >> 16) & 1u);
        garbage_on_cut = (uint8_t)(rng >> 8);
        budget = (int32_t)((rng >> 20) % 40u) + 1;               /* cut within ~40 units */
        if ((rng >> 28) & 1u) budget = -1;                       /* or no cut at all */
        ok = nv_write(&S, expect + 1u, 1);
        power_ok();
        TEST_ASSERT_TRUE(nv_open(&S, &OPS, &KS));
        TEST_ASSERT_TRUE(S.used == expect || S.used == expect + 1u);
        if (ok) TEST_ASSERT_EQUAL_UINT32(expect + 1u, S.used);
        expect = S.used;
    }
    TEST_ASSERT_GREATER_THAN_UINT32(1000u, expect);              /* most commits landed */
}

static void test_tampered_newest_record_is_never_used(void)
{
    TEST_ASSERT_TRUE(nv_format(&S, &OPS, &KS, 0, 0));
    TEST_ASSERT_TRUE(nv_write(&S, 40, 1));                       /* seq 2, page 1 */
    raw[page_addr(1) + 7] = 0;                                   /* "refill" 40 -> 0 (bits 1->0) */
    TEST_ASSERT_TRUE(nv_open(&S, &OPS, &KS));
    /* the edited record fails its MAC; the previous genuine one remains (known limit) */
    TEST_ASSERT_EQUAL_UINT32(0, S.used);
    TEST_ASSERT_EQUAL_UINT32(1, S.seq);
}

static void test_record_moved_or_from_other_key_rejected(void)
{
    uint8_t key2[32];
    hmac_sha256_key ks2;
    TEST_ASSERT_TRUE(nv_format(&S, &OPS, &KS, 0, 0));
    /* copy page 0's record to page 5 with seq 9: the tag binds page and seq */
    memcpy(raw + page_addr(5), raw + page_addr(0), NV_REC_LEN);
    raw[page_addr(5) + 3] = 9;
    TEST_ASSERT_TRUE(nv_open(&S, &OPS, &KS));
    TEST_ASSERT_EQUAL_UINT32(1, S.seq);
    TEST_ASSERT_EQUAL_UINT16(0, S.page);
    memset(key2, 0x42, sizeof key2);
    cart_kdf(&ks2, key2, CART_KEY_STORE);
    TEST_ASSERT_FALSE(nv_open(&S, &OPS, &ks2));
}

/* A worn page: the program does not stick. Read-back catches it and the commit moves on to
 * the next page; the bad page is never trusted. */
static void test_worn_page_is_skipped(void)
{
    TEST_ASSERT_TRUE(nv_format(&S, &OPS, &KS, 0, 0));
    worn[1] = 1;
    TEST_ASSERT_TRUE(nv_write(&S, 9, 1));
    TEST_ASSERT_EQUAL_UINT16(2, S.page);
    TEST_ASSERT_TRUE(nv_open(&S, &OPS, &KS));
    TEST_ASSERT_EQUAL_UINT32(9, S.used);
    TEST_ASSERT_EQUAL_UINT16(2, S.page);
}

/* NVF_MAX_TRIES worn pages in a row: the commit reports failure and changes nothing. */
static void test_commit_gives_up_and_state_unchanged(void)
{
    uint16_t p;
    TEST_ASSERT_TRUE(nv_format(&S, &OPS, &KS, 0, 0));
    for (p = 1; p <= NVF_MAX_TRIES; p++) worn[p] = 1;
    TEST_ASSERT_FALSE(nv_write(&S, 9, 1));
    TEST_ASSERT_EQUAL_UINT32(0, S.used);
    TEST_ASSERT_EQUAL_UINT32(1, S.seq);
    TEST_ASSERT_TRUE(nv_open(&S, &OPS, &KS));
    TEST_ASSERT_EQUAL_UINT32(0, S.used);
}

/* Regression: a run of torn pages (one per power cut during a commit) must not brick the
 * log. The first version gave up after NVF_MAX_TRIES non-blank pages, so three cuts in a row
 * made every later commit fail with ERROR STORAGE. */
static void test_long_run_of_torn_pages_is_skipped(void)
{
    uint16_t p;
    TEST_ASSERT_TRUE(nv_format(&S, &OPS, &KS, 0, 0));
    for (p = 1; p <= NVF_PAGES_PER_SECTOR + 4u; p++) raw[page_addr(p) + 5] = 0x00;  /* torn */
    TEST_ASSERT_TRUE(nv_write(&S, 9, 1));          /* skips 15, erases sector 1, page 16 */
    TEST_ASSERT_EQUAL_UINT16(NVF_PAGES_PER_SECTOR, S.page);
    TEST_ASSERT_TRUE(nv_open(&S, &OPS, &KS));
    TEST_ASSERT_EQUAL_UINT32(9, S.used);
}

static void test_consecutive_power_cuts_never_brick_the_log(void)
{
    uint8_t i;
    TEST_ASSERT_TRUE(nv_format(&S, &OPS, &KS, 0, 0));
    for (i = 0; i < 40; i++) {              /* 40 commits in a row, each cut mid-record */
        tear = 1;
        garbage_on_cut = 0x11;
        budget = 10;
        TEST_ASSERT_FALSE(nv_write(&S, 5, 1));
        power_ok();
        TEST_ASSERT_TRUE(nv_open(&S, &OPS, &KS));
        TEST_ASSERT_EQUAL_UINT32(0, S.used);
    }
    TEST_ASSERT_TRUE(nv_write(&S, 5, 1));    /* power is good again: it just works */
    TEST_ASSERT_TRUE(nv_open(&S, &OPS, &KS));
    TEST_ASSERT_EQUAL_UINT32(5, S.used);
}

/* The sector holding the newest record is never erased, even when every later page of the
 * log is unusable. */
static void test_never_erases_the_newest_records_sector(void)
{
    TEST_ASSERT_TRUE(nv_format(&S, &OPS, &KS, 0, 0));
    advance_to(NVF_PAGES_PER_SECTOR - 1u);                       /* newest at page 14 */
    TEST_ASSERT_TRUE(nv_write(&S, S.used + 1u, 1));              /* page 15 */
    n_erases = 0;
    TEST_ASSERT_TRUE(nv_write(&S, S.used + 1u, 1));              /* page 16: erases sector 1 */
    TEST_ASSERT_EQUAL_UINT32(1, n_erases);
    TEST_ASSERT_EQUAL_UINT16(NVF_PAGES_PER_SECTOR, S.page);
    TEST_ASSERT_TRUE(nv_open(&S, &OPS, &KS));
    TEST_ASSERT_EQUAL_UINT16(NVF_PAGES_PER_SECTOR, S.page);
}

static void test_format_cannot_resurrect_old_records(void)
{
    uint8_t i;
    TEST_ASSERT_TRUE(nv_format(&S, &OPS, &KS, 0, 0));
    for (i = 0; i < 40; i++) TEST_ASSERT_TRUE(nv_write(&S, 100u + i, 1));   /* spans 3 sectors */
    TEST_ASSERT_TRUE(nv_format(&S, &OPS, &KS, 0, 0));
    TEST_ASSERT_TRUE(nv_open(&S, &OPS, &KS));
    TEST_ASSERT_EQUAL_UINT32(1, S.seq);
    TEST_ASSERT_EQUAL_UINT32(0, S.used);
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_identity_blank_ok_corrupt);
    RUN_TEST(test_identity_power_cut_never_half_valid);
    RUN_TEST(test_empty_log_fails_closed);
    RUN_TEST(test_record_layout);
    RUN_TEST(test_append_wraps_the_log_many_times);
    RUN_TEST(test_power_cut_at_every_unit_of_a_commit);
    RUN_TEST(test_random_power_cuts_over_many_laps);
    RUN_TEST(test_tampered_newest_record_is_never_used);
    RUN_TEST(test_record_moved_or_from_other_key_rejected);
    RUN_TEST(test_worn_page_is_skipped);
    RUN_TEST(test_commit_gives_up_and_state_unchanged);
    RUN_TEST(test_long_run_of_torn_pages_is_skipped);
    RUN_TEST(test_consecutive_power_cuts_never_brick_the_log);
    RUN_TEST(test_never_erases_the_newest_records_sector);
    RUN_TEST(test_format_cannot_resurrect_old_records);
    return UNITY_END();
}
