/* Unit tests for persistent storage (nv.c) and the device layer (device.c).
 *
 * The EEPROM is a RAM array behind nv_ops that can "lose power": after `budget` byte writes,
 * every later write is dropped, and the byte being written when power died can be left
 * half-programmed (garbage). Each test cuts power at EVERY byte of an operation, "reboots"
 * (runs the boot path again on what is left in the array) and checks the invariants:
 *   - the counter is the old value or the new one, never anything else;
 *   - if the device acknowledged a CONSUME, the new value survived;
 *   - no boot count (nonce input) is ever handed out twice;
 *   - provisioning is all-or-nothing.
 * Runs on the host (ASan/UBSan) and as AVR code in simavr. */
#include <unity.h>
#include <string.h>
#include "device.h"
#include "util.h"

#define EE_SIZE (NV_RING_ADDR + NV_SLOTS * NV_SLOT_SIZE)   /* 320: all that nv.c uses */

static uint8_t ee[EE_SIZE];
static uint8_t snapshot[EE_SIZE];  /* static: 2 x 320 B would not fit on the AVR stack */
static int32_t budget;          /* byte writes left before "power fails"; -1 = unlimited */
static uint8_t garbage_on_cut;  /* the byte being written at the cut gets this value */
static uint8_t tear;            /* 1: leave a torn byte at the cut; 0: just stop */
static uint16_t stuck_addr;     /* a worn-out cell: writes to it are ignored (0xFFFF = none) */
static uint16_t n_writes;

static uint8_t ee_read(void *u, uint16_t a)
{
    (void)u;
    TEST_ASSERT_TRUE_MESSAGE(a < EE_SIZE, "EEPROM read out of range");
    return ee[a];
}

static void ee_write(void *u, uint16_t a, uint8_t v)
{
    (void)u;
    TEST_ASSERT_TRUE_MESSAGE(a < EE_SIZE, "EEPROM write out of range");
    n_writes++;
    if (budget == 0) return;                 /* power is gone */
    if (budget > 0 && --budget == 0) {       /* this is the byte during which power dies */
        if (tear) ee[a] = garbage_on_cut;
        return;
    }
    if (a == stuck_addr) return;
    ee[a] = v;
}

static const nv_ops OPS = {ee_read, ee_write, NULL};

static const uint8_t KEY[32] DC_PROGMEM = {
    0x91, 0x82, 0x77, 0x43, 0xa4, 0x86, 0xa9, 0x7d, 0x0e, 0x2b, 0xe3, 0xe6, 0xa5, 0x5b, 0x0f, 0x19,
    0xdc, 0xca, 0x61, 0x2b, 0x01, 0x50, 0x93, 0x60, 0x5d, 0xe7, 0x16, 0xb8, 0xea, 0x29, 0x96, 0x2d};
static const uint8_t ID[8] = {'C', 'a', 'r', 't', 'D', 'e', 'v', '1'};

static device D;                 /* static: ~470 B, keep it off the 2.5 KB AVR stack */
static nv_store S;
static hmac_sha256_key KS;
static uint8_t resp[CART_RESP_MAX], rtype, rlen;

static void power_ok(void) { budget = -1; }

void setUp(void)
{
    uint8_t key[32];
    memset(ee, 0xFF, sizeof ee);             /* erased EEPROM */
    power_ok();
    tear = 0;
    garbage_on_cut = 0x00;
    stuck_addr = 0xFFFF;
    DC_MEMCPY_P(key, KEY, 32);
    cart_kdf(&KS, key, CART_KEY_STORE);
    dc_secure_zero(key, sizeof key);
}
void tearDown(void) {}

static void req(uint8_t type, const uint8_t *p, uint8_t n)
{
    memset(resp, 0xEE, sizeof resp);
    rlen = dev_handle(&D, type, p, n, &rtype, resp);
}

static void expect_error(uint8_t code)
{
    TEST_ASSERT_EQUAL_HEX8(CART_T_ERROR, rtype);
    TEST_ASSERT_EQUAL_UINT8(1, rlen);
    TEST_ASSERT_EQUAL_HEX8(code, resp[0]);
}

static void provision(void)
{
    uint8_t p[DEV_PROVISION_LEN];
    memcpy(p, ID, 8);
    DC_MEMCPY_P(p + 8, KEY, 32);
    req(CART_T_PROVISION, p, sizeof p);
    dc_secure_zero(p, sizeof p);
}

/* Fresh, provisioned device with `used` units spent, booted once. */
static void ready_device(void)
{
    dev_boot(&D, &OPS, 1);
    provision();
    TEST_ASSERT_EQUAL_HEX8(CART_T_PROVISIONED, rtype);
    dev_boot(&D, &OPS, 1);
    TEST_ASSERT_EQUAL_UINT8(DEV_READY, D.state);
}

/* CHALLENGE, then an authentic CONSUME of `delta` (computed here with K_write). Returns the
 * response type of the CONSUME. */
static uint8_t spend(uint16_t delta)
{
    uint8_t np[16] = {0}, nk[16], used_b[4], d[2], body[18], full[32], key[32];
    hmac_sha256_key kw;
    hmac_sha256_ctx h;
    uint8_t dir = 0x02;

    req(CART_T_CHALLENGE, np, 16);
    TEST_ASSERT_EQUAL_HEX8(CART_T_AUTH, rtype);
    memcpy(used_b, resp + 8, 4);
    memcpy(nk, resp + 12, 16);

    DC_MEMCPY_P(key, KEY, 32);
    cart_kdf(&kw, key, 0x02);
    dc_secure_zero(key, sizeof key);
    d[0] = (uint8_t)(delta >> 8);
    d[1] = (uint8_t)delta;
    hmac_sha256_start(&h, &kw);
    hmac_sha256_update(&h, (const uint8_t *)CART_LABEL, CART_LABEL_LEN);
    hmac_sha256_update(&h, &dir, 1);
    hmac_sha256_update(&h, nk, 16);
    hmac_sha256_update(&h, ID, 8);
    hmac_sha256_update(&h, used_b, 4);
    hmac_sha256_update(&h, d, 2);
    hmac_sha256_finish(&h, full);
    memcpy(body, d, 2);
    memcpy(body + 2, full, 16);
    req(CART_T_CONSUME, body, 18);
    return rtype;
}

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
    ee[20] ^= 0x01;                           /* one bit of the key flips */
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
    memcpy(snapshot, ee, sizeof ee);
    for (t = 0; t < 2; t++) {
        for (cut = 1; cut <= (int32_t)NV_REC_LEN + 1; cut++) {
            memcpy(ee, snapshot, sizeof ee);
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
    ee[a] = 0;                                            /* "refill": 40 -> 0 */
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
    memcpy(ee + NV_RING_ADDR + 2u * NV_SLOT_SIZE, ee + NV_RING_ADDR + NV_SLOT_SIZE, NV_REC_LEN);
    ee[NV_RING_ADDR + 2u * NV_SLOT_SIZE + 3u] = 2;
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

/* ---- device: provisioning and boot ------------------------------------------------ */

static void test_unprovisioned_accepts_only_provision(void)
{
    uint8_t short_req[39] = {0};
    dev_boot(&D, &OPS, 1);
    TEST_ASSERT_EQUAL_UINT8(DEV_UNPROVISIONED, D.state);
    req(CART_T_PING, NULL, 0);
    expect_error(CART_E_NOT_PROVISIONED);
    req(CART_T_PROVISION, short_req, sizeof short_req);
    expect_error(CART_E_BAD_LEN);
    provision();
    TEST_ASSERT_EQUAL_HEX8(CART_T_PROVISIONED, rtype);
    TEST_ASSERT_EQUAL_UINT8(CART_ID_LEN, rlen);
    TEST_ASSERT_EQUAL_MEMORY(ID, resp, 8);
    TEST_ASSERT_EQUAL_UINT8(DEV_REBOOT, D.state);
    req(CART_T_PING, NULL, 0);                    /* nothing works until the reset */
    expect_error(CART_E_NOT_PROVISIONED);

    dev_boot(&D, &OPS, 1);
    TEST_ASSERT_EQUAL_UINT8(DEV_READY, D.state);
    TEST_ASSERT_EQUAL_UINT32(1, dev_boot_count(&D));
    TEST_ASSERT_EQUAL_UINT32(0, dev_used(&D));
    req(CART_T_PING, NULL, 0);
    TEST_ASSERT_EQUAL_HEX8(CART_T_PONG, rtype);
    provision();                                  /* identity is write-once over the UART */
    expect_error(CART_E_PROVISIONED);
}

static void test_usage_and_boot_count_survive_reboot(void)
{
    ready_device();
    TEST_ASSERT_EQUAL_HEX8(CART_T_CONSUMED, spend(3));
    TEST_ASSERT_EQUAL_HEX8(CART_T_CONSUMED, spend(4));
    dev_boot(&D, &OPS, 1);
    TEST_ASSERT_EQUAL_UINT32(7, dev_used(&D));
    TEST_ASSERT_EQUAL_UINT32(2, dev_boot_count(&D));
    req(CART_T_CHALLENGE, (const uint8_t *)"0123456789abcdef", 16);
    TEST_ASSERT_EQUAL_HEX8(CART_T_AUTH, rtype);
    TEST_ASSERT_EQUAL_HEX8(7, resp[11]);          /* AUTH reports the persisted counter */
}

static void test_erased_ring_disables_device(void)
{
    ready_device();
    memset(ee + NV_RING_ADDR, 0xFF, NV_SLOTS * NV_SLOT_SIZE);   /* "refill" attempt */
    dev_boot(&D, &OPS, 1);
    TEST_ASSERT_EQUAL_UINT8(DEV_FAILED, D.state);
    req(CART_T_PING, NULL, 0);
    expect_error(CART_E_STORAGE);
}

static void test_selftest_failure_disables_device(void)
{
    ready_device();
    dev_boot(&D, &OPS, 0);
    req(CART_T_PING, NULL, 0);
    expect_error(CART_E_SELFTEST);
}

static void test_power_cut_during_consume(void)
{
    uint32_t before;
    int32_t cut;
    uint8_t r;
    ready_device();
    TEST_ASSERT_EQUAL_HEX8(CART_T_CONSUMED, spend(2));
    /* CHALLENGE must not write EEPROM, so the power budget below lands inside the commit */
    dev_boot(&D, &OPS, 1);
    n_writes = 0;
    req(CART_T_CHALLENGE, (const uint8_t *)"0123456789abcdef", 16);
    TEST_ASSERT_EQUAL_UINT16(0, n_writes);
    memcpy(snapshot, ee, sizeof ee);
    for (cut = 1; cut <= (int32_t)NV_REC_LEN + 1; cut++) {
        memcpy(ee, snapshot, sizeof ee);
        dev_boot(&D, &OPS, 1);          /* boot writes a record: do it before the budget */
        before = dev_used(&D);
        tear = (uint8_t)(cut & 1);
        garbage_on_cut = (uint8_t)(cut * 37);
        budget = cut;
        r = spend(5);
        power_ok();
        dev_boot(&D, &OPS, 1);                     /* power comes back */
        TEST_ASSERT_EQUAL_UINT8(DEV_READY, D.state);
        TEST_ASSERT_TRUE(dev_used(&D) == before || dev_used(&D) == before + 5u);
        if (r == CART_T_CONSUMED) TEST_ASSERT_EQUAL_UINT32(before + 5u, dev_used(&D));
        else TEST_ASSERT_EQUAL_HEX8(CART_T_ERROR, r);
    }
}

/* A power cut while boot bumps the counter: the boot that was cut never issued a nonce, and
 * every boot that did gets a boot count no earlier boot had. */
static void test_power_cut_during_boot_never_repeats_boot_count(void)
{
    uint32_t last_ready_boot;
    int32_t cut;
    ready_device();
    last_ready_boot = dev_boot_count(&D);
    for (cut = 1; cut <= (int32_t)NV_REC_LEN + 1; cut++) {
        tear = (uint8_t)(cut & 1);
        garbage_on_cut = 0x5A;
        budget = cut;
        dev_boot(&D, &OPS, 1);
        power_ok();
        if (D.state == DEV_READY) {
            TEST_ASSERT_TRUE(dev_boot_count(&D) > last_ready_boot);
            last_ready_boot = dev_boot_count(&D);
        } else {
            TEST_ASSERT_EQUAL_UINT8(DEV_FAILED, D.state);    /* refused: issued no nonce */
            TEST_ASSERT_EQUAL_HEX8(CART_E_STORAGE, D.fail_code);
        }
        dev_boot(&D, &OPS, 1);
        TEST_ASSERT_EQUAL_UINT8(DEV_READY, D.state);
        TEST_ASSERT_TRUE(dev_boot_count(&D) > last_ready_boot);
        last_ready_boot = dev_boot_count(&D);
    }
}

/* Provisioning is all-or-nothing at every byte: afterwards the device is either still
 * unprovisioned (and can be provisioned) or fully working with used = 0. */
static void test_power_cut_during_provisioning(void)
{
    int32_t cut, total;
    dev_boot(&D, &OPS, 1);
    n_writes = 0;
    provision();
    total = n_writes;
    for (cut = 1; cut <= total + 1; cut++) {
        memset(ee, 0xFF, sizeof ee);
        dev_boot(&D, &OPS, 1);
        tear = (uint8_t)(cut & 1);
        garbage_on_cut = 0x00;
        budget = cut;
        provision();
        power_ok();
        dev_boot(&D, &OPS, 1);
        if (D.state == DEV_UNPROVISIONED) {
            provision();
            TEST_ASSERT_EQUAL_HEX8(CART_T_PROVISIONED, rtype);
            dev_boot(&D, &OPS, 1);
        }
        TEST_ASSERT_EQUAL_UINT8(DEV_READY, D.state);
        TEST_ASSERT_EQUAL_UINT32(0, dev_used(&D));
    }
}

#ifdef __AVR__
#include <avr/eeprom.h>
/* The same code against the simulated chip's real EEPROM, through avr-libc. */
static uint8_t real_read(void *u, uint16_t a) { (void)u; return eeprom_read_byte((const uint8_t *)a); }
static void real_write(void *u, uint16_t a, uint8_t v) { (void)u; eeprom_update_byte((uint8_t *)a, v); }
static const nv_ops REAL = {real_read, real_write, NULL};

static void test_avr_real_eeprom(void)
{
    uint8_t p[DEV_PROVISION_LEN];
    uint16_t a;
    for (a = 0; a < EE_SIZE; a++) eeprom_update_byte((uint8_t *)a, 0xFF);
    dev_boot(&D, &REAL, 1);
    TEST_ASSERT_EQUAL_UINT8(DEV_UNPROVISIONED, D.state);
    memcpy(p, ID, 8);
    DC_MEMCPY_P(p + 8, KEY, 32);
    req(CART_T_PROVISION, p, sizeof p);
    TEST_ASSERT_EQUAL_HEX8(CART_T_PROVISIONED, rtype);
    dev_boot(&D, &REAL, 1);
    TEST_ASSERT_EQUAL_UINT8(DEV_READY, D.state);
    dev_boot(&D, &REAL, 1);
    TEST_ASSERT_EQUAL_UINT32(2, dev_boot_count(&D));
}
#endif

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
    RUN_TEST(test_unprovisioned_accepts_only_provision);
    RUN_TEST(test_usage_and_boot_count_survive_reboot);
    RUN_TEST(test_erased_ring_disables_device);
    RUN_TEST(test_selftest_failure_disables_device);
    RUN_TEST(test_power_cut_during_consume);
    RUN_TEST(test_power_cut_during_boot_never_repeats_boot_count);
    RUN_TEST(test_power_cut_during_provisioning);
#ifdef __AVR__
    RUN_TEST(test_avr_real_eeprom);
#endif
    return UNITY_END();
}
