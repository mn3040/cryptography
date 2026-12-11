/* Unit tests for the device layer (device.c): provisioning, boot, power cuts.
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
#include "../fake_ee.h"

#include "../dev_helpers.h"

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
    raw_fill(NV_RING_ADDR, 0xFF, NV_SLOTS * NV_SLOT_SIZE);   /* "refill" attempt */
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
    snap_save();
    for (cut = 1; cut <= (int32_t)NV_REC_LEN + 1; cut++) {
        snap_restore();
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
        raw_fill(0, 0xFF, EE_SIZE);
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
/* The same code against the simulated chip's real EEPROM, through avr-libc. */
static uint8_t real_read(void *u, uint16_t a) { (void)u; return eeprom_read_byte((const uint8_t *)a); }
static void real_write(void *u, uint16_t a, uint8_t v) { (void)u; eeprom_update_byte((uint8_t *)a, v); }
static const nv_ops REAL = {real_read, real_write, NULL};

static void test_avr_real_eeprom(void)
{
    uint8_t p[DEV_PROVISION_LEN];
    uint16_t a;
    for (a = 0; a < EE_SIZE; a++) eeprom_update_byte((uint8_t *)a, 0xFF);
    (void)raw_fill;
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
