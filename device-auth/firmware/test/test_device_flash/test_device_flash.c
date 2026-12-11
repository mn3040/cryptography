/* Device layer (device.c) on the flash backend (nv_flash.c): provisioning, boot, power cuts.
 * The same invariants as test_device (EEPROM), on the fake NOR flash of ../fake_flash.h:
 *   - the counter is the old value or the new one, never anything else;
 *   - if the device acknowledged a CONSUME, the new value survived;
 *   - no boot count (nonce input) is ever handed out twice;
 *   - provisioning is all-or-nothing.
 * Every cut sweep also runs at a commit that has to erase the next sector first.
 * Host only, under ASan/UBSan: pio test -e native_flash */
#include "../fake_flash.h"
#include "../dev_helpers.h"

/* Spend 1 unit at a time until the next commit goes to log page `page`. */
static void next_commit_at(uint16_t page)
{
    while ((uint16_t)((D.nv.page + 1u) % NVF_PAGES) != page)
        TEST_ASSERT_EQUAL_HEX8(CART_T_CONSUMED, spend(1));
}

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
    TEST_ASSERT_EQUAL_UINT8(DEV_REBOOT, D.state);
    dev_boot(&D, &OPS, 1);
    TEST_ASSERT_EQUAL_UINT8(DEV_READY, D.state);
    TEST_ASSERT_EQUAL_UINT32(1, dev_boot_count(&D));
    TEST_ASSERT_EQUAL_UINT32(0, dev_used(&D));
    provision();
    expect_error(CART_E_PROVISIONED);
}

/* Usage and boot count survive reboots while the log goes round more than twice. */
static void test_usage_and_boot_count_survive_log_laps(void)
{
    uint16_t i;
    ready_device();
    for (i = 1; i <= 150; i++) {
        TEST_ASSERT_EQUAL_HEX8(CART_T_CONSUMED, spend(2));
        dev_boot(&D, &OPS, 1);
        TEST_ASSERT_EQUAL_UINT8(DEV_READY, D.state);
        TEST_ASSERT_EQUAL_UINT32(2u * i, dev_used(&D));
        TEST_ASSERT_EQUAL_UINT32(1u + i, dev_boot_count(&D));
    }
}

static void test_challenge_does_not_touch_flash(void)
{
    ready_device();
    n_units = 0;
    req(CART_T_CHALLENGE, (const uint8_t *)"0123456789abcdef", 16);
    TEST_ASSERT_EQUAL_HEX8(CART_T_AUTH, rtype);
    TEST_ASSERT_EQUAL_UINT32(0, n_units);
}

static void test_erased_log_disables_device(void)
{
    ready_device();
    raw_fill(NVF_LOG_OFF, 0xFF, NVF_SIZE - NVF_LOG_OFF);       /* "refill" attempt */
    dev_boot(&D, &OPS, 1);
    TEST_ASSERT_EQUAL_UINT8(DEV_FAILED, D.state);
    req(CART_T_PING, NULL, 0);
    expect_error(CART_E_STORAGE);
}

/* Cut power at every unit of the CONSUME's commit: once inside a sector, once when the
 * commit has to erase the next sector first. */
static void test_power_cut_during_consume(void)
{
    static const uint16_t targets[] = {7, 2u * NVF_PAGES_PER_SECTOR};
    uint32_t before;
    int32_t cut;
    uint8_t ti, r;
    for (ti = 0; ti < 2; ti++) {
        setUp();
        ready_device();
        /* the commit below must be the one at targets[ti]; boot itself commits once */
        next_commit_at((uint16_t)(targets[ti] - 1u));
        snap_save();
        for (cut = 1; cut <= (int32_t)NV_REC_LEN + 2; cut++) {
            snap_restore();
            dev_boot(&D, &OPS, 1);                  /* boot commits: before the budget */
            TEST_ASSERT_EQUAL_UINT16(targets[ti] - 1u, D.nv.page);
            before = dev_used(&D);
            tear = (uint8_t)(cut & 1);
            garbage_on_cut = (uint8_t)(cut * 37);
            budget = cut;                           /* CHALLENGE spends no units */
            r = spend(5);
            power_ok();
            dev_boot(&D, &OPS, 1);                  /* power comes back */
            TEST_ASSERT_EQUAL_UINT8(DEV_READY, D.state);
            TEST_ASSERT_TRUE(dev_used(&D) == before || dev_used(&D) == before + 5u);
            if (r == CART_T_CONSUMED) TEST_ASSERT_EQUAL_UINT32(before + 5u, dev_used(&D));
            else TEST_ASSERT_EQUAL_HEX8(CART_T_ERROR, r);
            TEST_ASSERT_EQUAL_HEX8(CART_T_CONSUMED, spend(1));   /* and it keeps working */
        }
    }
}

/* A cut while boot bumps the counter (including a boot whose commit erases a sector): the
 * boot that was cut issued no nonce, and every boot that did has a boot count never seen. */
static void test_power_cut_during_boot_never_repeats_boot_count(void)
{
    uint32_t last_ready_boot;
    int32_t cut;
    ready_device();
    next_commit_at((uint16_t)(NVF_PAGES_PER_SECTOR - 3u));
    last_ready_boot = dev_boot_count(&D);
    for (cut = 1; cut <= 3 * ((int32_t)NV_REC_LEN + 2); cut++) {
        tear = (uint8_t)(cut & 1);
        garbage_on_cut = 0x5A;
        budget = 1 + cut % ((int32_t)NV_REC_LEN + 2);
        dev_boot(&D, &OPS, 1);
        power_ok();
        if (D.state == DEV_READY) {
            TEST_ASSERT_TRUE(dev_boot_count(&D) > last_ready_boot);
            last_ready_boot = dev_boot_count(&D);
        } else {
            TEST_ASSERT_EQUAL_UINT8(DEV_FAILED, D.state);
            TEST_ASSERT_EQUAL_HEX8(CART_E_STORAGE, D.fail_code);
        }
        dev_boot(&D, &OPS, 1);
        TEST_ASSERT_EQUAL_UINT8(DEV_READY, D.state);
        TEST_ASSERT_TRUE(dev_boot_count(&D) > last_ready_boot);
        last_ready_boot = dev_boot_count(&D);
    }
    TEST_ASSERT_TRUE(D.nv.page > NVF_PAGES_PER_SECTOR);           /* crossed into sector 1 */
}

/* Provisioning (8 log erases, a record, the identity erase and program) is all-or-nothing
 * at every unit. Also from a board that was provisioned before and wiped only partly. */
static void test_power_cut_during_provisioning(void)
{
    int32_t cut, total;
    uint8_t dirty;
    dev_boot(&D, &OPS, 1);
    n_units = 0;
    provision();
    total = (int32_t)n_units;
    TEST_ASSERT_TRUE(total > (int32_t)(NVF_LOG_SECTORS + NV_REC_LEN + NV_ID_LEN));
    for (dirty = 0; dirty < 2; dirty++) {
        for (cut = 1; cut <= total + 1; cut++) {
            raw_fill(0, 0xFF, NVF_SIZE);
            if (dirty) raw_fill(NVF_LOG_OFF, 0x00, NVF_SIZE - NVF_LOG_OFF);   /* old log */
            dev_boot(&D, &OPS, 1);
            TEST_ASSERT_EQUAL_UINT8(DEV_UNPROVISIONED, D.state);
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
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_unprovisioned_accepts_only_provision);
    RUN_TEST(test_usage_and_boot_count_survive_log_laps);
    RUN_TEST(test_challenge_does_not_touch_flash);
    RUN_TEST(test_erased_log_disables_device);
    RUN_TEST(test_power_cut_during_consume);
    RUN_TEST(test_power_cut_during_boot_never_repeats_boot_count);
    RUN_TEST(test_power_cut_during_provisioning);
    return UNITY_END();
}
