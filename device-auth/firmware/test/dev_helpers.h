/* dev_helpers.h - drive device.c like the printer does: provision, CHALLENGE, an authentic
 * CONSUME. Shared by test_device (EEPROM) and test_device_flash (flash). Include after the
 * fake storage header (fake_ee.h or fake_flash.h), which defines D, OPS, ID and KEY. */
#ifndef DEV_HELPERS_H
#define DEV_HELPERS_H

static uint8_t resp[CART_RESP_MAX], rtype, rlen;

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
    /* static: on the AVR this frame sits on top of dev_handle -> commit -> nv_write ->
     * HMAC, and 2.5 KB of RAM has no room for ~300 more bytes of stack */
    static uint8_t np[16], nk[16], used_b[4], d[2], body[18], full[32];
    static hmac_sha256_ctx h;
    static const uint8_t dir = 0x02;

    req(CART_T_CHALLENGE, np, 16);
    TEST_ASSERT_EQUAL_HEX8(CART_T_AUTH, rtype);
    memcpy(used_b, resp + 8, 4);
    memcpy(nk, resp + 12, 16);

    d[0] = (uint8_t)(delta >> 8);
    d[1] = (uint8_t)delta;
    hmac_sha256_start(&h, &D.cart.k_write);   /* = KDF(K, 2), already prepared */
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

#endif
