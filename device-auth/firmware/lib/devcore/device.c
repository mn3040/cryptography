/* device.c - boot, provisioning and request dispatch. See device.h. */
#include "device.h"
#include "util.h"

static uint8_t commit(void *user, uint32_t new_used)
{
    device *d = (device *)user;
    return nv_write(&d->nv, new_used, d->nv.boot);
}

static void fail(device *d, uint8_t code)
{
    cart_wipe(&d->cart);
    dc_secure_zero(&d->nv.k, sizeof d->nv.k);
    d->state = DEV_FAILED;
    d->fail_code = code;
}

void dev_boot(device *d, const nv_ops *ops, uint8_t selftest_ok)
{
    uint8_t id[CART_ID_LEN], key[CART_KEY_LEN];
    hmac_sha256_key ks;

    memset(d, 0, sizeof *d);
    d->ops = ops;
    if (!selftest_ok) { fail(d, CART_E_SELFTEST); return; }

    if (nv_read_identity(ops, id, key) != NV_ID_OK) {
        d->state = DEV_UNPROVISIONED;
        return;
    }
    cart_kdf(&ks, key, CART_KEY_STORE);
    if (!nv_open(&d->nv, ops, &ks) || d->nv.boot == 0xFFFFFFFFul ||
        !nv_write(&d->nv, d->nv.used, d->nv.boot + 1u)) {
        dc_secure_zero(key, sizeof key);
        dc_secure_zero(&ks, sizeof ks);
        fail(d, CART_E_STORAGE);
        return;
    }
    cart_init(&d->cart, key, id, d->nv.used, d->nv.boot, commit, d);
    dc_secure_zero(key, sizeof key);   /* only derived midstates stay in RAM */
    dc_secure_zero(&ks, sizeof ks);
    d->state = DEV_READY;
}

static uint8_t err(uint8_t *rtype, uint8_t *resp, uint8_t code)
{
    *rtype = CART_T_ERROR;
    resp[0] = code;
    return 1;
}

static uint8_t provision(device *d, const uint8_t *req, uint8_t *rtype, uint8_t *resp)
{
    hmac_sha256_key ks;
    uint8_t ok;

    cart_kdf(&ks, req + CART_ID_LEN, CART_KEY_STORE);
    ok = nv_format(&d->nv, d->ops, &ks, 0, 0) &&                     /* counter first */
         nv_write_identity(d->ops, req, req + CART_ID_LEN);          /* identity last */
    dc_secure_zero(&ks, sizeof ks);
    dc_secure_zero(&d->nv.k, sizeof d->nv.k);
    if (!ok) return err(rtype, resp, CART_E_STORAGE);   /* still unprovisioned: retry */
    d->state = DEV_REBOOT;
    memcpy(resp, req, CART_ID_LEN);
    *rtype = CART_T_PROVISIONED;
    return CART_ID_LEN;
}

uint8_t dev_handle(device *d, uint8_t type, const uint8_t *req, uint8_t len,
                   uint8_t *rtype, uint8_t resp[CART_RESP_MAX])
{
    switch (d->state) {
    case DEV_READY:
        if (type == CART_T_PROVISION) return err(rtype, resp, CART_E_PROVISIONED);
        return cart_handle(&d->cart, type, req, len, rtype, resp);
    case DEV_UNPROVISIONED:
        if (type != CART_T_PROVISION) return err(rtype, resp, CART_E_NOT_PROVISIONED);
        if (len != DEV_PROVISION_LEN) return err(rtype, resp, CART_E_BAD_LEN);
        return provision(d, req, rtype, resp);
    case DEV_REBOOT:
        return err(rtype, resp, CART_E_NOT_PROVISIONED);   /* until the reset happens */
    default:
        return err(rtype, resp, d->fail_code);
    }
}

size_t dev_size(void) { return sizeof(device); }
uint32_t dev_used(const device *d) { return d->nv.used; }
uint32_t dev_boot_count(const device *d) { return d->nv.boot; }
