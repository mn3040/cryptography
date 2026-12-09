/* cart.c - cartridge protocol engine. See cart.h for the message formats and rationale. */
#include "cart.h"
#include "util.h"

#define KDF_LABEL     "CART-KDF-v1"
#define KDF_LABEL_LEN 11u

enum { DIR_AUTH = 0x01, DIR_WRITE = 0x02, DIR_ACK = 0x03 };
enum { KEY_AUTH = 0x01, KEY_WRITE = 0x02, KEY_NONCE = 0x03 };   /* 0x04: CART_KEY_STORE */

/* Purpose key = HMAC(K, "CART-KDF-v1" | purpose). One key in storage, three independent keys
 * in use: compromise of one derived key says nothing about the others (NIST SP 800-108r1). */
static void derive(hmac_sha256_key *out, const hmac_sha256_key *master, uint8_t purpose)
{
    uint8_t k[HMAC_SHA256_SIZE];
    hmac_sha256_ctx h;
    hmac_sha256_start(&h, master);
    hmac_sha256_update(&h, (const uint8_t *)KDF_LABEL, KDF_LABEL_LEN);
    hmac_sha256_update(&h, &purpose, 1);
    hmac_sha256_finish(&h, k);
    hmac_sha256_prepare(out, k, sizeof k);
    dc_secure_zero(k, sizeof k);
}

/* Start a protocol tag: HMAC(key, LABEL | dir | ...). Callers append the fixed-width fields. */
static void tag_start(hmac_sha256_ctx *h, const hmac_sha256_key *k, uint8_t dir)
{
    hmac_sha256_start(h, k);
    hmac_sha256_update(h, (const uint8_t *)CART_LABEL, CART_LABEL_LEN);
    hmac_sha256_update(h, &dir, 1);
}

static void tag_finish(hmac_sha256_ctx *h, uint8_t out[CART_TAG_LEN])
{
    uint8_t full[HMAC_SHA256_SIZE];
    hmac_sha256_finish(h, full);
    memcpy(out, full, CART_TAG_LEN);
    dc_secure_zero(full, sizeof full);
}

static void update_u32(hmac_sha256_ctx *h, uint32_t v)
{
    uint8_t b[4];
    dc_store_be32(b, v);
    hmac_sha256_update(h, b, 4);
}

void cart_kdf(hmac_sha256_key *out, const uint8_t key[CART_KEY_LEN], uint8_t purpose)
{
    hmac_sha256_key master;
    hmac_sha256_prepare(&master, key, CART_KEY_LEN);
    derive(out, &master, purpose);
    dc_secure_zero(&master, sizeof master);
}

void cart_init(cart_ctx *c, const uint8_t key[CART_KEY_LEN], const uint8_t cart_id[CART_ID_LEN],
               uint32_t used, uint32_t boot_count, cart_commit_fn commit, void *commit_user)
{
    hmac_sha256_key master;
    memset(c, 0, sizeof *c);
    hmac_sha256_prepare(&master, key, CART_KEY_LEN);
    derive(&c->k_auth, &master, KEY_AUTH);
    derive(&c->k_write, &master, KEY_WRITE);
    derive(&c->k_nonce, &master, KEY_NONCE);
    dc_secure_zero(&master, sizeof master);
    memcpy(c->cart_id, cart_id, CART_ID_LEN);
    c->used = used;
    c->boot_count = boot_count;
    c->commit = commit;
    c->commit_user = commit_user;
}

void cart_disable(cart_ctx *c)
{
    c->disabled = 1;
    c->session = 0;
}

size_t cart_ctx_size(void)
{
    return sizeof(cart_ctx);
}

void cart_wipe(cart_ctx *c)
{
    dc_secure_zero(c, sizeof *c);
}

/* Nk = HMAC(K_nonce, boot_count | seq)[:16].
 * The ATmega32u4 has no true random number generator, so Nk is a keyed PRF of a value that
 * never repeats. Freshness only needs Nk to be unique; the key also makes it unpredictable
 * to anyone without K. Uniqueness depends on boot_count really being persisted and bumped
 * on every boot, otherwise the same (boot_count, seq) pairs come back after a reset. */
static uint8_t next_nonce(cart_ctx *c, uint8_t out[CART_NONCE_LEN])
{
    hmac_sha256_ctx h;
    if (c->nonce_seq == 0xFFFFFFFFul) return 0;      /* never reuse: refuse instead of wrapping */
    hmac_sha256_start(&h, &c->k_nonce);
    update_u32(&h, c->boot_count);
    update_u32(&h, c->nonce_seq++);
    tag_finish(&h, out);
    return 1;
}

static uint8_t err(uint8_t *rtype, uint8_t *resp, uint8_t code)
{
    *rtype = CART_T_ERROR;
    resp[0] = code;
    return 1;
}

static uint8_t on_challenge(cart_ctx *c, const uint8_t *req, uint8_t *rtype, uint8_t *resp)
{
    hmac_sha256_ctx h;
    uint8_t *p = resp;

    c->session = 0;                                  /* a new challenge replaces any old one */
    if (!next_nonce(c, c->nk)) return err(rtype, resp, CART_E_RANGE);
    memcpy(c->np, req, CART_NONCE_LEN);

    memcpy(p, c->cart_id, CART_ID_LEN);   p += CART_ID_LEN;
    dc_store_be32(p, c->used);            p += 4;
    memcpy(p, c->nk, CART_NONCE_LEN);     p += CART_NONCE_LEN;

    tag_start(&h, &c->k_auth, DIR_AUTH);
#ifdef DC_INSECURE
    if (0)   /* BASELINE FLAW 1: tag not bound to Np, so a recorded AUTH replays forever */
#endif
    hmac_sha256_update(&h, c->np, CART_NONCE_LEN);
    hmac_sha256_update(&h, resp, CART_ID_LEN + 4u + CART_NONCE_LEN);   /* cart_id|used|Nk */
    tag_finish(&h, p);

    c->session = 1;
    *rtype = CART_T_AUTH;
    return CART_AUTH_LEN;
}

static uint8_t on_consume(cart_ctx *c, const uint8_t *req, uint8_t *rtype, uint8_t *resp)
{
    hmac_sha256_ctx h;
    uint8_t expect[CART_TAG_LEN];
    uint16_t delta;
    uint32_t next;
    uint8_t ok;

    if (!c->session) return err(rtype, resp, CART_E_NO_SESSION);
    c->session = 0;          /* Nk is single use: burn it BEFORE checking the tag, so a wrong
                              * guess cannot be retried against the same nonce */

    delta = (uint16_t)(((uint16_t)req[0] << 8) | req[1]);
    tag_start(&h, &c->k_write, DIR_WRITE);
    hmac_sha256_update(&h, c->nk, CART_NONCE_LEN);
    hmac_sha256_update(&h, c->cart_id, CART_ID_LEN);
    update_u32(&h, c->used);
    hmac_sha256_update(&h, req, 2);
    tag_finish(&h, expect);
    ok = dc_ct_equal(expect, req + 2, CART_TAG_LEN);  /* constant time: no timing oracle */
    dc_secure_zero(expect, sizeof expect);
    if (!ok) return err(rtype, resp, CART_E_BAD_TAG);

    /* Range check only AFTER authentication: unauthenticated input never reaches the logic. */
    if (delta == 0 || c->used > CART_CAPACITY || delta > CART_CAPACITY - c->used)
        return err(rtype, resp, CART_E_RANGE);         /* order matters: no unsigned underflow */
    next = c->used + delta;

    /* Persist FIRST, then update RAM, then acknowledge. If power dies before the commit is
     * durable, nothing changed and the printer saw no ACK: it will simply ask again. */
    if (c->commit && !c->commit(c->commit_user, next)) return err(rtype, resp, CART_E_STORAGE);
    c->used = next;

    dc_store_be32(resp, c->used);
    tag_start(&h, &c->k_auth, DIR_ACK);
#ifdef DC_INSECURE
    if (0)   /* BASELINE FLAW 1, again: a recorded CONSUMED replays too */
#endif
    hmac_sha256_update(&h, c->np, CART_NONCE_LEN);
    hmac_sha256_update(&h, c->cart_id, CART_ID_LEN);
    hmac_sha256_update(&h, resp, 4);
    tag_finish(&h, resp + 4);
    *rtype = CART_T_CONSUMED;
    return CART_CONSUMED_LEN;
}

uint8_t cart_handle(cart_ctx *c, uint8_t type, const uint8_t *req, uint8_t len,
                    uint8_t *rtype, uint8_t resp[CART_RESP_MAX])
{
    if (c->disabled) return err(rtype, resp, CART_E_SELFTEST);

    switch (type) {
    case CART_T_PING:
        if (len != 0) return err(rtype, resp, CART_E_BAD_LEN);
        resp[0] = CART_PROTO_VERSION;
        memcpy(resp + 1, c->cart_id, CART_ID_LEN);
        *rtype = CART_T_PONG;
        return 1u + CART_ID_LEN;

    case CART_T_CHALLENGE:
        if (len != CART_NONCE_LEN) return err(rtype, resp, CART_E_BAD_LEN);
        return on_challenge(c, req, rtype, resp);

    case CART_T_CONSUME:
        if (len != CART_CONSUME_LEN) {
            c->session = 0;                           /* malformed attempt still burns Nk */
            return err(rtype, resp, CART_E_BAD_LEN);
        }
        return on_consume(c, req, rtype, resp);

    default:
        return err(rtype, resp, CART_E_UNKNOWN);
    }
}
