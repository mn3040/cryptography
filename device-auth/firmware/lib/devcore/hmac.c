#include "hmac.h"
#include "util.h"
#include <string.h>

void hmac_sha256_prepare(hmac_sha256_key *k, const uint8_t *key, size_t keylen)
{
    uint8_t k0[SHA256_BLOCK_SIZE];
    sha256_ctx c;
    uint8_t i;

    /* RFC 2104 §2 step (1)-(3): build K0 */
    memset(k0, 0, sizeof k0);
    if (keylen > SHA256_BLOCK_SIZE) {
        sha256(key, keylen, k0);             /* long keys are hashed first */
    } else {
        memcpy(k0, key, keylen);
    }

    for (i = 0; i < SHA256_BLOCK_SIZE; i++) k0[i] ^= 0x36;          /* K0 ^ ipad */
    sha256_init(&c);
    sha256_update(&c, k0, SHA256_BLOCK_SIZE);   /* exactly one block -> compressed now */
    memcpy(k->inner, c.h, 32);

    for (i = 0; i < SHA256_BLOCK_SIZE; i++) k0[i] ^= (0x36 ^ 0x5c); /* -> K0 ^ opad */
    sha256_init(&c);
    sha256_update(&c, k0, SHA256_BLOCK_SIZE);
    memcpy(k->outer, c.h, 32);

    dc_secure_zero(k0, sizeof k0);
    dc_secure_zero(&c, sizeof c);
}

void hmac_sha256_start(hmac_sha256_ctx *c, const hmac_sha256_key *k)
{
    sha256_init_from_state(&c->inner, k->inner, SHA256_BLOCK_SIZE);
    memcpy(c->outer, k->outer, 32);
}

void hmac_sha256_update(hmac_sha256_ctx *c, const uint8_t *data, size_t len)
{
    sha256_update(&c->inner, data, len);
}

void hmac_sha256_finish(hmac_sha256_ctx *c, uint8_t out[HMAC_SHA256_SIZE])
{
    uint8_t ih[SHA256_DIGEST_SIZE];
    sha256_ctx o;

    sha256_final(&c->inner, ih);                       /* H((K0^ipad) || m) */
    sha256_init_from_state(&o, c->outer, SHA256_BLOCK_SIZE);
    sha256_update(&o, ih, sizeof ih);
    sha256_final(&o, out);                             /* H((K0^opad) || inner) */

    dc_secure_zero(ih, sizeof ih);
    dc_secure_zero(c, sizeof *c);
}

void hmac_sha256(const uint8_t *key, size_t keylen, const uint8_t *msg, size_t len,
                 uint8_t out[HMAC_SHA256_SIZE])
{
    hmac_sha256_key k;
    hmac_sha256_ctx c;
    hmac_sha256_prepare(&k, key, keylen);
    hmac_sha256_start(&c, &k);
    hmac_sha256_update(&c, msg, len);
    hmac_sha256_finish(&c, out);
    dc_secure_zero(&k, sizeof k);
}
