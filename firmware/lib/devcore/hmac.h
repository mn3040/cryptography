/* hmac.h - HMAC-SHA-256 per RFC 2104 / FIPS 198-1.
 *
 *   HMAC(K, m) = H( (K0 ^ opad) || H( (K0 ^ ipad) || m ) )
 *
 * K0 is the key padded with zeros to the block size (64 bytes), or H(K) padded if K is
 * longer than 64 bytes. ipad = 0x36 repeated, opad = 0x5c repeated.
 *
 * Optimisation used on the device: (K0^ipad) and (K0^opad) are each exactly one block, so
 * we can hash them ONCE at boot and save the two 32-byte intermediate states ("midstates").
 * Every later HMAC then costs 2 fewer SHA-256 compressions (~half the time for short msgs).
 * SECURITY: a midstate is as good as the key (it lets you compute any HMAC), so protect
 * and wipe it exactly like the key.
 */
#ifndef DEVCORE_HMAC_H
#define DEVCORE_HMAC_H

#include "sha256.h"

#ifdef __cplusplus
extern "C" {
#endif

#define HMAC_SHA256_SIZE 32u

typedef struct {
    uint32_t inner[8];   /* SHA-256 state after absorbing K0 ^ ipad */
    uint32_t outer[8];   /* SHA-256 state after absorbing K0 ^ opad */
} hmac_sha256_key;

typedef struct {
    sha256_ctx inner;
    uint32_t   outer[8];
} hmac_sha256_ctx;

void hmac_sha256_prepare(hmac_sha256_key *k, const uint8_t *key, size_t keylen);
void hmac_sha256_start(hmac_sha256_ctx *c, const hmac_sha256_key *k);
void hmac_sha256_update(hmac_sha256_ctx *c, const uint8_t *data, size_t len);
void hmac_sha256_finish(hmac_sha256_ctx *c, uint8_t out[HMAC_SHA256_SIZE]);

/* One-shot convenience (prepare + start + update + finish). */
void hmac_sha256(const uint8_t *key, size_t keylen, const uint8_t *msg, size_t len,
                 uint8_t out[HMAC_SHA256_SIZE]);

#ifdef __cplusplus
}
#endif
#endif
