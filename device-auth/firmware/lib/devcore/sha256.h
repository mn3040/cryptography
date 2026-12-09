/* sha256.h - SHA-256 per FIPS 180-4 (Secure Hash Standard), sections 4.1.2, 4.2.2, 5, 6.2.
 * Small-RAM design for an 8-bit MCU: ~100-byte context, 64-byte message schedule. No malloc.
 */
#ifndef DEVCORE_SHA256_H
#define DEVCORE_SHA256_H

#include "platform.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SHA256_BLOCK_SIZE  64u
#define SHA256_DIGEST_SIZE 32u

typedef struct {
    uint32_t h[8];        /* chaining state H0..H7 */
    uint8_t  buf[64];     /* partial block */
    uint32_t total;       /* total bytes absorbed (messages < 4 GiB: fine for a token) */
} sha256_ctx;

void sha256_init(sha256_ctx *c);
/* Resume from a saved intermediate state after `total` bytes (a multiple of 64).
 * Used by HMAC to skip re-hashing the ipad/opad blocks every time. */
void sha256_init_from_state(sha256_ctx *c, const uint32_t state[8], uint32_t total);
void sha256_update(sha256_ctx *c, const uint8_t *data, size_t len);
void sha256_final(sha256_ctx *c, uint8_t out[SHA256_DIGEST_SIZE]);
void sha256(const uint8_t *data, size_t len, uint8_t out[SHA256_DIGEST_SIZE]);

#ifdef __cplusplus
}
#endif
#endif
