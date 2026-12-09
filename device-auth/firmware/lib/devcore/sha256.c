/* sha256.c - SHA-256, written directly from FIPS 180-4.
 *
 * Side-channel notes (why this is safe to run on secret data on an AVR):
 *  - Only 32-bit add, xor, and, not, and fixed-distance rotates/shifts. No table is indexed
 *    by message or key data (the K table is indexed by the round number, which is public).
 *  - No data-dependent branches. The AVR has no data cache, so execution time does not
 *    depend on the key or the message contents, only on the message length (public).
 */
#include "sha256.h"
#include "util.h"
#include <string.h>

/* FIPS 180-4 §4.2.2: first 32 bits of the fractional parts of the cube roots of the
 * first 64 primes. Stored in flash on AVR (saves 256 bytes of SRAM out of 2560). */
static const uint32_t K[64] DC_PROGMEM = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

/* FIPS 180-4 §5.3.3: initial hash value H(0). */
static const uint32_t H0[8] DC_PROGMEM = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
};

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
/* FIPS 180-4 §4.1.2 functions */
#define CH(x, y, z)  (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define BSIG0(x) (ROTR(x, 2) ^ ROTR(x, 13) ^ ROTR(x, 22))
#define BSIG1(x) (ROTR(x, 6) ^ ROTR(x, 11) ^ ROTR(x, 25))
#define SSIG0(x) (ROTR(x, 7) ^ ROTR(x, 18) ^ ((x) >> 3))
#define SSIG1(x) (ROTR(x, 17) ^ ROTR(x, 19) ^ ((x) >> 10))

/* FIPS 180-4 §6.2.2 hash computation for one 512-bit block.
 * Instead of the 64-word schedule W[0..63] (256 bytes of stack, 10% of our RAM) we keep a
 * 16-word circular window: W[t] only depends on W[t-2], W[t-7], W[t-15], W[t-16]. */
static void compress(uint32_t h[8], const uint8_t block[64])
{
    uint32_t W[16];
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    uint8_t t;

    for (t = 0; t < 64; t++) {
        uint32_t w, t1, t2;
        if (t < 16) {
            w = dc_load_be32(block + 4u * t);
        } else {
            w = SSIG1(W[(t - 2) & 15]) + W[(t - 7) & 15] + SSIG0(W[(t - 15) & 15]) + W[t & 15];
        }
        W[t & 15] = w;
        t1 = hh + BSIG1(e) + CH(e, f, g) + DC_READ_U32(&K[t]) + w;
        t2 = BSIG0(a) + MAJ(a, b, c);
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    dc_secure_zero(W, sizeof W); /* schedule words are derived from (possibly secret) input */
}

void sha256_init(sha256_ctx *c)
{
    DC_MEMCPY_P(c->h, H0, sizeof H0);
    c->total = 0;
}

void sha256_init_from_state(sha256_ctx *c, const uint32_t state[8], uint32_t total)
{
    memcpy(c->h, state, 32);
    c->total = total;
}

void sha256_update(sha256_ctx *c, const uint8_t *data, size_t len)
{
    size_t used = (size_t)(c->total & 63u);
    c->total += (uint32_t)len;

    if (used) {                              /* top up a partial block first */
        size_t take = 64u - used;
        if (take > len) take = len;
        memcpy(c->buf + used, data, take);
        data += take; len -= take; used += take;
        if (used < 64u) return;
        compress(c->h, c->buf);
    }
    while (len >= 64u) {                     /* whole blocks straight from the input */
        compress(c->h, data);
        data += 64; len -= 64;
    }
    if (len) memcpy(c->buf, data, len);      /* stash the tail */
}

void sha256_final(sha256_ctx *c, uint8_t out[SHA256_DIGEST_SIZE])
{
    /* FIPS 180-4 §5.1.1 padding: append 0x80, zeros, then the 64-bit big-endian bit length,
     * so the padded message is a multiple of 512 bits. */
    size_t used = (size_t)(c->total & 63u);
    uint32_t bits_hi = c->total >> 29;       /* total*8 needs 35 bits: split it */
    uint32_t bits_lo = c->total << 3;
    uint8_t i;

    c->buf[used++] = 0x80;
    if (used > 56u) {                        /* no room for the length: pad out this block */
        memset(c->buf + used, 0, 64u - used);
        compress(c->h, c->buf);
        used = 0;
    }
    memset(c->buf + used, 0, 56u - used);
    dc_store_be32(c->buf + 56, bits_hi);
    dc_store_be32(c->buf + 60, bits_lo);
    compress(c->h, c->buf);

    for (i = 0; i < 8; i++) dc_store_be32(out + 4u * i, c->h[i]);
    dc_secure_zero(c, sizeof *c);
}

void sha256(const uint8_t *data, size_t len, uint8_t out[SHA256_DIGEST_SIZE])
{
    sha256_ctx c;
    sha256_init(&c);
    sha256_update(&c, data, len);
    sha256_final(&c, out);
}
