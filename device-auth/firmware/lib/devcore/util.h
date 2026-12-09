/* util.h - byte-order helpers, secure wipe, constant-time compare. */
#ifndef DEVCORE_UTIL_H
#define DEVCORE_UTIL_H

#include "platform.h"

#ifdef __cplusplus
extern "C" {
#endif

static inline uint32_t dc_load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline void dc_store_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

/* Zero memory in a way the optimiser cannot delete ("dead store elimination" would
 * otherwise remove a memset on a buffer that is never read again). */
void dc_secure_zero(void *p, size_t n);

/* Constant-time equality: returns 1 if equal, 0 otherwise.
 * Always touches all n bytes and has no data-dependent branch, so the time taken does
 * not reveal WHERE the first mismatch is. With memcmp() an attacker can forge a MAC one
 * byte at a time by measuring response time (a timing oracle). */
uint8_t dc_ct_equal(const uint8_t *a, const uint8_t *b, size_t n);

#ifdef __cplusplus
}
#endif
#endif
