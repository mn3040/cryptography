#include "util.h"

void dc_secure_zero(void *p, size_t n)
{
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) *v++ = 0;
}

uint8_t dc_ct_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t diff = 0;
    size_t i;
    for (i = 0; i < n; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    /* diff==0 -> (0-1)>>8 = 0xFF.. -> 1 ; diff in 1..255 -> (d-1)>>8 = 0 -> 0. Branch-free. */
    return (uint8_t)((((uint16_t)diff - 1u) >> 8) & 1u);
}
