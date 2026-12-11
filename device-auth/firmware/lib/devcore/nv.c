/* nv.c - EEPROM identity block and power-loss-safe counter ring. See nv.h for the layout.
 * Built unless DC_NV_FLASH selects the flash backend (nv_flash.c). */
#include "nv.h"
#ifndef DC_NV_FLASH
#include "crc16.h"
#include "util.h"

static void nv_read(const nv_ops *o, uint16_t addr, uint8_t *dst, uint8_t n)
{
    uint8_t i;
    for (i = 0; i < n; i++) dst[i] = o->read(o->user, (uint16_t)(addr + i));
}

/* Write n bytes, then read every one back. Returns 1 if the EEPROM now holds exactly src.
 * The read-back is what makes "durable" true: an avr-libc read waits until the previous
 * write has finished, and a worn-out cell shows up as a mismatch instead of silent loss. */
static uint8_t nv_write_verify(const nv_ops *o, uint16_t addr, const uint8_t *src, uint8_t n)
{
    uint8_t i, diff = 0;
    for (i = 0; i < n; i++) o->write(o->user, (uint16_t)(addr + i), src[i]);
    for (i = 0; i < n; i++) diff |= (uint8_t)(o->read(o->user, (uint16_t)(addr + i)) ^ src[i]);
    return diff == 0;
}

/* ---- identity ---------------------------------------------------------------------- */

uint8_t nv_read_identity(const nv_ops *ops, uint8_t id[8], uint8_t key[32])
{
    uint8_t b[NV_ID_LEN];
    uint8_t i, all_ff = 0xFF, ok;

    nv_read(ops, NV_ID_ADDR, b, NV_ID_LEN);
    for (i = 0; i < NV_ID_LEN; i++) all_ff &= b[i];
    ok = memcmp(b, NV_ID_MAGIC, 4) == 0 &&
         crc16(b, NV_ID_LEN - 2u) == (uint16_t)(((uint16_t)b[NV_ID_LEN - 2] << 8) | b[NV_ID_LEN - 1]);
    if (ok) {
        memcpy(id, b + 4, 8);
        memcpy(key, b + 12, 32);
    } else {
        memset(id, 0, 8);
        memset(key, 0, 32);
    }
    dc_secure_zero(b, sizeof b);
    if (ok) return NV_ID_OK;
    return all_ff == 0xFF ? NV_ID_BLANK : NV_ID_CORRUPT;
}

uint8_t nv_write_identity(const nv_ops *ops, const uint8_t id[8], const uint8_t key[32])
{
    uint8_t b[NV_ID_LEN];
    uint16_t crc;
    uint8_t ok;

    memcpy(b, NV_ID_MAGIC, 4);
    memcpy(b + 4, id, 8);
    memcpy(b + 12, key, 32);
    crc = crc16(b, NV_ID_LEN - 2u);
    b[NV_ID_LEN - 2] = (uint8_t)(crc >> 8);
    b[NV_ID_LEN - 1] = (uint8_t)crc;
    ok = nv_write_verify(ops, NV_ID_ADDR, b, NV_ID_LEN);
    dc_secure_zero(b, sizeof b);
    return ok;
}

/* ---- counter ring ------------------------------------------------------------------ */

static uint16_t slot_addr(uint8_t slot)
{
    return (uint16_t)(NV_RING_ADDR + (uint16_t)slot * NV_SLOT_SIZE);
}

/* Fill rec[0..11] = seq|used|boot and rec[12..27] = tag for this slot. */
static void make_record(const hmac_sha256_key *k, uint8_t slot, uint32_t seq, uint32_t used,
                        uint32_t boot, uint8_t rec[NV_REC_LEN])
{
    hmac_sha256_ctx h;
    uint8_t full[HMAC_SHA256_SIZE];

    dc_store_be32(rec, seq);
    dc_store_be32(rec + 4, used);
    dc_store_be32(rec + 8, boot);
    hmac_sha256_start(&h, k);
    hmac_sha256_update(&h, (const uint8_t *)NV_LABEL, NV_LABEL_LEN);
    hmac_sha256_update(&h, &slot, 1);              /* a record copied to another slot fails */
    hmac_sha256_update(&h, rec, 12);
    hmac_sha256_finish(&h, full);
    memcpy(rec + 12, full, NV_REC_TAG_LEN);
    dc_secure_zero(full, sizeof full);
}

/* Read slot and check its tag. Returns 1 and fills seq/used/boot if it is a valid record. */
static uint8_t read_record(const nv_store *s, uint8_t slot, uint32_t *seq, uint32_t *used,
                           uint32_t *boot)
{
    uint8_t got[NV_REC_LEN], exp[NV_REC_LEN];
    uint8_t ok;

    nv_read(s->ops, slot_addr(slot), got, NV_REC_LEN);
    *seq = dc_load_be32(got);
    if (*seq == 0 || *seq % NV_SLOTS != slot) return 0;   /* cheap reject before the MAC */
    *used = dc_load_be32(got + 4);
    *boot = dc_load_be32(got + 8);
#ifdef DC_INSECURE
    return 1;   /* BASELINE FLAW 2: tag never checked, so `used` can be edited in a dump */
#endif
    make_record(&s->k, slot, *seq, *used, *boot, exp);
    ok = dc_ct_equal(got + 12, exp + 12, NV_REC_TAG_LEN);
    return ok;
}

static uint32_t read_seq(const nv_ops *o, uint8_t slot)
{
    uint8_t b[4];
    nv_read(o, slot_addr(slot), b, 4);
    return dc_load_be32(b);
}

uint8_t nv_open(nv_store *s, const nv_ops *ops, const hmac_sha256_key *k_store)
{
    uint8_t rejected = 0;            /* bit i set: slot i failed its MAC */
    uint8_t i, best;
    uint32_t seq, best_seq, used, boot;

    memset(s, 0, sizeof *s);
    s->ops = ops;
    s->k = *k_store;

    /* Candidate = highest seq among slots not yet rejected. Verify only that one; a torn
     * record usually has a plausible seq but a bad tag, so fall back to the next highest.
     * Normally this costs a single MAC check. */
    for (;;) {
        best = 0xFF;
        best_seq = 0;
        for (i = 0; i < NV_SLOTS; i++) {
            if (rejected & (uint8_t)(1u << i)) continue;
            seq = read_seq(ops, i);
            if (seq != 0 && seq != 0xFFFFFFFFul && seq % NV_SLOTS == i && seq > best_seq) {
                best = i;
                best_seq = seq;
            }
        }
        if (best == 0xFF) return 0;                       /* nothing verifies: fail closed */
        if (read_record(s, best, &seq, &used, &boot)) {
            s->seq = seq;
            s->used = used;
            s->boot = boot;
            return 1;
        }
        rejected |= (uint8_t)(1u << best);
    }
}

static uint8_t put(nv_store *s, uint32_t seq, uint32_t used, uint32_t boot)
{
    uint8_t rec[NV_REC_LEN];
    uint8_t slot = (uint8_t)(seq % NV_SLOTS);
    uint8_t ok;

    make_record(&s->k, slot, seq, used, boot, rec);
    ok = nv_write_verify(s->ops, slot_addr(slot), rec, NV_REC_LEN);
    if (ok) {                       /* only now is the new state real */
        s->seq = seq;
        s->used = used;
        s->boot = boot;
    }
    return ok;
}

uint8_t nv_write(nv_store *s, uint32_t used, uint32_t boot)
{
    if (s->seq >= 0xFFFFFFFEul) return 0;           /* never wrap (and 0xFFFFFFFF = erased) */
    return put(s, s->seq + 1u, used, boot);
}

uint8_t nv_format(nv_store *s, const nv_ops *ops, const hmac_sha256_key *k_store,
                  uint32_t used, uint32_t boot)
{
    uint8_t i;
    memset(s, 0, sizeof *s);
    s->ops = ops;
    s->k = *k_store;
    /* Invalidate the other slots: records from an earlier provisioning under the same key
     * must not outrank the fresh one. Setting the low seq byte to slot^1 makes seq % 8 differ
     * from the slot (and changes seq, so the tag fails too). One byte per slot, 7 writes
     * instead of 7 x 28, and idempotent: doing it twice cannot bring a record back, as
     * flipping a byte twice would. */
    for (i = 0; i < NV_SLOTS; i++) {
        if (i == 1) continue;
        ops->write(ops->user, (uint16_t)(slot_addr(i) + 3u), (uint8_t)(i ^ 1u));
    }
    return put(s, 1u, used, boot);
}

#endif /* !DC_NV_FLASH */
