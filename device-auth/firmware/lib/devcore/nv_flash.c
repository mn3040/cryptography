/* nv_flash.c - identity sector and append-only counter log in NOR flash (DC_NV_FLASH).
 * Same API and guarantees as nv.c; see nv.h for the layout and why it differs. */
#include "nv.h"
#ifdef DC_NV_FLASH
#include "crc16.h"
#include "util.h"

static uint32_t page_off(uint16_t page)
{
    return NVF_LOG_OFF + (uint32_t)page * NVF_PAGE_SIZE;
}

static uint16_t sector_of(uint16_t page) { return (uint16_t)(page / NVF_PAGES_PER_SECTOR); }

/* Program n bytes at a page-aligned offset, then read every one back. Returns 1 if flash
 * now holds exactly src. */
static uint8_t program_verify(const nv_ops *o, uint32_t off, const uint8_t *src, uint16_t n)
{
    uint8_t got[NV_ID_LEN > NV_REC_LEN ? NV_ID_LEN : NV_REC_LEN];
    uint8_t ok;
    o->program(o->user, off, src, n);
    o->read(o->user, off, got, n);
    ok = dc_ct_equal(got, src, n);
    dc_secure_zero(got, sizeof got);
    return ok;
}

/* 1 if all NVF_PAGE_SIZE bytes of the page read 0xFF (erased, never programmed). */
static uint8_t page_blank(const nv_ops *o, uint16_t page)
{
    uint8_t b[32], acc = 0xFF;
    uint16_t i, j;
    for (i = 0; i < NVF_PAGE_SIZE; i += sizeof b) {
        o->read(o->user, page_off(page) + i, b, sizeof b);
        for (j = 0; j < sizeof b; j++) acc &= b[j];
    }
    return acc == 0xFF;
}

/* ---- identity ---------------------------------------------------------------------- */

uint8_t nv_read_identity(const nv_ops *ops, uint8_t id[8], uint8_t key[32])
{
    uint8_t b[NV_ID_LEN];
    uint8_t i, all_ff = 0xFF, ok;

    ops->read(ops->user, NVF_ID_OFF, b, NV_ID_LEN);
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
    /* Only reached while unprovisioned (blank or corrupt identity), so erasing is harmless.
     * A cut anywhere below leaves a blank or corrupt block: still unprovisioned. */
    ops->erase(ops->user, NVF_ID_OFF);
    ok = program_verify(ops, NVF_ID_OFF, b, NV_ID_LEN);
    dc_secure_zero(b, sizeof b);
    return ok;
}

/* ---- counter log ------------------------------------------------------------------- */

static void make_record(const hmac_sha256_key *k, uint16_t page, uint32_t seq, uint32_t used,
                        uint32_t boot, uint8_t rec[NV_REC_LEN])
{
    hmac_sha256_ctx h;
    uint8_t full[HMAC_SHA256_SIZE];
    uint8_t pg[2];

    pg[0] = (uint8_t)(page >> 8);
    pg[1] = (uint8_t)page;
    dc_store_be32(rec, seq);
    dc_store_be32(rec + 4, used);
    dc_store_be32(rec + 8, boot);
    hmac_sha256_start(&h, k);
    hmac_sha256_update(&h, (const uint8_t *)NV_LABEL, NV_LABEL_LEN);
    hmac_sha256_update(&h, pg, 2);                 /* a record copied to another page fails */
    hmac_sha256_update(&h, rec, 12);
    hmac_sha256_finish(&h, full);
    memcpy(rec + 12, full, NV_REC_TAG_LEN);
    dc_secure_zero(full, sizeof full);
}

static uint8_t read_record(const nv_store *s, uint16_t page, uint32_t *seq, uint32_t *used,
                           uint32_t *boot)
{
    uint8_t got[NV_REC_LEN], exp[NV_REC_LEN];

    s->ops->read(s->ops->user, page_off(page), got, NV_REC_LEN);
    *seq = dc_load_be32(got);
    *used = dc_load_be32(got + 4);
    *boot = dc_load_be32(got + 8);
#ifdef DC_INSECURE
    return 1;   /* BASELINE FLAW 2: tag never checked, so `used` can be edited in a dump */
#endif
    make_record(&s->k, page, *seq, *used, *boot, exp);
    return dc_ct_equal(got + 12, exp + 12, NV_REC_TAG_LEN);
}

static uint32_t read_seq(const nv_ops *o, uint16_t page)
{
    uint8_t b[4];
    o->read(o->user, page_off(page), b, 4);
    return dc_load_be32(b);
}

uint8_t nv_open(nv_store *s, const nv_ops *ops, const hmac_sha256_key *k_store)
{
    uint8_t rejected[NVF_PAGES / 8];      /* bit set: that page failed its MAC */
    uint16_t p, best;
    uint32_t seq, best_seq, used, boot;

    memset(s, 0, sizeof *s);
    memset(rejected, 0, sizeof rejected);
    s->ops = ops;
    s->k = *k_store;

    /* As in nv.c: verify only the highest-seq candidate, fall back on a bad tag. */
    for (;;) {
        best = 0xFFFF;
        best_seq = 0;
        for (p = 0; p < NVF_PAGES; p++) {
            if (rejected[p >> 3] & (uint8_t)(1u << (p & 7u))) continue;
            seq = read_seq(ops, p);
            if (seq != 0 && seq != 0xFFFFFFFFul && seq > best_seq) {
                best = p;
                best_seq = seq;
            }
        }
        if (best == 0xFFFF) return 0;                     /* nothing verifies: fail closed */
        if (read_record(s, best, &seq, &used, &boot)) {
            s->seq = seq;
            s->used = used;
            s->boot = boot;
            s->page = best;
            return 1;
        }
        rejected[best >> 3] |= (uint8_t)(1u << (best & 7u));
    }
}

/* Program the record into `page` (which must be blank) and read it back. */
static uint8_t put(nv_store *s, uint16_t page, uint32_t seq, uint32_t used, uint32_t boot)
{
    uint8_t rec[NV_REC_LEN];
    uint8_t ok;

    make_record(&s->k, page, seq, used, boot, rec);
    ok = program_verify(s->ops, page_off(page), rec, NV_REC_LEN);
    if (ok) {                       /* only now is the new state real */
        s->seq = seq;
        s->used = used;
        s->boot = boot;
        s->page = page;
    }
    return ok;
}

uint8_t nv_write(nv_store *s, uint32_t used, uint32_t boot)
{
    uint16_t step, p;
    uint8_t programs = 0, erases = 0;

    if (s->seq >= 0xFFFFFFFEul) return 0;           /* never wrap (and 0xFFFFFFFF = erased) */
    /* Walk forward from the newest record to the first blank page. Every power cut during a
     * commit can leave one torn page behind, and a run of cuts leaves a run of them, so the
     * walk must not give up after a few pages: skipping costs one read, and the next sector
     * erase reclaims them. What is bounded is the slow work: program attempts and erases. */
    for (step = 1; step < NVF_PAGES; step++) {
        p = (uint16_t)((s->page + step) % NVF_PAGES);
        if (p % NVF_PAGES_PER_SECTOR == 0) {
            /* Entering a sector: erase it first, every time, so an erase cut short by a power
             * failure is always redone. Never the sector that holds the newest record. */
            if (sector_of(p) == sector_of(s->page) || erases == NVF_MAX_ERASES) return 0;
            s->ops->erase(s->ops->user, NVF_LOG_OFF + (uint32_t)sector_of(p) * NVF_SECTOR_SIZE);
            erases++;
        }
        if (!page_blank(s->ops, p)) continue;        /* torn by an earlier cut: skip it */
        if (put(s, p, s->seq + 1u, used, boot)) return 1;
        /* program or read-back failed (worn page): the page is not blank now, move on */
        if (++programs == NVF_MAX_TRIES) return 0;
    }
    return 0;
}

uint8_t nv_format(nv_store *s, const nv_ops *ops, const hmac_sha256_key *k_store,
                  uint32_t used, uint32_t boot)
{
    uint8_t i;
    memset(s, 0, sizeof *s);
    s->ops = ops;
    s->k = *k_store;
    /* Erase the whole log, so no record from an earlier provisioning (same key, higher seq)
     * can outrank the fresh one. Idempotent: a cut means provisioning is simply repeated. */
    for (i = 0; i < NVF_LOG_SECTORS; i++)
        ops->erase(ops->user, NVF_LOG_OFF + (uint32_t)i * NVF_SECTOR_SIZE);
    return put(s, 0, 1u, used, boot);
}

#endif /* DC_NV_FLASH */
