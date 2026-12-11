/* nv.h - persistent state: the cartridge identity and a power-loss-safe counter.
 *
 * Two storage backends implement the same API, chosen at compile time:
 *   default        EEPROM (ATmega32u4), nv.c: the layout below
 *   DC_NV_FLASH    NOR flash (RP2040), nv_flash.c: an append-only log of records, one per
 *                  freshly erased flash page (layout further down)
 * device.c is the same for both: it only sees nv_open / nv_write / nv_format / identity.
 *
 * EEPROM BACKEND
 *
 * The EEPROM is reached through two callbacks (nv_ops), so the same code runs on the board
 * (avr-libc eeprom_*), in the simulator, and on the host against a RAM array that can
 * "lose power" after any byte. Everything below is tested by cutting power at every byte.
 *
 * LAYOUT (ATmega32u4: 1024 bytes of EEPROM, erased cells read 0xFF)
 *
 *   0x000  identity   magic "CPv1"(4) | cart_id(8) | key(32) | crc16(2)          46 bytes
 *   0x040  ring       NV_SLOTS slots of NV_SLOT_SIZE bytes, each holding one record:
 *                     seq(4) | used(4) | boot(4) | tag(16) | unused(4)
 *                     tag = HMAC(K_store, "CART-NV-v1" | slot | seq | used | boot)[:16]
 *
 * WHY A RING OF MAC'D RECORDS
 *  - Power-loss safety. A commit never overwrites the newest record: it writes the NEXT slot
 *    (slot = seq % NV_SLOTS), then reads it back. If power dies part way, the half-written
 *    record fails its MAC and is ignored, and the previous record is still intact. So after
 *    any power cut the counter holds either the old value or the new one, never a mix, and
 *    it holds the new one for certain once nv_write() has returned 1.
 *  - Integrity. The tag is keyed (K_store, derived from the cartridge key), so editing `used`
 *    in an EEPROM dump, or copying a record from another cartridge, gives an invalid record.
 *    A CRC would not do: anyone can recompute a CRC.
 *  - Wear. Each EEPROM cell survives about 100,000 erase/write cycles (datasheet). Rotating
 *    over 8 slots spreads writes 8 ways: ~800,000 commits + boots before the ring wears out.
 *  - Fail closed. If NO record verifies (ring erased or tampered), the device refuses to
 *    work. It never falls back to used = 0, because "erase the ring" would then be a refill.
 *
 * WHAT IT DOES NOT STOP (see README "Known limits"): a MAC proves who wrote a record, not
 * when. Anyone who can write EEPROM (bootloader, ISP) can restore an older valid image, or
 * corrupt the newest records so an older one is used. That rollback needs monotonic storage
 * the attacker cannot rewrite (a secure element counter, OTP fuses).
 */
#ifndef DEVCORE_NV_H
#define DEVCORE_NV_H

#include "hmac.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NV_ID_LEN      46u
#define NV_REC_LEN     28u          /* bytes actually written per record */
#define NV_REC_TAG_LEN 16u
#define NV_ID_MAGIC    "CPv1"

#ifndef DC_NV_FLASH
/* ---- EEPROM backend (nv.c) ---- */
#define NV_ID_ADDR     0x000u
#define NV_RING_ADDR   0x040u
#define NV_SLOTS       8u
#define NV_SLOT_SIZE   32u
#define NV_LABEL       "CART-NV-v1"
#define NV_LABEL_LEN   10u

typedef struct {
    uint8_t (*read)(void *user, uint16_t addr);
    /* Must not return until the byte is written (or, for avr-libc, must make the next
     * read wait for it): nv_write() relies on a read-back to know the data is durable. */
    void    (*write)(void *user, uint16_t addr, uint8_t value);
    void    *user;
} nv_ops;

#else
/* ---- flash backend (nv_flash.c) ----
 *
 * LAYOUT (offsets inside the storage region the board reserves; 36 KB)
 *
 *   0x0000  identity sector   magic "CPv1"(4) | cart_id(8) | key(32) | crc16(2), rest 0xFF
 *   0x1000  log               NVF_LOG_SECTORS sectors of 4 KB = NVF_PAGES pages of 256 B.
 *                             Page p holds at most one record, at its start:
 *                             seq(4) | used(4) | boot(4) | tag(16), the other 228 bytes 0xFF
 *                             tag = HMAC(K_store, "CART-NVF-v1" | p(2, big endian) | seq | used | boot)[:16]
 *
 * NOR flash is not EEPROM. A program operation can only turn 1 bits into 0, and only an erase
 * of a whole 4 KB sector turns them back to 1. So the EEPROM ring (rewrite slot seq % 8)
 * cannot be used as it is. Instead:
 *
 *  - Append only. A commit writes the first page after the newest record that reads all
 *    0xFF: a byte is never programmed twice between erases. A page left half-written by a
 *    power cut is not blank, so it is skipped, never reused, however many there are in a
 *    row (an early version gave up after 3 and was bricked by 3 cuts in a row: the random
 *    power-cut test in test_nvflash found it).
 *  - Erase ahead, never behind. A sector is erased only when the log enters it (the commit
 *    targets its first page), and the sector holding the newest record is never erased. An
 *    erase cut short is simply done again by the next commit, which targets the same page.
 *    Older records in the erased sector are lost on purpose: the newest one is elsewhere.
 *  - Newest record wins, as in the EEPROM ring: highest seq whose tag verifies, falling back
 *    to the next highest if a record is torn. Binding the page number into the tag means a
 *    record copied to another page does not verify.
 *  - Wear. 8 sectors x 16 pages: each sector is erased once per 128 commits. At ~100,000
 *    erase cycles per sector (W25Q16JV datasheet) that is ~12.8 million commits and boots.
 *
 * Power-cut guarantees are the same as the EEPROM backend's, and tested the same way: power
 * cut at every programmed byte and in the middle of every erase (test_nvflash, test_device_flash,
 * host/tests/test_flash_store.py). The rollback limit is the same too (see above).
 */
#define NVF_PAGE_SIZE        256u
#define NVF_SECTOR_SIZE      4096u
#define NVF_PAGES_PER_SECTOR (NVF_SECTOR_SIZE / NVF_PAGE_SIZE)          /* 16 */
#define NVF_ID_OFF           0x0000u
#define NVF_LOG_OFF          0x1000u
#define NVF_LOG_SECTORS      8u
#define NVF_PAGES            (NVF_LOG_SECTORS * NVF_PAGES_PER_SECTOR)   /* 128 */
#define NVF_SIZE             (NVF_LOG_OFF + NVF_LOG_SECTORS * NVF_SECTOR_SIZE)   /* 0x9000 */
#define NVF_MAX_TRIES        3u     /* failed programs before a commit gives up */
#define NVF_MAX_ERASES       2u     /* sector erases one commit may do (bounds its time) */
#define NV_LABEL             "CART-NVF-v1"
#define NV_LABEL_LEN         11u

typedef struct {
    /* Read n bytes at offset off of the storage region. */
    void (*read)(void *user, uint32_t off, uint8_t *dst, uint16_t n);
    /* Program n <= NVF_PAGE_SIZE bytes at a page-aligned offset (NOR: new = old AND data).
     * Returns when the program has finished; nv_flash.c reads the bytes back. */
    void (*program)(void *user, uint32_t off, const uint8_t *src, uint16_t n);
    /* Erase the 4 KB sector at a sector-aligned offset (every byte becomes 0xFF). */
    void (*erase)(void *user, uint32_t off);
    void *user;
} nv_ops;
#endif

enum { NV_ID_OK = 0, NV_ID_BLANK = 1, NV_ID_CORRUPT = 2 };

/* Read the identity block. Returns NV_ID_OK and fills id/key, or NV_ID_BLANK (never
 * provisioned: every byte 0xFF) or NV_ID_CORRUPT (anything else that does not check out,
 * e.g. provisioning was cut short). On failure id/key are zeroed. */
uint8_t nv_read_identity(const nv_ops *ops, uint8_t id[8], uint8_t key[32]);

/* Write and read back the identity block. Returns 1 on success. */
uint8_t nv_write_identity(const nv_ops *ops, const uint8_t id[8], const uint8_t key[32]);

typedef struct {
    const nv_ops   *ops;
    hmac_sha256_key k;      /* K_store midstate */
    uint32_t seq;           /* seq of the newest valid record */
    uint32_t used;
    uint32_t boot;
#ifdef DC_NV_FLASH
    uint16_t page;          /* log page holding the newest record */
#endif
} nv_store;

/* Find the newest record whose tag verifies. Returns 1 and loads seq/used/boot, or 0 if no
 * record verifies (caller must refuse to operate). k_store: prepared K_store. */
uint8_t nv_open(nv_store *s, const nv_ops *ops, const hmac_sha256_key *k_store);

/* Start a fresh ring: one record (seq 1, used, boot) in slot 1 (flash: erase the log, record
 * in page 0). Used at provisioning only. Records from an earlier provisioning under the same
 * key are invalidated; under another key they never verify. Returns 1 if the record is
 * durable. */
uint8_t nv_format(nv_store *s, const nv_ops *ops, const hmac_sha256_key *k_store,
                  uint32_t used, uint32_t boot);

/* Append a record (seq + 1) in the next slot and read it back. Returns 1 only when the record
 * is durable; then s->used/boot/seq hold the new values. Returns 0 on a failed write or
 * read-back (worn out cell): s is unchanged and the previous record is still the newest.
 * (Flash: a page that is not blank, e.g. torn by an earlier power cut, is skipped; a page
 * whose program fails is skipped too, up to NVF_MAX_TRIES failed programs.) */
uint8_t nv_write(nv_store *s, uint32_t used, uint32_t boot);

#ifdef __cplusplus
}
#endif
#endif
