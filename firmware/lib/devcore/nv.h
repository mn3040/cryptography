/* nv.h - persistent state in EEPROM: the cartridge identity and a power-loss-safe counter.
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

#define NV_ID_ADDR     0x000u
#define NV_ID_LEN      46u
#define NV_RING_ADDR   0x040u
#define NV_SLOTS       8u
#define NV_SLOT_SIZE   32u
#define NV_REC_LEN     28u          /* bytes actually written per record */
#define NV_REC_TAG_LEN 16u
#define NV_LABEL       "CART-NV-v1"
#define NV_LABEL_LEN   10u
#define NV_ID_MAGIC    "CPv1"

typedef struct {
    uint8_t (*read)(void *user, uint16_t addr);
    /* Must not return until the byte is written (or, for avr-libc, must make the next
     * read wait for it): nv_write() relies on a read-back to know the data is durable. */
    void    (*write)(void *user, uint16_t addr, uint8_t value);
    void    *user;
} nv_ops;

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
} nv_store;

/* Find the newest record whose tag verifies. Returns 1 and loads seq/used/boot, or 0 if no
 * record verifies (caller must refuse to operate). k_store: prepared K_store. */
uint8_t nv_open(nv_store *s, const nv_ops *ops, const hmac_sha256_key *k_store);

/* Start a fresh ring: one record (seq 1, used, boot) in slot 1. Used at provisioning only.
 * Stale records from an earlier provisioning do not matter: they verify only under the old
 * key. Returns 1 if the record is durable. */
uint8_t nv_format(nv_store *s, const nv_ops *ops, const hmac_sha256_key *k_store,
                  uint32_t used, uint32_t boot);

/* Append a record (seq + 1) in the next slot and read it back. Returns 1 only when the record
 * is durable; then s->used/boot/seq hold the new values. Returns 0 on a failed write or
 * read-back (worn out cell): s is unchanged and the previous record is still the newest. */
uint8_t nv_write(nv_store *s, uint32_t used, uint32_t boot);

#ifdef __cplusplus
}
#endif
#endif
