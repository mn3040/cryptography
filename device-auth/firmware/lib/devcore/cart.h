/* cart.h - cartridge side of the challenge-response protocol (transport independent).
 *
 * The engine takes one decoded request frame (type + payload) and produces one response.
 * It knows nothing about UART, USB or EEPROM: bytes come from the frame parser, and the
 * usage counter is persisted through a callback. That keeps it testable on the host
 * (Unity + pytest via ctypes) and in the AVR simulator, with the same code that ships.
 *
 * Protocol (P = printer, C = cartridge; all integers big-endian, all fields fixed width):
 *
 *   P -> C  CHALLENGE  Np(16)
 *   C -> P  AUTH       cart_id(8) | used(4) | Nk(16) | tag1(16)
 *           tag1 = HMAC(K_auth,  LABEL | 0x01 | Np | cart_id | used | Nk)[:16]
 *
 *   P -> C  CONSUME    delta(2) | tag2(16)
 *           tag2 = HMAC(K_write, LABEL | 0x02 | Nk | cart_id | used | delta)[:16]
 *   C -> P  CONSUMED   used'(4) | tag3(16)
 *           tag3 = HMAC(K_auth,  LABEL | 0x03 | Np | cart_id | used')[:16]
 *
 *   P -> C  PING       (empty)          C -> P  PONG  version(1) | cart_id(8)
 *   any error:                          C -> P  ERROR code(1)
 *
 * Why each piece is there:
 *  - Np (printer nonce): makes tag1 fresh, so a recorded AUTH cannot be replayed (replay/clone).
 *  - Nk (cartridge nonce): makes tag2 fresh, so a recorded CONSUME cannot be replayed. It is
 *    single use: ANY CONSUME, valid or not, ends the session.
 *  - LABEL + direction byte (domain separation): a tag computed for one message can never be
 *    valid for another, e.g. reflecting a cartridge tag back as a printer tag.
 *  - Separate K_auth / K_write: a party that can only verify cartridges cannot authorise writes.
 *  - Tags truncated to 128 bits (NIST SP 800-107r1 §5.3.3): forging is 1 in 2^128 per try, and
 *    each try costs a fresh challenge, so online guessing is hopeless.
 */
#ifndef DEVCORE_CART_H
#define DEVCORE_CART_H

#include "hmac.h"

#ifdef __cplusplus
extern "C" {
#endif

/* M5: building with -DDC_INSECURE makes the deliberately broken BASELINE (env device_insecure
 * and the host's libdevcore_insecure). It exists only so the attack suite (host/attacks.py)
 * can show each attack working against it and failing against this design. Never ship it.
 * Baseline flaws, each marked "BASELINE FLAW" where it is compiled in:
 *   1. the AUTH and CONSUMED tags do not cover the printer nonce -> replay   (cart.c)
 *   2. the counter records' MAC is never checked                 -> tamper   (nv.c)
 *   3. every cartridge gets the same global key (factory side)   -> clone    (cartproto.py)
 *   4. the printer keeps no per-cartridge high-water mark        -> rollback (cartproto.py)
 * PONG reports version 0 for the baseline, so a test run can tell which image is flashed. */
#ifdef DC_INSECURE
#define CART_PROTO_VERSION 0u
#else
#define CART_PROTO_VERSION 1u
#endif
#define CART_LABEL         "CART-AUTH-v1"
#define CART_LABEL_LEN     12u
#define CART_ID_LEN        8u
#define CART_NONCE_LEN     16u
#define CART_TAG_LEN       16u
#define CART_KEY_LEN       32u
#define CART_CAPACITY      1000ul       /* units of "ink" in a new cartridge */

/* Request / response frame types. Responses have the high bit set. */
enum {
    CART_T_PING      = 0x00, CART_T_PONG     = 0x80,
    CART_T_CHALLENGE = 0x01, CART_T_AUTH     = 0x81,
    CART_T_CONSUME   = 0x02, CART_T_CONSUMED = 0x82,
    CART_T_PROVISION = 0x03, CART_T_PROVISIONED = 0x83,   /* handled by device.c */
    CART_T_ERROR     = 0x7F
};

/* Error codes. They are deliberately coarse: an error says WHAT kind of request failed,
 * never anything derived from the key. */
enum {
    CART_E_BAD_LEN    = 0x01,   /* payload length wrong for this type */
    CART_E_UNKNOWN    = 0x02,   /* unknown request type */
    CART_E_NO_SESSION = 0x03,   /* CONSUME without a live CHALLENGE (or nonce already used) */
    CART_E_BAD_TAG    = 0x04,   /* CONSUME tag did not verify */
    CART_E_RANGE      = 0x05,   /* delta == 0, or not enough ink left */
    CART_E_STORAGE    = 0x06,   /* persisting the counter failed: nothing was changed; or, at
                                 * boot, no counter record verified: device is disabled */
    CART_E_SELFTEST   = 0x07,   /* power-on known-answer test failed: device is disabled */
    CART_E_PROVISIONED     = 0x08,  /* PROVISION on a device that already has an identity */
    CART_E_NOT_PROVISIONED = 0x09   /* anything but PROVISION before the device has a key */
};

#define CART_AUTH_LEN     (CART_ID_LEN + 4u + CART_NONCE_LEN + CART_TAG_LEN)   /* 44 */
#define CART_CONSUME_LEN  (2u + CART_TAG_LEN)                                  /* 18 */
#define CART_CONSUMED_LEN (4u + CART_TAG_LEN)                                  /* 20 */
#define CART_RESP_MAX     CART_AUTH_LEN

/* Persist a new usage value. Must return 1 only once the value is durable (it survives a
 * power cut that happens right after the call returns). Return 0 on failure. */
typedef uint8_t (*cart_commit_fn)(void *user, uint32_t new_used);

typedef struct {
    hmac_sha256_key k_auth, k_write, k_nonce;   /* prepared midstates: protect like keys */
    uint8_t  cart_id[CART_ID_LEN];
    uint32_t used;
    uint32_t boot_count;        /* from persistent storage: makes Nk unique across reboots */
    uint32_t nonce_seq;
    uint8_t  np[CART_NONCE_LEN];
    uint8_t  nk[CART_NONCE_LEN];
    uint8_t  session;           /* 1 while a CHALLENGE's Nk may still be used once */
    uint8_t  disabled;          /* self-test failed: answer every request with an error */
    cart_commit_fn commit;
    void    *commit_user;
} cart_ctx;

/* Derive the purpose keys from the cartridge's (diversified) key and reset the session.
 * key: this cartridge's 32-byte key. used / boot_count: loaded from persistent storage. */
void cart_init(cart_ctx *c, const uint8_t key[CART_KEY_LEN], const uint8_t cart_id[CART_ID_LEN],
               uint32_t used, uint32_t boot_count, cart_commit_fn commit, void *commit_user);

/* Purpose key = HMAC(key, "CART-KDF-v1" | purpose), prepared for HMAC. Purposes 1-3 are used
 * inside the engine; CART_KEY_STORE keys the EEPROM records (nv.c). */
#define CART_KEY_STORE 0x04u
void cart_kdf(hmac_sha256_key *out, const uint8_t key[CART_KEY_LEN], uint8_t purpose);

/* Mark the device as unusable (e.g. failed power-on self-test). */
void cart_disable(cart_ctx *c);

/* Handle one request. Writes the response type to *rtype and payload to resp (capacity
 * CART_RESP_MAX); returns the response payload length. Always produces a response. */
uint8_t cart_handle(cart_ctx *c, uint8_t type, const uint8_t *req, uint8_t len,
                    uint8_t *rtype, uint8_t resp[CART_RESP_MAX]);

/* sizeof(cart_ctx), for host tests that allocate the context from Python (ctypes). */
size_t cart_ctx_size(void);

/* Wipe all key material (call before handing the RAM to anything else). */
void cart_wipe(cart_ctx *c);

#ifdef __cplusplus
}
#endif
#endif
