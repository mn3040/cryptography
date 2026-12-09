/* device.h - the whole cartridge minus the hardware: boot sequence, provisioning, dispatch.
 *
 * main.cpp only moves bytes between the UART and dev_handle(), and passes in the EEPROM
 * callbacks. Everything that decides something lives here, so it runs (and is power-cut
 * tested) on the host and in the AVR simulator.
 *
 * Boot (dev_boot):
 *   1. self-test failed                 -> DEV_FAILED, every request gets ERROR SELFTEST
 *   2. identity block blank or corrupt  -> DEV_UNPROVISIONED, only PROVISION is accepted
 *   3. no counter record verifies       -> DEV_FAILED, ERROR STORAGE (fail closed: never
 *                                          assume used = 0, that would be a free refill)
 *   4. append a record with boot + 1    -> if that write fails: DEV_FAILED, ERROR STORAGE
 *   5. cart_init(key, id, used, boot)   -> DEV_READY
 *   Step 4 is durable BEFORE any nonce is made, so no (boot, seq) nonce input can ever repeat:
 *   a power cut during step 4 means this boot never issued a nonce.
 *
 * Provisioning (P -> C  PROVISION  cart_id(8) | key(32);  C -> P  PROVISIONED  cart_id(8)):
 *   accepted only while unprovisioned. Writes a fresh counter ring (used 0, boot 0) FIRST and
 *   the identity block LAST, so a power cut at any byte leaves the device unprovisioned
 *   (provision again) or fully provisioned, never "has a key but no counter". After success
 *   the state is DEV_REBOOT: main resets the chip so the normal boot path takes over (the
 *   boot sequence's key derivation would not fit in the watchdog period on top of it).
 *   The key crosses the UART in clear: this is a factory step on a trusted bench.
 */
#ifndef DEVCORE_DEVICE_H
#define DEVCORE_DEVICE_H

#include "cart.h"
#include "nv.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DEV_PROVISION_LEN (CART_ID_LEN + CART_KEY_LEN)   /* 40 */

enum { DEV_FAILED = 0, DEV_UNPROVISIONED = 1, DEV_READY = 2, DEV_REBOOT = 3 };

typedef struct {
    cart_ctx  cart;
    nv_store  nv;
    const nv_ops *ops;
    uint8_t   state;
    uint8_t   fail_code;    /* error code returned while DEV_FAILED */
} device;

void dev_boot(device *d, const nv_ops *ops, uint8_t selftest_ok);

/* Same contract as cart_handle(). */
uint8_t dev_handle(device *d, uint8_t type, const uint8_t *req, uint8_t len,
                   uint8_t *rtype, uint8_t resp[CART_RESP_MAX]);

size_t dev_size(void);      /* for host tests (ctypes) */
uint32_t dev_used(const device *d);
uint32_t dev_boot_count(const device *d);

#ifdef __cplusplus
}
#endif
#endif
