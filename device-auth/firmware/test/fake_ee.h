/* fake_ee.h - power-cuttable fake EEPROM and helpers shared by test_nv and test_device.
 * Header-only (static), included by exactly one .c per test binary. */
#ifndef FAKE_EE_H
#define FAKE_EE_H
#include <unity.h>
#include <string.h>
#include "device.h"
#include "util.h"

#define EE_SIZE (NV_RING_ADDR + NV_SLOTS * NV_SLOT_SIZE)   /* 320: all that nv.c uses */

/* Backing store for the fake EEPROM. On the host: RAM. On the AVR: the chip's real EEPROM
 * (simulated by simavr), because 2.5 KB of RAM cannot hold 576 bytes of test buffers AND the
 * stack the HMAC code needs. The power-cut logic in ee_write() is the same either way. */
#ifdef __AVR__
#include <avr/eeprom.h>
#define SNAP_ADDR 0x200u
static uint8_t raw_get(uint16_t a) { return eeprom_read_byte((const uint8_t *)a); }
static void raw_set(uint16_t a, uint8_t v) { eeprom_update_byte((uint8_t *)a, v); }
#else
#define SNAP_ADDR EE_SIZE
static uint8_t raw[EE_SIZE + NV_SLOTS * NV_SLOT_SIZE];
static uint8_t raw_get(uint16_t a) { return raw[a]; }
static void raw_set(uint16_t a, uint8_t v) { raw[a] = v; }
#endif
static void raw_copy(uint16_t dst, uint16_t src, uint16_t n)
{
    uint16_t i;
    for (i = 0; i < n; i++) raw_set((uint16_t)(dst + i), raw_get((uint16_t)(src + i)));
}
static void raw_fill(uint16_t dst, uint8_t v, uint16_t n)
{
    uint16_t i;
    for (i = 0; i < n; i++) raw_set((uint16_t)(dst + i), v);
}
/* The ring only (the identity block never changes after provisioning). Static, and the ring
 * only, because the AVR has 2.5 KB of RAM for everything: data, bss and stack. */
#define RING_BYTES (NV_SLOTS * NV_SLOT_SIZE)
static void snap_save(void) { raw_copy(SNAP_ADDR, NV_RING_ADDR, RING_BYTES); }
static void snap_restore(void) { raw_copy(NV_RING_ADDR, SNAP_ADDR, RING_BYTES); }
static int32_t budget;          /* byte writes left before "power fails"; -1 = unlimited */
static uint8_t garbage_on_cut;  /* the byte being written at the cut gets this value */
static uint8_t tear;            /* 1: leave a torn byte at the cut; 0: just stop */
static uint16_t stuck_addr;     /* a worn-out cell: writes to it are ignored (0xFFFF = none) */
static uint16_t n_writes;

static uint8_t ee_read(void *u, uint16_t a)
{
    (void)u;
    TEST_ASSERT_TRUE_MESSAGE(a < EE_SIZE, "EEPROM read out of range");
    return raw_get(a);
}

static void ee_write(void *u, uint16_t a, uint8_t v)
{
    (void)u;
    TEST_ASSERT_TRUE_MESSAGE(a < EE_SIZE, "EEPROM write out of range");
    n_writes++;
    if (budget == 0) return;                 /* power is gone */
    if (budget > 0 && --budget == 0) {       /* this is the byte during which power dies */
        if (tear) raw_set(a, garbage_on_cut);
        return;
    }
    if (a == stuck_addr) return;
    raw_set(a, v);
}

static const nv_ops OPS = {ee_read, ee_write, NULL};

static const uint8_t KEY[32] DC_PROGMEM = {
    0x91, 0x82, 0x77, 0x43, 0xa4, 0x86, 0xa9, 0x7d, 0x0e, 0x2b, 0xe3, 0xe6, 0xa5, 0x5b, 0x0f, 0x19,
    0xdc, 0xca, 0x61, 0x2b, 0x01, 0x50, 0x93, 0x60, 0x5d, 0xe7, 0x16, 0xb8, 0xea, 0x29, 0x96, 0x2d};
static const uint8_t ID[8] = {'C', 'a', 'r', 't', 'D', 'e', 'v', '1'};

static device D;                 /* static: ~330 B, keep it off the 2.5 KB AVR stack */
#ifdef FAKE_EE_RING_KEY
static hmac_sha256_key KS;   /* K_store for the dev key, for tests that drive nv.c directly */
#endif

static void power_ok(void) { budget = -1; }

void setUp(void)
{
    raw_fill(0, 0xFF, EE_SIZE);              /* erased EEPROM */
    power_ok();
    tear = 0;
    garbage_on_cut = 0x00;
    stuck_addr = 0xFFFF;
#ifdef FAKE_EE_RING_KEY
    {
        uint8_t key[32];
        DC_MEMCPY_P(key, KEY, 32);
        cart_kdf(&KS, key, CART_KEY_STORE);
        dc_secure_zero(key, sizeof key);
    }
#endif
}
void tearDown(void) {}

#endif
