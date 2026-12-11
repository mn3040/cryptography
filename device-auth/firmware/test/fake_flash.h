/* fake_flash.h - power-cuttable fake NOR flash for the DC_NV_FLASH backend (nv_flash.c).
 * Header-only (static), included by exactly one .c per test binary. Host only (native_flash).
 *
 * Behaves like the RP2040's QSPI NOR flash (W25Q16JV) as nv_flash.c sees it:
 *   - program: new = old AND data, inside one 256-byte page, at a page-aligned offset;
 *   - erase: one 4 KB sector becomes all 0xFF.
 *
 * Power cuts. `budget` counts units of work before power fails: one unit per programmed
 * byte and one per sector erase. When it runs out:
 *   - in a program, the bytes before the cut are programmed, the byte being programmed is
 *     torn (old AND garbage_on_cut) if `tear` is set, and nothing after it changes;
 *   - in an erase, with `tear` clear nothing happened yet; with `tear` set the sector is left
 *     half erased: a mix of 0xFF bytes and old bytes with extra bits set (old OR garbage),
 *     which is what an interrupted erase can leave behind.
 * After the cut every operation is ignored until power_ok().
 *
 * The "fresh pages" rule is enforced: programming a page that is not entirely 0xFF fails
 * the test. nv_flash.c must never program a byte twice between erases.
 */
#ifndef FAKE_FLASH_H
#define FAKE_FLASH_H
#include <unity.h>
#include <string.h>
#include "device.h"
#include "util.h"

#if !defined(DC_NV_FLASH)
#error "fake_flash.h tests the flash backend: build with -DDC_NV_FLASH (env native_flash)"
#endif

static uint8_t raw[NVF_SIZE];
static uint8_t snap[NVF_SIZE];
static int32_t budget;          /* units left before power fails; -1 = unlimited */
static uint8_t garbage_on_cut;
static uint8_t tear;
static uint8_t worn[NVF_PAGES];  /* 1: programs to that log page come out wrong */
static uint32_t n_units;        /* units of work done (programmed bytes + erases) */
static uint32_t n_erases;

static void raw_fill(uint32_t off, uint8_t v, uint32_t n) { memset(raw + off, v, n); }
static void snap_save(void) { memcpy(snap, raw, sizeof raw); }
static void snap_restore(void) { memcpy(raw, snap, sizeof raw); }
static void power_ok(void) { budget = -1; }

/* 1 if power fails during this unit of work (and every later one is lost). */
static uint8_t spend_unit(void)
{
    n_units++;
    if (budget == 0) return 1;
    if (budget > 0 && --budget == 0) return 1;
    return 0;
}

static void fl_read(void *u, uint32_t off, uint8_t *dst, uint16_t n)
{
    (void)u;
    TEST_ASSERT_TRUE_MESSAGE(off + n <= NVF_SIZE, "flash read out of range");
    memcpy(dst, raw + off, n);
}

static void fl_program(void *u, uint32_t off, const uint8_t *src, uint16_t n)
{
    uint16_t i;
    (void)u;
    TEST_ASSERT_TRUE_MESSAGE(off % NVF_PAGE_SIZE == 0, "program not page aligned");
    TEST_ASSERT_TRUE_MESSAGE(n > 0 && n <= NVF_PAGE_SIZE, "program larger than a page");
    TEST_ASSERT_TRUE_MESSAGE(off + n <= NVF_SIZE, "program out of range");
    if (budget != 0) {                       /* power still on: check the fresh-page rule */
        uint8_t acc = 0xFF;
        for (i = 0; i < NVF_PAGE_SIZE; i++) acc &= raw[off + i];
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xFF, acc, "programmed a page that was not erased");
    }
    for (i = 0; i < n; i++) {
        if (budget == 0) return;
        if (spend_unit()) {
            if (tear) raw[off + i] &= garbage_on_cut;
            return;
        }
        if (off >= NVF_LOG_OFF && worn[(off - NVF_LOG_OFF) / NVF_PAGE_SIZE] && i == 20) {
            raw[off + i] &= 0x0F;                /* a worn cell: the byte comes out wrong */
            continue;
        }
        raw[off + i] &= src[i];
    }
}

static void fl_erase(void *u, uint32_t off)
{
    uint32_t i;
    (void)u;
    TEST_ASSERT_TRUE_MESSAGE(off % NVF_SECTOR_SIZE == 0, "erase not sector aligned");
    TEST_ASSERT_TRUE_MESSAGE(off + NVF_SECTOR_SIZE <= NVF_SIZE, "erase out of range");
    if (budget == 0) return;
    n_erases++;
    if (spend_unit()) {
        if (tear)
            for (i = 0; i < NVF_SECTOR_SIZE; i++)
                raw[off + i] = (uint8_t)(((i * 7u + garbage_on_cut) & 4u) ? 0xFF
                                                                         : (raw[off + i] | garbage_on_cut));
        return;
    }
    memset(raw + off, 0xFF, NVF_SECTOR_SIZE);
}

static const nv_ops OPS = {fl_read, fl_program, fl_erase, NULL};

static const uint8_t KEY[32] = {
    0x91, 0x82, 0x77, 0x43, 0xa4, 0x86, 0xa9, 0x7d, 0x0e, 0x2b, 0xe3, 0xe6, 0xa5, 0x5b, 0x0f, 0x19,
    0xdc, 0xca, 0x61, 0x2b, 0x01, 0x50, 0x93, 0x60, 0x5d, 0xe7, 0x16, 0xb8, 0xea, 0x29, 0x96, 0x2d};
static const uint8_t ID[8] = {'C', 'a', 'r', 't', 'D', 'e', 'v', '1'};

static device D;
static hmac_sha256_key KS;      /* K_store for the dev key */

void setUp(void)
{
    raw_fill(0, 0xFF, NVF_SIZE);             /* erased flash */
    power_ok();
    tear = 0;
    garbage_on_cut = 0x00;
    memset(worn, 0, sizeof worn);
    n_units = n_erases = 0;
    cart_kdf(&KS, KEY, CART_KEY_STORE);
}
void tearDown(void) {}

#endif
