/* dev_key.h - DEVELOPMENT cartridge identity. NOT A SECRET: it is in git.
 *
 * KEY = HMAC-SHA256(DEV_MASTER, "CART-DIV-v1" | CART_ID), computed by host/cartproto.py.
 * Each cartridge stores only its own diversified key, so a key pulled from one cartridge
 * clones only that cartridge's ID.
 *
 * Milestone 3 keeps the key in flash (PROGMEM). Anyone who can read flash (ISP or JTAG with
 * the lock bits unset, or a bootloader that reads flash back) gets the key. A later milestone
 * provisions it into EEPROM per device; a production part keeps it in a secure element. */
#ifndef DEV_KEY_H
#define DEV_KEY_H

#include <avr/pgmspace.h>
#include <stdint.h>

static const uint8_t DEV_CART_ID[8] = {'C', 'a', 'r', 't', 'D', 'e', 'v', '1'};

static const uint8_t DEV_CART_KEY[32] PROGMEM = {
    0x91, 0x82, 0x77, 0x43, 0xa4, 0x86, 0xa9, 0x7d, 0x0e, 0x2b, 0xe3, 0xe6, 0xa5, 0x5b, 0x0f, 0x19,
    0xdc, 0xca, 0x61, 0x2b, 0x01, 0x50, 0x93, 0x60, 0x5d, 0xe7, 0x16, 0xb8, 0xea, 0x29, 0x96, 0x2d};

#endif
