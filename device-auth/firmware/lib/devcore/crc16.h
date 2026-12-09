/* crc16.h - CRC-16/CCITT-FALSE: poly 0x1021, init 0xFFFF, no reflection, no final XOR.
 * Check value for ASCII "123456789" is 0x29B1. Python's binascii.crc_hqx(data, 0xFFFF)
 * computes the same CRC, which gives the host an independent implementation.
 *
 * WHAT A CRC IS FOR, AND WHAT IT IS NOT FOR
 * A CRC detects ACCIDENTAL errors: CRC-16 catches every burst error up to 16 bits long, all
 * odd-bit errors (0x1021 has the (x+1) factor) and all but ~1 in 65536 random corruptions.
 * It gives NO security: it is public, keyless, and linear (crc(a^b) relates simply to
 * crc(a)^crc(b)). An attacker who changes the payload just recomputes the CRC. Integrity
 * against an ADVERSARY comes only from the HMAC tag inside the payload. The CRC stops line
 * noise from wasting a MAC check or tripping a security error. */
#ifndef DEVCORE_CRC16_H
#define DEVCORE_CRC16_H

#include "platform.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CRC16_INIT 0xFFFFu

uint16_t crc16_update(uint16_t crc, uint8_t byte);
uint16_t crc16(const uint8_t *data, size_t len);

#ifdef __cplusplus
}
#endif
#endif
