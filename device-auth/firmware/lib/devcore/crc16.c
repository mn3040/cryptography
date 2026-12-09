#include "crc16.h"

/* Bitwise version: 8 shifts per byte, no 512-byte lookup table (flash/RAM matter more here
 * than speed; a 64-byte frame costs well under 1 ms at 8 MHz). */
uint16_t crc16_update(uint16_t crc, uint8_t byte)
{
    uint8_t i;
    crc ^= (uint16_t)byte << 8;
    for (i = 0; i < 8; i++) {
        crc = (crc & 0x8000u) ? (uint16_t)((crc << 1) ^ 0x1021u) : (uint16_t)(crc << 1);
    }
    return crc;
}

uint16_t crc16(const uint8_t *data, size_t len)
{
    uint16_t crc = CRC16_INIT;
    while (len--) crc = crc16_update(crc, *data++);
    return crc;
}
