/* platform.h - tiny portability shim so the same core compiles for AVR and the host.
 *
 * On AVR, `const` data lives in SRAM unless marked PROGMEM, because flash and RAM
 * are separate address spaces (Harvard architecture; ATmega32u4 datasheet §6 "AVR
 * Memories"). PROGMEM data must be read with the LPM instruction (pgm_read_*).
 * On the host there is one address space, so both macros collapse to plain C.
 */
#ifndef DEVCORE_PLATFORM_H
#define DEVCORE_PLATFORM_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#if defined(__AVR__)
#include <avr/pgmspace.h>
#define DC_PROGMEM PROGMEM
#define DC_READ_U32(p) pgm_read_dword(p)
#define DC_MEMCPY_P(d, s, n) memcpy_P((d), (s), (n))
#else
#define DC_PROGMEM
#define DC_READ_U32(p) (*(p))
#define DC_MEMCPY_P(d, s, n) memcpy((d), (s), (n))
#endif

#endif
