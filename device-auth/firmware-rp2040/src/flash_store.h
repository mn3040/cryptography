// flash_store.h - the cartridge's storage region in the RP2040's flash, as nv_ops for nv_flash.c.
#ifndef FLASH_STORE_H
#define FLASH_STORE_H

#include "nv.h"

#if !defined(DC_NV_FLASH)
#error "the RP2040 build uses the flash storage backend: compile devcore with -DDC_NV_FLASH"
#endif
#if !defined(CART_STORE_OFFSET) || !defined(CART_STORE_SIZE)
#error "CART_STORE_OFFSET / CART_STORE_SIZE come from CMakeLists.txt"
#endif

extern const nv_ops FLASH_STORE;

#endif
