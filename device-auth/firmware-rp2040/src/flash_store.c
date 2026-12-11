// flash_store.c - nv_ops for nv_flash.c on the RP2040: the cartridge's storage region in the
// Pico's QSPI flash (W25Q16JV, 2 MB).
//
// The region is the top CART_STORE_SIZE bytes of flash (CMakeLists.txt). The linker script is
// cut short so the firmware image can never grow into it (a link error, not a silent overlap),
// and UF2 / picotool uploads only rewrite the sectors the image covers, so the identity and
// the counter survive firmware updates, as EEPROM did on the ATmega32u4.
//
// While the RP2040 programs or erases its flash, nothing may run from flash (XIP): the chip
// would read garbage instead of instructions. flash_range_program/erase run from RAM; this
// file turns interrupts off around them so no handler in flash runs either. Core 1 is never
// started, so it needs no lockout. An erase takes ~45 ms (400 ms worst case, datasheet), with
// the UART still receiving into its 32-byte hardware FIFO: enough, because the printer is
// half duplex and sends nothing while it waits for the reply this commit belongs to.
#include "flash_store.h"

#include <string.h>

#include "hardware/flash.h"
#include "hardware/regs/addressmap.h"
#include "hardware/sync.h"
#include "hardware/watchdog.h"

static_assert(NVF_SIZE <= CART_STORE_SIZE, "nv_flash.c layout larger than the reserved region");
static_assert(CART_STORE_OFFSET % FLASH_SECTOR_SIZE == 0, "storage must start on a sector");
static_assert(NVF_PAGE_SIZE == FLASH_PAGE_SIZE && NVF_SECTOR_SIZE == FLASH_SECTOR_SIZE,
              "nv.h page/sector sizes differ from the RP2040's flash");

static void fl_read(void *user, uint32_t off, uint8_t *dst, uint16_t n)
{
    (void)user;
    // The no-cache alias reads the flash chip itself, never a stale line in the XIP cache,
    // so nv_flash.c's read-back checks what is really stored.
    memcpy(dst, (const void *)(XIP_NOCACHE_NOALLOC_BASE + CART_STORE_OFFSET + off), n);
}

static void fl_program(void *user, uint32_t off, const uint8_t *src, uint16_t n)
{
    // flash_range_program writes whole 256-byte pages. Pad with 0xFF: programming a 1 bit
    // changes nothing, so the rest of the page stays erased.
    static uint8_t page[FLASH_PAGE_SIZE];
    (void)user;
    if (off % FLASH_PAGE_SIZE != 0 || n > FLASH_PAGE_SIZE || off + n > CART_STORE_SIZE) return;
    memset(page, 0xFF, sizeof page);
    memcpy(page, src, n);
    uint32_t irq = save_and_disable_interrupts();
    flash_range_program(CART_STORE_OFFSET + off, page, FLASH_PAGE_SIZE);
    restore_interrupts(irq);
    memset(page, 0xFF, sizeof page);       // the identity page held the key
}

static void fl_erase(void *user, uint32_t off)
{
    (void)user;
    if (off % FLASH_SECTOR_SIZE != 0 || off + FLASH_SECTOR_SIZE > CART_STORE_SIZE) return;
    // Up to 400 ms with interrupts off. A commit does at most NVF_MAX_ERASES of these and
    // provisioning does nine, so feed the watchdog before each one.
    watchdog_update();
    uint32_t irq = save_and_disable_interrupts();
    flash_range_erase(CART_STORE_OFFSET + off, FLASH_SECTOR_SIZE);
    restore_interrupts(irq);
}

const nv_ops FLASH_STORE = {fl_read, fl_program, fl_erase, NULL};
