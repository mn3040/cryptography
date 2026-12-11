"""nvimage.py - the cartridge's persistent storage as an image of bytes, for both builds.

What an attacker (attacks.py) or an auditor (stress.py) does with a dump depends on where the
cartridge keeps its state:

    EEPROM   ATmega32u4: 1 KB EEPROM, read and written through the Caterina bootloader
             (nv.c: identity block + 8-slot ring)
    FLASH    RP2040: a 36 KB region at the top of the QSPI flash, read and written in BOOTSEL
             mode with picotool (nv_flash.c: identity sector + 128-page append-only log)

Both are written from the layouts in nv.h, independently of the C code, and use cartproto's
own record MACs.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

import cartproto as cp


@dataclass(frozen=True)
class Record:
    where: int          # EEPROM: ring slot; flash: log page
    offset: int         # byte offset of the record in the image
    seq: int
    used: int
    boot: int
    valid: bool         # its MAC verifies under the given K_store


class _Layout:
    name = ""
    size = 0
    what = ""            # how the README and the logs call it

    def record_offsets(self) -> list[tuple[int, int]]:
        raise NotImplementedError

    def expected(self, k_store: bytes, where: int, seq: int, used: int, boot: int) -> bytes:
        raise NotImplementedError

    def blank(self) -> bytes:
        return b"\xff" * self.size

    def records(self, image: bytes, k_store: bytes) -> list[Record]:
        """Every location that holds something that looks like a record (seq not erased)."""
        out = []
        for where, off in self.record_offsets():
            rec = bytes(image[off:off + cp.NV_REC_LEN])
            seq, used, boot = struct.unpack(">III", rec[:12])
            if seq in (0, 0xFFFFFFFF):
                continue
            ok = self.expected(k_store, where, seq, used, boot) == rec
            out.append(Record(where, off, seq, used, boot, ok))
        return out

    def audit(self, image: bytes, k_store: bytes) -> tuple[int, int, int]:
        """(seq, used, boot) of the newest record whose MAC verifies, or raise: what the
        cartridge will load at its next boot."""
        valid = [r for r in self.records(image, k_store) if r.valid]
        if not valid:
            raise AssertionError(f"no counter record in the {self.what} dump verifies")
        r = max(valid, key=lambda r: r.seq)
        return r.seq, r.used, r.boot

    def set_used_everywhere(self, image: bytes, used: int) -> bytes:
        """Edit the counter the way a refiller with a hex editor would: put `used` into every
        record and leave everything else (including the 16-byte tags) alone. No key needed."""
        img = bytearray(image)
        for _, off in self.record_offsets():
            seq = struct.unpack(">I", img[off:off + 4])[0]
            if seq not in (0, 0xFFFFFFFF):
                img[off + 4:off + 8] = struct.pack(">I", used)
        return bytes(img)


class _Eeprom(_Layout):
    name, size, what = "eeprom", 1024, "EEPROM"

    def record_offsets(self):
        return [(s, cp.NV_RING_ADDR + s * cp.NV_SLOT_SIZE) for s in range(cp.NV_SLOTS)]

    def expected(self, k_store, where, seq, used, boot):
        slot, rec = cp.nv_record(k_store, seq, used, boot)
        return rec if slot == where else b""


class _Flash(_Layout):
    name, size, what = "flash", cp.NVF_SIZE, "flash"

    def record_offsets(self):
        return [(p, cp.NVF_LOG_OFF + p * cp.NVF_PAGE) for p in range(cp.NVF_PAGES)]

    def expected(self, k_store, where, seq, used, boot):
        return cp.nvf_record(k_store, where, seq, used, boot)


EEPROM = _Eeprom()
FLASH = _Flash()
LAYOUTS = {EEPROM.name: EEPROM, FLASH.name: FLASH}
