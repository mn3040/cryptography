"""devproto.py - host-side implementation of the device-auth wire format.

Frame:  SOF(0xA5) | TYPE(1) | LEN(1) | PAYLOAD(0..64) | CRC16(2, big-endian)
CRC-16/CCITT-FALSE over TYPE|LEN|PAYLOAD. binascii.crc_hqx(data, 0xFFFF) is exactly that
algorithm, so the host side does not share any CRC code with the firmware: if both agree,
both are (very likely) right.

The CRC only detects line noise. It is NOT a security mechanism: anyone can recompute it.
"""
from __future__ import annotations

import binascii
from dataclasses import dataclass

SOF = 0xA5
MAX_PAYLOAD = 64
OVERHEAD = 5


def crc16(data: bytes) -> int:
    return binascii.crc_hqx(data, 0xFFFF)


def encode(ftype: int, payload: bytes = b"") -> bytes:
    if not 0 <= ftype <= 0xFF:
        raise ValueError("type out of range")
    if len(payload) > MAX_PAYLOAD:
        raise ValueError(f"payload {len(payload)} > {MAX_PAYLOAD}")
    body = bytes([ftype, len(payload)]) + payload
    return bytes([SOF]) + body + crc16(body).to_bytes(2, "big")


@dataclass
class Frame:
    type: int
    payload: bytes


class FrameError(Exception):
    pass


class Decoder:
    """Incremental decoder for the host side (mirror of the firmware state machine).
    feed() takes any chunk of bytes and returns the complete, CRC-valid frames in it."""

    def __init__(self) -> None:
        self.buf = bytearray()
        self.errors = 0

    def reset(self) -> None:
        self.buf.clear()

    def feed(self, data: bytes) -> list[Frame]:
        self.buf += data
        out: list[Frame] = []
        while True:
            i = self.buf.find(SOF)
            if i < 0:
                self.buf.clear()
                return out
            del self.buf[:i]                       # drop garbage before SOF
            if len(self.buf) < 3:
                return out
            n = self.buf[2]
            if n > MAX_PAYLOAD:
                self.errors += 1
                del self.buf[:1]                   # bad header: resync on the next SOF
                continue
            if len(self.buf) < n + OVERHEAD:
                return out                         # wait for more bytes
            raw = bytes(self.buf[: n + OVERHEAD])
            if crc16(raw[1:3 + n]) != int.from_bytes(raw[3 + n:], "big"):
                self.errors += 1
                del self.buf[:1]
                continue
            del self.buf[: n + OVERHEAD]
            out.append(Frame(raw[1], raw[3:3 + n]))
