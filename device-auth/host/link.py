"""link.py - request/response over a byte stream (the UART adapter, via pyserial).

One request frame out, then wait for one valid response frame. Garbage and CRC-damaged
frames are skipped by the decoder; if nothing valid arrives before the deadline, the request
is sent again (for requests where that is safe) or LinkTimeout is raised.
"""
from __future__ import annotations

import time
from typing import Protocol

import devproto as dp
from cartproto import T_CONSUME, LinkTimeout


class Port(Protocol):
    def write(self, data: bytes) -> int | None: ...
    def read(self, n: int) -> bytes: ...
    def reset_input_buffer(self) -> None: ...


class Link:
    """xfer(type, payload) -> (type, payload), usable as cartproto.Printer's transport."""

    def __init__(self, port: Port, timeout: float = 0.5, retries: int = 2):
        # 0.5 s: worst case on the device is ~120 ms of HMAC plus ~20 ms on the wire at
        # 38400 baud. The timeout must be longer than the slowest correct answer, or a slow
        # reply arrives after we gave up and gets mistaken for the answer to the NEXT request.
        self.port = port
        self.timeout = timeout
        self.retries = retries
        self.dec = dp.Decoder()
        self.tx_frames = self.rx_frames = self.timeouts = 0

    def _once(self, t: int, payload: bytes) -> tuple[int, bytes]:
        self.port.reset_input_buffer()     # drop stale bytes (e.g. a late reply)
        self.dec.reset()
        self.port.write(dp.encode(t, payload))
        self.tx_frames += 1
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            frames = self.dec.feed(self.port.read(64))
            if frames:
                self.rx_frames += 1
                return frames[0].type, frames[0].payload
        self.timeouts += 1
        raise LinkTimeout(f"no reply to type {t:#04x} within {self.timeout}s")

    def xfer(self, t: int, payload: bytes) -> tuple[int, bytes]:
        # CONSUME changes state and burns the nonce: never auto-retry it here. The printer
        # decides what to do (see Printer.print_job).
        tries = 1 if t == T_CONSUME else 1 + self.retries
        for i in range(tries):
            try:
                return self._once(t, payload)
            except LinkTimeout:
                if i == tries - 1:
                    raise
        raise AssertionError("unreachable")


def open_serial(port: str, baud: int = 38400) -> Link:
    import serial  # pyserial; imported here so the unit tests don't need it

    # timeout=0.02: read() returns whatever arrived within 20 ms, so the loop above can
    # check its own deadline instead of blocking.
    return Link(serial.Serial(port, baud, timeout=0.02))
