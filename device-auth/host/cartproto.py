"""cartproto.py - printer (verifier) side of the cartridge protocol. Mirror of cart.h.

Written independently of the C code (Python hmac/hashlib/secrets), so the C cartridge and
this printer check each other: if they disagree on one byte of a MAC input, every tag fails.

Key hierarchy (dev keys only; see DEV_MASTER):
    master secret (printer side)  --HMAC(master, "CART-DIV-v1" | cart_id)-->  K_cart
    K_cart (the only secret in the cartridge)  --HMAC(K, "CART-KDF-v1" | p)-->  K_auth/K_write/K_nonce
Diversification means that pulling K_cart out of one cartridge clones only that cartridge
(its cart_id), not the whole product line.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import struct
from dataclasses import dataclass
from typing import Callable

LABEL = b"CART-AUTH-v1"
KDF_LABEL = b"CART-KDF-v1"
DIV_LABEL = b"CART-DIV-v1"
ID_LEN, NONCE_LEN, TAG_LEN, KEY_LEN = 8, 16, 16, 32
CAPACITY = 1000
VERSION = 1

T_PING, T_PONG = 0x00, 0x80
T_CHALLENGE, T_AUTH = 0x01, 0x81
T_CONSUME, T_CONSUMED = 0x02, 0x82
T_PROVISION, T_PROVISIONED = 0x03, 0x83
T_ERROR = 0x7F

(E_BAD_LEN, E_UNKNOWN, E_NO_SESSION, E_BAD_TAG, E_RANGE, E_STORAGE, E_SELFTEST,
 E_PROVISIONED, E_NOT_PROVISIONED) = range(1, 10)
ERR_NAMES = {E_BAD_LEN: "BAD_LEN", E_UNKNOWN: "UNKNOWN", E_NO_SESSION: "NO_SESSION",
             E_BAD_TAG: "BAD_TAG", E_RANGE: "RANGE", E_STORAGE: "STORAGE", E_SELFTEST: "SELFTEST",
             E_PROVISIONED: "PROVISIONED", E_NOT_PROVISIONED: "NOT_PROVISIONED"}

# EEPROM layout, mirror of nv.h
NV_LABEL = b"CART-NV-v1"
NV_RING_ADDR, NV_SLOTS, NV_SLOT_SIZE, NV_REC_LEN = 0x40, 8, 32, 28

# Flash storage backend (nv.h, DC_NV_FLASH; the RP2040 cartridge): offsets inside the 36 KB
# storage region. Identity sector at 0, then a log of 128 pages, one record per page.
NVF_LABEL = b"CART-NVF-v1"
NVF_PAGE, NVF_SECTOR, NVF_ID_OFF, NVF_LOG_OFF, NVF_LOG_SECTORS = 256, 4096, 0x0000, 0x1000, 8
NVF_PAGES = NVF_LOG_SECTORS * NVF_SECTOR // NVF_PAGE          # 128
NVF_SIZE = NVF_LOG_OFF + NVF_LOG_SECTORS * NVF_SECTOR          # 0x9000

# DEVELOPMENT master secret. It is public (it is in git), so anything keyed from it is a toy.
# A real printer keeps the master in a secure element and never exports it.
DEV_MASTER = bytes.fromhex("6465762d6f6e6c792d6d61737465722d6b65792d646f2d6e6f742d73686970")
DEV_CART_ID = bytes.fromhex("4361727444657631")   # "CartDev1"

Xfer = Callable[[int, bytes], "tuple[int, bytes]"]


def _h(key: bytes, *parts: bytes) -> bytes:
    return hmac.new(key, b"".join(parts), hashlib.sha256).digest()


def diversify(master: bytes, cart_id: bytes) -> bytes:
    return _h(master, DIV_LABEL, cart_id)


def global_key(master: bytes) -> bytes:
    """BASELINE FLAW 3 (M5): the one key every baseline cartridge gets. No cart_id in it."""
    return _h(master, b"CART-GLOBAL-v0")


@dataclass(frozen=True)
class Keys:
    auth: bytes
    write: bytes
    nonce: bytes
    store: bytes     # keys the EEPROM counter records (nv.c); never used on the wire

    @classmethod
    def from_cart_key(cls, k: bytes) -> "Keys":
        return cls(*(_h(k, KDF_LABEL, bytes([p])) for p in (1, 2, 3, 4)))


def nv_record(k_store: bytes, seq: int, used: int, boot: int) -> tuple[int, bytes]:
    """(slot, 28 record bytes) exactly as nv.c writes them. Independent implementation, used
    to check the C code's EEPROM image byte for byte."""
    slot = seq % NV_SLOTS
    body = struct.pack(">III", seq, used, boot)
    return slot, body + _h(k_store, NV_LABEL, bytes([slot]), body)[:16]


def nvf_record(k_store: bytes, page: int, seq: int, used: int, boot: int) -> bytes:
    """The 28 record bytes nv_flash.c writes at the start of log page `page`."""
    body = struct.pack(">III", seq, used, boot)
    return body + _h(k_store, NVF_LABEL, page.to_bytes(2, "big"), body)[:16]


def tag(key: bytes, direction: int, *fields: bytes) -> bytes:
    return _h(key, LABEL, bytes([direction]), *fields)[:TAG_LEN]


class ProtocolError(Exception):
    """The cartridge answered, but not with what the protocol allows."""


class CartError(Exception):
    """The cartridge answered with an ERROR frame."""

    def __init__(self, code: int):
        self.code = code
        super().__init__(f"cartridge error {code:#04x} ({ERR_NAMES.get(code, '?')})")


class AuthFailed(Exception):
    """The cartridge's tag did not verify: not genuine (or tampered in transit)."""


class RollbackDetected(Exception):
    """A genuine cartridge reported less usage than this printer has already seen for it:
    its EEPROM was restored from an older image (or it is a clone of a cartridge this printer
    knows). The cartridge cannot detect this itself; see README "Known limits"."""


class LinkTimeout(Exception):
    """No valid response frame arrived in time (cable, noise, or a reset cartridge)."""


@dataclass
class Session:
    cart_id: bytes
    used: int
    np: bytes
    nk: bytes
    keys: Keys


class Printer:
    """The verifier.

    ledger: per-cartridge high-water mark {cart_id: highest `used` ever seen}. Pass a dict (it
        is updated in place, so the caller can persist it) to refuse a cartridge whose counter
        went backwards: the printer-side mitigation for EEPROM rollback. None: no check.
    baseline: talk to the deliberately INSECURE baseline build (M5, cart.h DC_INSECURE): one
        global key for every cartridge (no diversification) and an AUTH tag without Np.
    """

    def __init__(self, xfer: Xfer, master: bytes = DEV_MASTER, *, ledger: dict | None = None,
                 baseline: bool = False):
        self.xfer = xfer
        self.master = master
        self.ledger = ledger
        self.baseline = baseline

    def cart_key(self, cart_id: bytes) -> bytes:
        """The key a genuine cartridge with this cart_id was provisioned with."""
        if self.baseline:
            return global_key(self.master)   # BASELINE FLAW 3: one key for the whole line
        return diversify(self.master, cart_id)

    def _check_ledger(self, cart_id: bytes, used: int) -> None:
        if self.ledger is None:
            return
        seen = self.ledger.get(cart_id.hex(), 0)
        if used < seen:
            raise RollbackDetected(f"cart {cart_id.hex()} reports used={used}, "
                                   f"but this printer already saw used={seen}")
        self.ledger[cart_id.hex()] = used

    def _call(self, t: int, payload: bytes, expect: int, length: int) -> bytes:
        rt, rp = self.xfer(t, payload)
        if rt == T_ERROR and len(rp) == 1:
            raise CartError(rp[0])
        if rt != expect or len(rp) != length:
            raise ProtocolError(f"unexpected response type={rt:#04x} len={len(rp)}")
        return rp

    def ping(self) -> tuple[int, bytes]:
        rp = self._call(T_PING, b"", T_PONG, 1 + ID_LEN)
        return rp[0], rp[1:]

    def provision(self, cart_id: bytes, key: bytes) -> None:
        """Factory step: give a blank cartridge its identity (write-once). The key travels in
        clear, so do this on a trusted bench. The cartridge resets itself afterwards."""
        if len(cart_id) != ID_LEN or len(key) != KEY_LEN:
            raise ValueError("cart_id must be 8 bytes and key 32 bytes")
        rp = self._call(T_PROVISION, cart_id + key, T_PROVISIONED, ID_LEN)
        if rp != cart_id:
            raise ProtocolError("PROVISIONED echoed a different cart_id")

    def authenticate(self, np: bytes | None = None) -> Session:
        np = secrets.token_bytes(NONCE_LEN) if np is None else np   # fresh, unpredictable
        rp = self._call(T_CHALLENGE, np, T_AUTH, ID_LEN + 4 + NONCE_LEN + TAG_LEN)
        cart_id, used_b, nk, t1 = rp[:8], rp[8:12], rp[12:28], rp[28:]
        keys = Keys.from_cart_key(self.cart_key(cart_id))
        bound = () if self.baseline else (np,)      # BASELINE FLAW 1 (mirror of cart.c)
        if not hmac.compare_digest(t1, tag(keys.auth, 1, *bound, cart_id, used_b, nk)):
            raise AuthFailed("AUTH tag mismatch")
        used = struct.unpack(">I", used_b)[0]
        if used > CAPACITY:
            raise ProtocolError(f"used={used} exceeds capacity")
        self._check_ledger(cart_id, used)
        return Session(cart_id, used, np, nk, keys)

    @staticmethod
    def consume_request(s: Session, delta: int) -> bytes:
        d = struct.pack(">H", delta)
        return d + tag(s.keys.write, 2, s.nk, s.cart_id, struct.pack(">I", s.used), d)

    def consume(self, s: Session, delta: int) -> int:
        """Spend `delta` units in an authenticated session. Returns the new usage count.
        The session is single use, win or lose: authenticate() again for the next one."""
        rp = self._call(T_CONSUME, self.consume_request(s, delta), T_CONSUMED, 4 + TAG_LEN)
        used_b, t3 = rp[:4], rp[4:]
        bound = () if self.baseline else (s.np,)    # BASELINE FLAW 1 (mirror of cart.c)
        if not hmac.compare_digest(t3, tag(s.keys.auth, 3, *bound, s.cart_id, used_b)):
            raise AuthFailed("CONSUMED tag mismatch")
        new = struct.unpack(">I", used_b)[0]
        if new != s.used + delta:
            raise ProtocolError(f"counter moved {s.used} -> {new}, expected +{delta}")
        self._check_ledger(s.cart_id, new)
        return new

    def print_job(self, delta: int, attempts: int = 3) -> int:
        """Authenticate, then spend: what a printer does before every page.

        A lost CONSUMED reply is ambiguous: did the cartridge count the ink or not? Blindly
        re-sending is impossible (the nonce is burned) and would be wrong anyway (it could
        count twice). So after a timeout we re-authenticate and read the counter, which is
        itself MAC-protected, to find out what really happened."""
        s = self.authenticate()
        for _ in range(attempts):
            try:
                return self.consume(s, delta)
            except LinkTimeout:
                before = s.used
                s = self.authenticate()
                if s.used == before + delta:
                    return s.used          # it did commit; only the ACK was lost
                if s.used != before:
                    raise ProtocolError(f"counter moved {before} -> {s.used} unexpectedly")
        raise LinkTimeout(f"CONSUME failed {attempts} times")
