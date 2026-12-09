"""spec_vectors.py - the golden transcript and test vectors in docs/PROTOCOL.md (M7).

Everything here is computed from the formulas in the spec with Python's hashlib/hmac only, so
it is an independent reading of the spec. host/tests/test_spec_vectors.py checks that:
  1. docs/spec_vectors.json is exactly what this script computes (the doc is not stale), and
  2. the real C core (device.c + cart.c + nv.c via ctypes), driven with the same requests,
     answers with the same bytes on the wire and writes the same EEPROM records.
la_synth.py turns the transcript into a synthetic logic-analyzer capture.

Fixed inputs (all public, development only): the DEV master in cartproto.py, cart_id
"CartDev1", a blank EEPROM, and the printer nonce Np = 00 01 02 ... 0f.

    python host/spec_vectors.py            # print the JSON
    python host/spec_vectors.py --write    # regenerate docs/spec_vectors.json
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import pathlib
import struct

import cartproto as cp
import devproto as dp

ROOT = pathlib.Path(__file__).resolve().parents[1]
JSON_PATH = ROOT / "docs" / "spec_vectors.json"
NP = bytes(range(16))
DELTA = 1


def _h(key: bytes, *parts: bytes) -> bytes:
    return hmac.new(key, b"".join(parts), hashlib.sha256).digest()


def nonce(k_nonce: bytes, boot: int, seq: int) -> bytes:
    """Nk = HMAC(K_nonce, boot | seq)[:16]  (spec section 5.3)."""
    return _h(k_nonce, struct.pack(">II", boot, seq))[:16]


def build() -> dict:
    cart_id = cp.DEV_CART_ID
    k_cart = cp.diversify(cp.DEV_MASTER, cart_id)
    keys = cp.Keys.from_cart_key(k_cart)

    # Life of a blank cartridge: PROVISION writes record seq 1 (used 0, boot 0); the reset
    # that follows boots with boot 1 (record seq 2) before any nonce exists.
    boot, used = 1, 0
    nk = nonce(keys.nonce, boot, 0)
    t1 = cp.tag(keys.auth, 1, NP, cart_id, struct.pack(">I", used), nk)
    d = struct.pack(">H", DELTA)
    t2 = cp.tag(keys.write, 2, nk, cart_id, struct.pack(">I", used), d)
    used2 = used + DELTA
    t3 = cp.tag(keys.auth, 3, NP, cart_id, struct.pack(">I", used2))

    exchanges = [
        ("provision", "PROVISION", cp.T_PROVISION, cart_id + k_cart, cp.T_PROVISIONED, cart_id),
        # (the cartridge resets here: boot 0 -> 1)
        ("ping", "PING", cp.T_PING, b"", cp.T_PONG, bytes([cp.VERSION]) + cart_id),
        ("challenge", "CHALLENGE", cp.T_CHALLENGE, NP, cp.T_AUTH,
         cart_id + struct.pack(">I", used) + nk + t1),
        ("consume", "CONSUME", cp.T_CONSUME, d + t2, cp.T_CONSUMED,
         struct.pack(">I", used2) + t3),
        ("replay", "CONSUME (same bytes again)", cp.T_CONSUME, d + t2, cp.T_ERROR,
         bytes([cp.E_NO_SESSION])),
    ]
    transcript = [{
        "step": step, "what": what,
        "request": dp.encode(rt, rp).hex(), "response": dp.encode(st, sp).hex(),
    } for step, what, rt, rp, st, sp in exchanges]

    records = []
    for seq, u, b in ((1, 0, 0), (2, 0, 1), (3, used2, 1)):
        slot, rec = cp.nv_record(keys.store, seq, u, b)
        records.append({"seq": seq, "used": u, "boot": b, "slot": slot,
                        "addr": f"0x{cp.NV_RING_ADDR + slot * cp.NV_SLOT_SIZE:03x}",
                        "bytes": rec.hex()})

    identity = b"CPv1" + cart_id + k_cart
    identity += dp.crc16(identity).to_bytes(2, "big")

    return {
        "inputs": {"master": cp.DEV_MASTER.hex(), "cart_id": cart_id.hex(),
                   "cart_id_ascii": cart_id.decode(), "np": NP.hex(), "delta": DELTA},
        "keys": {"k_cart": k_cart.hex(), "k_auth": keys.auth.hex(), "k_write": keys.write.hex(),
                 "k_nonce": keys.nonce.hex(), "k_store": keys.store.hex()},
        "nonces": {"nk_boot1_seq0": nk.hex(), "nk_boot1_seq1": nonce(keys.nonce, 1, 1).hex()},
        "tags": {"tag1_auth": t1.hex(), "tag2_consume": t2.hex(), "tag3_consumed": t3.hex()},
        "crc16": {"input": "313233343536373839", "check": f"{dp.crc16(b'123456789'):04x}"},
        "transcript": transcript,
        "eeprom": {"identity_0x000": identity.hex(), "records": records},
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--write", action="store_true", help=f"write {JSON_PATH.relative_to(ROOT)}")
    a = ap.parse_args()
    text = json.dumps(build(), indent=2) + "\n"
    if a.write:
        JSON_PATH.parent.mkdir(exist_ok=True)
        JSON_PATH.write_text(text)
        print(f"wrote {JSON_PATH}")
    else:
        print(text, end="")


if __name__ == "__main__":
    main()
