"""M7: the test vectors printed in docs/PROTOCOL.md are current, and the real C core produces
them byte for byte (requests in, wire bytes out, EEPROM records written)."""
import json

import cartproto as cp
import devproto as dp
import spec_vectors as sv
from conftest import CDevice


def test_json_is_current():
    assert json.loads(sv.JSON_PATH.read_text()) == sv.build(), \
        "docs/spec_vectors.json is stale: run python host/spec_vectors.py --write"


def test_crc_check_value():
    # CRC-16/CCITT-FALSE catalogue check value (spec section 3)
    assert sv.build()["crc16"]["check"] == "29b1"


def test_c_core_reproduces_transcript(devlib):
    v = sv.build()
    d = CDevice(devlib)                       # blank EEPROM
    for i, ex in enumerate(v["transcript"]):
        req = dp.Decoder().feed(bytes.fromhex(ex["request"]))[0]
        rt, rp = d.xfer(req.type, req.payload)
        assert dp.encode(rt, rp).hex() == ex["response"], ex["step"]
        if ex["step"] == "provision":
            d.boot()                          # the board resets itself after PROVISION
    assert d.used == 1 and d.boot_count == 1

    ee = d.ee.mem
    ident = bytes.fromhex(v["eeprom"]["identity_0x000"])
    assert bytes(ee[:len(ident)]) == ident
    for r in v["eeprom"]["records"]:
        a = int(r["addr"], 16)
        assert bytes(ee[a:a + cp.NV_REC_LEN]).hex() == r["bytes"], r["seq"]
