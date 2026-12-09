"""M4: provisioning, persistence and power-loss safety of the real C device (device.c + nv.c),
driven by the independent Python printer. The EEPROM is a fake that can lose power after any
byte, so these tests do what a bench power supply with a relay would, but at every byte."""
import random

import pytest

import cartproto as cp
from conftest import CDevice, Eeprom

KEY = cp.diversify(cp.DEV_MASTER, cp.DEV_CART_ID)


def provisioned(devlib) -> CDevice:
    d = CDevice(devlib)
    cp.Printer(d.xfer).provision(cp.DEV_CART_ID, KEY)
    d.boot()                                     # the firmware resets after PROVISIONED
    return d


def test_blank_device_only_accepts_provision(devlib):
    d = CDevice(devlib)
    p = cp.Printer(d.xfer)
    with pytest.raises(cp.CartError) as e:
        p.ping()
    assert e.value.code == cp.E_NOT_PROVISIONED
    p.provision(cp.DEV_CART_ID, KEY)
    with pytest.raises(cp.CartError) as e:       # not usable until the reset
        p.authenticate()
    assert e.value.code == cp.E_NOT_PROVISIONED
    d.boot()
    assert p.authenticate().used == 0
    with pytest.raises(cp.CartError) as e:       # write-once
        p.provision(cp.DEV_CART_ID, KEY)
    assert e.value.code == cp.E_PROVISIONED


def test_eeprom_image_matches_independent_python(devlib):
    """Every byte nv.c writes, recomputed with Python's hmac: layout, MAC input and key
    derivation all agree."""
    d = provisioned(devlib)
    p = cp.Printer(d.xfer)
    p.print_job(7)
    mem = d.ee.mem
    assert mem[0:4] == b"CPv1" and mem[4:12] == cp.DEV_CART_ID and mem[12:44] == KEY
    import binascii
    assert int.from_bytes(mem[44:46], "big") == binascii.crc_hqx(bytes(mem[:44]), 0xFFFF)
    ks = cp.Keys.from_cart_key(KEY).store
    # provisioning: seq 1 (used 0, boot 0); boot: seq 2 (boot 1); print: seq 3 (used 7)
    for seq, used, boot in [(1, 0, 0), (2, 0, 1), (3, 7, 1)]:
        slot, rec = cp.nv_record(ks, seq, used, boot)
        a = cp.NV_RING_ADDR + slot * cp.NV_SLOT_SIZE
        assert bytes(mem[a:a + cp.NV_REC_LEN]) == rec


def test_firmware_has_no_compiled_in_key():
    """M3 shipped the dev key in flash; M4 must not. Scan the sources the device is built from."""
    import pathlib
    root = pathlib.Path(__file__).resolve().parents[2] / "firmware"
    needle = ", ".join(f"0x{b:02x}" for b in KEY[:4])
    for f in list((root / "src").rglob("*")) + list((root / "lib").rglob("*")):
        if f.is_file():
            assert needle not in f.read_text(errors="ignore"), f


def test_usage_survives_power_cycles(devlib):
    d = provisioned(devlib)
    p = cp.Printer(d.xfer)
    for n in range(1, 21):                       # 20 jobs, 20 reboots: the ring wraps twice
        p.print_job(3)
        d.boot()
        assert p.authenticate().used == 3 * n
    assert d.boot_count == 21


@pytest.mark.parametrize("torn", [None, 0x00, 0xA5])
def test_power_cut_at_every_byte_of_a_print_job(devlib, torn):
    base = provisioned(devlib)
    cp.Printer(base.xfer).print_job(10)
    image = bytearray(base.ee.mem)
    for cut in range(1, cp.NV_REC_LEN + 2):
        ee = Eeprom()
        ee.mem[:] = image
        d = CDevice(devlib, ee)
        p = cp.Printer(d.xfer)
        s = p.authenticate()
        ee.budget, ee.torn = cut, torn
        try:
            acked = p.consume(s, 5)
        except cp.CartError as e:
            assert e.code == cp.E_STORAGE
            acked = None
        ee.budget = None
        d.boot()                                  # power returns
        now = p.authenticate().used
        assert now in (10, 15)
        if acked is not None:
            assert now == acked == 15             # acknowledged means durable
        # and the printer's lost-ACK recovery reaches the right total from either state
        assert p.print_job(1) == now + 1


def test_random_power_cuts_never_repeat_a_nonce(devlib):
    """Thousands of random power cuts during boots and print jobs. Invariants: the counter
    never goes backwards or skips, and no two sessions ever see the same cartridge nonce."""
    rng = random.Random(1234)
    d = provisioned(devlib)
    p = cp.Printer(d.xfer)
    seen_nk, used = set(), 0
    for _ in range(400):
        d.ee.budget, d.ee.torn = rng.randint(1, 40), rng.choice([None, rng.randrange(256)])
        d.boot()
        try:
            s = p.authenticate()
            assert s.nk not in seen_nk
            seen_nk.add(s.nk)
            assert s.used == used
            new = p.consume(s, 1)
            used = new
        except cp.CartError as e:
            assert e.code == cp.E_STORAGE         # boot or commit cut: fail, never lie
        d.ee.budget = None
        d.boot()
        s = p.authenticate()
        assert s.nk not in seen_nk
        seen_nk.add(s.nk)
        assert s.used in (used, used + 1)         # a cut after the last byte may have landed
        used = s.used


def test_tampered_or_erased_counter(devlib):
    d = provisioned(devlib)
    p = cp.Printer(d.xfer)
    p.print_job(50)
    newest = cp.NV_RING_ADDR + 3 * cp.NV_SLOT_SIZE    # seq 3 holds used = 50
    d.ee.mem[newest + 7] = 0                          # edit used 50 -> 0 without the key
    d.boot()
    # The edit itself is rejected. The fall-back to the previous genuine record is the
    # documented rollback limit of MAC-only storage (README, "Known limits").
    assert p.authenticate().used == 0
    d.ee.mem[cp.NV_RING_ADDR:cp.NV_RING_ADDR + 256] = b"\xff" * 256
    d.boot()
    with pytest.raises(cp.CartError) as e:            # erased ring: fail closed, no refill
        p.ping()
    assert e.value.code == cp.E_STORAGE


def test_identity_copied_to_another_board_with_other_id_fails(devlib):
    """Cloning: copy cartridge A's EEPROM, then change the cart_id to impersonate B (and fix
    the CRC). The printer derives B's key from the master, so A's key no longer verifies."""
    import binascii
    d = provisioned(devlib)
    mem = d.ee.mem
    mem[4:12] = b"CartDev2"
    crc = binascii.crc_hqx(bytes(mem[:44]), 0xFFFF)
    mem[44:46] = crc.to_bytes(2, "big")
    d.boot()
    with pytest.raises(cp.AuthFailed):
        cp.Printer(d.xfer).authenticate()
