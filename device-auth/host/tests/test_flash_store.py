"""RP2040 port: the C core built with the flash storage backend (-DDC_NV_FLASH, nv_flash.c),
driven by the independent Python printer on a fake NOR flash that loses power at any
programmed byte or in the middle of a sector erase. The same properties test_device.py checks
for the EEPROM build, plus the ones flash adds (fresh pages only, sector erases, log wrap).

The last tests rehearse attacks.py / stress.py's PicoTarget (picotool in BOOTSEL mode)
against a simulated Pico, so the board run on the real Pico exercises tested host code."""
import binascii
import random

import pytest

import attacks as atk
import cartproto as cp
import coresim
import fuzz
import nvimage
import stress

KEY = cp.diversify(cp.DEV_MASTER, cp.DEV_CART_ID)
KS = cp.Keys.from_cart_key(KEY).store


@pytest.fixture(scope="session")
def flashlib():
    try:
        return coresim.load_core(flash=True)
    except coresim.NoCompiler as e:
        pytest.skip(str(e))


def provisioned(lib, flash=None) -> coresim.CDevice:
    d = coresim.CDevice(lib, flash)
    cp.Printer(d.xfer).provision(cp.DEV_CART_ID, KEY)
    d.boot()
    return d


def test_flash_image_matches_independent_python(flashlib):
    """Every byte nv_flash.c writes, recomputed in Python from nv.h's layout."""
    d = provisioned(flashlib)
    cp.Printer(d.xfer).print_job(7)
    mem = bytes(d.ee.mem)
    assert mem[0:4] == b"CPv1" and mem[4:12] == cp.DEV_CART_ID and mem[12:44] == KEY
    assert int.from_bytes(mem[44:46], "big") == binascii.crc_hqx(mem[:44], 0xFFFF)
    assert mem[46:cp.NVF_SECTOR] == b"\xff" * (cp.NVF_SECTOR - 46)
    # provisioning: page 0 (seq 1); boot: page 1 (seq 2, boot 1); print: page 2 (used 7)
    for page, (seq, used, boot) in enumerate([(1, 0, 0), (2, 0, 1), (3, 7, 1)]):
        off = cp.NVF_LOG_OFF + page * cp.NVF_PAGE
        assert mem[off:off + cp.NV_REC_LEN] == cp.nvf_record(KS, page, seq, used, boot)
        assert mem[off + cp.NV_REC_LEN:off + cp.NVF_PAGE] == b"\xff" * (cp.NVF_PAGE - cp.NV_REC_LEN)
    assert mem[cp.NVF_LOG_OFF + 3 * cp.NVF_PAGE:] == b"\xff" * (cp.NVF_SIZE - cp.NVF_LOG_OFF - 3 * cp.NVF_PAGE)
    assert nvimage.FLASH.audit(mem, KS) == (3, 7, 1)
    assert d.ee.violations == []


def test_usage_survives_three_laps_of_the_log(flashlib):
    """400 jobs and 400 reboots: 800 commits, the 128-page log wraps six times, every sector
    is erased and reused; only fresh pages are ever programmed."""
    d = provisioned(flashlib)
    p = cp.Printer(d.xfer)
    for n in range(1, 401):
        p.print_job(1)
        d.boot()
        if n % 50 == 0:
            assert p.authenticate().used == n
            assert nvimage.FLASH.audit(bytes(d.ee.mem), KS)[1] == n
    assert d.boot_count == 401
    # provisioning erases the log (8) and the identity sector (1); after that, one erase each
    # time the log enters a sector: 802 commits (pages 0..801) enter 801 // 16 = 50 sectors
    assert d.ee.erases == cp.NVF_LOG_SECTORS + 1 + 801 // (cp.NVF_SECTOR // cp.NVF_PAGE)
    assert d.ee.violations == []


def _job_at_page(lib, page: int) -> bytes:
    """A flash image whose next commit (after a boot) lands one page before `page`, so the
    print job's own commit lands at `page`."""
    d = provisioned(lib)
    p = cp.Printer(d.xfer)
    p.print_job(10)
    while (nvimage.FLASH.audit(bytes(d.ee.mem), KS)[0] - 1) % cp.NVF_PAGES != (page - 2) % cp.NVF_PAGES:
        p.print_job(1)
    return bytes(d.ee.mem)


@pytest.mark.parametrize("page", [9, cp.NVF_SECTOR // cp.NVF_PAGE, 0],
                         ids=["mid-sector", "erases-next-sector", "wraps-to-page-0"])
@pytest.mark.parametrize("torn", [None, 0x00, 0xA5])
def test_power_cut_at_every_unit_of_a_print_job(flashlib, page, torn):
    image = _job_at_page(flashlib, page)
    base_used = nvimage.FLASH.audit(image, KS)[1]
    units = 1 + cp.NV_REC_LEN + 2                 # erase + record + slack past the end
    for cut in range(1, units + 1):
        fl = coresim.Flash()
        fl.mem[:] = image
        d = coresim.CDevice(flashlib, fl)         # boots: the boot record goes to page - 1
        p = cp.Printer(d.xfer)
        s = p.authenticate()
        assert s.used == base_used
        fl.budget, fl.torn = cut, torn
        try:
            acked = p.consume(s, 5)
        except cp.CartError as e:
            assert e.code == cp.E_STORAGE
            acked = None
        fl.budget = None
        d.boot()
        now = p.authenticate().used
        assert now in (base_used, base_used + 5)
        if acked is not None:
            assert now == acked == base_used + 5   # acknowledged means durable
        assert p.print_job(1) == now + 1           # and it keeps working
        assert fl.violations == []


def test_random_power_cuts_never_repeat_a_nonce(flashlib):
    """Hundreds of random cuts during boots and print jobs, over more than one lap of the log
    (so cuts also land in sector erases): no nonce ever repeats, the counter never goes back
    or skips, and the cartridge always comes back."""
    rng = random.Random(4321)
    d = provisioned(flashlib)
    p = cp.Printer(d.xfer)
    seen_nk, used = set(), 0
    for _ in range(600):
        d.ee.budget, d.ee.torn = rng.randint(1, 40), rng.choice([None, rng.randrange(256)])
        d.boot()
        try:
            s = p.authenticate()
            assert s.nk not in seen_nk
            seen_nk.add(s.nk)
            assert s.used == used
            used = p.consume(s, 1)
        except cp.CartError as e:
            assert e.code == cp.E_STORAGE
        d.ee.budget = None
        d.boot()
        s = p.authenticate()
        assert s.nk not in seen_nk
        seen_nk.add(s.nk)
        assert s.used in (used, used + 1)
        used = s.used
    assert d.ee.erases > 2 * cp.NVF_LOG_SECTORS          # the log wrapped: erases were cut too
    assert d.ee.violations == []


def test_tampered_or_erased_log(flashlib):
    d = provisioned(flashlib)
    p = cp.Printer(d.xfer)
    p.print_job(50)
    newest = cp.NVF_LOG_OFF + 2 * cp.NVF_PAGE         # page 2 (seq 3) holds used = 50
    d.ee.mem[newest + 7] = 0
    d.boot()
    assert p.authenticate().used == 0                 # edit rejected; known rollback limit
    d.ee.mem[cp.NVF_LOG_OFF:] = b"\xff" * (cp.NVF_SIZE - cp.NVF_LOG_OFF)
    d.boot()
    with pytest.raises(cp.CartError) as e:            # erased log: fail closed, no refill
        p.ping()
    assert e.value.code == cp.E_STORAGE


def test_identity_moved_to_another_cart_id_fails(flashlib):
    d = provisioned(flashlib)
    mem = d.ee.mem
    mem[4:12] = b"CartDev2"
    mem[44:46] = binascii.crc_hqx(bytes(mem[:44]), 0xFFFF).to_bytes(2, "big")
    d.boot()
    with pytest.raises(cp.AuthFailed):
        cp.Printer(d.xfer).authenticate()


def test_fuzz_and_stress_on_the_flash_build(flashlib):
    cases, summary = fuzz.run(fuzz.SimTarget(sanitize=False, storage="flash"), n=300, seed=11,
                              deep_every=1)
    assert [c for c in cases if c.problem] == []
    assert summary["used_after"] == summary["used_before"]
    r = stress.run(atk.SimTarget(atk.SECURE, "flash"), cp.CAPACITY, check_every=250,
                   log=lambda *_: None)
    assert r["used"] == cp.CAPACITY and r["resets"] == 4


# ---- PicoTarget rehearsal ---------------------------------------------------------------

class SimulatedPico(atk.PicoTarget):
    """PicoTarget with the hardware replaced: the UART goes to the flash build of the C core,
    and picotool is emulated on a 2 MB flash whose storage region IS that device's flash.
    Everything else (BOOTSEL flow, addresses, image sizes, reboots) is PicoTarget's own."""

    def __init__(self, profile, lib, monkeypatch):
        monkeypatch.setattr(atk.time, "sleep", lambda s: None)
        self.profile, self.usb, self.picotool = profile, None, "picotool"
        self.dev = coresim.CDevice(lib)
        self.bootsel = False
        self.calls = []

    def xfer(self, t, payload):
        if self.bootsel:
            raise cp.LinkTimeout("the Pico is in BOOTSEL: no firmware running")
        r = self.dev.xfer(t, payload)
        if r[0] == cp.T_PROVISIONED:
            self.dev.boot()                 # the firmware resets itself after PROVISIONED
        return r

    def _run(self, *args, check=True):
        import subprocess
        self.calls.append(args)
        base = atk.PICO_XIP_BASE + atk.PICO_STORE_OFFSET
        rc, out = 0, ""
        if args[:3] == ("reboot", "-f", "-u"):
            self.bootsel = True
        elif args == ("info",):
            rc = 0 if self.bootsel else 1
        elif args == ("reboot",):
            assert self.bootsel
            self.bootsel = False
            self.dev.boot()
        elif args[0] == "save":
            assert self.bootsel and args[1] == "-r"
            lo, hi, path = int(args[2], 16), int(args[3], 16), args[4]
            assert lo == base and hi - lo == cp.NVF_SIZE
            open(path, "wb").write(bytes(self.dev.ee.mem))
        elif args[0] == "load":
            assert self.bootsel and args[1] == "-v" and args[3:5] == ("-t", "bin")
            assert args[5] == "-o" and int(args[6], 16) == base
            data = open(args[2], "rb").read()
            assert len(data) == cp.NVF_SIZE
            self.dev.ee.mem[:] = data
        else:
            raise AssertionError(f"unexpected picotool call {args}")
        r = subprocess.CompletedProcess(["picotool", *args], rc, out, "")
        if check and rc:
            raise RuntimeError("picotool failed")
        return r


def test_pico_target_attack_matrix_and_stress(flashlib, monkeypatch):
    """The board-run code path for the Pico, end to end against a simulated Pico: the attack
    suite gives the same table as on the simulator, and the stress test's flash audits pass."""
    old = atk.VERBOSE
    try:
        pico = SimulatedPico(atk.SECURE, flashlib, monkeypatch)
        results = {(r.attack, r.profile): r.outcome for r in atk.run(pico)}
        assert results == {("replay", "secure"): atk.BLOCKED, ("clone", "secure"): atk.BLOCKED,
                           ("tamper", "secure"): atk.BLOCKED, ("rollback", "secure"): atk.DETECTED,
                           ("rollback (no ledger)", "secure"): atk.BROKEN}
        saves = [c for c in pico.calls if c[0] == "save"]
        assert saves and all(c[:4] == ("save", "-r", "0x101f0000", "0x101f9000") for c in saves)
        r = stress.run(SimulatedPico(atk.SECURE, flashlib, monkeypatch), cp.CAPACITY,
                       check_every=500, log=lambda *_: None)
        assert r["used"] == cp.CAPACITY and r["resets"] == 2 and r["boots"][-1] == r["boots"][0] + 2
    finally:
        atk.VERBOSE = old


def test_pico_target_finds_the_baseline_image(flashlib, monkeypatch):
    """fresh() checks the flashed image against --profile, as on the ATmega board."""
    bad = coresim.load_core(insecure=True, flash=True)
    pico = SimulatedPico(atk.SECURE, bad, monkeypatch)
    with pytest.raises(SystemExit, match="cartridge.uf2"):
        pico.fresh(cp.DEV_CART_ID, KEY)
