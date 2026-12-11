"""M5: the attack suite against the simulated cartridge. Pins the whole matrix: every attack
must break the insecure baseline (so the attack is real, not a test that can't fail) and
must be blocked or detected by the design. The one documented limit (rollback with no
printer-side ledger) is pinned too, so a change in either direction gets noticed."""
import pytest

import attacks as atk
import cartproto as cp

EXPECTED = {
    # (attack, build): outcome
    ("replay", atk.BASELINE): atk.BROKEN,
    ("clone", atk.BASELINE): atk.BROKEN,
    ("tamper", atk.BASELINE): atk.BROKEN,
    ("rollback", atk.BASELINE): atk.BROKEN,
    ("replay", atk.SECURE): atk.BLOCKED,
    ("clone", atk.SECURE): atk.BLOCKED,
    ("tamper", atk.SECURE): atk.BLOCKED,
    ("rollback", atk.SECURE): atk.DETECTED,
    ("rollback (no ledger)", atk.SECURE): atk.BROKEN,      # README "Known limits"
}


@pytest.fixture(scope="module", params=["eeprom", "flash"])
def results(request, lib, insecure_lib):
    """Run for both storage backends: the ATmega32u4's EEPROM and the RP2040's flash. The
    matrix must not depend on where the counter lives."""
    out = {}
    for prof in (atk.BASELINE, atk.SECURE):
        for r in atk.run(atk.SimTarget(prof, request.param)):
            out[(r.attack, r.profile)] = r
    return out


@pytest.mark.parametrize("key", list(EXPECTED), ids=lambda k: f"{k[0]}-{k[1]}")
def test_attack_matrix(results, key):
    r = results[key]
    assert r.outcome == EXPECTED[key], r.evidence


def test_matrix_is_complete(results):
    assert set(results) == set(EXPECTED)


def test_ping_tells_the_builds_apart(lib, insecure_lib):
    """A hardware run must be able to check which image is flashed."""
    for prof, version in ((atk.SECURE, cp.VERSION), (atk.BASELINE, 0)):
        t = atk.SimTarget(prof)
        t.fresh(cp.DEV_CART_ID, atk.cart_key(t, cp.DEV_CART_ID))
        assert cp.Printer(t.xfer).ping()[0] == version


def test_baseline_still_works_normally(insecure_lib):
    """The baseline is a working product with weak security, not a broken one: an honest
    printer and cartridge still authenticate, print and persist."""
    t = atk.SimTarget(atk.BASELINE)
    p = atk.setup(t)
    assert p.print_job(5) == 5
    t.dev.boot()
    assert p.authenticate().used == 5


def test_each_baseline_flaw_is_needed(lib):
    """Each attack needs its own flaw: against the secure C build, a baseline-configured
    printer (global key, no Np, no ledger) does not even get a genuine cartridge to verify,
    so the attacks above really exercise the cartridge's defences, not a printer mismatch."""
    t = atk.SimTarget(atk.SECURE)
    t.fresh(cp.DEV_CART_ID, cp.diversify(cp.DEV_MASTER, cp.DEV_CART_ID))
    with pytest.raises(cp.AuthFailed):
        cp.Printer(t.xfer, baseline=True).authenticate()


def test_ledger_tracks_every_acknowledged_job(lib):
    led = {}
    t = atk.SimTarget(atk.SECURE)
    t.fresh(cp.DEV_CART_ID, cp.diversify(cp.DEV_MASTER, cp.DEV_CART_ID))
    p = cp.Printer(t.xfer, ledger=led)
    p.print_job(7)
    p.print_job(3)
    assert led == {cp.DEV_CART_ID.hex(): 10}
