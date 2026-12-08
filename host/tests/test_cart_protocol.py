"""Integration of the C cartridge engine (cart.c, via ctypes) with the Python printer.

Two independent implementations of one protocol: every passing test means both sides agree
on every byte of every MAC input. Also checks the security properties the design claims."""
import struct

import pytest

import cartproto as cp
from conftest import CCart

def err(code):
    return (cp.T_ERROR, bytes([code]))


def test_ping(lib):
    assert cp.Printer(CCart(lib).xfer).ping() == (cp.VERSION, cp.DEV_CART_ID)


def test_happy_path_and_counter_persisted(lib):
    c = CCart(lib)
    p = cp.Printer(c.xfer)
    assert p.print_job(5) == 5
    assert p.print_job(10) == 15
    assert c.stored == 15
    assert p.authenticate().used == 15


def test_genuine_cart_rejected_by_printer_with_other_master(lib):
    with pytest.raises(cp.AuthFailed):
        cp.Printer(CCart(lib).xfer, master=bytes(32)).authenticate()


def test_clone_with_guessed_key_fails(lib):
    """A clone that copies the cart_id but not the key (e.g. got the ID off the wire)."""
    with pytest.raises(cp.AuthFailed):
        cp.Printer(CCart(lib, key=bytes(32)).xfer).authenticate()


def test_auth_response_bound_to_challenge(lib):
    """Replay: a recorded AUTH answer is worthless for a new printer nonce."""
    c = CCart(lib)
    cp.Printer(c.xfer).authenticate()
    (_, recorded) = c.log[-1]
    replayer = cp.Printer(lambda t, pl: recorded)
    with pytest.raises(cp.AuthFailed):
        replayer.authenticate()


def test_consume_replay_rejected(lib):
    c = CCart(lib)
    p = cp.Printer(c.xfer)
    s = p.authenticate()
    req = cp.Printer.consume_request(s, 3)
    assert c.xfer(cp.T_CONSUME, req)[0] == cp.T_CONSUMED
    assert c.xfer(cp.T_CONSUME, req) == err(cp.E_NO_SESSION)      # same session: Nk burned
    p.authenticate()
    assert c.xfer(cp.T_CONSUME, req) == err(cp.E_BAD_TAG)         # new session: new Nk
    assert c.stored == 3


def test_bad_tag_burns_session(lib):
    c = CCart(lib)
    s = cp.Printer(c.xfer).authenticate()
    good = cp.Printer.consume_request(s, 1)
    forged = good[:-1] + bytes([good[-1] ^ 1])
    assert c.xfer(cp.T_CONSUME, forged) == err(cp.E_BAD_TAG)
    assert c.xfer(cp.T_CONSUME, good) == err(cp.E_NO_SESSION)     # no second guess per nonce
    assert c.stored == 0


@pytest.mark.parametrize("flip", range(18))
def test_any_bit_flip_in_consume_rejected(lib, flip):
    c = CCart(lib)
    s = cp.Printer(c.xfer).authenticate()
    req = bytearray(cp.Printer.consume_request(s, 7))
    req[flip] ^= 0x80
    assert c.xfer(cp.T_CONSUME, bytes(req)) == err(cp.E_BAD_TAG)


def test_tampered_delta_from_mitm(lib):
    """Man-in-the-middle rewrites delta 50 -> 1 so the cartridge under-counts."""
    c = CCart(lib)
    s = cp.Printer(c.xfer).authenticate()
    req = cp.Printer.consume_request(s, 50)
    assert c.xfer(cp.T_CONSUME, struct.pack(">H", 1) + req[2:]) == err(cp.E_BAD_TAG)


def test_reflection_auth_tag_is_not_a_write_tag(lib):
    """Domain separation: the cartridge's own tag1 can't be sent back as tag2."""
    c = CCart(lib)
    s = cp.Printer(c.xfer).authenticate()
    t1 = c.log[-1][1][1][28:]
    assert c.xfer(cp.T_CONSUME, struct.pack(">H", 1) + t1) == err(cp.E_BAD_TAG)


def test_range_checks(lib):
    c = CCart(lib, used=cp.CAPACITY - 2)
    p = cp.Printer(c.xfer)
    for bad in (0, 3):
        with pytest.raises(cp.CartError) as e:
            p.print_job(bad)
        assert e.value.code == cp.E_RANGE
    assert p.print_job(2) == cp.CAPACITY
    with pytest.raises(cp.CartError):
        p.print_job(1)                                            # empty


def test_storage_failure_changes_nothing(lib):
    c = CCart(lib, used=10)
    p = cp.Printer(c.xfer)
    c.fail_commit = True
    with pytest.raises(cp.CartError) as e:
        p.print_job(5)
    assert e.value.code == cp.E_STORAGE
    c.fail_commit = False
    assert p.authenticate().used == 10                            # RAM not ahead of storage


def test_nonces_unique_and_boot_count_bound(lib):
    a, b = CCart(lib, boot=1), CCart(lib, boot=2)
    nk = lambda c: cp.Printer(c.xfer).authenticate().nk           # noqa: E731
    seen = {nk(a) for _ in range(200)}
    assert len(seen) == 200
    assert nk(b) not in seen                                      # reboot => different stream
    assert nk(CCart(lib, boot=1)) in seen                         # same boot_count => REPEATS


@pytest.mark.parametrize("t,payload,code", [
    (cp.T_PING, b"x", cp.E_BAD_LEN),
    (cp.T_CHALLENGE, bytes(15), cp.E_BAD_LEN),
    (cp.T_CHALLENGE, bytes(17), cp.E_BAD_LEN),
    (cp.T_CONSUME, bytes(18), cp.E_NO_SESSION),
    (cp.T_CONSUME, bytes(17), cp.E_BAD_LEN),
    (0x55, b"", cp.E_UNKNOWN),
    (cp.T_AUTH, bytes(44), cp.E_UNKNOWN),          # a response type sent as a request
])
def test_malformed_requests(lib, t, payload, code):
    assert CCart(lib).xfer(t, payload) == err(code)


def test_malformed_consume_burns_session(lib):
    c = CCart(lib)
    s = cp.Printer(c.xfer).authenticate()
    assert c.xfer(cp.T_CONSUME, bytes(5)) == err(cp.E_BAD_LEN)
    assert c.xfer(cp.T_CONSUME, cp.Printer.consume_request(s, 1)) == err(cp.E_NO_SESSION)
