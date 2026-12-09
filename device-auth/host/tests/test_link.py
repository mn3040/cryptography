"""Link layer + printer recovery, against the C cartridge behind a faulty fake serial port.

FaultyPort plays the UART: requests are decoded, handed to the C engine, and the response is
encoded back. Faults are injected per frame: drop the request, drop the reply, corrupt a byte,
or prepend line noise. This is fault injection at the protocol level; on hardware the same
faults come from unplugged wires and electrical noise."""
import pytest

import cartproto as cp
import devproto as dp
from conftest import CCart
from link import Link


class FaultyPort:
    def __init__(self, cart: CCart):
        self.cart = cart
        self.dec = dp.Decoder()
        self.rx = bytearray()
        self.plan = []              # one action per request frame: None/"drop_req"/"drop_resp"/...

    def write(self, data: bytes):
        for f in self.dec.feed(data):
            action = self.plan.pop(0) if self.plan else None
            if action == "drop_req":
                continue                                   # request lost: cartridge never saw it
            out = dp.encode(*self.cart.xfer(f.type, f.payload))
            if action == "drop_resp":
                continue                                   # cartridge acted, reply lost
            if action == "corrupt_resp":
                out = out[:5] + bytes([out[5] ^ 0x10]) + out[6:]   # CRC catches it
            if action == "noise":
                out = b"\x00\xa5\xff\x13" + out
            self.rx += out
        return len(data)

    def read(self, n: int) -> bytes:
        out = bytes(self.rx[:n])
        del self.rx[:n]
        return out

    def reset_input_buffer(self):
        self.rx.clear()


@pytest.fixture
def rig(lib):
    cart = CCart(lib)
    port = FaultyPort(cart)
    link = Link(port, timeout=0.05, retries=2)
    return cart, port, link, cp.Printer(link.xfer)


def test_clean_link(rig):
    cart, _, link, p = rig
    assert p.print_job(4) == 4
    assert (link.tx_frames, link.rx_frames, link.timeouts) == (2, 2, 0)


def test_noise_before_reply_is_skipped(rig):
    _, port, _, p = rig
    port.plan = ["noise", "noise"]
    assert p.print_job(1) == 1


def test_lost_challenge_is_retried(rig):
    _, port, link, p = rig
    port.plan = ["drop_req", "corrupt_resp"]           # two bad tries, third works
    assert p.authenticate().used == 0
    assert link.timeouts == 2


def test_lost_consume_request_is_resent_once_nothing_happened(rig):
    cart, port, _, p = rig
    port.plan = [None, "drop_req"]                     # CHALLENGE ok, CONSUME lost
    assert p.print_job(5) == 5
    assert cart.stored == 5


def test_lost_ack_does_not_double_count(rig):
    """The important one: the cartridge committed, only the reply was lost. A naive retry
    would charge the customer twice (or fail on the burned nonce)."""
    cart, port, _, p = rig
    port.plan = [None, "drop_resp"]
    assert p.print_job(5) == 5
    assert cart.stored == 5


def test_consume_is_never_auto_resent_by_link(rig):
    cart, port, link, p = rig
    s = p.authenticate()
    port.plan = ["drop_resp"]
    with pytest.raises(cp.LinkTimeout):
        p.consume(s, 2)
    assert link.timeouts == 1                          # exactly one try at the link layer
    assert cart.stored == 2


def test_dead_cartridge_times_out(rig):
    _, port, _, p = rig
    port.plan = ["drop_req"] * 10
    with pytest.raises(cp.LinkTimeout):
        p.ping()
