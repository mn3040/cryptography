"""Shared pytest fixtures: build the firmware's portable C core as a shared library so
Python can call the exact code that runs on the device (via ctypes). The wrappers live in
host/coresim.py so the attack suite (host/attacks.py) can use them too."""
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "host"))  # make host/*.py importable in tests

import coresim  # noqa: E402
from coresim import CCart, CDevice, Eeprom, NvOps  # noqa: E402,F401  (re-exported for tests)


def _load(insecure: bool):
    try:
        return coresim.load_core(insecure)
    except coresim.NoCompiler as e:
        pytest.skip(str(e))


@pytest.fixture(scope="session")
def devcore():
    return _load(False)


@pytest.fixture(scope="session")
def lib(devcore):
    return devcore


@pytest.fixture(scope="session")
def devlib(lib):
    return lib


@pytest.fixture(scope="session")
def insecure_lib():
    """The M5 insecure baseline (-DDC_INSECURE): the same core with its defences removed."""
    return _load(True)
