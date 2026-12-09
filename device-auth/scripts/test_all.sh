#!/usr/bin/env bash
# Regression suite: one command runs every test level that is available.
#   scripts/test_all.sh                  unit + host tests (no hardware needed)
#   scripts/test_all.sh --port /dev/ttyACM0   ... plus integration/stress/fault tests on the board
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== [1] Unit tests: C core on the host (Unity, ASan+UBSan) =="
(cd firmware && pio test -e native)

echo "== [1b] Same unit tests as AVR machine code in the simavr ATmega32u4 simulator =="
(cd firmware && pio test -e avrsim)

echo "== [2] Firmware build for the ATmega32u4 (flash/RAM report): design + M5 baseline =="
(cd firmware && pio run -e device | grep -E "RAM:|Flash:")
(cd firmware && pio run -e device_insecure | grep -E "RAM:|Flash:")

echo "== [3] Host tests (pytest) =="
python3 -m pytest -q host/tests "$@"

echo "== [4] M5 attack suite on the simulated cartridge (baseline must fall, design must hold) =="
python3 host/attacks.py

echo "== [5] Frame fuzzer: 2,000 corrupted messages through parser + core =="
if [ "$(uname -s)" = Linux ]; then
    python3 host/fuzz.py --sanitize --out "${FUZZ_OUT:-/dev/null}" | tail -n 12   # ASan + UBSan
else
    python3 host/fuzz.py --out "${FUZZ_OUT:-/dev/null}" | tail -n 12
fi

echo "== [6] Stress: 1,000 print jobs to empty, reset + EEPROM audit every 100 =="
python3 host/stress.py --out "${STRESS_OUT:-/dev/null}" | tail -n 14
