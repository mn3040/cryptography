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

echo "== [1c] RP2040 flash storage backend: power cuts at every programmed byte and erase =="
(cd firmware && pio test -e native_flash)

echo "== [2] Firmware build for the ATmega32u4 (flash/RAM report): design + M5 baseline =="
(cd firmware && pio run -e device | grep -E "RAM:|Flash:")
(cd firmware && pio run -e device_insecure | grep -E "RAM:|Flash:")

echo "== [2b] Firmware build for the RP2040 (Pico SDK): design + M5 baseline =="
if [ -n "${PICO_SDK_PATH:-}" ] && command -v arm-none-eabi-gcc >/dev/null; then
    cmake -S firmware-rp2040 -B firmware-rp2040/build >/dev/null
    cmake --build firmware-rp2040/build -j4 >/dev/null
    arm-none-eabi-size firmware-rp2040/build/cartridge.elf firmware-rp2040/build/cartridge_insecure.elf
else
    echo "skipped: set PICO_SDK_PATH and install arm-none-eabi-gcc (CI builds it in its own job)"
fi

echo "== [3] Host tests (pytest) =="
python3 -m pytest -q host/tests "$@"

echo "== [4] M5 attack suite on the simulated cartridge (baseline must fall, design must hold) =="
python3 host/attacks.py -q
echo "-- same, C core built with the RP2040's flash storage backend --"
python3 host/attacks.py -q --storage flash

echo "== [5] Frame fuzzer: 2,000 corrupted messages through parser + core (EEPROM, flash) =="
SAN=""
[ "$(uname -s)" = Linux ] && SAN="--sanitize"          # ASan + UBSan
python3 host/fuzz.py $SAN --out "${FUZZ_OUT:-/dev/null}" | tail -n 12
python3 host/fuzz.py $SAN --storage flash --out "${FUZZ_FLASH_OUT:-/dev/null}" | tail -n 4

echo "== [6] Stress: 1,000 print jobs to empty, reset + storage audit every 100 (EEPROM, flash) =="
python3 host/stress.py --out "${STRESS_OUT:-/dev/null}" | tail -n 14
python3 host/stress.py --storage flash --out "${STRESS_FLASH_OUT:-/dev/null}" | tail -n 3
