# Cryptography: from number theory to embedded authentication

[![device-auth CI](https://github.com/mn3040/cryptography/actions/workflows/device-auth.yml/badge.svg)](https://github.com/mn3040/cryptography/actions/workflows/device-auth.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Public-key cryptography from two ends: the mathematics that makes it secure (and the
algorithms that attack it), and a real authentication protocol built from scratch on a
microcontroller, then attacked on the bench.

| Project | What it is | Stack |
|---|---|---|
| **[`device-auth/`](device-auth/)** | A cartridge-authentication protocol in C on an ATmega32u4, attacked with replay, cloning, tampering and rollback, and tested at every level in CI | C, PlatformIO, Python, simavr, GitHub Actions |
| **[`notebooks/`](notebooks/)** | Number theory, RSA and elliptic curves, plus two attacks: Lenstra's ECM factorization and baby-step giant-step for the ECDLP | SageMath, Jupyter |

## Repository layout

```
cryptography/
├── device-auth/                 Embedded authentication project (full write-up in its README)
│   ├── firmware/                  C firmware, crypto library and Unity tests (PlatformIO)
│   ├── host/                      Python "printer", attack suite, fuzzer, stress test, pytest
│   ├── scripts/                   test_all.sh (every hardware-free test) and mutation testing
│   ├── docs/                      Protocol spec, STRIDE threat model, test plan, one-page summary
│   ├── TEST_REPORT.md             Results of every test level, in simulation and on the board
│   └── LEARNING_LOG.md            Design decisions and what each one taught
├── notebooks/                   SageMath notebooks, numbered in reading order
│   ├── 01_number_theory_and_rsa.ipynb
│   ├── 02_elliptic_curves_over_finite_fields.ipynb
│   ├── 03_lenstra_ecm_walkthrough.ipynb
│   ├── 04_ecm_factorization.ipynb
│   ├── 05_baby_step_giant_step_ecdlp.ipynb
│   └── writeups/                  PDF write-up of the baby-step giant-step implementation
├── .github/workflows/           CI for device-auth
└── LICENSE
```

---

## device-auth: cartridge authentication on a microcontroller

An Adafruit Circuit Playground Classic (ATmega32u4) plays a printer cartridge; a PC plays the
printer and talks to it over a real UART. The cartridge proves it is genuine with
HMAC-SHA-256 challenge-response, and ink is only counted down on an authenticated,
single-use request.

- **Crypto from scratch:** SHA-256 and HMAC in C, checked against FIPS 180-4 and RFC 4231
  vectors, with a power-on self-test on the chip
- **Protocol design:** fresh nonces on both sides, per-cartridge diversified keys, separate
  purpose keys (NIST SP 800-108r1), domain-separated MACs, constant-time tag checks
- **Secure storage:** a MAC-verified, power-loss-safe usage counter in EEPROM that fails closed
- **Attacked on the bench:** a deliberately insecure baseline shows what each defence is for.
  Verified on the board and pinned in CI:

  | Attack | Insecure baseline | This design |
  |---|---|---|
  | Replay a recorded print job | Broken | **Blocked** |
  | Clone from a stolen key | Broken | **Blocked** |
  | Edit the counter in EEPROM | Broken | **Blocked** |
  | Restore an old EEPROM image | Broken | **Detected** by the printer |

- **Tested at every level:** Unity under ASan/UBSan and in a cycle-accurate AVR simulator,
  power cuts at every byte of every EEPROM write, a 2,000-message frame fuzzer, a 1,000-job
  stress test, mutation testing, and an independent Python implementation
- **Checked on the wire:** logic-analyzer captures of every message type, decoded from the raw
  signal and checked byte for byte against the [protocol spec](device-auth/docs/PROTOCOL.md);
  a [STRIDE threat model](device-auth/docs/THREAT_MODEL.md) and [test report](device-auth/TEST_REPORT.md)
  record what each defence stops and what it cannot
- **Visible on the bench:** the LED ring is a live ink gauge, and it flashes red with a buzz
  when it rejects a request

**Status:** milestones M1–M7 complete and verified on the board. In progress (M8): the same
C core on an RP2040 (Pico SDK) with a power-loss-safe flash storage backend, already
power-cut tested in CI; then a hardware monotonic counter, so rollback is blocked rather than
only detected.

Wiring, protocol details and every command: **[`device-auth/README.md`](device-auth/README.md)**.
A one-page summary is in [`device-auth/docs/portfolio/index.html`](device-auth/docs/portfolio/index.html).

## Notebooks: the mathematics

| # | Notebook | Topic |
|---|---|---|
| 1 | [Number theory and RSA](notebooks/01_number_theory_and_rsa.ipynb) | Modular arithmetic, Fermat, Euler's φ, the CRT; RSA key generation, encryption and decryption |
| 2 | [Elliptic curves over finite fields](notebooks/02_elliptic_curves_over_finite_fields.ipynb) | Points, the group law, point orders, group order and structure |
| 3 | [Lenstra's ECM, by hand](notebooks/03_lenstra_ecm_walkthrough.ipynb) | Factoring 87053 = 263 · 331, and why the method succeeds when it does |
| 4 | [ECM factorization](notebooks/04_ecm_factorization.ipynb) | A general elliptic-curve factoring function with a growing smoothness bound |
| 5 | [Baby-step giant-step](notebooks/05_baby_step_giant_step_ecdlp.ipynb) | Solving the elliptic-curve discrete log Q = [k]P in O(√n), point arithmetic from scratch ([write-up](notebooks/writeups/baby_step_giant_step_writeup.pdf)) |

Notebooks 3–5 are the attacker's view: ECM breaks RSA when a prime factor is small enough,
and baby-step giant-step breaks the ECDLP when the group is small, which is why real
deployments use large primes and curves with large prime-order subgroups.
More detail: **[`notebooks/README.md`](notebooks/README.md)**.

---

## Getting started

**Notebooks** (need [SageMath](https://www.sagemath.org/)):

```bash
cd notebooks
sage -n jupyter
```

**device-auth**, every test that needs no hardware, in one command:

```bash
cd device-auth
pip install platformio -r host/requirements.txt
bash scripts/test_all.sh
```

For the board, see the [device-auth quick start](device-auth/README.md#quick-start).

## Background

The notebooks come from coursework in number theory, cryptography and elliptic curves.
`device-auth` applies that background to an embedded security problem; its design decisions,
and what each defence does and cannot stop (such as rollback without monotonic storage), are
recorded in [`device-auth/LEARNING_LOG.md`](device-auth/LEARNING_LOG.md).

## License

[MIT](LICENSE)
