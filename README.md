# **Cryptography: from Number Theory to Embedded Authentication**
### *RSA & elliptic curves in SageMath, and a hardware authentication protocol in C*

[![device-auth CI](https://github.com/mn3040/cryptography/actions/workflows/device-auth.yml/badge.svg)](https://github.com/mn3040/cryptography/actions/workflows/device-auth.yml)

This repository holds two kinds of work:

- **Jupyter notebooks** on the mathematics behind public-key cryptography: **RSA**, **integer
  factorization** and **elliptic curve cryptography (ECC)**, with the reasoning behind their
  security.
- **[`device-auth/`](device-auth/README.md)**: applied cryptography on a microcontroller. A
  cartridge-authentication protocol built from scratch in C, run on real hardware, attacked,
  and tested in CI.

---

## 🔐 **Featured: Cartridge Authentication on a Microcontroller (`device-auth/`)**

An ATmega32u4 board (Adafruit Circuit Playground Classic) plays a printer cartridge; a PC plays
the printer and talks to it over a real UART link. The cartridge proves it is genuine with
HMAC-SHA-256 challenge-response, and ink is only counted down on an authenticated, single-use
request.

- **Crypto from scratch:** SHA-256 and HMAC in C, checked against FIPS 180-4 and RFC 4231 test
  vectors, with a power-on self-test on the chip
- **Protocol design:** fresh nonces on both sides, per-cartridge diversified keys, separate
  purpose keys (NIST SP 800-108r1), domain-separated MACs, constant-time tag checks
- **Secure storage:** a MAC-verified, power-loss-safe usage counter in EEPROM that fails closed
- **Attacked on the bench:** replay, cloning, EEPROM tampering and rollback attacks break a
  deliberately insecure baseline build. Against the real design they are blocked (rollback:
  detected). Verified on the board and pinned in CI:

  | Attack | Insecure baseline | This design |
  |---|---|---|
  | Replay a recorded print job | Broken | **Blocked** |
  | Clone from a stolen key | Broken | **Blocked** |
  | Edit the counter in EEPROM | Broken | **Blocked** |
  | Restore an old EEPROM image | Broken | **Detected** by the printer |

- **Tested at every level:** Unity tests under ASan/UBSan and in a cycle-accurate AVR simulator,
  power cuts at every byte of every EEPROM write, a 2,000-message frame fuzzer checked against a
  reference model, a 1,000-job stress test, mutation testing, and an independent Python
  implementation, all in GitHub Actions
- **Visible on the bench:** the board's LED ring is a live ink gauge, and it flashes red with
  a buzz when it rejects a request

Full write-up, wiring and commands: **[`device-auth/README.md`](device-auth/README.md)**.

---

## 📂 **Notebooks**

| File | Topic |
|---|---|
| `number_theory_and_RSA_encryption.ipynb` | Number theory and the RSA cryptosystem |
| `lenstra_elliptic_curve_factorization.ipynb` | Lenstra's elliptic curve factorization method (ECM) |
| `ec_factorization.ipynb` | Elliptic-curve factorization |
| `elliptic_curves.ipynb` | Elliptic curves over finite fields |
| `baby_step_giant_step.ipynb` | Baby-step giant-step for the discrete logarithm |
| `Implementation for Baby-Step Giant-Step Algorithm.pdf` | Write-up of the baby-step giant-step implementation |

### **1. RSA Cryptosystem**
- RSA key generation with large primes
- Modular exponentiation for encryption/decryption
- Chinese Remainder Theorem (CRT) optimization
- Demonstrations of RSA correctness and message recovery

### **2. Integer Factorization Techniques**
- Trial division and Pollard-style methods
- Use of number-theoretic tools to break small RSA keys
- Insights into how factorization difficulty underpins RSA security

### **3. Elliptic Curves Over Finite Fields**
- Computing rational points on elliptic curves
- Visualizing curve structure and point group behavior
- Point addition, doubling, and scalar multiplication
- Determining group order and point orders using SageMath

### **4. Elliptic Curve Discrete Logarithm Problem (ECDLP)**
- Baby-step Giant-step implementation for ECC
- ECM-style (Elliptic Curve Method) factorization concepts
- Observations on algorithmic efficiency and runtime scaling

---

## 🛠️ **Tech Stack**

| Area | Tools |
|---|---|
| Mathematics | **SageMath** (number theory, finite fields, elliptic curves), **Python**, **Jupyter** |
| Embedded | **C**, **PlatformIO**, ATmega32u4, **avrdude** (EEPROM dump/restore for the attacks) |
| Testing | **Unity**, **simavr**, **pytest**, **AddressSanitizer/UBSan**, fuzzing, mutation testing, **GitHub Actions** |

---

## 📘 **How to Use**

### **Notebooks in SageMath**
The elliptic curve notebooks need SageMath:
```bash
sage -n jupyter
```
Then open any `.ipynb` file and run the cells.

### **Notebooks in standard Jupyter**
Notebooks that only use Python 3 also open in plain Jupyter:
```bash
jupyter notebook
```

### **device-auth**
Everything that needs no hardware runs with one command:
```bash
cd device-auth
pip install platformio -r host/requirements.txt
bash scripts/test_all.sh
```
For the board, see [`device-auth/README.md`](device-auth/README.md#quick-start).

---

## 🚀 **Key Learning Outcomes**
- Implemented RSA and ECC from first principles
- Gained hands-on experience with number-theoretic algorithms
- Computed point groups, orders, and curve operations
- Used computational tools for algebraic structures in cryptography
- Designed, built and attacked an authentication protocol on real hardware, and learned what
  each defence actually stops (and what it cannot, such as rollback without monotonic storage)

---

## 🧩 **Project Background**
The notebooks were created as part of advanced coursework in **Number Theory, Cryptography,
and Elliptic Curve Mathematics**. `device-auth` applies that background to an embedded
security problem, with its design decisions recorded in
[`device-auth/LEARNING_LOG.md`](device-auth/LEARNING_LOG.md).

---

## 📄 **License**
Released under the **MIT License**.
Feel free to use, modify, and extend the code.
