# Learning Log: Secure MCU / Supplies Authentication Interview Prep

Concept sessions before building an HMAC challenge-response cartridge-authentication
project on an Adafruit Circuit Playground Classic (ATmega32u4).

---

## Session 1: Threat Model (2026-12-01)

### Key takeaways
1. The attacker physically owns both the cartridge and the printer and has unlimited time.
   The worst outcome is **BORE (Break Once, Run Everywhere)**: extract a key once, clone millions.
2. Authentication needs **freshness** (random challenge per session), **data integrity**
   (the MAC covers the ink level and other data), and ideally **protected writes / monotonic state**.
3. **Symmetric (HMAC):** fast and small, but the verifier (printer) holds a secret.
   **Asymmetric (ECDSA):** the printer holds only a CA public key, but it is heavier and Shor-vulnerable.
4. HMAC-SHA-256 fits the ATmega32u4: a few KB of flash, a few hundred bytes of RAM, milliseconds of compute.
5. A secure element protects the key against read-out, physical, side-channel and fault attacks.
   A general-purpose MCU does not.

### Sources
- RFC 2104; FIPS 198-1 (HMAC); FIPS 180-4 (SHA-2)
- NIST SP 800-108r1 (KDFs, key diversification)
- FIPS 186-5 (ECDSA/EdDSA); NIST SP 800-57 Pt 1 Rev 5, Table 2 (comparable strengths)
- ISO/IEC 9798-2 / 9798-4 (symmetric / MAC-based entity authentication)
- NIST SP 800-30r1 (risk assessment vocabulary)
- BSI-CC-PP-0084-2014 (Security IC protection profile); FIPS 140-3 / ISO/IEC 19790
- ATmega32u4 datasheet (Atmel 7766): Features, AVR Memories, Memory Programming → Lock Bits

### Q&A

**Q1. A cloner buys 50 genuine cartridges and 2 printers. What do they try first, and which
outcome hurts HP most?**

*My answer:* Probably the consumable-state attack, to remanufacture ink. The most damaging outcome
is BORE, because breaking one cartridge lets them make false cartridges at scale.

*Correction / model answer:* The conclusion is correct. To strengthen it, walk through the
escalation from cheapest to most expensive:
1. Sniff the cartridge bus (I²C/single-wire) with a logic analyzer to learn the protocol.
2. Try **replay**: record a good exchange and play it back from a cheap MCU. This fails only if the
   printer sends a fresh nonce.
3. Try **unauthenticated writes**: reset the ink/"empty" counter. This fails only if the cartridge
   enforces a monotonic counter or requires authenticated writes.
4. Try an **interposer** that rewrites data that isn't covered by the MAC.
5. **Dump the printer firmware**. If the printer holds a symmetric master key, the game is over.
6. **Lab attacks on the cartridge chip** (decap, glitch, power analysis) to extract its key.

BORE (steps 5–6) hurts most: a refilled genuine cartridge was still an HP sale, but a mass-produced
clone replaces the sale entirely, at near-zero marginal cost.

**Q2. "Diversified per-cartridge HMAC keys mean extracting one key only clones one cartridge, so
we're safe." What's wrong with that?**

*My answer:* If one key is extracted, they can still mass-produce that one key, which lets them
attack data integrity.

*Correction / model answer:* Partly right. There are two flaws, and the bigger one was missed:
1. **The printer must hold `K_master`** to compute `K_cart = KDF(K_master, serial)`. Diversification
   protects against cartridge extraction only. Extract the master from a printer (an easier, less
   hardened target) and you can derive every cartridge key, which is BORE again.
2. "One cartridge" doesn't mean one clone. A single extracted `K_cart` can be copied into millions
   of chips that all claim the same serial. Printers are mostly offline and each one sees only its
   own cartridges, so duplicate-serial detection is weak unless serials are reported back to a
   server or checked against a revocation list.

Fix: put `K_master` in a secure element on the printer side too, or move to asymmetric
authentication so the printer holds no secret.

**Q3. The cartridge passes challenge-response, then sends its ink level in a separate plaintext
message. What attack does this allow, and how do you fix it?**

*My answer:* A refiller can take that ink level and reproduce false states.

*Correction / model answer:* Right idea; name it precisely. It's a **man-in-the-middle / interposer
attack**: a cheap chip between cartridge and printer forwards the genuine authentication untouched,
then rewrites the ink byte to 100%. Entity authentication passed, but the data was never
authenticated. Fixes:
- Put the data **inside the MAC**: `resp = HMAC(K, nonce ‖ cart_id ‖ ink_level)`, so any change
  breaks verification and the nonce binds it to this session.
- Have the cartridge **enforce a monotonic counter** itself, so even an authenticated "set to 100%"
  is refused.

**Q4. Why HMAC over ECDSA on an 8-bit MCU? Then give the strongest argument for ECDSA.**

*My answer:* HMAC is faster, the MCU probably doesn't have a secure element, and the compute time
suits an 8-bit MCU that can only compute for ms.

*Correction / model answer:* "Faster" is right. Two fixes and one missing half:
- Whether a secure element is present is **orthogonal** to the algorithm choice. SEs exist for both
  HMAC and ECDSA (the ATECC608B does ECDSA in hardware), so it isn't a reason to pick HMAC.
- The MCU *can* compute for seconds. The limit is the latency budget (authentication at power-on or
  cartridge insertion should feel instant) plus code size and RAM. HMAC-SHA-256 is a few KB of
  flash, a few hundred bytes of RAM, milliseconds, and needs no big-number library. Software
  ECDSA P-256 on AVR is much larger and takes on the order of a second or more.
- **Missing: the strongest argument for ECDSA is that the printer holds no secret.** It stores only
  the CA public key, so dumping printer firmware gives an attacker nothing to forge with. Bonus:
  per-cartridge certificates make revocation natural. (Counterpoint for session 4: ECDSA is broken
  by Shor; HMAC is not.)

**Q5. The prototype stores the HMAC key in ATmega32u4 EEPROM with lock bits set. "Is the key
secure?"**

*My answer:* No. It needs certs, keys generated internally that can't be read out, side-channel
countermeasures, and hardware monotonic counters.

*Correction / model answer:* Good. The four listed features are right. Two improvements:
- Clarify "certs": **certification** (Common Criteria EAL5+/6+ against PP-0084, FIPS 140-3) is
  independent evidence of resistance. **Certificates** (X.509) are for asymmetric identity. Both
  are relevant, but they are different things; say which you mean.
- Open with *why* it isn't secure on this chip: the Caterina bootloader speaks AVR109, which has
  EEPROM-read commands (check this against the bootloader source); lock bits are a policy bit that
  glitching can defeat; and there's no protection against power analysis of the SHA-256 key
  schedule.
- Also add: tamper sensors/active shield (decapping, glitching), a hardware TRNG (unpredictable
  nonces), and secure factory provisioning (the key never exists in plaintext on the production
  line).
- Close with: "It's a stand-in for a secure element. The README documents exactly what a
  production design adds."

### Weak spots to revisit
- Q2: the printer-side master key is the real single point of failure in symmetric designs.
- Q4: separate "algorithm choice" from "secure storage choice."

---

## Session 2: Crypto for Authentication (2026-12-06)

### Key takeaways
1. **Hash vs. MAC vs. signature:** a hash has no key, so anyone can recompute it. A MAC needs the
   shared key, so only key holders can verify, and **every verifier can also forge**. A signature
   separates the two: only the private-key holder signs, anyone with the public key verifies.
   CRCs are linear and give no security.
2. **`SHA256(K ‖ m)` is broken by length extension.** The SHA-256 output is its full internal
   state, so from a valid tag an attacker can compute a valid tag for `m ‖ pad ‖ m'` without K.
   HMAC's outer keyed hash stops this. It costs 2 extra compression calls, or almost nothing if
   the ipad/opad states are precomputed (protect those like the key).
3. **Nonces:** chosen by the verifier, never repeating (128 bits from a TRNG), and unpredictable.
   The ATmega32u4 has no TRNG, which is another gap a secure element fills.
4. **Monotonic counters:** count `used` up and refuse any decrease. A MAC over stored state does
   **not** stop rollback: an old snapshot carries a valid old MAC. Only memory the attacker cannot
   rewrite (secure-element counter, OTP fuses) stops it. Handle torn writes with two slots.
5. **Domain separation:** label each MAC with purpose and direction, or derive a subkey per
   purpose (SP 800-108r1). Use fixed-width fields so a byte string can't be parsed two ways.
6. **Constant-time comparison:** `memcmp` leaks how many leading bytes matched. A fresh nonce
   blunts the byte-by-byte attack, but it returns with a predictable nonce or a MAC over static data.

### Sources
- RFC 2104; FIPS 198-1 (HMAC); FIPS 180-4 §5.1.1 (SHA-256 padding); FIPS 202 (SHA-3)
- RFC 4231 (HMAC-SHA-256 test vectors: use them to test the project's implementation)
- NIST SP 800-107r1 (HMAC tag truncation); NIST SP 800-108r1 (KDFs); NIST SP 800-90B (entropy sources)
- ISO/IEC 9798-4 (MAC-based mutual authentication)
- ATmega32u4 datasheet (Atmel 7766): Features (EEPROM endurance, 100,000 cycles)

### Draft protocol for the project
```
P → C : Np (16 B)
C → P : cart_id (8) ‖ used (4) ‖ Nk (16) ‖
        tag1 = HMAC(K_auth, "CART-AUTH-v1" ‖ 0x01 ‖ Np ‖ cart_id ‖ used ‖ Nk)[:16]
P     : verify tag1 in constant time
P → C : delta (2) ‖ tag2 = HMAC(K_write, "CART-AUTH-v1" ‖ 0x02 ‖ Nk ‖ cart_id ‖ used ‖ delta)[:16]
C     : verify tag2; require delta > 0; used += delta (torn-write-safe)
```

### Q&A

**Q1. A colleague proposes `tag = SHA256(K ‖ cart_id ‖ ink)` because "HMAC is just extra overhead
on an 8-bit chip." What can an attacker do, and what does HMAC cost?**

*My answer:* With SHA-256 anyone can verify or forge. HMAC doesn't cost much more, only two more
compression calls, and adds an extra layer of protection; using SHA is just more vulnerability.

*Correction / model answer:* The cost is right. The attack is wrong:
- "Anyone can verify or forge" describes an **unkeyed** hash. Here K is inside the hash, so an
  outsider can't verify or forge from scratch.
- The real attack is **length extension**. From one valid tag on `cart_id ‖ ink`, the attacker
  loads the tag as SHA-256's internal state and keeps hashing, producing a valid tag for
  `cart_id ‖ ink ‖ pad ‖ ";ink=100"` without ever learning K. It works if the parser accepts the
  longer message (for example, last value wins). Fixed-width parsing would reject it, but don't
  rely on that.
- HMAC isn't "an extra layer". It is the standard construction (RFC 2104, FIPS 198-1) with a
  security proof. The outer keyed hash means an extended inner hash is useless to the attacker.
- Cost in numbers: 2 extra compression calls, about a millisecond or two at 8 MHz, and close to
  zero if the ipad/opad states are precomputed.

**Q2. The printer's challenge comes from a 16-bit counter stored in its own flash and incremented
every boot. What two things are wrong?**

*My answer:* Using its own flash is a problem. A 16-bit counter that increments every boot is
pretty predictable.

*Correction / model answer:* Both instincts are right; say *why* each one is exploitable:
1. **Predictable → precomputed responses.** A cloner holding a genuine cartridge asks it for
   responses to the next few thousand counter values, stores them in the clone, and the clone
   answers correctly whenever the printer reaches one of them.
2. **Repeatable → replay.** 16 bits wrap after 65,536 boots. Worse, because the counter lives in
   flash the attacker controls, they can **roll it back** (reflash or restore a snapshot), forcing
   the printer to reissue a challenge they have already recorded.

Fix: a 128-bit nonce from a TRNG, so it's unpredictable and a repeat is expected only after
about 2⁶⁴ sessions.

**Q3. The cartridge keeps `used` in EEPROM with an HMAC over it. A refiller dumps EEPROM when new
and writes the image back when empty. What happens, and what stops it?**

*My answer:* EEPROM can't be written.

*Correction / model answer:* Incorrect: EEPROM is writable, which is exactly why the attack works.
On this board the Caterina bootloader's AVR109 protocol has EEPROM write commands, and an ISP
programmer can write it too. What happens:
- The restored image holds `used = 0` with a **valid** HMAC, because that MAC was genuinely
  computed when the cartridge was new. A MAC proves *who* wrote data, not *when*. The rollback is
  not detected.
- What stops it: state kept in memory the attacker **cannot rewrite**: a secure-element monotonic
  counter, or OTP fuses burned as ink is used. A partial mitigation is the printer remembering the
  last `used` value per `cart_id`, which only helps on the same printer (or with cloud reporting).

**Q4. Printer and cartridge both authenticate with `HMAC(K, nonce)` using the same K. Walk through
the attack and give two fixes.**

*My answer:* Reflection attack; label every MAC with purpose and direction.

*Correction / model answer:* The name and the first fix are right. Missing:
- **The walk-through:** the printer sends `Np` to the clone. The clone opens a second session to
  the printer, posing as the printer, and sends `Np` back as its own challenge. The printer
  answers `HMAC(K, Np)`, and the clone forwards that answer in the first session and passes.
  The printer answered its own challenge.
- **Second fix:** separate keys per direction or purpose, e.g. `K_auth = KDF(K, "auth")` and
  `K_write = KDF(K, "write")` (NIST SP 800-108r1). A key should never do two jobs.

**Q5. "You used `memcmp` to check the tag. Is that a vulnerability in your challenge-response?"**

*My answer:* memcmp only checks the first n bytes of two memory blocks for the first mismatching
byte; constant-time comparison makes it easy to attack.

*Correction / model answer:* The description of `memcmp` is right, but the conclusion is
reversed: **`memcmp` makes it easy to attack; constant-time comparison prevents it.**
- `memcmp` returns at the first mismatch, so its run time reveals how many leading bytes matched.
  The attacker finds byte 0 in at most 256 tries, then byte 1, and so on: about 16 × 256 = 4,096
  tries instead of 2¹²⁸. AVR is fully deterministic (no caches), so the timing is easy to measure.
- Fix: OR together the XOR of every byte pair and check the result at the end; confirm in
  `avr-objdump -d` that the compiler didn't add an early exit.
- **The full answer:** "Yes, it's a bug, and I'd fix it. But a fresh nonce per challenge changes
  the expected tag on every attempt, so the byte-by-byte attack doesn't directly work here. It
  becomes real if the nonce is predictable or repeats (see Q2), or anywhere a MAC is checked over
  static data, like stored parameters or a firmware image."

### Weak spots to revisit
- Q3: **a MAC proves origin, not freshness.** Authenticated state in rewritable memory can still
  be rolled back. Only non-rewritable monotonic hardware stops it.
- Q5: get the direction right (`memcmp` = leaky), then give the nonce nuance.
- Q1: separate "unkeyed hash" (anyone forges) from "naive keyed hash" (length extension).
- Q2/Q4: name the concrete attack (precompute, rollback, reflection walk-through), not just the flaw.
