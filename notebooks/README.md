# Notebooks: the mathematics of public-key cryptography

SageMath notebooks that work through the number theory behind RSA and elliptic-curve
cryptography, then implement two classic attacks on them: Lenstra's elliptic-curve
factorization (against RSA) and baby-step giant-step (against the elliptic-curve discrete
logarithm). Read them in order; each builds on the one before.

| # | Notebook | What it covers |
|---|---|---|
| 1 | [`01_number_theory_and_rsa.ipynb`](01_number_theory_and_rsa.ipynb) | Modular arithmetic, Fermat's little theorem, primitive roots, `gcd` and Euler's φ, then RSA end to end: key generation, `xgcd` for the private key, encrypting and decrypting `HELLOWORLD`, the CRT, and an RSA round trip with a ~100-digit modulus |
| 2 | [`02_elliptic_curves_over_finite_fields.ipynb`](02_elliptic_curves_over_finite_fields.ipynb) | Defining curves over 𝔽ₚ (general and short Weierstrass form), singular curves, listing points, point addition and the point at infinity, scalar multiples, point orders, group order and group structure (e.g. ℤ/2 × ℤ/8) |
| 3 | [`03_lenstra_ecm_walkthrough.ipynb`](03_lenstra_ecm_walkthrough.ipynb) | Lenstra's method by hand on n = 87053 = 263 · 331: computing multiples of P on a curve over ℤ/nℤ until a non-invertible denominator reveals a factor, and explaining *why* it fails when it does via the group orders mod 263 and mod 331 |
| 4 | [`04_ecm_factorization.ipynb`](04_ecm_factorization.ipynb) | A general ECM factoring function: random curves and points mod n, [lcm(1..B)]·P, the gcd of the failed inversion, and a growing smoothness bound B; tested on 10403, 589, 8051 and 9991 |
| 5 | [`05_baby_step_giant_step_ecdlp.ipynb`](05_baby_step_giant_step_ecdlp.ipynb) | Solving Q = [k]P on E(𝔽ₚ) with baby-step giant-step, in O(√n) time: point addition and modular inverses written from scratch, input checks (discriminant, points on the curve), and three test curves |

[`writeups/baby_step_giant_step_writeup.pdf`](writeups/baby_step_giant_step_writeup.pdf)
explains the design of notebook 5 function by function, with its code and output.

## Running them

All five use the SageMath kernel (`EllipticCurve`, `GF`, `power_mod`, `xgcd`, ...), so plain
Python Jupyter will not run them.

```bash
sage -n jupyter
```

Then open this folder and run a notebook top to bottom. The saved outputs are included, so
they also read fine on GitHub without running anything. Notebooks 1 and 4–5 were last run on
SageMath 10.4, and 2–3 on 9.7.
