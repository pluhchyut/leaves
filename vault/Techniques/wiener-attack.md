---
technique: "Wiener's attack (small private exponent)"
slug: wiener-attack
category: crypto
aliases: [wiener, low-d]
related: [rsa-small-e-cube-root, rsa-factoring-small-modulus]
tools: [python, "owiener", sympy]
tags: [rsa, number-theory, continued-fractions]
references:
  - "https://en.wikipedia.org/wiki/Wiener%27s_attack"
status: seed
---

## When it applies

RSA where the **private** exponent `d` is small (roughly `d < n^0.25 / 3`). This
usually shows up as a suspiciously **large** public exponent `e` close to `n`.

## How it works

Because `e*d ≡ 1 (mod phi)`, the fraction `e/n` is very close to `e/phi`, so
`k/d` appears among the continued-fraction convergents of `e/n`. Each convergent
`k/d` is a candidate; the right one lets you reconstruct `phi` and solve the
quadratic for `p, q`, confirming `d`.

## Steps

1. Note that `e` is large relative to `n` (the tell).
2. Compute convergents of the continued fraction of `e/n`.
3. For each convergent `k/d`, test whether `(e*d - 1) / k` is an integer `phi`
   and whether the resulting quadratic has integer roots `p, q`.
4. On success, decrypt with the recovered `d`. Libraries like `owiener` do this.

## Pitfalls

- Fails when `d` is large (the usual, safe case).
- Boneh–Durfee extends the bound to `d < n^0.292` but needs lattice reduction.

## Example challenges

- [[picoctf-2021--dachshund-attacks]]

## References

- Wiener's attack (continued fractions)
