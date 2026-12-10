---
technique: "RSA small-exponent (cube-root) attack"
slug: rsa-small-e-cube-root
category: crypto
aliases: [small-e, cube-root-attack, hastad]
related: [rsa-factoring-small-modulus, wiener-attack]
tools: [python, sympy, gmpy2]
tags: [rsa, number-theory]
references:
  - "https://en.wikipedia.org/wiki/Coppersmith%27s_attack"
status: seed
---

## When it applies

RSA with a very small public exponent (classically `e = 3`) and a message `m`
that was **not** padded, where `m^e < n`. Common in toy/CTF RSA.

## How it works

Encryption is `c = m^e mod n`. If `m^e < n`, the modular reduction never
happens, so `c = m^e` over the integers and `m = c^(1/e)` is a plain integer
`e`-th root — no factoring of `n` needed. If `m^e` is only slightly larger than
`n`, try `m = (c + k*n)^(1/e)` for small `k`.

## Steps

1. Read `n`, `e`, `c`. Confirm `e` is small (3, 5, ...).
2. Compute the integer `e`-th root of `c` (e.g. `gmpy2.iroot(c, e)`); check it is
   exact.
3. If not exact, loop `k = 0,1,2,...` over `iroot(c + k*n, e)` until exact.
4. Convert the integer `m` back to bytes.

## Pitfalls

- Proper padding (OAEP/PKCS#1) defeats this; it only works on raw/textbook RSA.
- Håstad's broadcast variant needs `e` ciphertexts of the same `m` under
  different moduli, then CRT — different setup.

## Example challenges

- [[picoctf-2019--minirsa]]

## References

- Coppersmith / Håstad broadcast attack
