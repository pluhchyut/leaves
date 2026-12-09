---
technique: "Factoring a small RSA modulus"
slug: rsa-factoring-small-modulus
category: crypto
aliases: [factor-n, small-n]
related: [rsa-small-e-cube-root, wiener-attack]
tools: [python, sympy, "FactorDB", yafu]
tags: [rsa, number-theory, factoring]
references:
  - "http://factordb.com/"
status: seed
---

## When it applies

RSA where `n` is small enough to factor, or where `p` and `q` are close,
reused, or already known to a factoring database.

## How it works

RSA's security rests on `n = p*q` being hard to factor. If you recover `p` and
`q`, you compute `phi = (p-1)(q-1)`, the private key `d = e^-1 mod phi`, and
decrypt `m = c^d mod n`.

## Steps

1. Try FactorDB first — many CTF moduli are already listed.
2. For a few hundred bits, run a real factorizer (yafu, msieve, sympy for tiny).
3. If `p` and `q` are close, use Fermat factorization (`n = a^2 - b^2`).
4. Compute `d = pow(e, -1, (p-1)*(q-1))`, then `m = pow(c, d, n)`.

## Pitfalls

- 2048-bit moduli with random primes are not factorable this way — look for the
  gimmick (close primes, shared factors across keys, FactorDB hit).
- Verify the factors multiply back to `n` before trusting `d`.

## Example challenges

- [[picoctf-2019--mind-your-ps-and-qs]]

## References

- FactorDB
