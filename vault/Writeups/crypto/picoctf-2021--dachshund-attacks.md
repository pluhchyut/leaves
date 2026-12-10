---
challenge: "Dachshund Attacks"
ctf: "picoCTF 2021"
year: 2021
category: crypto
difficulty: medium
points: 40
techniques: [wiener-attack]
tools: [python, "owiener"]
tags: [rsa, wiener, continued-fractions]
source_url: "https://play.picoctf.org/practice"
license: "unknown"
scrape_date: "2026-12-09"
has_runnable_env: true
flag_format: "picoCTF{...}"
verified: false
status: seed
train_ok: true
---

> [!warning] Unverified (hand-converted from recall)
> Recalled from memory to seed the schema, not re-checked against the source. The flag, exact points, year, source URL, and license may be wrong. Verify before relying on this entry.

## Challenge description

An RSA service hands you `n`, `e`, `c` where `e` is suspiciously large (close to
`n`) — a hint that the private exponent `d` is small.

## Recon

`e` is enormous relative to `n`; everything else normal. That is the signature
of a small `d`.

## Key idea

Wiener's attack: recover a small `d` from the continued-fraction convergents of
`e/n`, then decrypt. See [[wiener-attack]].

## Solution steps

1. Run Wiener's attack to recover `d`.
2. `m = pow(c, d, n)`; convert to bytes.

## Solve script

```python
import owiener
from Crypto.Util.number import long_to_bytes
d = owiener.attack(e, n)
print(long_to_bytes(pow(c, d, n)))
```

## Flag

```
picoCTF{...}   # (unverified)
```

## Source

- Source: picoCTF practice
