---
challenge: "Mind your Ps and Qs"
ctf: "picoCTF 2019"
year: 2019
category: crypto
difficulty: easy
points: 40
techniques: [rsa-factoring-small-modulus]
tools: [python, "FactorDB"]
tags: [rsa, factoring, number-theory]
source_url: "https://play.picoctf.org/practice"
license: "unknown"
scrape_date: "2026-12-09"
has_runnable_env: false
flag_format: "picoCTF{...}"
verified: false
status: seed
train_ok: true
---

> [!warning] Unverified (hand-converted from recall)
> Recalled from memory to seed the schema, not re-checked against the source. The flag, exact points, year, source URL, and license may be wrong. Verify before relying on this entry.

## Challenge description

RSA with `n`, `e`, `c` given, but `n` is small enough to factor directly.

## Recon

`n` is only a few hundred bits — well within reach of FactorDB / a factorizer.

## Key idea

Factor `n = p*q`, compute `d = e^-1 mod (p-1)(q-1)`, decrypt. See
[[rsa-factoring-small-modulus]].

## Solution steps

1. Look `n` up on FactorDB (or factor locally).
2. `d = pow(e, -1, (p-1)*(q-1))`; `m = pow(c, d, n)`.

## Solve script

```python
from Crypto.Util.number import long_to_bytes
d = pow(e, -1, (p-1)*(q-1))
print(long_to_bytes(pow(c, d, n)))
```

## Flag

```
picoCTF{...}   # (unverified)
```

## Source

- Source: picoCTF practice; FactorDB
