---
challenge: "miniRSA"
ctf: "picoCTF 2019"
year: 2019
category: crypto
difficulty: medium
points: 70
techniques: [rsa-small-e-cube-root]
tools: [python, gmpy2]
tags: [rsa, small-e, number-theory]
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

RSA parameters with a large `n`, small `e = 3`, and ciphertext `c`. The message
is short, so `m^3` barely exceeds `n`.

## Recon

`e = 3`; `n` is large; the plaintext (the flag) is far smaller than `n`.

## Key idea

With `e = 3` and small `m`, `c = m^3 + k*n` for a small `k`. Take the integer
cube root of `c + k*n` over increasing `k` until it is exact. See
[[rsa-small-e-cube-root]].

## Solution steps

Loop `k = 0,1,2,...`, compute `iroot(c + k*n, 3)`; when exact, convert to bytes.

## Solve script

```python
import gmpy2
from Crypto.Util.number import long_to_bytes
k = 0
while True:
    r, exact = gmpy2.iroot(c + k*n, 3)
    if exact:
        print(long_to_bytes(int(r))); break
    k += 1
```

## Flag

```
picoCTF{...}   # (unverified)
```

## Source

- Source: picoCTF practice
