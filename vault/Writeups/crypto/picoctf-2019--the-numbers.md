---
challenge: "The Numbers"
ctf: "picoCTF 2019"
year: 2019
category: crypto
difficulty: easy
points: 50
techniques: [classical-ciphers]
tools: [python]
tags: [classical, a1z26]
source_url: "https://play.picoctf.org/practice"
license: "unknown"
scrape_date: "2026-12-09"
has_runnable_env: false
flag_format: "PICOCTF{...}"
verified: false
status: seed
train_ok: true
---

> [!warning] Unverified (hand-converted from recall)
> Recalled from memory to seed the schema, not re-checked against the source. The flag, exact points, year, source URL, and license may be wrong. Verify before relying on this entry.

## Challenge description

An image/string of numbers like `16 9 3 15 3 20 6 ...`. Map numbers to letters.

## Recon

Values fall in 1..26 with some literals — an A1Z26 mapping (1->A ... 26->Z).

## Key idea

A1Z26 substitution. See [[classical-ciphers]].

## Solution steps

Map each number `n` to `chr(ord('A') + n - 1)`; keep the literal `{`, `}`, `_`.

## Solve script

```python
nums = [16,9,3,15,3,20,6]          # (example)
print("".join(chr(ord('A')+n-1) for n in nums))
```

## Flag

```
PICOCTF{...}   # (unverified)
```

## Source

- Source: picoCTF practice
