---
challenge: "Transformation"
ctf: "picoCTF 2021"
year: 2021
category: rev
difficulty: medium
points: 20
techniques: [static-analysis-strings]
tools: [python]
tags: [reverse-engineering, encoding, static]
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

A short Python snippet packs two characters per code point:
`"".join([chr((ord(flag[i])<<8) + ord(flag[i+1])) for i in range(0,len(flag),2)])`.
You are given the transformed output and must invert it.

## Recon

Each output character encodes two flag bytes: the high byte `>> 8` and the low
byte `& 0xff`.

## Key idea

Invert the transform: split each code point back into two ASCII bytes. See
[[static-analysis-strings]].

## Solution steps

For each output char `c`: high = `ord(c) >> 8`, low = `ord(c) & 0xff`; emit both.

## Solve script

```python
enc = open("enc","encoding='utf-8'").read()   # (adjust read)
print("".join(chr(ord(c) >> 8) + chr(ord(c) & 0xff) for c in enc))
```

## Flag

```
picoCTF{...}   # (unverified)
```

## Source

- Source: picoCTF practice
