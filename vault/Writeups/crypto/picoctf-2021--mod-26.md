---
challenge: "Mod 26"
ctf: "picoCTF 2021"
year: 2021
category: crypto
difficulty: easy
points: 10
techniques: [classical-ciphers]
tools: [python, "CyberChef"]
tags: [classical, rot13]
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

A string encoded with ROT13 ("mod 26"). Decode to get the flag.

## Recon

Given ciphertext looks like a `picoCTF{...}`-shaped string with letters shifted.

## Key idea

ROT13 is its own inverse — apply ROT13 again. See [[classical-ciphers]].

## Solution steps

Run the ciphertext through ROT13.

## Solve script

```python
import codecs
print(codecs.decode("cvpbPGS{...}", "rot_13"))
```

## Flag

```
picoCTF{...}   # (unverified)
```

## Source

- Source: picoCTF practice
