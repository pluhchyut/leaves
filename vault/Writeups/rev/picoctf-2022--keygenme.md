---
challenge: "keygenme"
ctf: "picoCTF 2022"
year: 2022
category: rev
difficulty: medium
points: 150
techniques: [static-analysis-strings]
tools: [python, "Ghidra"]
tags: [reverse-engineering, keygen, static]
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

A Python (or small binary) keygen validates a license/key by deriving expected
characters from fixed constants.

## Recon

The checker builds the expected key from static data (substrings, arithmetic on
constants) rather than comparing to one literal.

## Key idea

Read the validation logic and run it forward to produce a valid key. See
[[static-analysis-strings]].

## Solution steps

1. Read the key-check function.
2. Reproduce its derivation in a short script to emit the accepted key / flag.

## Solve script

```python
# reimplement the check's key derivation from the constants, print result
```

## Flag

```
picoCTF{...}   # (unverified)
```

## Source

- Source: picoCTF practice
