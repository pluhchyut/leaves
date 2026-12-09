---
challenge: "vault-door-1"
ctf: "picoCTF 2019"
year: 2019
category: rev
difficulty: easy
points: 100
techniques: [static-analysis-strings]
tools: [python, "text editor"]
tags: [reverse-engineering, java, static]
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

Java source `VaultDoor1.java` checks the password character-by-character against
hardcoded constants (and some reordering).

## Recon

`checkPassword` compares `password.charAt(i)` against literal chars in a
scrambled order. The flag is the password wrapped in `picoCTF{...}`.

## Key idea

Static source reading: read off each indexed character and reassemble in order.
See [[static-analysis-strings]].

## Solution steps

1. Read every `charAt(i) == 'x'` line.
2. Place each char at its index `i` to rebuild the password string.

## Solve script

```python
# collect (index, char) pairs from the source, sort by index, join
pairs = {0:'d', 1:'5', ...}         # (fill from source)
print("".join(pairs[i] for i in sorted(pairs)))
```

## Flag

```
picoCTF{...}   # (unverified)
```

## Source

- Source: picoCTF practice
