---
challenge: "crackme (strings)"
ctf: "generic / lab"
year: 2019
category: rev
difficulty: easy
points: 0
techniques: [static-analysis-strings]
tools: [strings, "ltrace", file]
tags: [reverse-engineering, strings, static]
source_url: "https://ctf101.org/reverse-engineering/overview/"
license: "unknown"
scrape_date: "2026-12-09"
has_runnable_env: true
flag_format: "flag{...}"
verified: false
status: seed
train_ok: true
---

> [!warning] Unverified (hand-converted from recall)
> Recalled from memory to seed the schema, not re-checked against the source. The flag, exact points, year, source URL, and license may be wrong. Verify before relying on this entry.

## Challenge description

A small binary that compares your input to a hardcoded password and prints the
flag on success. Representative "strings" crackme.

## Recon

`file` shows a dynamically linked ELF; the comparison string is embedded.

## Key idea

The secret is a plaintext literal — recover it with `strings` or watch the
`strcmp` with `ltrace`. See [[static-analysis-strings]].

## Solution steps

1. `strings -n 6 ./crackme | grep -i flag` (or scan for an odd literal).
2. If assembled at runtime, `ltrace ./crackme` and read the `strcmp` operands.

## Solve script

```
strings -n 6 ./crackme
ltrace ./crackme   # read the compared password, then feed it back
```

## Flag

```
flag{...}   # (template, unverified)
```

## Source

- ctf101 reverse engineering
