---
technique: "Static analysis (strings & source reading)"
slug: static-analysis-strings
category: rev
aliases: [strings, static-analysis, source-reading]
related: [dynamic-analysis-gdb]
tools: [strings, "Ghidra", "IDA", file, python]
tags: [reverse-engineering, static]
references:
  - "https://ctf101.org/reverse-engineering/overview/"
status: seed
---

## How it works

Many challenges leak everything to static inspection: the flag sits in a literal
string, the "check" compares against a constant, or the logic is a readable
script. `strings`, `file`, and a decompiler (Ghidra) recover the relevant
constants and control flow without running anything.

## When it applies

Source provided (Python/Java/C), small binaries, "crackme" checks, obfuscation
that is really just encoding.

## Steps

1. `file` the artifact; `strings -n 6` it and grep for `flag`, `{`, the format
   prefix.
2. If source is given, read the validation function and invert it by hand.
3. For binaries, decompile in Ghidra and reconstruct the comparison; reverse any
   transform (XOR, reorder, base64) applied to the expected input.

## Pitfalls

- Flags may be assembled byte-by-byte or decoded at runtime — then prefer
  [[dynamic-analysis-gdb]].
- Packed/obfuscated binaries need unpacking first.

## Example challenges

- [[picoctf-2019--vault-door-1]]
- [[picoctf-2022--keygenme]]
- [[picoctf-2021--transformation]]
- [[generic-lab-2019--crackme-strings]]

## References

- ctf101 reverse engineering
