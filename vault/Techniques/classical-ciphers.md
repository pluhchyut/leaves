---
technique: "Classical ciphers (substitution, shift, encodings)"
slug: classical-ciphers
category: crypto
aliases: [caesar, rot13, substitution, a1z26, atbash]
related: [xor-repeated-key]
tools: [python, "CyberChef", dcode]
tags: [classical, encoding]
references:
  - "https://gchq.github.io/CyberChef/"
status: seed
---

## When it applies

The "ciphertext" is a shift cipher (Caesar/ROT-n), a monoalphabetic
substitution, Atbash, a number-to-letter mapping (A1Z26), or a simple encoding
(base64/hex/morse). Common in intro crypto and misc challenges.

## How it works

Each is a fixed, keyless-or-tiny-key transform. Shifts have 25 possibilities
(brute force). Substitution is broken by letter-frequency and common
bigrams/words. A1Z26 maps 1->A ... 26->Z. Encodings are reversible once
recognized by their alphabet/length.

## Steps

1. Identify the alphabet/format (letters only? numbers? base64 charset?).
2. For shifts, try all 25 rotations (or ROT13 first).
3. For substitution, use frequency analysis / an online solver.
4. For A1Z26, split on the separator and map numbers to letters.

## Pitfalls

- Layered encodings — decode repeatedly until it reads as text.
- Off-by-one in A1Z26 (0- vs 1-indexing).

## Example challenges

- [[picoctf-2021--mod-26]]
- [[picoctf-2019--the-numbers]]

## References

- CyberChef
