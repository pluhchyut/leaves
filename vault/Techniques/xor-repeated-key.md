---
technique: "Repeating-key XOR / Vigenère-style breaking"
slug: xor-repeated-key
category: crypto
aliases: [repeating-key-xor, vigenere-xor]
related: [otp-key-reuse]
tools: [python]
tags: [symmetric, xor, frequency-analysis]
references:
  - "https://cryptopals.com/sets/1/challenges/6"
status: seed
---

## When it applies

Ciphertext produced by XORing plaintext against a short key repeated over its
length. The giveaway is a stream that decodes to nothing but whose bytes look
structured.

## How it works

For a fixed key length `k`, every `k`-th byte was XORed with the same key byte,
so each such slice is a single-byte-XOR cipher solvable by frequency analysis.
The key length itself is found by Hamming distance: the correct `k` minimizes
the normalized edit distance between successive `k`-byte blocks.

## Steps

1. Guess `k` by computing average normalized Hamming distance across blocks for
   `k = 2..40`; pick the smallest.
2. Transpose the ciphertext into `k` columns.
3. Single-byte-XOR each column: try all 256 bytes, score by English letter
   frequency, keep the best byte.
4. Concatenate the recovered key bytes; XOR the whole ciphertext to decrypt.

## Pitfalls

- Short ciphertext weakens both the length guess and the frequency scoring.
- Non-English/base64-wrapped input needs decoding first.

## Example challenges

- [[cryptopals-set-1-2013--break-repeating-key-xor]]

## References

- cryptopals set 1, challenge 6
