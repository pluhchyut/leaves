---
technique: "One-time-pad / keystream reuse"
slug: otp-key-reuse
category: crypto
aliases: [many-time-pad, keystream-reuse, two-time-pad]
related: [xor-repeated-key]
tools: [python]
tags: [symmetric, xor, stream-cipher]
references:
  - "https://en.wikipedia.org/wiki/One-time_pad#Reuse"
status: seed
---

## When it applies

A one-time pad or stream cipher reuses the same keystream for more than one
message (or encrypts a message longer than the pad so the pad wraps). OTP is
only secure when the key is truly one-time.

## How it works

If `C1 = M1 XOR K` and `C2 = M2 XOR K`, then `C1 XOR C2 = M1 XOR M2` — the key
drops out. With enough reused ciphertexts, crib-dragging known plaintext
fragments across `Ci XOR Cj` recovers the messages and hence the keystream. If
the pad wraps within one message, it degenerates to repeating-key XOR.

## Steps

1. XOR the ciphertexts pairwise to get `Mi XOR Mj`.
2. Crib-drag common words (e.g. `" the "`) across the XOR; a readable fragment on
   both sides confirms a position.
3. Extend fragments until the messages (and keystream) are recovered.
4. If a single message reuses the pad, treat it as [[cryptopals-set-1-2013--break-repeating-key-xor]].

## Pitfalls

- With only two messages you rely heavily on crib guessing.
- Byte alignment matters — keep offsets consistent.

## Example challenges

- [[picoctf-2019--easy-peasy]]

## References

- OTP reuse / many-time-pad
