---
technique: "Padding oracle attack"
slug: padding-oracle
category: crypto
aliases: [padding-oracle, cbc-padding-oracle]
related: [xor-repeated-key]
tools: [python, requests]
tags: [symmetric, cbc, chosen-ciphertext]
references:
  - "https://en.wikipedia.org/wiki/Padding_oracle_attack"
status: seed
---

## When it applies

A target decrypts CBC-mode ciphertext you supply and reveals — directly or via a
timing/error difference — whether the PKCS#7 padding was valid. You do **not**
need the key.

## How it works

In CBC, `P_i = D(C_i) XOR C_{i-1}`. By tampering with the previous block
`C_{i-1}` and asking the oracle whether padding is valid, you learn
`D(C_i)` one byte at a time: force the last plaintext byte to `0x01`, then
`0x02 0x02`, and so on. Once `D(C_i)` is known, XOR with the real `C_{i-1}`
gives the true plaintext — no key recovery required.

## Steps

1. Split the ciphertext into IV + blocks.
2. For each target block, brute-force the last byte of a crafted preceding block
   (256 tries) until the oracle reports valid padding, deducing `D(C_i)[last]`.
3. Walk right-to-left, maintaining the desired padding value, to recover the
   whole block.
4. XOR recovered intermediate values with the original previous block for
   plaintext. You can also **encrypt** chosen plaintext the same way.

## Pitfalls

- False positives on the last byte (a valid `0x02 0x02` tail) — verify by also
  perturbing the second-to-last byte.
- Needs a reliable oracle signal; noisy timing makes it slow.

## Example challenges

- [[generic-lab-2014--padding-oracle-lab]]

## References

- Vaudenay padding oracle
