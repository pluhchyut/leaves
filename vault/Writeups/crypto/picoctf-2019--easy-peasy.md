---
challenge: "Easy Peasy"
ctf: "picoCTF 2019"
year: 2019
category: crypto
difficulty: medium
points: 40
techniques: [otp-key-reuse]
tools: [nc, python]
tags: [otp, keystream-reuse, xor]
source_url: "https://play.picoctf.org/practice"
license: "unknown"
scrape_date: "2026-12-09"
has_runnable_env: true
flag_format: "picoCTF{...}"
verified: false
status: seed
train_ok: true
---

> [!warning] Unverified (hand-converted from recall)
> Recalled from memory to seed the schema, not re-checked against the source. The flag, exact points, year, source URL, and license may be wrong. Verify before relying on this entry.

## Challenge description

A one-time-pad service XORs input against a pad, but the pad is finite and
**wraps/reuses** once it is exhausted. The flag was encrypted with part of the
pad you can also exercise.

## Recon

The service encrypts arbitrary input with OTP; the key length is fixed and the
key position wraps back around, so you can request encryption with the same
keystream region that encrypted the flag.

## Key idea

Keystream reuse: because the pad repeats, XOR of two ciphertexts under the same
keystream cancels the key. Send known plaintext aligned to the flag's keystream
offset to recover `K`, then `flag = C_flag XOR K`. See [[otp-key-reuse]].

## Solution steps

1. Determine the key length and where the flag's bytes sit in the pad.
2. Send a known plaintext (e.g. all `A`s) positioned at that same offset.
3. `K = C_known XOR known`; `flag = C_flag XOR K`.

## Solve script

```python
# pseudo: align offsets, request encryption of known bytes at the flag's key window
K = xor(C_known, known_plaintext)
flag = xor(C_flag, K)
```

## Flag

```
picoCTF{...}   # (unverified)
```

## Source

- Source: picoCTF practice
