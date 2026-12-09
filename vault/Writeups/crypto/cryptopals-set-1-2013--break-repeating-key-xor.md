---
challenge: "Break repeating-key XOR"
ctf: "cryptopals Set 1"
year: 2013
category: crypto
difficulty: medium
points: 0
techniques: [xor-repeated-key]
tools: [python]
tags: [xor, frequency-analysis, vigenere]
source_url: "https://cryptopals.com/sets/1/challenges/6"
license: "unknown"
scrape_date: "2026-12-09"
has_runnable_env: false
flag_format: "n/a"
verified: false
status: seed
train_ok: true
---

> [!warning] Unverified (hand-converted from recall)
> Recalled from memory to seed the schema, not re-checked against the source. The flag, exact points, year, source URL, and license may be wrong. Verify before relying on this entry.

## Challenge description

cryptopals Set 1, Challenge 6: a base64 file XOR-encrypted with a repeating key.
Recover the key and plaintext. (No flag; the plaintext is the answer.)

## Recon

Base64-decode to raw bytes. Key length unknown; plaintext is English.

## Key idea

Find key length via normalized Hamming distance, transpose into single-byte-XOR
columns, solve each by frequency scoring. See [[xor-repeated-key]].

## Solution steps

1. For `k` in 2..40, average normalized Hamming distance of blocks; pick min.
2. Transpose into `k` columns; single-byte-XOR each by English scoring.
3. Concatenate key bytes, XOR to decrypt.

## Solve script

```python
def hamming(a,b): return sum(bin(x^y).count("1") for x,y in zip(a,b))
# 1) guess keysize by normalized hamming
# 2) transpose columns
# 3) brute single-byte key per column by letter-frequency score
# 4) join key, xor whole buffer
```

## Flag

```
n/a (plaintext recovered)
```

## Source

- Source: cryptopals set 1 #6
