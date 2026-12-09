---
challenge: "CBC padding oracle"
ctf: "generic / lab"
year: 2014
category: crypto
difficulty: hard
points: 0
techniques: [padding-oracle]
tools: [python, requests]
tags: [cbc, padding-oracle, chosen-ciphertext]
source_url: "https://en.wikipedia.org/wiki/Padding_oracle_attack"
license: "unknown"
scrape_date: "2026-12-09"
has_runnable_env: true
flag_format: "n/a"
verified: false
status: seed
train_ok: true
---

> [!warning] Unverified (hand-converted from recall)
> Recalled from memory to seed the schema, not re-checked against the source. The flag, exact points, year, source URL, and license may be wrong. Verify before relying on this entry.

## Challenge description

A representative CBC padding-oracle target: it decrypts ciphertext you submit
and reveals whether PKCS#7 padding is valid (via error or status). Recover the
plaintext without the key. (Template entry, not a specific competition problem.)

## Recon

Confirm CBC + a distinguishable "bad padding" signal. Note block size (usually
16) and that you control the IV / preceding block.

## Key idea

Byte-at-a-time padding oracle: manipulate the previous block to force valid
padding and deduce the decryption of each ciphertext byte. See [[padding-oracle]].

## Solution steps

1. For each target block, brute the crafted previous-block byte until "valid
   padding", deducing the intermediate byte.
2. Walk right-to-left maintaining padding `0x01, 0x02 0x02, ...`.
3. XOR intermediates with the real previous block for plaintext.

## Solve script

```python
# for each block, for pad in 1..16:
#   vary the (16-pad)th byte of the forged prev block over 0..255
#   query oracle; on valid padding -> intermediate[i] = guess ^ pad
# plaintext = intermediate XOR original_prev_block
```

## Flag

```
n/a (template)
```

## Source

- Vaudenay padding oracle
