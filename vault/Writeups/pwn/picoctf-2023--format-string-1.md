---
challenge: "format string 1"
ctf: "picoCTF 2023"
year: 2023
category: pwn
difficulty: medium
points: 200
techniques: [format-string]
tools: [pwntools, gdb]
tags: [binary-exploitation, format-string]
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

A program echoes user input through a `printf` format bug. The goal is to leak a
specific string/value off the stack.

## Recon

Your input is used as the format string. A marker test locates which positional
argument corresponds to your buffer.

## Key idea

Use positional specifiers (`%N$s` / `%N$p`) to read the target at a known
argument index, found by sending a marker. See [[format-string]].

## Solution steps

1. Send `AAAA %1$p %2$p ...` and find where `0x41414141`/your bytes appear.
2. Point that index at the target (or read a stack-resident string with `%N$s`).
3. Assemble the leaked bytes.

## Solve script

```python
from pwn import *
io = remote("HOST", 1234)
io.sendline(b"%7$s")     # (guess: index 7; find it empirically)
print(io.recvline())
```

## Flag

```
picoCTF{...}   # (unverified)
```

## Source

- Source: picoCTF practice
