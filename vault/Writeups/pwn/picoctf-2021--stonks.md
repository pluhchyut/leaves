---
challenge: "Stonks"
ctf: "picoCTF 2021"
year: 2021
category: pwn
difficulty: easy
points: 20
techniques: [format-string]
tools: [nc, python]
tags: [binary-exploitation, format-string, memory-disclosure]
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

A "stock trading" program lets you name an API token; the name is later printed
with `printf(name)` — the flag is loaded onto the stack nearby.

## Recon

The menu option that echoes your "token" passes it straight to `printf` as the
format string. The flag is read from file onto the stack before that print.

## Key idea

Format-string **read**: supply `%p`/`%s` specifiers as the token to dump stack
memory, where the flag sits as ASCII. See [[format-string]].

## Solution steps

1. Pick the option that prints your token.
2. Enter a run of `%p` (or `%x`) separators as the token.
3. Collect the leaked hex words and decode little-endian to ASCII to reassemble
   the flag.

## Solve script

```python
from pwn import remote
io = remote("HOST", 1234)
# navigate menu to the "buy stonks" / token input...
io.sendline(b"%p." * 40)
leak = io.recvall()
# convert leaked little-endian hex words to bytes -> flag
```

## Flag

```
picoCTF{...}   # (unverified)
```

## Source

- Source: picoCTF practice
