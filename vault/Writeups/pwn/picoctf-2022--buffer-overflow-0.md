---
challenge: "buffer overflow 0"
ctf: "picoCTF 2022"
year: 2022
category: pwn
difficulty: easy
points: 100
techniques: [stack-buffer-overflow]
tools: [nc, python]
tags: [binary-exploitation, stack, intro]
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

A C program reads your input into a small fixed-size stack buffer with an unsafe
call. Overflowing it far enough corrupts the program so the error-handler path
prints the flag.

## Recon

Source shows a `char buf[...]` filled by `gets`/`fgets`-style read with no bound,
and a `sigsegv_handler` that prints the flag on a crash.

## Key idea

You don't even need precise control — a large input crashes the program, and the
installed signal handler leaks the flag. See [[stack-buffer-overflow]].

## Solution steps

1. Connect to the service.
2. Send a long string (a few hundred bytes) to overflow the buffer and trigger
   the segfault handler.
3. Read the flag the handler prints.

## Solve script

```python
from pwn import remote
io = remote("HOST", 1234)   # (guess: host/port from the instance)
io.sendline(b"A" * 200)
print(io.recvall().decode())
```

## Flag

```
picoCTF{...}   # (unverified)
```

## Source

- Source: picoCTF practice (binary exploitation)
