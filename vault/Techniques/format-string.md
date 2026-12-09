---
technique: "Format string vulnerability"
slug: format-string
category: pwn
aliases: [format-string, fmtstr]
related: [stack-buffer-overflow]
tools: [pwntools, gdb]
tags: [binary-exploitation, memory-disclosure, memory-corruption]
references:
  - "https://ctf101.org/binary-exploitation/what-is-a-format-string-vulnerability/"
status: seed
---

## When it applies

User input reaches the format argument of a `printf`-family call, e.g.
`printf(user)` instead of `printf("%s", user)`. The conversion specifiers in the
input are then interpreted.

## How it works

`printf` reads variadic arguments off the stack/registers. `%x`/`%p` leak those
values (including stack contents, canaries, saved addresses). `%n` **writes**
the number of bytes printed so far to a pointer argument, giving an
arbitrary write primitive. Positional specifiers like `%7$p` select the nth
argument directly.

## Steps

1. Confirm the bug: send `%p %p %p ...` and see your input echoed back as hex.
2. Find your input's argument index by sending a marker (`AAAA %6$p`) and
   watching for `0x41414141`.
3. For a leak: read the target (canary, libc pointer, flag on the stack).
4. For a write: use `%n`/`%hn` with a crafted width and a pointer placed in your
   input; pwntools `fmtstr_payload` automates the arithmetic.

## Pitfalls

- Buffering: output may need a newline or flush to appear.
- 64-bit passes the first args in registers, shifting the index where your
  stack-resident input begins.

## Example challenges

- [[picoctf-2021--stonks]]
- [[picoctf-2023--format-string-1]]

## References

- ctf101 format string primer
