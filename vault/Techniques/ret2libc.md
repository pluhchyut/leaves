---
technique: "Return-to-libc"
slug: ret2libc
category: pwn
aliases: [ret2libc, return-to-libc]
related: [stack-buffer-overflow, ret2win]
tools: [pwntools, gdb, ropper, "ROPgadget"]
tags: [binary-exploitation, rop, aslr]
references:
  - "https://ctf101.org/binary-exploitation/return-oriented-programming/"
status: seed
---

## When it applies

You have a stack overflow but no win function and (often) a non-executable
stack (NX). Instead of injecting shellcode, you reuse code already mapped in
libc — typically `system("/bin/sh")`.

## How it works

You chain a short ROP sequence that sets up arguments and returns into a libc
function. On x86-64 the first argument goes in `rdi`, so you need a
`pop rdi; ret` gadget, the address of the string `"/bin/sh"` (present in libc),
and the address of `system`. ASLR randomizes libc's base, so you first **leak**
a libc address (e.g. print the GOT entry of `puts`), compute the base, and
derive `system`, `/bin/sh`, and friends from known offsets.

## Steps

1. Stage 1 — leak: ROP to `puts(puts@got)` then return to `main` to loop back
   to the overflow.
2. Identify libc from the leak (`libc-database` / known version) to get offsets.
3. Stage 2 — shell: `pop rdi; ret` -> `&"/bin/sh"` -> `system`. Add a `ret`
   gadget first for 16-byte alignment.

## Pitfalls

- Wrong libc version => wrong offsets => crash. Confirm with the leak's low 12 bits.
- `system` can need a clean, aligned stack; add the alignment `ret`.
- Partial RELRO vs full RELRO changes whether GOT overwrites are possible.

## Example challenges

- [[picoctf-2020-mini-competition-2020--heres-a-libc]]

## References

- ctf101 ROP primer
