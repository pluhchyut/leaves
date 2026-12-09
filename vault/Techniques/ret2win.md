---
technique: "Return-to-win"
slug: ret2win
category: pwn
aliases: [ret2win, redirect-to-win]
related: [stack-buffer-overflow, ret2libc]
tools: [gdb, pwntools, objdump]
tags: [binary-exploitation, control-flow-hijack]
references:
  - "https://ropemporium.com/challenge/ret2win.html"
status: seed
---

## When it applies

There is a stack overflow **and** the binary already contains a function that
does the thing you want (prints the flag, pops a shell, sets a flag variable)
but is never called on a normal path.

## How it works

Overwrite the saved return address with the address of that "win" function.
When the vulnerable function returns, execution jumps straight into it.

## Steps

1. Find the win function's address (`objdump -d`, `nm`, or the decompiler).
2. Find the overflow offset to the saved return address.
3. Payload: `padding + p64(win_addr)`.
4. On 64-bit, keep the stack 16-byte aligned before any `call`/library use; if
   the win function crashes, prepend a `ret` gadget to realign.

## Pitfalls

- PIE randomizes the win address — you need a leak or a non-PIE binary.
- Stack alignment: a missing `ret` gadget causes a `movaps` crash in glibc.

## Example challenges

- [[picoctf-2022--buffer-overflow-1]]

## References

- ROP Emporium: ret2win
