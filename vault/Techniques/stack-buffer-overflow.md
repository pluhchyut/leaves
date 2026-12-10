---
technique: "Stack buffer overflow"
slug: stack-buffer-overflow
category: pwn
aliases: [stack-overflow, bof]
related: [ret2win, ret2libc, format-string]
tools: [gdb, pwntools, cyclic]
tags: [binary-exploitation, stack, memory-corruption]
references:
  - "https://ctf101.org/binary-exploitation/buffer-overflow/"
status: seed
---

## When it applies

A program copies attacker-controlled input into a fixed-size stack buffer
without a length check (`gets`, `scanf("%s")`, `strcpy`, a `read` with too large
a size). Writing past the buffer corrupts adjacent stack memory.

## How it works

Local buffers sit below saved registers and the saved return address on the
stack. Overflowing the buffer lets you overwrite a local variable, the saved
frame pointer, or the return address, which the CPU pops into `rip`/`eip` at
`ret`. Controlling the return address controls execution.

## Steps

1. Find the vulnerable input and its buffer size (source, or `gdb`/decompiler).
2. Determine the offset from the buffer start to the target (saved return
   address or a flag-gating variable). A cyclic pattern plus the crash address
   gives the offset: `cyclic 200` then `cyclic -l <value>`.
3. Build the payload: `offset` bytes of padding, then the overwrite value.
4. Deliver it and catch the result.

## Pitfalls

- 32-bit vs 64-bit changes the address width and the offset to the return slot.
- Stack canaries abort on overflow of the return address; you need a leak first.
- Newlines/null bytes can truncate `scanf`/`gets` input.

## Example challenges

- [[picoctf-2022--buffer-overflow-0]]
- [[picoctf-2022--clutter-overflow]]

## References

- ctf101 buffer overflow primer
