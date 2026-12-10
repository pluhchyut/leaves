---
technique: "Dynamic analysis with GDB"
slug: dynamic-analysis-gdb
category: rev
aliases: [gdb, debugging, dynamic-analysis]
related: [static-analysis-strings]
tools: [gdb, "gef", "pwndbg", ltrace, strace]
tags: [reverse-engineering, dynamic, debugging]
references:
  - "https://ctf101.org/reverse-engineering/what-are-debuggers/"
status: seed
---

## How it works

Run the program under a debugger, set breakpoints at the interesting function,
step through, and read registers/memory to observe values that are computed at
runtime (decoded flags, expected inputs, comparison operands).

## When it applies

Flags built at runtime, anti-static tricks, needing to see a computed value, or
reading a register/variable right before a comparison.

## Steps

1. `gdb ./bin`; `info functions` to list symbols; `disassemble main`.
2. Break at the check (`break *main+N` or `break <func>`), `run`.
3. `x/s`, `info registers`, `print` to read the compared value at the branch.
4. Use `ltrace`/`strace` to watch library/syscall arguments (e.g. the `strcmp`
   operands) without full stepping.

## Pitfalls

- PIE shifts addresses each run; break on symbols or use offsets after start.
- Anti-debugging (`ptrace`) may need patching/bypass.

## Example challenges

- [[picoctf-2021--gdb-baby-step-1]]

## References

- ctf101 debuggers
