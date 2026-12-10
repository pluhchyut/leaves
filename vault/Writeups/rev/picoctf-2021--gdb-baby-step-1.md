---
challenge: "GDB baby step 1"
ctf: "picoCTF 2021"
year: 2021
category: rev
difficulty: easy
points: 100
techniques: [dynamic-analysis-gdb]
tools: [gdb, "objdump"]
tags: [reverse-engineering, gdb, dynamic]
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

A binary that computes a value into a register (e.g. `eax`) in `main`. The flag
is that value, formatted as `picoCTF{<hex or dec>}`.

## Recon

`disassemble main` shows a `mov eax, <imm>` / arithmetic that leaves the answer
in `eax` before returning.

## Key idea

Dynamic analysis: break at the end of `main`, read the register. See
[[dynamic-analysis-gdb]].

## Solution steps

1. `gdb ./debugger0_a`; `disassemble main`.
2. Either read the immediate statically, or `break` before `ret`, `run`,
   `info registers eax`.

## Solve script

```
gdb -q ./bin
(gdb) disassemble main
(gdb) break *<addr before ret>
(gdb) run
(gdb) info registers eax      # value -> flag
```

## Flag

```
picoCTF{...}   # (unverified)
```

## Source

- Source: picoCTF practice
