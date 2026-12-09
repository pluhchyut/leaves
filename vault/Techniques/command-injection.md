---
technique: "OS command injection"
slug: command-injection
category: web
aliases: [command-injection, cmdi, rce]
related: [ssti, sql-injection-auth-bypass]
tools: [browser, burp]
tags: [web, injection, rce]
references:
  - "https://owasp.org/www-community/attacks/Command_Injection"
status: seed
---

## How it works

The app passes user input into a shell command (e.g. `ping $host`,
`system("convert " . $file)`). Shell metacharacters let you append or substitute
commands: `;`, `&&`, `|`, `$(...)`, backticks.

## When it applies

Features that wrap a system tool (ping, nslookup, image/file conversion,
whois). A field that behaves like it reaches a shell.

## Steps

1. Append a separator and a benign command: `127.0.0.1; id` or `127.0.0.1 && ls`.
2. If output isn't reflected, try blind techniques (time delay `; sleep 5`, or
   out-of-band DNS/HTTP).
3. Read the flag: `; cat flag.txt` (or wherever recon placed it).

## Pitfalls

- Input filters may strip some metacharacters; try alternatives (`%0a`, `${IFS}`
  for spaces).
- Argument vs shell context: `exec` without a shell may not interpret `;`.

## Example challenges

- [[generic-lab-2020--command-injection-intro]]

## References

- OWASP command injection
