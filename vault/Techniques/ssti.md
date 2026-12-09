---
technique: "Server-side template injection"
slug: ssti
category: web
aliases: [ssti, template-injection]
related: [command-injection, sql-injection-auth-bypass]
tools: [browser, burp]
tags: [web, injection, rce]
references:
  - "https://portswigger.net/web-security/server-side-template-injection"
status: seed
---

## How it works

When user input is concatenated into a server-side template (Jinja2, Twig,
Freemarker, ...) instead of passed as data, the engine evaluates it. The classic
probe `{{7*7}}` returning `49` confirms the input is rendered as template code,
which can escalate to reading files or command execution via the template
language's object model.

## When it applies

Reflected input that performs arithmetic/string ops you didn't expect; app built
on Flask/Jinja2, Django, Twig, etc.; a greeting/profile field echoed back.

## Steps

1. Inject a polyglot probe: `{{7*7}}`, `${7*7}`, `#{7*7}`, `<%= 7*7 %>`.
2. Note which renders (e.g. `49`) to fingerprint the engine.
3. For Jinja2, walk the object graph from a built-in to reach OS modules and read
   the flag file; keep payloads minimal and scoped to the challenge.

## Pitfalls

- Sandbox/escaping may block parts of the object graph; find an unfiltered path.
- `{{7*7}}` showing literally means no injection (properly escaped).

## Example challenges

- [[generic-lab-2020--ssti-intro]]

## References

- PortSwigger SSTI
