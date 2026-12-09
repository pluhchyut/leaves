---
challenge: "SSTI intro"
ctf: "generic / lab"
year: 2020
category: web
difficulty: medium
points: 0
techniques: [ssti]
tools: [browser, burp]
tags: [web, ssti, jinja2, rce]
source_url: "https://portswigger.net/web-security/server-side-template-injection"
license: "unknown"
scrape_date: "2026-12-09"
has_runnable_env: true
flag_format: "flag{...}"
verified: false
status: seed
train_ok: true
---

> [!warning] Unverified (hand-converted from recall)
> Recalled from memory to seed the schema, not re-checked against the source. The flag, exact points, year, source URL, and license may be wrong. Verify before relying on this entry.

## Challenge description

A Flask/Jinja2 app reflects a field (e.g. a name or greeting) back by rendering
it as part of a template. A representative SSTI target, not a specific comp.

## Recon

Reflected input that evaluates: submitting `{{7*7}}` returns `49`.

## Key idea

Server-side template injection: the input is rendered as template code; walk the
Jinja2 object graph to read the flag file. See [[ssti]].

## Solution steps

1. Confirm with `{{7*7}}` -> `49` and fingerprint the engine.
2. Use a minimal Jinja2 payload to read the flag file on disk.

## Solve script

```
# probe:   {{7*7}}
# read:    {{ config }} or a scoped object-graph payload to read ./flag.txt
```

## Flag

```
flag{...}   # (template, unverified)
```

## Source

- PortSwigger SSTI
