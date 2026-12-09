---
challenge: "Local Authority"
ctf: "picoCTF 2021"
year: 2021
category: web
difficulty: easy
points: 100
techniques: [client-side-auth-bypass]
tools: [browser, "devtools"]
tags: [web, client-side-auth, javascript]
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

A login page validates the username/password entirely in client-side
JavaScript, and the flag is produced on the "logged in" path.

## Recon

The login POSTs, but a linked JS file (e.g. `secure.js`) contains the
username/password check and the success redirect in plain code.

## Key idea

Client-side auth: read the credentials straight out of the JS, or just hit the
protected page. See [[client-side-auth-bypass]].

## Solution steps

1. Open DevTools -> Sources, find the JS with the hardcoded `admin`/password.
2. Log in with those credentials to reach the flag page.

## Solve script

```
# DevTools -> Sources -> read secure.js -> use the hardcoded creds
```

## Flag

```
picoCTF{...}   # (unverified)
```

## Source

- Source: picoCTF practice
