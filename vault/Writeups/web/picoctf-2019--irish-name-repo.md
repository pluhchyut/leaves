---
challenge: "Irish Name Repo (SQLi login bypass)"
ctf: "picoCTF 2019"
year: 2019
category: web
difficulty: medium
points: 300
techniques: [sql-injection-auth-bypass]
tools: [browser, burp]
tags: [web, sqli, auth-bypass]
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

A site with an admin login. The login query concatenates input, so it is
injectable; logging in as admin reveals the flag.

## Recon

A single quote in the username breaks the page (SQL error), confirming
string-concatenated SQL. There may be a hidden "debug" parameter showing the
query.

## Key idea

SQL injection auth bypass: comment out the password check. See
[[sql-injection-auth-bypass]].

## Solution steps

1. Probe with `'` to confirm injection.
2. Username `admin'--` (or `' OR 1=1--`), any password.
3. Submit to log in as admin and read the flag.

## Solve script

```
# username: admin'--     password: anything
```

## Flag

```
picoCTF{...}   # (unverified)
```

## Source

- Source: picoCTF practice
