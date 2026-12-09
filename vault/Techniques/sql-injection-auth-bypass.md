---
technique: "SQL injection (authentication bypass)"
slug: sql-injection-auth-bypass
category: web
aliases: [sqli, auth-bypass]
related: [command-injection]
tools: [browser, "sqlmap", burp]
tags: [web, injection, database]
references:
  - "https://owasp.org/www-community/attacks/SQL_Injection"
status: seed
---

## When it applies

A login or lookup form builds a SQL query by string-concatenating user input,
e.g. `SELECT * FROM users WHERE name='$u' AND pass='$p'`. Error messages, odd
behavior on a quote, or a guessable stack hint at it.

## How it works

Injecting `'` breaks out of the string literal; `OR '1'='1` makes the WHERE
clause always true; a comment (`--`, `#`) discards the rest of the query. For a
login, `admin'--` logs in as admin without a password by commenting out the
password check.

## Steps

1. Probe a field with a single quote and watch for an error or changed behavior.
2. Try `' OR '1'='1` / `' OR 1=1--` in the username.
3. To target a user: `admin'--` (or `admin'#` on MySQL).
4. For data extraction, move to UNION-based or boolean/blind techniques (sqlmap
   automates this).

## Pitfalls

- Comment syntax differs by DB (`--` needs a trailing space; MySQL uses `#`).
- Parameterized queries are immune — the bug is only in concatenated SQL.

## Example challenges

- [[picoctf-2019--irish-name-repo]]

## References

- OWASP SQL injection
