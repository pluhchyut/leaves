---
challenge: "Inspect HTML / Insp3ct0r"
ctf: "picoCTF 2019"
year: 2019
category: web
difficulty: easy
points: 50
techniques: [client-side-auth-bypass]
tools: [browser, "devtools"]
tags: [web, recon, view-source]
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

A simple website with the flag split across its HTML, CSS, and JS as comments.

## Recon

"How do you inspect web code?" — the flag thirds hide in `index.html`,
`mycss.css`, and `myjs.js` comments.

## Key idea

Everything sent to the browser is readable. View source + linked assets. See
[[client-side-auth-bypass]].

## Solution steps

1. View page source; read the HTML comment (part 1).
2. Open the linked CSS; read its comment (part 2).
3. Open the linked JS; read its comment (part 3). Concatenate.

## Solve script

```
# no script: browser DevTools -> Sources, read comments in each file
```

## Flag

```
picoCTF{...}   # (unverified)
```

## Source

- Source: picoCTF practice
