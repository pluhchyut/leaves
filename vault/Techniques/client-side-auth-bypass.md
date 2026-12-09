---
technique: "Client-side logic / auth bypass"
slug: client-side-auth-bypass
category: web
aliases: [client-side, view-source, js-logic]
related: [sql-injection-auth-bypass]
tools: [browser, "devtools", curl]
tags: [web, recon, client-side]
references:
  - "https://developer.mozilla.org/en-US/docs/Web/API/Document"
status: seed
---

## How it works

Secrets or access decisions are shipped to the browser: credentials hard-coded
in JavaScript, "admin" gating done in client code, flags split across
HTML/CSS/JS comments, or data hidden only by CSS. Anything the client receives
is readable by the client.

## When it applies

Beginner web challenges that say "inspect", login pages whose JS compares the
password locally, pages that "hide" content.

## Steps

1. View source and all linked `.js`/`.css` files; read comments.
2. In DevTools, read the logic that validates input; the password/flag is often
   right there or trivially derived.
3. If the check is purely client-side, bypass it (call the function, set the
   cookie, or request the protected endpoint directly with curl).

## Pitfalls

- Flags may be in a separate JS file, not the main HTML.
- Don't overthink it — these rarely need a server-side exploit.

## Example challenges

- [[picoctf-2019--insp3ct0r]]
- [[picoctf-2021--local-authority]]
- [[picoctf-2021--cookies]]

## References

- MDN Document / DevTools
