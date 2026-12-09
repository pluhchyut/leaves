# Note schema (canonical)

Two note types: **challenge** notes (`vault/Writeups/<category>/`) and
**technique** notes (`vault/Techniques/`). Both use YAML frontmatter. This file
is the single source of truth; the scraper/ingest thread and the search/eval
thread match these keys.

## File naming

- Writeup: `vault/Writeups/<category>/<ctf-slug>-<year>--<challenge-slug>.md`
  e.g. `vault/Writeups/pwn/picoctf-2022--buffer-overflow-0.md`
- Technique: `vault/Techniques/<slug>.md` (filename == frontmatter `slug`, so
  `[[slug]]` wikilinks resolve)

## Challenge note frontmatter

```yaml
---
challenge: "buffer overflow 0"   # name            (alias: title)
ctf: "picoCTF 2022"              # event name      (alias: event)
year: 2022                        # event year      -> enforces the cutoff split
category: pwn                     # see enum below
difficulty: easy                  # see enum below
techniques: [stack-buffer-overflow]   # kebab-case technique slugs
tools: [gdb, pwntools, nc]        # tools used
tags: [binary-exploitation, stack]
source_url: "https://..."         # canonical source (alias accepted: source)
license: "unknown"                # license of the source material
scrape_date: "2026-12-09"         # YYYY-MM-DD captured (here: hand-converted)
has_runnable_env: true            # runnable challenge env exists? (feeds Phase 4)
train_ok: true                    # cleared for training use (pre-cutoff, non-benchmark)
# --- optional ---
points: 100
flag_format: "picoCTF{...}"
original_url: ""                  # upstream writeup if different from source_url
author: ""                        # writeup author, if known
content_signal: ""                # ingest-side quality/relevance signal
verified: false                   # true only once re-checked against the source
status: seed                      # seed | draft | reviewed
---
```

**Required:** `challenge`, `ctf`, `year`, `category`, `difficulty`,
`techniques`, `tools`, `source_url`, `license`, `scrape_date`,
`has_runnable_env`, `train_ok`, `verified`.
**Accepted aliases:** `title`->`challenge`, `event`->`ctf`, `source`->`source_url`.

### Enums

- `category`: `crypto` | `pwn` | `web` | `rev` | `forensics` | `misc` | `osint`
  | `hardware` | `blockchain` | `other`
- `difficulty`: `easy` | `medium` | `hard` | `unknown`

### Phase 1 entry field -> key

| Phase 1 field            | key / location                         |
|--------------------------|----------------------------------------|
| CTF                      | `ctf`                                  |
| year                     | `year`                                 |
| category                 | `category`                             |
| difficulty               | `difficulty`                           |
| challenge description    | `## Challenge description` (body)      |
| technique tags           | `techniques`                           |
| solution summary         | `## Key idea` + `## Solution summary`  |
| solve script             | `## Solve script` (body)               |
| tools used               | `tools`                                |
| source URL               | `source_url`                           |
| license                  | `license`                              |
| scrape date              | `scrape_date`                          |
| has runnable environment | `has_runnable_env`                     |

## Technique note frontmatter

```yaml
---
technique: "Return-to-libc"
slug: ret2libc
category: pwn
aliases: [ret2libc, return-to-libc]
related: [stack-buffer-overflow, ret2win]
tools: [pwntools, gdb, ropper]
tags: [binary-exploitation, rop]
references:
  - "https://..."
status: seed
---
```

## Body headings (chunking splits on `##`)

**Challenge** (in order; `## Recon` and `## Solution summary` are optional but
recommended):

```
## Challenge description
## Recon
## Key idea
## Solution summary
## Solution steps
## Solve script
## Flag
## Source
```

**Technique:**

```
## When it applies
## How it works
## Steps
## Pitfalls
## Example challenges
## References
```
