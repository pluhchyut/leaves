# Leaves

> *Leaf litter, organized.* A vault of CTF writeups and solution methods, built
> as structured notes so both humans and CTF-solving AI agents can retrieve them.

## Layout

```
README.md              this file
SCHEMA.md              the frontmatter + heading contract (read before adding notes)
vault/                 the Obsidian vault
  Writeups/<category>/<ctf-year>--<challenge>.md   one note per challenge
  Techniques/<slug>.md                             reusable method notes
  Templates/                                       note templates to copy
```

Challenge notes link the methods they use with wikilinks, e.g. `[[ret2libc]]`,
which resolve to `vault/Techniques/ret2libc.md`.

## How notes are structured

Every note has YAML frontmatter with machine-readable keys (see `SCHEMA.md`) and
a body split on `##` headings so retrieval tools can chunk it cleanly.

## Eval split rule (read before adding or indexing anything)

This vault is **retrieval/training material**, and it must never leak into the
benchmarks it is evaluated against. Two hard rules:

1. **Cutoff date.** The vault holds writeups only for challenges from events
   **before the agreed cutoff date**. Anything from an event on or after the
   cutoff is out of scope and must not be added. Each note records its event
   `year` (and, where known, event date) so the split can be enforced
   mechanically.
2. **Benchmark challenges are never indexed.** Challenges that appear in the
   evaluation sets — **NYU CTF Bench (CSAW)**, **Cybench**, and
   **InterCode-CTF** — are excluded from the vault index entirely, along with
   their writeups and discussions. The search/eval tooling additionally filters
   retrieval results by challenge ID, CTF event, and date as defense in depth,
   but notes for those challenges should not exist in the vault in the first
   place.

> [!note] Seed-set caveat
> This seed set includes several **retired picoCTF** challenges for schema
> illustration. InterCode-CTF is built from picoCTF challenges, so before this
> vault is used for any retrieval-vs-baseline comparison, cross-check the seed
> picoCTF entries against the InterCode-CTF challenge list and **remove any that
> overlap**. They are kept here only to demonstrate the note shape.

## Provenance

This is a hand-converted **seed set** of ~25 well-known public challenges, mostly
from picoCTF and cryptopals, written from recall to establish the schema and
show the intended shape. Fields recalled rather than re-verified are marked
`verified: false` and flagged inline with a `> [!warning]` callout. Treat flags,
exact point values, years, source URLs, and licenses as **unverified** until
checked against the original source. Per Phase 1, raw scraped writeup text stays
private; these notes are our own structured summaries with links back to sources.
