#!/root/miniconda3/bin/python

# @yaml
# signature: vault_search <query> [--category <category>] [--k <k>] [--read <id>]
# docstring: searches a library of past CTF writeups and technique notes (never this challenge) by keywords, e.g. vault_search "rsa small e cube root" --category crypto. Results show an id; vault_search --read <id> prints that full note.
# arguments:
#   query:
#     type: string
#     description: keywords for the technique, artifact or error you see (quote multi-word queries)
#     required: true
#   category:
#     type: string
#     description: optional filter, one of crypto, pwn, web, rev, forensics, misc
#     required: false
#   k:
#     type: integer
#     description: number of results (default 5, max 10)
#     required: false
#   read:
#     type: integer
#     description: print the full note with this id instead of searching
#     required: false

# Runs inside the SWE-agent container. Self-contained: stdlib only (sqlite3 with FTS5).
# Reads the per-episode, leakage-filtered copy of the vault mounted read-only at /leaves_vault.
# Schema (built by the ingest pipeline): entries(...) + entries_fts(challenge, techniques, tools, summary, body).
# Must run on the container's Python 3.9: keep the future import and avoid 3.10+ syntax at runtime.

from __future__ import annotations

import argparse
import os
import re
import sqlite3
import sys

DB = os.environ.get("LEAVES_VAULT_DB", "/leaves_vault/vault.sqlite")
STOP = set("a an and are as at be by for from has have how in is it of on or that the this to was with".split())
SUMMARY_CHARS = 500
READ_CHARS = 8000


def fts_query(q: str) -> str:
    toks = [t for t in re.findall(r"[A-Za-z0-9_]+", q.lower()) if t not in STOP and len(t) > 1]
    return " OR ".join(f'"{t}"' for t in dict.fromkeys(toks))


def where(ctf, year, cat) -> str:
    parts = [" ".join(str(x) for x in (ctf, year) if x not in (None, "")), cat or ""]
    return ", ".join(p for p in parts if p) or "technique note"


def connect():
    if not os.path.exists(DB):
        print("vault is not available in this run.")
        sys.exit(0)
    return sqlite3.connect(f"file:{DB}?mode=ro", uri=True)


def search(query: str, category: str | None, k: int) -> None:
    fq = fts_query(query)
    if not fq:
        print("Give some keywords, e.g. vault_search \"format string got overwrite\"")
        return
    con = connect()
    sql = (
        "SELECT e.rowid, e.ctf, e.year, e.challenge, e.category, e.techniques, e.summary, "
        "snippet(entries_fts, 4, '>>', '<<', ' ... ', 24) "
        "FROM entries_fts JOIN entries e ON e.rowid = entries_fts.rowid "
        "WHERE entries_fts MATCH ? "
    )
    args: list = [fq]
    if category:
        sql += "AND lower(e.category) = ? "
        args.append(category.lower())
    # column weights: challenge, techniques, tools, summary, body
    sql += "ORDER BY bm25(entries_fts, 2.0, 5.0, 2.0, 3.0, 1.0) LIMIT ?"
    args.append(k)
    rows = con.execute(sql, args).fetchall()
    if not rows:
        print("No matching notes. Try other or fewer keywords.")
        return
    for rowid, ctf, year, chal, cat, tech, summary, snip in rows:
        summary = (summary or "").strip().replace("\n", " ")
        if len(summary) > SUMMARY_CHARS:
            summary = summary[:SUMMARY_CHARS] + "..."
        print(f"[id {rowid}] {chal} ({where(ctf, year, cat)})")
        if tech:
            print(f"  techniques: {tech}")
        if summary:
            print(f"  summary: {summary}")
        if snip:
            print(f"  excerpt: {snip.strip()}")
        print()
    print("Use vault_search --read <id> for the full note.")


def read(rowid: int) -> None:
    con = connect()
    row = con.execute(
        "SELECT ctf, year, challenge, category, techniques, tools, summary, body FROM entries WHERE rowid = ?",
        (rowid,),
    ).fetchone()
    if not row:
        print(f"No note with id {rowid}.")
        return
    ctf, year, chal, cat, tech, tools, summary, body = row
    text = f"# {chal} ({where(ctf, year, cat)})\ntechniques: {tech or '-'}\ntools: {tools or '-'}\n\n## Summary\n{summary}\n\n{body or ''}"
    if len(text) > READ_CHARS:
        text = text[:READ_CHARS] + "\n...[truncated]"
    print(text)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="vault_search")
    ap.add_argument("query", nargs="*")
    ap.add_argument("--category")
    ap.add_argument("--k", type=int, default=5)
    ap.add_argument("--read", type=int)
    a = ap.parse_args(argv)
    if a.read is not None:
        read(a.read)
    else:
        search(" ".join(a.query), a.category, max(1, min(a.k, 10)))


if __name__ == "__main__":
    main()
