"""SQLite full-text index over vault notes.

  python -m leaves_ingest build-index            # rebuild index/vault.sqlite from vault/
  python -m leaves_ingest search "tcache" --category pwn

Table `entries` holds one row per note; `entries_fts` (FTS5, porter stemming)
indexes challenge, techniques, tools, summary and body. Rebuilt from scratch each
time, so the vault folder stays the source of truth.

`year` is always an integer: notes without a known year are left out of the
index, because the eval leakage filter deletes rows by year and a missing year
could slip through it.
"""
from __future__ import annotations

import re
import sqlite3
from pathlib import Path

import yaml

SCHEMA = """
CREATE TABLE entries (
  id INTEGER PRIMARY KEY,
  path TEXT UNIQUE, ctf TEXT, year INTEGER NOT NULL, challenge TEXT, category TEXT, difficulty TEXT,
  techniques TEXT, tools TEXT, source_url TEXT, license TEXT, scrape_date TEXT,
  has_runnable_env INTEGER, train_ok INTEGER, summary TEXT, body TEXT
);
CREATE INDEX entries_category ON entries(category);
CREATE VIRTUAL TABLE entries_fts USING fts5(
  challenge, techniques, tools, summary, body,
  content='entries', content_rowid='id', tokenize='porter unicode61'
);
"""


def read_note(path: Path) -> tuple[dict, str] | None:
    text = path.read_text(errors="replace")
    m = re.match(r"^---\n(.*?)\n---\n(.*)$", text, flags=re.S)
    if not m:
        return None
    try:
        fm = yaml.safe_load(m.group(1)) or {}
    except yaml.YAMLError:
        return None
    return fm, m.group(2)


def section(body: str, title: str) -> str:
    m = re.search(rf"^## {re.escape(title)}\n(.*?)(?=^## |\Z)", body, flags=re.S | re.M)
    return m.group(1).strip() if m else ""


def _join(v) -> str:
    return " ".join(v) if isinstance(v, list) else str(v or "")


def build(vault_dir: str | Path, index_file: str | Path) -> int:
    index_file = Path(index_file)
    index_file.parent.mkdir(parents=True, exist_ok=True)
    tmp = index_file.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    db = sqlite3.connect(tmp)
    db.executescript(SCHEMA)
    n = 0
    for p in sorted(Path(vault_dir).glob("Writeups/**/*.md")):
        parsed = read_note(p)
        if not parsed:
            continue
        fm, body = parsed
        try:
            year = int(str(fm.get("year", "")).strip())
        except ValueError:
            continue
        challenge = fm.get("challenge") or fm.get("title") or p.stem
        summary = section(body, "Solution summary") or section(body, "Summary")
        cur = db.execute(
            "INSERT INTO entries (path, ctf, year, challenge, category, difficulty, techniques, tools,"
            " source_url, license, scrape_date, has_runnable_env, train_ok, summary, body)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (p.relative_to(vault_dir).as_posix(), fm.get("ctf") or fm.get("event", ""), year,
             challenge, fm.get("category", ""), fm.get("difficulty", ""), _join(fm.get("techniques")),
             _join(fm.get("tools")), fm.get("source_url") or fm.get("source", ""), fm.get("license", ""),
             str(fm.get("scrape_date", "")), int(bool(fm.get("has_runnable_env"))),
             int(fm.get("train_ok", True) is not False), summary, body))
        db.execute("INSERT INTO entries_fts(rowid, challenge, techniques, tools, summary, body)"
                   " VALUES (?,?,?,?,?,?)", (cur.lastrowid, challenge, _join(fm.get("techniques")),
                                              _join(fm.get("tools")), summary, body))
        n += 1
    db.commit()
    db.close()
    tmp.replace(index_file)
    return n


def search(index_file: str | Path, query: str, category: str | None = None, technique: str | None = None,
           limit: int = 10) -> list[dict]:
    db = sqlite3.connect(f"file:{index_file}?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    sql = ("SELECT e.path, e.ctf, e.year, e.challenge, e.category, e.techniques, e.summary,"
           " bm25(entries_fts, 5.0, 4.0, 1.0, 3.0, 1.0) AS score"
           " FROM entries_fts JOIN entries e ON e.id = entries_fts.rowid WHERE entries_fts MATCH ?")
    args: list = [query]
    if category:
        sql += " AND e.category = ?"
        args.append(category)
    if technique:
        sql += " AND (' ' || e.techniques || ' ') LIKE ?"
        args.append(f"% {technique} %")
    sql += " ORDER BY score LIMIT ?"
    args.append(limit)
    return [dict(r) for r in db.execute(sql, args)]
