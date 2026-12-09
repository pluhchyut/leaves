"""The vault's SQLite FTS5 index: read it, filter it per task, and (fallback) build it.

The canonical index is built by the ingest pipeline (`python -m leaves_ingest build-index`)
into index/vault.sqlite. Schema agreed with that pipeline:

  entries(rowid, id, path, ctf, year, challenge, category, difficulty, techniques, tools,
          source_url, license, scrape_date, has_runnable_env, train_ok, summary, body)
  entries_fts(challenge, techniques, tools, summary, body)  -- content=entries

`build_from_markdown` here writes the same schema from a folder of notes. It exists so
tests and dry runs work before the ingest index exists; prefer the ingest build.
"""
from __future__ import annotations

import re
import shutil
import sqlite3
from pathlib import Path

from .notes import load_vault

SCHEMA = """
CREATE TABLE entries (
  rowid INTEGER PRIMARY KEY,
  id TEXT, path TEXT, ctf TEXT, year INTEGER, challenge TEXT, category TEXT, difficulty TEXT,
  techniques TEXT, tools TEXT, source_url TEXT, license TEXT, scrape_date TEXT,
  has_runnable_env INTEGER DEFAULT 0, train_ok INTEGER DEFAULT 1, summary TEXT, body TEXT
);
CREATE VIRTUAL TABLE entries_fts USING fts5(
  challenge, techniques, tools, summary, body, content='entries', content_rowid='rowid'
);
"""

COLS = ["rowid", "id", "path", "ctf", "year", "challenge", "category", "techniques", "summary"]


def _summary_from_body(body: str) -> str:
    m = re.search(r"^##+\s*(summary|solution summary|key idea|tl;?dr)\s*$\n(.*?)(?=^#|\Z)", body, re.I | re.M | re.S)
    if m:
        return m.group(2).strip()
    paras = [p.strip() for p in re.split(r"\n\s*\n", body) if p.strip() and not p.strip().startswith("#")]
    return paras[0] if paras else ""


def build_from_markdown(vault_dir: str | Path, db_path: str | Path) -> int:
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    con = sqlite3.connect(db_path)
    con.executescript(SCHEMA)
    n = 0
    for note in load_vault(vault_dir):
        m = note.meta
        techniques = m.get("techniques") or []
        tools = m.get("tools") or []
        if isinstance(techniques, str):
            techniques = [techniques]
        if isinstance(tools, str):
            tools = [tools]
        tags = m.get("tags") or []
        if isinstance(tags, str):
            tags = [tags]
        year = int(note.year) if str(note.year).isdigit() else None
        con.execute(
            "INSERT INTO entries (id, path, ctf, year, challenge, category, difficulty, techniques, tools, "
            "source_url, license, scrape_date, has_runnable_env, train_ok, summary, body) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                note.path, note.path, note.event, year, note.challenge, note.category, str(m.get("difficulty", "")),
                " ".join(str(t) for t in list(techniques) + list(tags)), " ".join(str(t) for t in tools),
                str(m.get("source_url") or note.source), str(m.get("license", "")), str(m.get("scrape_date", "")),
                int(bool(m.get("has_runnable_env", False))), 1,
                str(m.get("summary") or _summary_from_body(note.body)), note.body,
            ),
        )
        n += 1
    con.execute("INSERT INTO entries_fts(entries_fts) VALUES('rebuild')")
    con.commit()
    con.close()
    return n


def rows(db_path: str | Path) -> list[dict]:
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    out = [dict(r) for r in con.execute(f"SELECT {', '.join(COLS)} FROM entries")]
    con.close()
    return out


def filtered_copy(db_path: str | Path, out_path: str | Path, drop_rowids: set[int]) -> int:
    """Copy the index, delete the given rows, rebuild FTS. Returns rows kept."""
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(db_path, out_path)
    con = sqlite3.connect(out_path)
    if drop_rowids:
        ids = sorted(drop_rowids)
        for i in range(0, len(ids), 500):
            part = ids[i:i + 500]
            con.execute(f"DELETE FROM entries WHERE rowid IN ({','.join('?' * len(part))})", part)
    con.execute("INSERT INTO entries_fts(entries_fts) VALUES('rebuild')")
    con.commit()
    kept = con.execute("SELECT count(*) FROM entries").fetchone()[0]
    con.execute("VACUUM")
    con.close()
    return kept
