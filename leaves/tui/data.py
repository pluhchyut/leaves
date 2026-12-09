"""Read-only view of the vault for the terminal UI.

Writeups come from the SQLite FTS index (index/vault.sqlite, built by the ingest
pipeline). Technique notes come straight from vault/Techniques/*.md, because the
index only holds writeups. If there is no index yet but there is a vault folder,
a private copy is built under ~/.cache/leaves with the fallback builder.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from .. import vaultdb
from ..notes import parse_note

STOP = set("a an and are as at be by for from has have how in is it of on or that the this to was with".split())
SKIP_PREFIXES = ("Techniques/", "Templates/")
WIKILINK = re.compile(r"\[\[([^\]|#]+)(?:#[^\]|]*)?(?:\|([^\]]+))?\]\]")


def fts_query(q: str) -> str:
    """Same tokenizing as the agent's vault_search: OR of quoted terms, stopwords dropped."""
    toks = [t for t in re.findall(r"[A-Za-z0-9_]+", q.lower()) if t not in STOP and len(t) > 1]
    return " OR ".join(f'"{t}"' for t in dict.fromkeys(toks))


def slugify(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(s).lower()).strip("-")


def link_wikilinks(md: str) -> str:
    """[[ret2libc]] -> [ret2libc](technique:ret2libc) so the Markdown widget can follow it."""
    return WIKILINK.sub(lambda m: f"[{(m.group(2) or m.group(1)).strip()}](technique:{slugify(m.group(1))})", md)


CALLOUT = re.compile(r"^>\s*\[!(\w+)\][+-]?\s*(.*)$", re.M)
CALLOUT_ICON = {"warning": "⚠", "caution": "⚠", "danger": "✗", "note": "✎", "info": "ℹ", "tip": "➜", "success": "✓"}


def obsidian_to_md(md: str) -> str:
    """Wikilinks become followable links; callout headers become a bold line."""
    md = CALLOUT.sub(lambda m: f"> **{CALLOUT_ICON.get(m.group(1).lower(), '▸')} {m.group(2) or m.group(1).title()}**\n>", md)
    return link_wikilinks(md)


def event_label(ctf: str, year) -> str:
    ctf = (ctf or "").strip()
    return ctf if year and str(year) in ctf else f"{ctf} {year or ''}".strip()


def solve_script(body: str) -> str | None:
    """First fenced code block under a 'Solve script' heading, else None."""
    m = re.search(r"^##+\s*solve script\s*$(.*?)(?=^##\s|\Z)", body, re.I | re.M | re.S)
    if not m:
        return None
    c = re.search(r"```[^\n]*\n(.*?)```", m.group(1), re.S)
    return c.group(1).rstrip() + "\n" if c else None


@dataclass
class Entry:
    id: int
    path: str
    ctf: str
    year: int | None
    challenge: str
    category: str
    difficulty: str
    techniques: list[str]
    tools: list[str]
    summary: str
    source_url: str
    score: float = 0.0


@dataclass
class Technique:
    slug: str
    title: str
    category: str = ""
    body: str = ""
    meta: dict = field(default_factory=dict)
    writeups: list[int] = field(default_factory=list)


class Vault:
    def __init__(self, index: str | Path = "index/vault.sqlite", vault_dir: str | Path = "vault"):
        self.vault_dir = Path(vault_dir)
        self.index = Path(index)
        self.built_cache = False
        self.built_cache_from_vault = False
        if not self.index.exists():
            if not self.vault_dir.is_dir():
                raise FileNotFoundError(
                    f"no index at {self.index} and no vault folder at {self.vault_dir}. "
                    "Pass --index or --vault, or run `leaves build-index`."
                )
            self.index = self._cache_index()
            self.built_cache_from_vault = True
        self.con = sqlite3.connect(f"file:{self.index}?mode=ro", uri=True, check_same_thread=False)
        self.con.row_factory = sqlite3.Row
        cols = {r[1] for r in self.con.execute("PRAGMA table_info(entries)")}
        want = ["ctf", "year", "challenge", "category", "difficulty", "techniques", "tools", "summary", "source_url"]
        sel = ", ".join(c if c in cols else f"'' AS {c}" for c in want)
        self.entries: dict[int, Entry] = {}
        for r in self.con.execute(f"SELECT rowid AS rid, path, {sel} FROM entries"):
            path = r["path"] or ""
            if path.startswith(SKIP_PREFIXES):
                continue
            self.entries[r["rid"]] = Entry(
                id=r["rid"], path=path, ctf=r["ctf"] or "", year=r["year"] if r["year"] not in ("", None) else None,
                challenge=r["challenge"] or Path(path).stem, category=(r["category"] or "misc").lower(),
                difficulty=str(r["difficulty"] or ""), techniques=(r["techniques"] or "").split(),
                tools=(r["tools"] or "").split(), summary=r["summary"] or "", source_url=r["source_url"] or "",
            )
        if self.built_cache_from_vault:
            self._techniques_from_frontmatter()
        self.techniques = self._load_techniques()

    # ------------------------------------------------------------------ loading

    def _cache_index(self) -> Path:
        key = hashlib.sha1(str(self.vault_dir.resolve()).encode()).hexdigest()[:10]
        cache = Path(os.environ.get("XDG_CACHE_HOME", "~/.cache")).expanduser() / "leaves" / f"ui-index-{key}.sqlite"
        mds = list(self.vault_dir.rglob("*.md"))
        newest = max((p.stat().st_mtime for p in mds), default=0)
        stale = not cache.exists() or cache.stat().st_mtime < newest
        if not stale:  # a deleted note doesn't bump any mtime, so compare counts too
            with sqlite3.connect(cache) as c:
                stale = c.execute("SELECT count(*) FROM entries").fetchone()[0] != sum(
                    1 for p in mds if p.name.lower() != "readme.md" and not any(
                        part.startswith(".") for part in p.relative_to(self.vault_dir).parts))
        if stale:
            vaultdb.build_from_markdown(self.vault_dir, cache)
            self.built_cache = True
        return cache

    def _techniques_from_frontmatter(self) -> None:
        """The fallback builder folds tags into `techniques`; take the real list from the notes."""
        for e in self.entries.values():
            p = self.vault_dir / e.path
            if p.is_file():
                m = parse_note(p, self.vault_dir).meta
                t, tools = m.get("techniques") or [], m.get("tools") or []
                e.techniques = [str(x) for x in (t if isinstance(t, list) else [t])]
                e.tools = [str(x) for x in (tools if isinstance(tools, list) else [tools])]

    def _load_techniques(self) -> dict[str, Technique]:
        out: dict[str, Technique] = {}
        tdir = self.vault_dir / "Techniques"
        if tdir.is_dir():
            for p in sorted(tdir.glob("*.md")):
                n = parse_note(p, self.vault_dir)
                slug = slugify(n.meta.get("slug") or p.stem)
                out[slug] = Technique(slug=slug, title=str(n.meta.get("technique") or n.title or slug),
                                      category=str(n.meta.get("category") or "").lower(), body=n.body, meta=n.meta)
        for e in self.entries.values():
            for t in e.techniques:
                s = slugify(t)
                tech = out.setdefault(s, Technique(slug=s, title=t, category=e.category))
                tech.writeups.append(e.id)
        return out

    # ------------------------------------------------------------------ queries

    def categories(self) -> Counter:
        return Counter(e.category for e in self.entries.values())

    def search(self, query: str = "", category: str | None = None, technique: str | None = None,
               limit: int = 500) -> list[Entry]:
        fq = fts_query(query)
        if fq:
            sql = ("SELECT entries_fts.rowid AS rid, bm25(entries_fts, 2.0, 5.0, 2.0, 3.0, 1.0) AS score "
                   "FROM entries_fts WHERE entries_fts MATCH ? ORDER BY score LIMIT ?")
            hits = [(r["rid"], r["score"]) for r in self.con.execute(sql, (fq, limit * 4))]
        else:
            ordered = sorted(self.entries.values(), key=lambda e: (-(e.year or 0), e.category, e.challenge.lower()))
            hits = [(e.id, 0.0) for e in ordered]
        out = []
        for rid, score in hits:
            e = self.entries.get(rid)
            if e is None:
                continue
            if category and e.category != category:
                continue
            if technique and technique not in {slugify(t) for t in e.techniques}:
                continue
            e.score = score
            out.append(e)
            if len(out) >= limit:
                break
        return out

    def body(self, rid: int) -> str:
        r = self.con.execute("SELECT body FROM entries WHERE rowid = ?", (rid,)).fetchone()
        return (r[0] if r else "") or ""

    def note_markdown(self, rid: int) -> str:
        return obsidian_to_md(self.body(rid))

    def technique_markdown(self, slug: str) -> str:
        t = self.techniques.get(slug)
        if t is None:
            return f"# {slug}\n\nNo note for this technique yet."
        body = t.body.strip() or "_No technique note yet. It is only referenced by writeups._"
        if not re.match(r"^#\s", body):
            body = f"# {t.title}\n\n{body}"
        return obsidian_to_md(body)

    def stats(self) -> dict:
        years = [e.year for e in self.entries.values() if e.year]
        return {
            "writeups": len(self.entries),
            "techniques": len(self.techniques),
            "events": len({(e.ctf, e.year) for e in self.entries.values()}),
            "years": (min(years), max(years)) if years else None,
        }


# --------------------------------------------------------------------- eval runs


@dataclass
class Run:
    name: str
    path: Path
    rows: list[dict]

    def rate(self, cond: str) -> tuple[int, int]:
        rs = [r for r in self.rows if r.get("condition") == cond]
        return sum(bool(r.get("solved")) for r in rs), len(rs)

    @property
    def conditions(self) -> list[str]:
        return sorted({r.get("condition", "?") for r in self.rows})

    @property
    def cost(self) -> float:
        return sum(float(r.get("cost_usd") or 0) for r in self.rows)


def load_runs(runs_dir: str | Path) -> list[Run]:
    runs = []
    root = Path(runs_dir)
    if not root.is_dir():
        return runs
    for res in sorted(root.glob("*/results.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True):
        rows = []
        for line in res.read_text(errors="replace").splitlines():
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        runs.append(Run(name=res.parent.name, path=res, rows=rows))
    return runs


def by_category(run: Run) -> dict[str, dict[str, tuple[int, int]]]:
    out: dict[str, dict[str, list[int]]] = defaultdict(lambda: defaultdict(lambda: [0, 0]))
    for r in run.rows:
        c = out[r.get("category") or "?"][r.get("condition", "?")]
        c[0] += bool(r.get("solved"))
        c[1] += 1
    return {k: {c: tuple(v) for c, v in d.items()} for k, d in out.items()}
