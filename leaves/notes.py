"""Load Obsidian-style markdown notes (YAML frontmatter + body).

The note schema is defined elsewhere in the project; this module reads frontmatter
loosely and normalizes the handful of keys that search and leakage filtering need.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

FRONTMATTER_RE = re.compile(r"\A---\s*\n(.*?)\n---\s*\n?", re.DOTALL)

# Frontmatter aliases. First key present wins.
ALIASES = {
    "event": ("ctf", "event", "competition"),
    "challenge": ("challenge", "name", "title"),
    "category": ("category", "categories"),
    "year": ("year",),
    "source": ("source", "url", "source_url"),
}
LIST_KEYS = ("tags", "techniques", "tools")


def norm_name(s: str | None) -> str:
    """Lowercase, drop difficulty prefixes like "[Very Easy]", keep alphanumerics only."""
    if not s:
        return ""
    s = re.sub(r"\[[^\]]*\]", "", str(s)).lower()
    return re.sub(r"[^a-z0-9]+", "", s)


@dataclass
class Note:
    path: str
    title: str
    meta: dict
    body: str
    event: str = ""
    challenge: str = ""
    category: str = ""
    year: str = ""
    source: str = ""
    tags: list[str] = field(default_factory=list)


def _first(meta: dict, keys) -> str:
    for k in keys:
        v = meta.get(k)
        if v not in (None, "", []):
            if isinstance(v, list):
                return str(v[0])
            return str(v)
    return ""


def parse_note(path: Path, root: Path) -> Note:
    raw = path.read_text(encoding="utf-8", errors="replace")
    meta: dict = {}
    body = raw
    m = FRONTMATTER_RE.match(raw)
    if m:
        try:
            meta = yaml.safe_load(m.group(1)) or {}
            if not isinstance(meta, dict):
                meta = {}
        except yaml.YAMLError:
            meta = {}
        body = raw[m.end():]
    rel = str(path.relative_to(root))
    h1 = re.search(r"^#\s+(.*)$", body, re.MULTILINE)
    title = _first(meta, ("title", "challenge", "name")) or (h1.group(1).strip() if h1 else path.stem)
    tags: list[str] = []
    for k in LIST_KEYS:
        v = meta.get(k)
        if isinstance(v, str):
            tags.append(v)
        elif isinstance(v, list):
            tags.extend(str(x) for x in v)
    return Note(
        path=rel,
        title=title,
        meta=meta,
        body=body,
        event=_first(meta, ALIASES["event"]),
        challenge=_first(meta, ALIASES["challenge"]) or path.stem,
        category=_first(meta, ALIASES["category"]).lower(),
        year=_first(meta, ALIASES["year"]),
        source=_first(meta, ALIASES["source"]),
        tags=tags,
    )


def load_vault(root: str | Path) -> list[Note]:
    root = Path(root)
    notes = []
    for p in sorted(root.rglob("*.md")):
        if any(part.startswith(".") for part in p.relative_to(root).parts):
            continue  # skip .obsidian, .trash, etc.
        if p.name.lower() == "readme.md":
            continue
        notes.append(parse_note(p, root))
    return notes
