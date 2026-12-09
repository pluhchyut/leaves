"""Write Obsidian-flavored markdown notes in the Phase 1 entry schema.

Frontmatter keys: ctf, year, challenge, category, difficulty, techniques, tools,
source_url, license, scrape_date, has_runnable_env, train_ok, verified (+ optional
original_url, solve_script_url, author, content_signal, status, tags). Matches SCHEMA.md. Raw writeup text is never
written here; only our structured notes with links back.
"""
from __future__ import annotations

import datetime as dt
import re
from pathlib import Path

import yaml

from .models import RawWriteup


def slug(s: str, maxlen: int = 80) -> str:
    s = re.sub(r"[^\w\s-]", "", s.lower()).strip()
    return re.sub(r"[\s_-]+", "-", s)[:maxlen].strip("-") or "untitled"


def note_key(ctf: str, year: str, challenge: str) -> str:
    return f"{slug(ctf)}|{year}|{slug(challenge)}"


def train_ok(signal: dict[str, str]) -> bool:
    return signal.get("ai-train", "") != "no"


def frontmatter(ch: dict, ctf: str, year: str, raw: RawWriteup) -> dict:
    fm = {
        "ctf": ctf,
        "year": int(year) if str(year).isdigit() else year,
        "challenge": ch["challenge"],
        "category": ch["category"],
        "difficulty": ch["difficulty"],
        "techniques": [slug(t) for t in ch["techniques"]],
        "tools": ch["tools"],
        "source_url": raw.url,
        "original_url": raw.original_url or None,
        "solve_script_url": raw.solve_script_url or None,
        "license": raw.license or "unknown",
        "scrape_date": dt.date.today().isoformat(),
        "has_runnable_env": raw.has_runnable_env,
        "author": raw.author or None,
        "content_signal": raw.content_signal or None,
        "train_ok": train_ok(raw.content_signal),
        "verified": False,               # LLM-extracted; flip to true after a human spot check
        "status": f"llm-extracted ({ch['quality']} quality)",
        "tags": ["writeup", f"cat/{ch['category']}"] + [f"tech/{slug(t)}" for t in ch["techniques"]],
    }
    return {k: v for k, v in fm.items() if v is not None}


def render(ch: dict, ctf: str, year: str, raw: RawWriteup) -> str:
    """Body headings follow SCHEMA.md: Challenge description, Key idea, Solution summary,
    Solution steps, Solve script, Flag, Source (Recon is optional and not produced)."""
    fm = frontmatter(ch, ctf, year, raw)
    out = ["---", yaml.safe_dump(fm, sort_keys=False, allow_unicode=True).strip(), "---", "",
           f"# {ch['challenge']}", ""]

    def section(title: str, body):
        if body:
            out.extend([f"## {title}", body if isinstance(body, str) else "\n".join(body), ""])

    section("Challenge description", ch["description"] or "Not described in the source.")
    key = ch["key_idea"]
    if ch["techniques"]:
        key = (key + "\n\n" if key else "") + "Techniques: " + " · ".join(f"[[{slug(t)}]]" for t in ch["techniques"])
    section("Key idea", key)
    summary = ch["solution_summary"]
    if ch["pitfalls"]:
        summary = (summary + "\n\n" if summary else "") + "Pitfalls:\n" + "\n".join(f"- {p}" for p in ch["pitfalls"])
    section("Solution summary", summary)
    section("Solution steps", [f"{i}. {s}" for i, s in enumerate(ch["solution_steps"], 1)])
    if ch["solve_script"].strip():
        section("Solve script", f"```\n{ch['solve_script'].strip()}\n```")
    section("Flag", "Not recorded: flags are kept out of the vault.")
    src = f"[source]({raw.url})"
    if raw.original_url:
        src += f" · [original]({raw.original_url})"
    if raw.solve_script_url:
        src += f" · [solve script]({raw.solve_script_url})"
    section("Source", src + (f" · by {raw.author}" if raw.author else ""))
    return "\n".join(out)


def note_filename(ctf: str, year: str, challenge: str) -> str:
    """<ctf-slug>-<year>--<challenge-slug>; the year is omitted when the ctf slug already has it."""
    c = slug(ctf)
    if year and str(year) not in c:
        c = f"{c}-{year}"
    return f"{c}--{slug(challenge)}"


TECHNIQUE_STUB = """---
slug: {t}
tags: [technique]
---
# {t}

## When it applies

## How it works

## Steps

## Pitfalls

## Example challenges
Open Backlinks to see the writeups that use this technique.

## References
"""


def write_note(vault_dir: Path, ch: dict, ctf: str, year: str, raw: RawWriteup) -> Path:
    folder = vault_dir / "Writeups" / ch["category"]
    folder.mkdir(parents=True, exist_ok=True)
    base = note_filename(ctf, year, ch["challenge"])
    path = folder / f"{base}.md"
    i = 2
    while path.exists():
        path = folder / f"{base}-{i}.md"
        i += 1
    path.write_text(render(ch, ctf, year, raw))
    for t in ch["techniques"]:
        t = slug(t)
        tp = vault_dir / "Techniques" / f"{t}.md"
        if not tp.exists():
            tp.parent.mkdir(parents=True, exist_ok=True)
            tp.write_text(TECHNIQUE_STUB.format(t=t))
    return path
