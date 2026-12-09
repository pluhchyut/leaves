"""Pick N random notes, spread across categories, and write a review checklist
(Phase 1: "spot-check 20 entries by hand")."""
from __future__ import annotations

import datetime as dt
import random
from collections import defaultdict
from pathlib import Path

from .index import read_note

CHECKS = [
    "Challenge, CTF and year match the source page",
    "Category and difficulty look right",
    "Solution summary and steps match what the writeup actually did (nothing invented)",
    "Technique tags are accurate and specific",
    "No flag or wargame password in the note",
    "Not a benchmark challenge (Cybench / NYU CTF Bench / InterCode-CTF)",
    "License and has_runnable_env look right",
]


def write_checklist(vault_dir: str | Path, n: int = 20, seed: int = 0) -> Path:
    vault_dir = Path(vault_dir)
    by_cat: dict[str, list[Path]] = defaultdict(list)
    for p in sorted(vault_dir.glob("Writeups/**/*.md")):
        by_cat[p.parent.name].append(p)
    rng = random.Random(seed)
    for v in by_cat.values():
        rng.shuffle(v)
    picked: list[Path] = []
    while len(picked) < n and any(by_cat.values()):  # round-robin across categories
        for cat in sorted(by_cat):
            if by_cat[cat] and len(picked) < n:
                picked.append(by_cat[cat].pop())
    out = vault_dir / "Spot checks" / f"spot-check-{dt.date.today().isoformat()}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"# Spot check {dt.date.today().isoformat()} ({len(picked)} notes)", "",
             "Open each note and its source link; tick what holds, write what's wrong.", ""]
    for p in picked:
        fm, _ = read_note(p) or ({}, "")
        lines += [f"## [[{p.relative_to(vault_dir).with_suffix('').as_posix()}|{fm.get('challenge', p.stem)}]]",
                  f"source: {fm.get('source_url', '')}", ""]
        lines += [f"- [ ] {c}" for c in CHECKS] + ["- Notes: ", ""]
    out.write_text("\n".join(lines))
    return out
