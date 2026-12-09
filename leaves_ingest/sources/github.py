"""GitHub writeup repositories.

Repos are read with a shallow `git clone`, not by crawling github.com pages or
hammering the REST API, which is what GitHub expects for bulk reads of public
code. Each markdown file becomes one candidate writeup. The repo's license is
recorded on every note so you can filter later.
"""
from __future__ import annotations

import fnmatch
import logging
import re
import subprocess
from pathlib import Path

from ..models import RawWriteup

log = logging.getLogger(__name__)

_LICENSE_HINTS = [
    ("MIT", r"\bMIT License\b"),
    ("Apache-2.0", r"Apache License,? Version 2\.0"),
    ("GPL-3.0", r"GNU GENERAL PUBLIC LICENSE\s+Version 3"),
    ("GPL-2.0", r"GNU GENERAL PUBLIC LICENSE\s+Version 2"),
    ("BSD", r"\bBSD\b.*License|Redistribution and use in source and binary forms"),
    ("CC-BY-4.0", r"Attribution 4\.0 International"),
    ("CC-BY-SA-4.0", r"Attribution-ShareAlike 4\.0"),
    ("CC0-1.0", r"CC0 1\.0|Creative Commons Zero"),
    ("Unlicense", r"This is free and unencumbered software"),
]


def detect_license(repo_dir: Path) -> str:
    for name in ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING", "LICENCE"):
        f = repo_dir / name
        if f.exists():
            text = f.read_text(errors="replace")[:5000]
            for spdx, pat in _LICENSE_HINTS:
                if re.search(pat, text, flags=re.I | re.S):
                    return spdx
            return "other"
    return "none"


def clone_or_update(repo: str, cache_dir: Path) -> Path | None:
    dest = cache_dir / "repos" / repo.replace("/", "__")
    try:
        if dest.exists():
            subprocess.run(["git", "-C", str(dest), "pull", "--ff-only", "--depth", "1"],
                           check=True, capture_output=True, timeout=600)
        else:
            dest.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(["git", "clone", "--depth", "1", f"https://github.com/{repo}.git", str(dest)],
                           check=True, capture_output=True, timeout=600)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
        log.warning("could not clone %s: %s", repo, getattr(e, "stderr", e))
        return None
    return dest


def guess_from_path(rel: Path) -> tuple[str, str, str]:
    """GUESS: most writeup repos look like <event-or-year>/.../<challenge>/README.md.
    Returns (event, year, challenge). The LLM fills in or corrects these."""
    parts = list(rel.parts)
    stem = rel.stem
    challenge = parts[-2] if stem.lower() in ("readme", "writeup", "solution", "index") and len(parts) >= 2 else stem
    event, year = "", ""
    for p in parts[:-1]:
        m = re.search(r"(20\d\d)", p)
        if m and not year:
            year = m.group(1)
            event = p
    if not event and len(parts) >= 3:
        event = parts[0]
    return event, year, challenge


def _wanted(rel: str, include: list[str], exclude: list[str]) -> bool:
    if any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(Path(rel).name, pat) for pat in exclude):
        return False
    return any(fnmatch.fnmatch(Path(rel).name, pat) for pat in include)


RUNNABLE_MARKERS = ("Dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")
CHALLENGE_META = ("challenge.yml", "challenge.yaml", "challenge.json", "task.yml", "info.yml")
SOLVE_PATTERNS = ("solve*.py", "solve*.sh", "solve*.sage", "exploit*.py", "exp.py", "sol*.py", "solver*.py")


def _dir_info(d: Path, repo_dir: Path) -> tuple[bool, Path | None]:
    """(has_runnable_env, solve_script) for a challenge directory, looking one level down too
    (organizer repos often use <chal>/{dist,solution,deploy}/...)."""
    files = [p for p in d.iterdir() if p.is_file()] if d.is_dir() else []
    for sub in (d.iterdir() if d.is_dir() else []):
        if sub.is_dir() and sub.name.lower() in ("solution", "solve", "solver", "exploit", "deploy",
                                                  "dist", "src", "challenge", "docker", "server"):
            files += [p for p in sub.iterdir() if p.is_file()]
    runnable = any(p.name in RUNNABLE_MARKERS for p in files)
    solve = next((p for p in files for pat in SOLVE_PATTERNS if fnmatch.fnmatch(p.name.lower(), pat)), None)
    return runnable, solve


def _read(p: Path, max_lines: int = 400) -> str:
    return "\n".join(p.read_text(errors="replace").splitlines()[:max_lines])


def iter_repo(repo: str, repo_dir: Path, cfg: dict, seen_url):
    license_id = detect_license(repo_dir)
    branch = "HEAD"
    head = repo_dir / ".git" / "HEAD"
    if head.exists():
        m = re.search(r"refs/heads/(.+)", head.read_text())
        if m:
            branch = m.group(1).strip()
    blob = f"https://github.com/{repo}/blob/{branch}/"
    n = 0
    dirs_with_md: set[Path] = set()
    files = sorted(f for f in repo_dir.rglob("*") if f.is_file() and ".git" not in f.relative_to(repo_dir).parts)

    def make(rel: Path, text: str, d: Path) -> RawWriteup:
        runnable, solve = _dir_info(d, repo_dir)
        if solve is not None:
            text += f"\n\n## Solve script found in repo ({solve.name})\n```\n{_read(solve)}\n```"
        event, year, challenge = guess_from_path(rel)
        return RawWriteup(source="github", url=blob + rel.as_posix(), text=text, event=event, year=year,
                          challenge=challenge, author=repo.split("/")[0], license=license_id,
                          has_runnable_env=runnable,
                          solve_script_url=blob + solve.relative_to(repo_dir).as_posix() if solve else "")

    # 1) markdown writeups
    for f in files:
        if n >= cfg.get("max_files_per_repo", 500):
            return
        rel = f.relative_to(repo_dir)
        if not _wanted(rel.as_posix(), cfg["path_include"], cfg["path_exclude"]):
            continue
        dirs_with_md.add(f.parent)
        if seen_url(blob + rel.as_posix()):
            continue
        n += 1
        yield make(rel, f.read_text(errors="replace"), f.parent)

    # 2) organizer-style challenge dirs with metadata + solve script but no markdown
    for f in files:
        if n >= cfg.get("max_files_per_repo", 500):
            return
        if f.name not in CHALLENGE_META or f.parent in dirs_with_md:
            continue
        rel = f.relative_to(repo_dir)
        if seen_url(blob + rel.as_posix()):
            continue
        runnable, solve = _dir_info(f.parent, repo_dir)
        if solve is None:
            continue  # metadata alone says nothing about how it was solved
        n += 1
        w = make(rel, f"## Challenge metadata ({f.name})\n{_read(f, 200)}", f.parent)
        w.challenge = f.parent.name
        yield w


def iter_writeups(cfg: dict, cache_dir: Path, seen_url):
    for repo in cfg.get("repos", []):
        d = clone_or_update(repo, cache_dir)
        if d:
            yield from iter_repo(repo, d, cfg, seen_url)
