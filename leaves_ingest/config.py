"""Config loading. Every default here is a first guess; tune it in config.yaml."""
from __future__ import annotations

import copy
from pathlib import Path

import yaml

DEFAULTS: dict = {
    "user_agent": "leaves-ingest/0.1 (CTF writeup research crawler)",
    "min_delay_seconds": 3.0,          # floor between requests to one host; robots Crawl-delay wins if larger
    "timeout_seconds": 30,
    "state_dir": "state",
    "cache_dir": "cache",
    "vault_dir": "vault",
    "min_words": 150,                  # GUESS: posts shorter than this are skipped as too thin
    "max_chars": 300_000,              # writeups longer than this are skipped, never silently truncated
    "near_duplicate_bits": 3,          # simhash Hamming distance treated as a duplicate
    "benchmarks_file": "data/benchmarks.json",
    "index_file": "index/vault.sqlite",
    "cutoff_date": None,               # e.g. "2025-01-01": only writeups from before this go in the vault
    "skip_if_ai_train_no": False,
    "llm": {
        "model": "claude-opus-5-5",
        "effort": "medium",
        "max_tokens": 16000,
        "fallbacks": True,             # server-side refusal fallback (writeups are security content)
    },
    "ctftime": {
        "enabled": True,
        "start_id": None,              # None = start from the newest writeup and walk down
        "max_writeups": 50,            # per run
        "follow_original_link": True,  # fetch the linked blog/GitHub post when CTFtime only has a stub
    },
    "github": {
        "enabled": True,
        "repos": [],                   # "owner/name" strings
        "max_files_per_repo": 500,
        "path_include": ["*.md"],
        "path_exclude": ["**/node_modules/**", "**/.github/**", "CONTRIBUTING.md", "CODE_OF_CONDUCT.md"],
    },
}


def _merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def load_config(path: str | Path | None) -> dict:
    data = {}
    if path and Path(path).exists():
        data = yaml.safe_load(Path(path).read_text()) or {}
    return _merge(DEFAULTS, data)
