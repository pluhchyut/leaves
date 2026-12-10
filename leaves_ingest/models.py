"""Shared data types."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class RawWriteup:
    source: str                 # "ctftime" | "github"
    url: str                    # where we found it
    text: str
    event: str = ""                     # CTF name as the source gives it
    year: str = ""
    challenge: str = ""
    category_hint: str = ""
    author: str = ""
    tags: list[str] = field(default_factory=list)
    original_url: str = ""
    license: str = ""
    content_signal: dict[str, str] = field(default_factory=dict)
    has_runnable_env: bool = False      # Dockerfile / compose / challenge files found next to it
    solve_script_url: str = ""          # link to a solve script found next to it (GitHub repos)
