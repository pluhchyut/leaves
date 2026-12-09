"""Claude turns one raw writeup into structured notes (one per challenge covered)."""
from __future__ import annotations

import json
import logging

import anthropic

log = logging.getLogger(__name__)

SYSTEM = """You turn CTF (capture-the-flag) writeups into concise, structured study notes \
for a knowledge base that helps people and agents learn how CTF challenges are solved.

Rules:
- Only describe what the writeup actually says. Leave a field empty rather than invent it.
- Capture the reasoning: what the solver noticed, why the approach works, and the key insight.
- Write solution steps as short imperative sentences. Keep short commands or code that carry
  the core idea; drop long boilerplate, full exploit scripts, and output dumps.
- Never include the flag value, or level passwords for wargames such as OverTheWire.
- description: what the challenge gave the player (prompt text, files, service), not the solution.
- solve_script: only the essential lines of the solver's script or commands (at most ~40 lines),
  in a fenced-free plain string; empty if the writeup has none.
- If the page is not a CTF writeup (index page, link list, announcement, empty stub), set
  is_ctf_writeup to false and return an empty challenges list.
- If the writeup covers several challenges, return one entry per challenge.
- techniques: lowercase kebab-case names of general techniques (for example
  "format-string", "rsa-small-e", "sql-injection", "heap-tcache-poisoning").
- category: one of web, pwn, rev, crypto, forensics, misc, osint, hardware, blockchain, other."""

_STR_LIST = {"type": "array", "items": {"type": "string"}}

SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["is_ctf_writeup", "ctf", "year", "challenges"],
    "properties": {
        "is_ctf_writeup": {"type": "boolean"},
        "ctf": {"type": "string"},
        "year": {"type": "string"},
        "challenges": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["challenge", "category", "difficulty", "description", "solution_summary",
                             "techniques", "tools", "solution_steps", "key_idea", "solve_script",
                             "pitfalls", "quality"],
                "properties": {
                    "challenge": {"type": "string"},
                    "category": {"type": "string", "enum": ["web", "pwn", "rev", "crypto", "forensics",
                                                             "misc", "osint", "hardware", "blockchain", "other"]},
                    "difficulty": {"type": "string", "enum": ["easy", "medium", "hard", "unknown"]},
                    "description": {"type": "string"},
                    "solution_summary": {"type": "string"},
                    "techniques": _STR_LIST,
                    "tools": _STR_LIST,
                    "solution_steps": _STR_LIST,
                    "key_idea": {"type": "string"},
                    "solve_script": {"type": "string"},
                    "pitfalls": _STR_LIST,
                    "quality": {"type": "string", "enum": ["low", "medium", "high"]},
                },
            },
        },
    },
}


class Refused(Exception):
    pass


class ClaudeNoteWriter:
    def __init__(self, cfg: dict, client: anthropic.Anthropic | None = None):
        self.cfg = cfg
        self.client = client or anthropic.Anthropic()

    def __call__(self, text: str, hints: dict) -> dict:
        hint_lines = "\n".join(f"{k}: {v}" for k, v in hints.items() if v)
        kwargs = dict(
            model=self.cfg["model"],
            max_tokens=self.cfg["max_tokens"],
            system=SYSTEM,
            output_config={"effort": self.cfg["effort"],
                           "format": {"type": "json_schema", "schema": SCHEMA}},
            messages=[{"role": "user", "content":
                       f"Metadata from the source page (may be incomplete):\n{hint_lines}\n\n"
                       f"<writeup>\n{text}\n</writeup>"}],
        )
        if self.cfg.get("fallbacks"):
            resp = self.client.beta.messages.create(
                betas=["server-side-fallback-2026-07-01"], fallbacks="default", **kwargs)
        else:
            resp = self.client.messages.create(**kwargs)
        if resp.stop_reason == "refusal":
            cat = getattr(resp.stop_details, "category", None) if resp.stop_details else None
            raise Refused(str(cat))
        if resp.stop_reason == "max_tokens":
            raise ValueError("output hit max_tokens")
        body = "".join(b.text for b in resp.content if b.type == "text")
        return json.loads(body)
