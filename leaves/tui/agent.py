"""The Ask pane: Claude with two tools over the local vault.

The vault never leaves the machine except for the notes Claude chooses to read,
which go to the Anthropic API as tool results. Credentials come from the usual
places (`ant auth login`, or ANTHROPIC_API_KEY).
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Awaitable, Callable

from .data import Vault

MODEL = os.environ.get("LEAVES_MODEL", "claude-opus-5-5")
EFFORT = os.environ.get("LEAVES_EFFORT", "medium")
MAX_TOOL_ROUNDS = 12
CATEGORIES = ["crypto", "pwn", "web", "rev", "forensics", "misc"]

SYSTEM = """You are the assistant inside Leaves, a private vault of CTF writeups and technique notes \
kept by a CTF player. Help them understand techniques, find past challenges like the one in front of \
them, and plan a solve.

Search the vault before you answer a question about a technique or a challenge, then read the one to \
three notes that fit best. Cite the notes you used as [#id challenge name]. If the vault has nothing \
relevant, say so in one line and answer from general knowledge. Notes marked unverified can be wrong, \
so say when an answer rests on one.

You are shown in a terminal: keep answers short, use markdown headings sparingly, and put commands and \
payloads in fenced code blocks."""

TOOLS = [
    {
        "name": "vault_search",
        "description": "Full-text search over the vault's CTF writeups. Returns the top matches with id, event, "
                       "year, category, techniques and a one-paragraph summary. Use keywords for the technique, "
                       "artifact, or error you see, e.g. 'rsa small exponent cube root'.",
        "eager_input_streaming": True,
        "input_schema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "keywords"},
                "category": {"type": "string", "enum": CATEGORIES, "description": "optional category filter"},
                "k": {"type": "integer", "minimum": 1, "maximum": 10, "description": "results, default 5"},
            },
            "required": ["query"],
        },
    },
    {
        "name": "read_note",
        "description": "Read a full note. Pass a writeup id from vault_search, or a technique slug such as "
                       "'ret2libc' (techniques are linked from writeups as [[slug]]).",
        "eager_input_streaming": True,
        "input_schema": {
            "type": "object",
            "properties": {
                "id": {"type": "integer", "description": "writeup id"},
                "technique": {"type": "string", "description": "technique slug"},
            },
        },
    },
]

READ_CHARS = 12000


def run_tool(vault: Vault, name: str, args) -> tuple[str, bool]:
    """Returns (text, is_error). Validates inputs because eager streaming skips server-side validation."""
    if not isinstance(args, dict):
        return "INVALID_JSON: tool input was not an object", True
    if name == "vault_search":
        q = args.get("query")
        cat = args.get("category")
        k = args.get("k", 5)
        if not isinstance(q, str) or not q.strip():
            return "query must be a non-empty string", True
        if cat is not None and cat not in CATEGORIES:
            return f"category must be one of {', '.join(CATEGORIES)}", True
        if not isinstance(k, int):
            k = 5
        hits = vault.search(q, category=cat, limit=max(1, min(k, 10)))
        if not hits:
            return "no matches", False
        lines = []
        for e in hits:
            where = " ".join(str(x) for x in (e.ctf, e.year) if x)
            lines.append(f"[#{e.id}] {e.challenge} ({where}, {e.category}) techniques: {', '.join(e.techniques) or '-'}"
                         f"\n    {e.summary[:400].strip()}")
        return "\n".join(lines), False
    if name == "read_note":
        if isinstance(args.get("id"), int):
            e = vault.entries.get(args["id"])
            if e is None:
                return f"no writeup with id {args['id']}", True
            head = f"# {e.challenge} ({e.ctf} {e.year or ''}, {e.category})\nsource: {e.source_url or 'unknown'}\n\n"
            return (head + vault.body(e.id))[:READ_CHARS], False
        if isinstance(args.get("technique"), str):
            from .data import slugify
            slug = slugify(args["technique"])
            if slug not in vault.techniques:
                return f"no technique '{slug}'. Known: {', '.join(sorted(vault.techniques)[:60])}", True
            return vault.technique_markdown(slug)[:READ_CHARS], False
        return "pass id (integer) or technique (string)", True
    return f"unknown tool {name}", True


@dataclass
class Callbacks:
    text: Callable[[str], Awaitable[None]]
    tool: Callable[[str, dict], Awaitable[None]]
    status: Callable[[str], Awaitable[None]]


async def drive(client, *, model, effort, system, tools, messages, dispatch, cb,
                max_rounds, fallbacks="default", json_retry_limit=2):
    """Stream one tool-use conversation in place on `messages`.

    `dispatch(name, args) -> (text, is_error, stop)` runs a tool and says whether the
    loop should stop (e.g. a flag was accepted). Shared by the Ask pane and the solver.
    Returns the final response. Validates nothing itself: eager tool streaming means
    `args` can be a non-dict or truncated, so each dispatch must guard its own inputs.
    """
    json_retries = 0
    rounds = 0
    while True:
        await cb.status("thinking")
        try:
            kw = dict(model=model, max_tokens=64000, system=system, tools=tools,
                      messages=messages, output_config={"effort": effort},
                      betas=["server-side-fallback-2026-07-01"])
            if fallbacks:
                kw["fallbacks"] = fallbacks
            async with client.beta.messages.stream(**kw) as stream:
                async for event in stream:
                    if event.type == "text":
                        await cb.text(event.text)
                response = await stream.get_final_message()
            json_retries = 0
        except ValueError:
            # tool input JSON the SDK could not parse at all: re-issue the turn, bounded
            json_retries += 1
            if json_retries > json_retry_limit:
                raise
            continue

        for block in response.content:
            if block.type == "fallback":
                await cb.status(f"{block.from_.model} declined, {block.to.model} answered")

        if response.stop_reason == "pause_turn":
            messages.append({"role": "assistant", "content": response.content})
            continue
        messages.append({"role": "assistant", "content": response.content})
        if response.stop_reason == "refusal":
            cat = getattr(response.stop_details, "category", None) if response.stop_details else None
            await cb.text(f"\n\n_The model declined this one{f' ({cat})' if cat else ''}. Try rephrasing._")
            return response
        tool_uses = [b for b in response.content if b.type == "tool_use"]
        if not tool_uses:
            return response
        if response.stop_reason == "max_tokens":
            await cb.text("\n\n_Stopped: the answer hit the token limit._")
            return response
        rounds += 1
        results = []
        stop = False
        for b in tool_uses:
            args = b.input if isinstance(b.input, dict) else {}
            await cb.tool(b.name, args)
            text, err, st = dispatch(b.name, b.input)
            results.append({"type": "tool_result", "tool_use_id": b.id, "content": text, "is_error": err})
            stop = stop or st
        messages.append({"role": "user", "content": results})
        if stop:
            return response
        if rounds == max_rounds:
            messages.append({"role": "user", "content": "That's enough tool use. Finish with what you have."})
        elif rounds >= max_rounds + 3:
            return response


class Asker:
    def __init__(self, vault: Vault, model: str = MODEL, effort: str = EFFORT):
        self.vault = vault
        self.model = model
        self.effort = effort
        self.messages: list = []
        self._client = None

    def reset(self) -> None:
        self.messages = []

    def client(self):
        if self._client is None:
            import anthropic
            self._client = anthropic.AsyncAnthropic()
        return self._client

    async def ask(self, prompt: str, cb: Callbacks) -> None:
        self.messages.append({"role": "user", "content": prompt})

        def dispatch(name, args):
            text, err = run_tool(self.vault, name, args)
            return text, err, False

        await drive(self.client(), model=self.model, effort=self.effort, system=SYSTEM,
                    tools=TOOLS, messages=self.messages, dispatch=dispatch, cb=cb,
                    max_rounds=MAX_TOOL_ROUNDS, fallbacks="default")


def credentials_hint(exc: Exception) -> str:
    try:
        import anthropic
    except ImportError:
        return "The Ask pane needs the Anthropic SDK: `pip install 'leaves[ui]'`."
    if isinstance(exc, anthropic.AuthenticationError) or "api_key" in str(exc).lower() or "auth" in type(exc).__name__.lower():
        return ("No working Anthropic credentials. Run `ant auth login` (or export ANTHROPIC_API_KEY), "
                "then ask again.")
    if isinstance(exc, anthropic.RateLimitError):
        return "Rate limited by the API. Wait a bit and retry."
    if isinstance(exc, anthropic.APIConnectionError):
        return "Couldn't reach the Anthropic API. Check your connection."
    if isinstance(exc, anthropic.APIStatusError):
        return f"API error {exc.status_code}: {exc.message}"
    return f"{type(exc).__name__}: {exc}"
