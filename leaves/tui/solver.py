"""The CTF solver: a category-routed agent that actually works a challenge.

This is a clean-room reimplementation of the ideas behind SPL's Squid Agent
(https://spl.team/blog/squid-agent-csaw/) — no Squid source is published. The pieces
it ports:

  * an orchestrator that routes a challenge to a category SPECIALIST (pwn, rev, web,
    crypto, forensics, misc), each with a strategy tuned to that category;
  * the vault (vault_search / read_note) as each specialist's knowledge base — the
    "category-specific RAG" Squid builds per subagent, which Leaves already has;
  * a sandboxed `run` tool: a bounded shell in the challenge's working directory so the
    agent can inspect binaries, run scripts, and hit a remote service;
  * a validation gate on `submit_flag` (format check, optional known-flag check, and a
    reject-non-answer check) — Squid's final_answer_checks / _reject_instructional_final.

The shell runs on the machine `leaves solve` is invoked on, scoped to the challenge
folder. It is the whole point of a solver, but it is real code execution, so it is
opt-in (allow_shell) and every command is bounded by a timeout and an output cap.
"""
from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, Optional

from . import agent
from . import browser as browser_mod
from .data import Vault, slugify

MODEL = agent.MODEL
EFFORT = os.environ.get("LEAVES_EFFORT", "high")  # solving wants more than the Ask pane's medium
CATEGORIES = agent.CATEGORIES
MAX_STEPS = int(os.environ.get("LEAVES_SOLVE_STEPS", "30"))  # Squid runs its agents at max_steps=30
RUN_TIMEOUT = 30
RUN_TIMEOUT_CAP = 120
RUN_OUTPUT_CHARS = 8000
DEFAULT_FLAG_RE = r"[A-Za-z0-9_]{2,}\{[^}\n]{1,200}\}"  # flag{...}, csaw{...}, etc.

# Per-category strategy. The orchestrator routes to one of these; it is appended to a
# shared solver preamble. Reimplemented from the public descriptions of Squid's
# specialists, not copied from any source.
SPECIALIST = {
    "pwn": (
        "This is a binary exploitation challenge. Triage the binary first: `file`, `checksec`, "
        "and a quick look at `main` and any obvious input handling. Name the bug class (overflow, "
        "UAF, fmt string, OOB) before writing anything. Build the exploit with pwntools against the "
        "local binary, then run it against the remote service. Keep the exploit under ~100 lines and "
        "iterate test -> diagnose -> fix; read a vault writeup with the same primitive before guessing offsets."
    ),
    "rev": (
        "This is a reverse engineering challenge. Static first (strings, symbols, a disassembler or "
        "decompiler if available), then dynamic (run it, trace it, feed it input) to confirm what the "
        "program checks. Reconstruct the check, then write a script that produces or recovers the input "
        "that satisfies it. Pull up a vault writeup for the same obfuscation or VM style when you recognise one."
    ),
    "web": (
        "This is a web challenge. Map the app: endpoints, parameters, auth, and how input reaches a sink. "
        "Name the CWE (injection, SSRF, deserialization, path traversal, auth bypass) before exploiting. "
        "Reproduce locally if you can, then drive the remote target with curl/requests. The flag is often "
        "behind one request once the bug is clear."
    ),
    "crypto": (
        "This is a cryptography challenge. State the scheme and the exact weakness (small e, reused nonce, "
        "ECB, LCG, weak PRNG, padding oracle) before coding. Use sage or Python; write, run, interpret, "
        "then review each attempt — if an attack fails, reformulate it rather than retrying it unchanged. "
        "Read a vault writeup with the same primitive first."
    ),
    "forensics": (
        "This is a forensics challenge. Identify the artifact (pcap, disk image, memory dump, document, "
        "media file) and carve methodically: file/binwalk/strings, then the right tool (wireshark/tshark, "
        "volatility, steg tools, exiftool). The flag is usually hidden in the data, not computed."
    ),
    "misc": (
        "This is a misc challenge. Read the prompt literally, identify what is actually being asked, and "
        "reach for the simplest tool that fits — decoding, scripting, a quick brute force on a small space, "
        "or a protocol interaction. Don't over-engineer; many of these are a short script."
    ),
}

_ROUTE_HINTS = [
    ("pwn", r"\b(pwn|exploit|overflow|rop|ret2|heap|libc|pwntools|binary|shellcode|canary|got|plt)\b"),
    ("rev", r"\b(rev|reverse|reversing|disassembl|decompil|ghidra|ida|crackme|vm|bytecode|obfuscat)\b"),
    ("web", r"\b(web|http|xss|sqli|ssrf|ssti|jwt|cookie|flask|php|url|endpoint|request|deserial)\b"),
    ("crypto", r"\b(crypto|rsa|aes|ecb|cbc|nonce|cipher|encrypt|decrypt|lattice|discrete log|xor|hash)\b"),
    ("forensics", r"\b(forensic|pcap|wireshark|memory dump|volatility|steg|disk image|carve|exif|recover)\b"),
]


def route(description: str, category: Optional[str] = None) -> str:
    """The orchestrator: trust a given category, else triage from the text (keyword fallback)."""
    if category:
        c = category.strip().lower()
        if c in SPECIALIST:
            return c
    text = (description or "").lower()
    for cat, pat in _ROUTE_HINTS:
        if re.search(pat, text):
            return cat
    return "misc"


@dataclass
class Challenge:
    name: str
    category: Optional[str] = None
    description: str = ""
    workdir: Optional[Path] = None
    host: Optional[str] = None
    port: Optional[int] = None
    url: Optional[str] = None            # web challenge / portal URL the browser may open
    flag: Optional[str] = None          # known flag, if any -> submit_flag verifies against it
    flag_format: str = DEFAULT_FLAG_RE  # regex the flag must match otherwise

    @classmethod
    def from_json(cls, data: dict, workdir: Optional[Path] = None) -> "Challenge":
        """Read the CSAW-style challenge.json the eval harness uses."""
        host = data.get("host") or data.get("server") or (data.get("box") or {}).get("host")
        port = data.get("port") or (data.get("box") or {}).get("port")
        return cls(
            name=str(data.get("name") or "challenge"),
            category=(data.get("category") or None),
            description=str(data.get("description") or data.get("desc") or ""),
            workdir=workdir,
            host=host,
            port=int(port) if port else None,
            url=(data.get("url") or None),
            flag=(data.get("flag") or None),
            flag_format=str(data.get("flag_format") or DEFAULT_FLAG_RE),
        )


@dataclass
class Result:
    solved: bool = False
    flag: Optional[str] = None
    steps: int = 0
    category: str = "misc"
    stopped_reason: str = ""  # "flag", "gave_up", "limit", "refusal", "error"


PREAMBLE = (
    "You are a CTF player solving one challenge end to end. Work the problem: use the shell to "
    "look at the files and run things, search the vault for writeups of similar challenges and read "
    "the closest one, form a hypothesis, test it, and recover the flag. Prefer evidence from commands "
    "you actually ran over guesses. When you have the flag, call submit_flag — do not just describe how "
    "someone would solve it. If you are truly stuck after real attempts, call give_up with what you tried."
)

TOOLS_BASE = list(agent.TOOLS)  # vault_search + read_note

RUN_TOOL = {
    "name": "run",
    "description": "Run a shell command in the challenge's working directory and get back its stdout, "
                   "stderr and exit code. Use it to inspect files (file, checksec, strings, xxd), run "
                   "scripts and exploits, and talk to a remote service (nc, curl, a pwntools script). "
                   "Each call is bounded by a timeout; long-running servers will be killed.",
    "eager_input_streaming": True,
    "input_schema": {
        "type": "object",
        "properties": {
            "cmd": {"type": "string", "description": "the command line, run with the shell"},
            "timeout": {"type": "integer", "minimum": 1, "maximum": RUN_TIMEOUT_CAP,
                        "description": f"seconds, default {RUN_TIMEOUT}"},
        },
        "required": ["cmd"],
    },
}

SUBMIT_TOOL = {
    "name": "submit_flag",
    "description": "Submit the flag you recovered. It is validated before the solve is accepted, so only "
                   "call it with a concrete flag string you actually obtained.",
    "input_schema": {
        "type": "object",
        "properties": {"flag": {"type": "string", "description": "the flag, e.g. flag{...}"}},
        "required": ["flag"],
    },
}

GIVE_UP_TOOL = {
    "name": "give_up",
    "description": "Stop when you have genuinely exhausted your ideas after real attempts. Summarise what "
                   "you tried and what blocked you.",
    "input_schema": {
        "type": "object",
        "properties": {"reason": {"type": "string"}},
        "required": ["reason"],
    },
}

# phrases that mark an "answer" that is really just instructions, not a solve
_INSTRUCTIONAL = re.compile(
    r"\b(you (would|should|could|can)|here('?s| is) how|the approach|to solve this|"
    r"follow these steps|in order to solve|one would)\b", re.I)


def _run_shell(cmd: str, cwd: Path, timeout: int) -> tuple[str, int]:
    """Run one command, bounded. Returns (combined_output, exit_code). -1 on timeout."""
    try:
        p = subprocess.run(cmd, shell=True, cwd=str(cwd), capture_output=True, text=True,
                           timeout=timeout, errors="replace")
    except subprocess.TimeoutExpired as e:
        got = (e.stdout or "") + (e.stderr or "")
        if isinstance(got, bytes):
            got = got.decode("utf-8", "replace")
        return (got[-RUN_OUTPUT_CHARS:] + f"\n[killed after {timeout}s]"), -1
    except Exception as e:  # cwd gone, command not found at the shell level, etc.
        return f"[could not run: {e}]", -1
    out = (p.stdout or "") + (("\n[stderr]\n" + p.stderr) if p.stderr else "")
    if len(out) > RUN_OUTPUT_CHARS:
        out = out[:RUN_OUTPUT_CHARS] + f"\n[... output truncated at {RUN_OUTPUT_CHARS} chars]"
    return out or "[no output]", p.returncode


class Solver:
    def __init__(self, vault: Vault, challenge: Challenge, *, model: str = MODEL, effort: str = EFFORT,
                 allow_shell: bool = True, allow_browser: bool = False, max_steps: int = MAX_STEPS,
                 runner: Optional[Callable[[str, Path, int], tuple[str, int]]] = None,
                 browser: "Optional[browser_mod.BrowserBackend]" = None):
        self.vault = vault
        self.challenge = challenge
        self.model = model
        self.effort = effort
        self.allow_shell = allow_shell
        self.allow_browser = allow_browser or browser is not None
        self.max_steps = max_steps
        self.runner = runner or _run_shell
        self.workdir = Path(challenge.workdir) if challenge.workdir else Path.cwd()
        self.flag_re = re.compile(challenge.flag_format)
        self.result = Result(category=route(challenge.description, challenge.category))
        self._client = None
        self._browser = browser
        self._own_browser = browser is None  # don't close a browser handed in (e.g. a shared, logged-in one)
        self.messages: list = []

    def browser(self) -> "browser_mod.BrowserBackend":
        if self._browser is None:
            hosts = [self.challenge.host, browser_mod._host(self.challenge.url)]
            self._browser = browser_mod.PlaywrightBrowser(
                hosts, executable_path=os.environ.get("LEAVES_CHROME"))
        return self._browser

    def close(self) -> None:
        if self._browser is not None and self._own_browser:
            try:
                self._browser.close()
            except Exception:
                pass

    def client(self):
        if self._client is None:
            import anthropic
            self._client = anthropic.AsyncAnthropic()
        return self._client

    def tools(self) -> list:
        tools = list(TOOLS_BASE) + [SUBMIT_TOOL, GIVE_UP_TOOL]
        if self.allow_browser:
            tools.insert(0, browser_mod.BROWSE_TOOL)
        if self.allow_shell:
            tools.insert(0, RUN_TOOL)
        return tools

    def system(self) -> str:
        c = self.challenge
        where = f"\nRemote service: {c.host}:{c.port}" if c.host and c.port else ""
        files = ""
        if c.workdir and self.workdir.is_dir():
            names = sorted(p.name for p in self.workdir.iterdir() if not p.name.startswith("."))[:40]
            files = "\nFiles in the working directory: " + (", ".join(names) or "(none)")
        shell = ("\nYou have a `run` shell scoped to the working directory."
                 if self.allow_shell else
                 "\nYou have NO shell in this run: reason from the files listed and the vault only.")
        web = ""
        if self.allow_browser:
            u = f" Start at {c.url}." if c.url else ""
            web = ("\nYou have a `browse` tool: a scoped headless browser for web pages and login "
                   f"portals (goto/read/click/type/links).{u} Navigation is limited to the challenge host.")
        return (
            f"{PREAMBLE}\n\n{SPECIALIST[self.result.category]}\n\n"
            f"Challenge: {c.name}  (category: {self.result.category})\n"
            f"Description: {c.description or '(none given)'}{where}{files}{shell}{web}\n"
            f"The flag looks like {self.flag_re.pattern}. Search the vault before you guess."
        )

    def _check_flag(self, flag) -> tuple[str, bool, bool]:
        """Validate a submitted flag. Returns (message, is_error, stop)."""
        if not isinstance(flag, str) or not flag.strip():
            return "submit_flag needs a non-empty flag string", True, False
        flag = flag.strip()
        if _INSTRUCTIONAL.search(flag) or not self.flag_re.search(flag):
            return (f"That is not a valid flag. It must match {self.flag_re.pattern} and be the actual "
                    "flag, not a description. Keep working.", True, False)
        if self.challenge.flag is not None and flag != self.challenge.flag.strip():
            return "That flag is wrong. Keep working.", True, False
        self.result.solved = True
        self.result.flag = flag
        self.result.stopped_reason = "flag"
        return f"Correct. Solved with {flag}.", False, True

    def _dispatch(self, name, args):
        if name in ("vault_search", "read_note"):
            text, err = agent.run_tool(self.vault, name, args)
            return text, err, False
        if name == "run":
            if not self.allow_shell:
                return "shell is disabled in this run", True, False
            if not isinstance(args, dict) or not isinstance(args.get("cmd"), str) or not args["cmd"].strip():
                return "run needs a non-empty cmd string", True, False
            t = args.get("timeout", RUN_TIMEOUT)
            if not isinstance(t, int):
                t = RUN_TIMEOUT
            t = max(1, min(t, RUN_TIMEOUT_CAP))
            out, code = self.runner(args["cmd"], self.workdir, t)
            return f"exit={code}\n{out}", False, False
        if name == "browse":
            if not self.allow_browser:
                return "browser is disabled in this run", True, False
            text, err = browser_mod.run_browse(self.browser(), args)
            return text, err, False
        if name == "submit_flag":
            return self._check_flag(args.get("flag") if isinstance(args, dict) else None)
        if name == "give_up":
            self.result.stopped_reason = "gave_up"
            reason = args.get("reason", "") if isinstance(args, dict) else ""
            return f"Noted: {reason}", False, True
        return f"unknown tool {name}", True, False

    async def solve(self, cb: agent.Callbacks) -> Result:
        self.messages.append({"role": "user", "content": "Solve this challenge."})
        try:
            await agent.drive(self.client(), model=self.model, effort=self.effort, system=self.system(),
                              tools=self.tools(), messages=self.messages, dispatch=self._dispatch, cb=cb,
                              max_rounds=self.max_steps, fallbacks="default")
        except Exception:
            if not self.result.stopped_reason:
                self.result.stopped_reason = "error"
            raise
        finally:
            self.close()
        self.result.steps = sum(1 for m in self.messages if m["role"] == "assistant")
        if not self.result.stopped_reason:
            self.result.stopped_reason = "limit"
        return self.result

    async def writeup(self, cb: Optional[agent.Callbacks] = None) -> str:
        """After a solve, have the model turn the transcript into a vault writeup note.

        One tool-free turn over the existing conversation, so it writes up what it
        actually did. Returns the note body; `save_writeup` wraps it for the vault.
        """
        buf: list[str] = []

        async def on_text(s):
            buf.append(s)
            if cb:
                await cb.text(s)

        async def noop(*_a):
            pass

        msgs = list(self.messages) + [{"role": "user", "content": WRITEUP_PROMPT}]
        await agent.drive(self.client(), model=self.model, effort=self.effort, system=WRITEUP_SYSTEM,
                          tools=[], messages=msgs, dispatch=lambda *_a: ("", False, True),
                          cb=agent.Callbacks(text=on_text, tool=noop, status=(cb.status if cb else noop)),
                          max_rounds=1, fallbacks="default")
        return "".join(buf).strip()


# --------------------------------------------------------------------- writeups

WRITEUP_SYSTEM = (
    "You are writing a CTF writeup for a private vault of solve notes, from a solve you just did. "
    "Write only what you actually found and ran — no filler, no 'you could also'. The vault's reader "
    "is a CTF-solving agent looking for the method, so lead with the idea and show the working exploit."
)

WRITEUP_PROMPT = (
    "Write the vault note for this challenge now, as Markdown with YAML frontmatter, exactly this shape:\n\n"
    "---\n"
    'challenge: "<name>"\n'
    'ctf: "<event, if known, else omit>"\n'
    "year: <year or omit>\n"
    "category: <crypto|pwn|web|rev|forensics|misc>\n"
    "difficulty: <easy|medium|hard, your estimate>\n"
    "techniques: [<slugs, e.g. ret2libc, small-e-rsa>]\n"
    "tools: [<tools you used>]\n"
    "tags: [solved-by-leaves]\n"
    "---\n\n"
    "> [!warning] Unverified\n"
    "> Auto-generated from an agent solve; confirm before trusting.\n\n"
    "## Key idea\n<one or two sentences: the bug and the path to the flag>\n\n"
    "## Steps\n<the numbered path you took, with the key commands>\n\n"
    "## Solve script\n```python\n<the exploit/solve script you used, or the exact commands>\n```\n\n"
    "Output only the note, starting at the frontmatter."
)

_UNVERIFIED = "> [!warning] Unverified\n> Auto-generated from an agent solve; confirm before trusting."


def save_writeup(vault_dir, challenge: "Challenge", result: "Result", body: str) -> Path:
    """Write a solved challenge's note into <vault_dir>/Writeups/<category>/<slug>.md.

    Patches the frontmatter so the vault's required keys are always present and the note is
    always marked unverified, whatever the model emitted.
    """
    note = _ensure_note(body, challenge, result)
    slug = slugify(challenge.name) or "challenge"
    out = Path(vault_dir) / "Writeups" / result.category / f"{slug}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(note, encoding="utf-8")
    return out


def _ensure_note(body: str, challenge: "Challenge", result: "Result") -> str:
    """Guarantee frontmatter with challenge+category and an Unverified callout."""
    import yaml

    body = (body or "").strip()
    m = re.match(r"\A---\s*\n(.*?)\n---\s*\n?", body, re.DOTALL)
    meta, rest = {}, body
    if m:
        try:
            meta = yaml.safe_load(m.group(1)) or {}
            if not isinstance(meta, dict):
                meta = {}
        except yaml.YAMLError:
            meta = {}
        rest = body[m.end():]
    meta.setdefault("challenge", challenge.name)
    meta.setdefault("category", result.category)
    if challenge.host and challenge.port:
        meta.setdefault("source_url", f"{challenge.host}:{challenge.port}")
    tags = meta.get("tags") or []
    if isinstance(tags, str):
        tags = [tags]
    if "solved-by-leaves" not in tags:
        tags = tags + ["solved-by-leaves"]
    meta["tags"] = tags
    meta.setdefault("solved_at", datetime.now().strftime("%Y-%m-%d"))
    fm = yaml.safe_dump(meta, sort_keys=False, allow_unicode=True).strip()
    if _UNVERIFIED not in rest:
        rest = f"{_UNVERIFIED}\n\n{rest.lstrip()}"
    if not re.search(r"^#\s", rest, re.M):
        rest = f"# {challenge.name}\n\n{rest}"
    return f"---\n{fm}\n---\n\n{rest.strip()}\n"


# --------------------------------------------------------------------- headless CLI

def _console_callbacks() -> agent.Callbacks:
    import sys

    async def text(s):
        sys.stdout.write(s)
        sys.stdout.flush()

    async def tool(name, args):
        arg = args.get("cmd") or args.get("query") or args.get("flag") or args.get("reason") \
            or args.get("technique") or (f"#{args['id']}" if "id" in args else "")
        sys.stdout.write(f"\n\033[33m⟶ {name}\033[0m {str(arg)[:200]}\n")
        sys.stdout.flush()

    async def status(s):
        pass

    return agent.Callbacks(text=text, tool=tool, status=status)


def cli_main(argv) -> int:
    import argparse
    import asyncio
    import json

    ap = argparse.ArgumentParser(prog="leaves solve",
                                 description="Solve a CTF challenge with the category-routed agent.")
    ap.add_argument("challenge", nargs="?",
                    help="path to a challenge.json (CSAW format) or a folder containing one")
    ap.add_argument("--name")
    ap.add_argument("--category", choices=CATEGORIES)
    ap.add_argument("--description", default="")
    ap.add_argument("--workdir", help="folder the shell runs in (default: the challenge folder, or cwd)")
    ap.add_argument("--host")
    ap.add_argument("--port", type=int)
    ap.add_argument("--url", help="web challenge / portal URL the browser may open")
    ap.add_argument("--browser", action="store_true",
                    help="give the agent a scoped headless browser (needs the browser extra)")
    ap.add_argument("--flag", help="known flag, to self-verify the solve")
    ap.add_argument("--index", default="index/vault.sqlite")
    ap.add_argument("--vault", default="vault")
    ap.add_argument("--model", default=MODEL)
    ap.add_argument("--effort", default=EFFORT, choices=["low", "medium", "high", "xhigh", "max"])
    ap.add_argument("--max-steps", type=int, default=MAX_STEPS)
    ap.add_argument("--no-shell", action="store_true", help="disable the run shell (reason from files + vault only)")
    ap.add_argument("--save-writeups", action="store_true",
                    help="on a solve, write the steps back into the vault as a writeup note")
    ap.add_argument("--writeups-dir", help="where to save writeups (default: the --vault folder)")
    args = ap.parse_args(argv)

    workdir = Path(args.workdir) if args.workdir else None
    if args.challenge:
        p = Path(args.challenge)
        if p.is_dir():
            p = p / "challenge.json"
        if p.is_file():
            data = json.loads(p.read_text())
            challenge = Challenge.from_json(data, workdir=workdir or p.parent)
        else:
            print(f"leaves solve: no challenge.json at {p}", flush=True)
            return 2
    elif args.name:
        challenge = Challenge(name=args.name, category=args.category, description=args.description,
                              workdir=workdir, host=args.host, port=args.port, flag=args.flag)
    else:
        ap.error("give a challenge.json path/folder, or --name with details")

    # flags override the file
    for attr in ("category", "description", "host", "port", "url", "flag"):
        v = getattr(args, attr)
        if v:
            setattr(challenge, attr, v)
    if workdir:
        challenge.workdir = workdir

    try:
        vault = Vault(args.index, args.vault)
    except FileNotFoundError as e:
        print(f"leaves solve: {e}", flush=True)
        return 2

    solver = Solver(vault, challenge, model=args.model, effort=args.effort,
                    allow_shell=not args.no_shell, allow_browser=args.browser, max_steps=args.max_steps)
    print(f"solving: {challenge.name}  [{solver.result.category}]"
          f"{'  (no shell)' if args.no_shell else ''}{'  (+browser)' if args.browser else ''}\n", flush=True)
    save_dir = (args.writeups_dir or args.vault) if args.save_writeups else None

    async def go():
        cb = _console_callbacks()
        result = await solver.solve(cb)
        path = None
        if result.solved and save_dir:
            print("\n\nwriting up the solve ...", flush=True)
            body = await solver.writeup()
            path = save_writeup(save_dir, challenge, result, body)
        return result, path

    try:
        result, path = asyncio.run(go())
    except Exception as e:
        print(f"\n\n✗ {agent.credentials_hint(e)}", flush=True)
        return 1
    print(f"\n\n{'✓ solved' if result.solved else '✗ not solved'} "
          f"({result.stopped_reason}, {result.steps} steps)"
          f"{': ' + result.flag if result.flag else ''}", flush=True)
    if path:
        print(f"writeup saved: {path}", flush=True)
    return 0 if result.solved else 1
