"""Run a whole CTF unattended: one portal URL + credentials -> solve every challenge.

This is the end-to-end flow — hand it a link, a username and a password, and it logs in,
finds the challenges, solves each with the full solver (shell + browser + vault), and saves
each solve back into the vault as a writeup.

Adaptive by design: the challenge list is *discovered by the agent browsing the portal*,
not a per-platform scraper, because the target platform changes from CTF to CTF. Login is
deterministic and the password stays in the local browser — it is never sent to the model;
enumeration and solving are agentic.

Results are written in the same `results.jsonl` shape the eval harness uses, so a campaign
shows up in the TUI's Evals tab next to benchmark runs.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from . import agent
from . import browser as browser_mod
from .data import Vault, slugify
from .solver import MODEL, Challenge, Result, Solver, save_writeup

EFFORT = os.environ.get("LEAVES_EFFORT", "high")
MAX_CHALLENGES = int(os.environ.get("LEAVES_MAX_CHALLENGES", "50"))
RECON_STEPS = 24


@dataclass
class ChallengeRef:
    name: str
    category: Optional[str] = None
    description: str = ""
    url: Optional[str] = None


REPORT_TOOL = {
    "name": "report_challenges",
    "description": "Report the full list of challenges you found on the CTF portal. Call this once, "
                   "when you have browsed enough to list them all.",
    "input_schema": {
        "type": "object",
        "properties": {
            "challenges": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "category": {"type": "string"},
                        "description": {"type": "string"},
                        "url": {"type": "string", "description": "the URL that opens this challenge, if any"},
                    },
                    "required": ["name"],
                },
            }
        },
        "required": ["challenges"],
    },
}

RECON_SYSTEM = (
    "You are enumerating a CTF for a solver. You are already logged in to the portal in the browser. "
    "Browse from the starting URL — the challenge board, each category, and any pagination — and build "
    "the complete list of challenges. For each, capture its name, category, a short description, and the "
    "URL that opens it if there is one. Do not solve anything. When you have them all, call "
    "report_challenges once with the full list. Navigation is limited to the portal's host."
)


async def enumerate_challenges(client, browser: browser_mod.BrowserBackend, portal_url: str, *,
                               model: str = MODEL, effort: str = EFFORT,
                               cb: Optional[agent.Callbacks] = None, max_rounds: int = RECON_STEPS) -> list[ChallengeRef]:
    """Agentic enumeration: let the model browse the (logged-in) portal and report the list."""
    found: dict = {"refs": []}

    def dispatch(name, args):
        if name == "browse":
            text, err = browser_mod.run_browse(browser, args)
            return text, err, False
        if name == "report_challenges":
            items = args.get("challenges") if isinstance(args, dict) else None
            if not isinstance(items, list):
                return "report_challenges needs a challenges array", True, False
            for it in items:
                if isinstance(it, dict) and it.get("name"):
                    found["refs"].append(ChallengeRef(
                        name=str(it["name"]), category=(it.get("category") or None),
                        description=str(it.get("description") or ""), url=(it.get("url") or None)))
            return f"recorded {len(found['refs'])} challenges", False, True
        return f"unknown tool {name}", True, False

    async def noop(*_a):
        pass

    cb = cb or agent.Callbacks(text=noop, tool=noop, status=noop)
    messages = [{"role": "user", "content": f"Enumerate the challenges. Start at {portal_url}."}]
    await agent.drive(client, model=model, effort=effort, system=RECON_SYSTEM,
                      tools=[browser_mod.BROWSE_TOOL, REPORT_TOOL], messages=messages,
                      dispatch=dispatch, cb=cb, max_rounds=max_rounds, fallbacks="default")
    return found["refs"]


@dataclass
class CampaignResult:
    portal: str
    rows: list[dict] = field(default_factory=list)
    enumerated: int = 0
    note: str = ""

    @property
    def solved(self) -> int:
        return sum(1 for r in self.rows if r.get("solved"))


class Campaign:
    def __init__(self, vault: Vault, portal_url: str, username: str, password: str, *,
                 model: str = MODEL, effort: str = EFFORT, flag_format: Optional[str] = None,
                 max_challenges: int = MAX_CHALLENGES, out_dir: Optional[Path] = None,
                 save_writeups_dir: Optional[Path] = None,
                 browser: "Optional[browser_mod.BrowserBackend]" = None,
                 solver_factory: Optional[Callable[["Challenge"], Solver]] = None):
        self.vault = vault
        self.portal_url = portal_url
        self.username = username
        self.password = password
        self.model = model
        self.effort = effort
        self.flag_format = flag_format
        self.max_challenges = max_challenges
        self.out_dir = Path(out_dir) if out_dir else None
        self.save_writeups_dir = Path(save_writeups_dir) if save_writeups_dir else None
        self._client = None
        hosts = [browser_mod._host(portal_url)]
        self._browser = browser or browser_mod.PlaywrightBrowser(
            hosts, executable_path=os.environ.get("LEAVES_CHROME"))
        self.solver_factory = solver_factory or self._default_solver

    def client(self):
        if self._client is None:
            import anthropic
            self._client = anthropic.AsyncAnthropic()
        return self._client

    def _default_solver(self, ch: "Challenge") -> Solver:
        # shares the logged-in browser (own_browser=False, so a solve won't close it)
        return Solver(self.vault, ch, model=self.model, effort=self.effort,
                      allow_shell=True, allow_browser=True, browser=self._browser)

    async def run(self, cb: Optional[agent.Callbacks] = None) -> CampaignResult:
        async def noop(*_a):
            pass

        cb = cb or agent.Callbacks(text=noop, tool=noop, status=noop)
        result = CampaignResult(portal=self.portal_url)
        try:
            await cb.status("logging in")
            login = self._browser.login(self.portal_url, self.username, self.password)
            if isinstance(login, str) and (login.startswith("[login error") or "login form not found" in login):
                result.note = f"login failed: {login.splitlines()[0]}"
                return result

            await cb.status("enumerating challenges")
            refs = await enumerate_challenges(self.client(), self._browser, self.portal_url,
                                              model=self.model, effort=self.effort, cb=cb)
            result.enumerated = len(refs)

            for ref in refs[:self.max_challenges]:
                await cb.status(f"solving {ref.name}")
                ch = Challenge(name=ref.name, category=ref.category, description=ref.description,
                               url=ref.url, **({"flag_format": self.flag_format} if self.flag_format else {}))
                solver = self.solver_factory(ch)
                try:
                    r = await solver.solve(cb)
                except Exception as e:
                    r = Result(category=solver.result.category, stopped_reason="error")
                    await cb.status(f"{ref.name}: error {type(e).__name__}")
                writeup_path = None
                if r.solved and self.save_writeups_dir:
                    try:
                        body = await solver.writeup()
                        writeup_path = str(save_writeup(self.save_writeups_dir, ch, r, body))
                    except Exception:
                        writeup_path = None
                result.rows.append({
                    "task_id": slugify(ref.name) or ref.name, "name": ref.name,
                    "category": r.category, "condition": "campaign", "attempt": 1,
                    "solved": r.solved, "steps": r.steps, "flag": r.flag,
                    "stopped": r.stopped_reason, "writeup": writeup_path,
                })
        finally:
            try:
                self._browser.close()
            except Exception:
                pass

        if self.out_dir:
            self.out_dir.mkdir(parents=True, exist_ok=True)
            with (self.out_dir / "results.jsonl").open("w", encoding="utf-8") as f:
                for row in result.rows:
                    f.write(json.dumps(row) + "\n")
        return result


def cli_main(argv) -> int:
    import argparse
    import asyncio

    ap = argparse.ArgumentParser(prog="leaves run-ctf",
                                 description="Log into a CTF and solve every challenge unattended.")
    ap.add_argument("url", help="the CTF portal URL (the challenge board or login page)")
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", help="password (or set LEAVES_CTF_PASSWORD to keep it out of your shell history)")
    ap.add_argument("--index", default="index/vault.sqlite")
    ap.add_argument("--vault", default="vault")
    ap.add_argument("--model", default=MODEL)
    ap.add_argument("--effort", default=EFFORT, choices=["low", "medium", "high", "xhigh", "max"])
    ap.add_argument("--max-challenges", type=int, default=MAX_CHALLENGES)
    ap.add_argument("--flag-format")
    ap.add_argument("--out", default="runs/campaign", help="folder for results.jsonl")
    ap.add_argument("--save-writeups", action="store_true", help="save each solve into the vault")
    ap.add_argument("--writeups-dir", help="where to save writeups (default: the --vault folder)")
    args = ap.parse_args(argv)

    password = args.password or os.environ.get("LEAVES_CTF_PASSWORD")
    if not password:
        print("leaves run-ctf: pass --password or set LEAVES_CTF_PASSWORD", flush=True)
        return 2
    try:
        vault = Vault(args.index, args.vault)
    except FileNotFoundError as e:
        print(f"leaves run-ctf: {e}", flush=True)
        return 2

    save_dir = (args.writeups_dir or args.vault) if args.save_writeups else None
    camp = Campaign(vault, args.url, args.user, password, model=args.model, effort=args.effort,
                    flag_format=args.flag_format, max_challenges=args.max_challenges,
                    out_dir=Path(args.out), save_writeups_dir=Path(save_dir) if save_dir else None)

    import sys

    async def on_status(s):
        sys.stdout.write(f"\n· {s}")
        sys.stdout.flush()

    async def noop(*_a):
        pass

    cb = agent.Callbacks(text=noop, tool=noop, status=on_status)
    print(f"running CTF: {args.url} as {args.user}", flush=True)
    try:
        result = asyncio.run(camp.run(cb))
    except Exception as e:
        print(f"\n✗ {agent.credentials_hint(e)}", flush=True)
        return 1
    if result.note:
        print(f"\n✗ {result.note}", flush=True)
        return 1
    print(f"\n\nsolved {result.solved}/{result.enumerated} challenges. results in {args.out}/results.jsonl",
          flush=True)
    for r in result.rows:
        mark = "✓" if r["solved"] else "·"
        print(f"  {mark} [{r['category']}] {r['name']}" + (f"  {r['flag']}" if r["flag"] else ""), flush=True)
    return 0
