"""A scoped headless browser the solver can drive to reach web materials.

CTF work needs more than a shell: login portals, web challenges, and file downloads
live behind a browser. This gives the agent a small, text-first browser tool — goto,
read, click, type, links — backed by the headless Chromium that ships with the repo's
Playwright. It is the "access materials" backend; a desktop companion app is not a
reliable automation surface, and this needs no screen, so it runs fully unattended.

Navigation is **scope-enforced**: `goto` refuses any host not in the allow-list
(the challenge host plus any portal host you pass), borrowing capri's "scope is in the
harness, not the prompt" rule. The backend is a protocol, so computer-use or another
driver can be swapped in without touching the solver.

Playwright's sync API cannot run inside an asyncio loop, and the solver's tool dispatch
is called from inside one, so every browser call is marshalled to a single dedicated
worker thread that owns the browser and runs no event loop.
"""
from __future__ import annotations

import concurrent.futures
import queue
import threading
from typing import Optional, Protocol
from urllib.parse import urlparse

PAGE_CHARS = 8000
NAV_TIMEOUT = 30000
ACT_TIMEOUT = 10000


class BrowserBackend(Protocol):
    def act(self, action: str, *, url: Optional[str] = None, selector: Optional[str] = None,
            text: Optional[str] = None) -> str: ...

    def login(self, url: str, username: str, password: str) -> str: ...

    def close(self) -> None: ...


# common login-form field selectors, tried in order
_USER_SEL = ("input[name=name]", "input[name=username]", "input[name=user]", "input[name=email]",
             "input[type=email]", "#username", "#name", "#email", "#user")
_PASS_SEL = ("input[name=password]", "input[type=password]", "#password", "#pass")
_SUBMIT_SEL = ("button[type=submit]", "input[type=submit]", "button[name=_submit]",
               "button:has-text('Log in')", "button:has-text('Login')", "button:has-text('Sign in')")


def _host(url: Optional[str]) -> str:
    return (urlparse(url).hostname or "") if url else ""


class PlaywrightBrowser:
    """Headless Chromium on a dedicated worker thread, scoped to an allow-list of hosts."""

    def __init__(self, allowed_hosts, *, headless: bool = True, executable_path: Optional[str] = None):
        self.allowed = {h.lower() for h in allowed_hosts if h}
        self.headless = headless
        self.executable_path = executable_path
        self._q: "queue.Queue" = queue.Queue()
        self._thread: Optional[threading.Thread] = None

    # -- worker thread: owns pw/browser/page; all Playwright calls happen here --
    def _loop(self) -> None:
        try:
            from playwright.sync_api import sync_playwright
            pw = sync_playwright().start()
            launch = {"headless": self.headless, "args": ["--no-sandbox"]}
            if self.executable_path:
                launch["executable_path"] = self.executable_path
            browser = pw.chromium.launch(**launch)
            page = browser.new_page()
        except Exception as e:
            # startup failed (missing dep, no browser): fail every call fast, don't hang
            hint = ("the browser extra isn't installed: pip install 'leaves[browser]' "
                    "&& playwright install chromium" if isinstance(e, ImportError) else str(e))
            while True:
                fn, fut = self._q.get()
                if fn is None:
                    fut.set_result(None)
                    return
                fut.set_exception(RuntimeError(hint))
        try:
            while True:
                fn, fut = self._q.get()
                if fn is None:
                    fut.set_result(None)
                    return
                try:
                    fut.set_result(fn(page))
                except Exception as e:  # report the failure to the agent, keep the browser alive
                    fut.set_exception(e)
        finally:
            try:
                browser.close()
                pw.stop()
            except Exception:
                pass

    def _call(self, fn, timeout: float = 60.0):
        if self._thread is None:
            self._thread = threading.Thread(target=self._loop, daemon=True)
            self._thread.start()
        fut: concurrent.futures.Future = concurrent.futures.Future()
        self._q.put((fn, fut))
        return fut.result(timeout=timeout)

    def _in_scope(self, url: Optional[str]) -> bool:
        if not self.allowed:
            return True  # no allow-list configured -> unscoped (documented)
        return _host(url) in self.allowed

    @staticmethod
    def _page_text(page) -> str:
        try:
            body = page.inner_text("body")
        except Exception:
            body = page.content()
        head = f"[{page.url}]\n"
        return head + (body[:PAGE_CHARS] + "\n[... truncated]" if len(body) > PAGE_CHARS else body)

    def act(self, action, *, url=None, selector=None, text=None) -> str:
        def op(page):
            if action == "goto":
                if not url:
                    return "goto needs a url"
                if not self._in_scope(url):
                    return (f"refused: {_host(url)} is out of scope "
                            f"(allowed: {', '.join(sorted(self.allowed)) or 'none'})")
                page.goto(url, timeout=NAV_TIMEOUT, wait_until="domcontentloaded")
                return self._page_text(page)
            if action == "read":
                return self._page_text(page)
            if action == "url":
                return page.url
            if action == "links":
                rows = page.eval_on_selector_all(
                    "a[href]", "els => els.map(e => ({t: e.innerText, h: e.href}))")
                return "\n".join(f"{(r['t'] or '').strip()[:60]} -> {r['h']}" for r in rows[:60]) or "no links"
            if action == "click":
                if selector:
                    page.click(selector, timeout=ACT_TIMEOUT)
                elif text:
                    page.get_by_text(text, exact=False).first.click(timeout=ACT_TIMEOUT)
                else:
                    return "click needs a selector or text"
                page.wait_for_load_state("domcontentloaded", timeout=NAV_TIMEOUT)
                return self._page_text(page)
            if action == "type":
                if not selector:
                    return "type needs a selector"
                page.fill(selector, text or "", timeout=ACT_TIMEOUT)
                return f"typed into {selector}"
            if action == "submit":
                page.keyboard.press("Enter")
                page.wait_for_load_state("domcontentloaded", timeout=NAV_TIMEOUT)
                return self._page_text(page)
            return f"unknown action {action}"

        try:
            return self._call(op)
        except concurrent.futures.TimeoutError:
            return f"[browser timed out on {action}]"
        except Exception as e:
            return f"[browser error on {action}: {type(e).__name__}: {e}]"

    def login(self, url: str, username: str, password: str) -> str:
        """Deterministic login: fill the first matching username/password fields and submit.

        The password is typed in the browser worker thread and never returned or sent to the
        model. Returns a short status plus the resulting page text so the caller can confirm.
        """
        def op(page):
            if url and not self._in_scope(url):
                return f"refused: {_host(url)} is out of scope"
            if url:
                page.goto(url, timeout=NAV_TIMEOUT, wait_until="domcontentloaded")
            filled_user = filled_pass = False
            for sel in _USER_SEL:
                if page.query_selector(sel):
                    page.fill(sel, username, timeout=ACT_TIMEOUT)
                    filled_user = True
                    break
            for sel in _PASS_SEL:
                if page.query_selector(sel):
                    page.fill(sel, password, timeout=ACT_TIMEOUT)
                    filled_pass = True
                    break
            if not (filled_user and filled_pass):
                return (f"login form not found (user={filled_user}, pass={filled_pass}); "
                        "the page may use a different form — report and stop")
            clicked = False
            for sel in _SUBMIT_SEL:
                if page.query_selector(sel):
                    page.click(sel, timeout=ACT_TIMEOUT)
                    clicked = True
                    break
            if not clicked:
                page.keyboard.press("Enter")
            page.wait_for_load_state("domcontentloaded", timeout=NAV_TIMEOUT)
            return "submitted login.\n" + self._page_text(page)

        try:
            return self._call(op)
        except Exception as e:
            return f"[login error: {type(e).__name__}: {e}]"

    def close(self) -> None:
        if self._thread is not None:
            try:
                self._call(None, timeout=10)
            except Exception:
                pass
            self._thread = None


BROWSE_TOOL = {
    "name": "browse",
    "description": "Drive a scoped headless browser to reach web challenge pages, log into a CTF "
                   "portal, and read content. Actions: goto (url), read, url, links, click "
                   "(selector or text), type (selector + text), submit. Navigation is restricted to "
                   "the challenge/portal host; a cross-host goto is refused.",
    "eager_input_streaming": True,
    "input_schema": {
        "type": "object",
        "properties": {
            "action": {"type": "string",
                       "enum": ["goto", "read", "url", "links", "click", "type", "submit"]},
            "url": {"type": "string"},
            "selector": {"type": "string", "description": "CSS selector"},
            "text": {"type": "string", "description": "text to type, or link/button text to click"},
        },
        "required": ["action"],
    },
}

_ACTIONS = set(BROWSE_TOOL["input_schema"]["properties"]["action"]["enum"])


def run_browse(backend: BrowserBackend, args) -> tuple[str, bool]:
    """Validate a browse tool call and run it. Returns (text, is_error)."""
    if not isinstance(args, dict):
        return "browse input must be an object", True
    action = args.get("action")
    if action not in _ACTIONS:
        return f"action must be one of {', '.join(sorted(_ACTIONS))}", True
    out = backend.act(action, url=args.get("url"), selector=args.get("selector"), text=args.get("text"))
    is_error = isinstance(out, str) and (out.startswith("[browser error") or out.startswith("refused:"))
    return out, is_error
