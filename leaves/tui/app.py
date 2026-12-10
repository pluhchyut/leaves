"""Textual app for `leaves ui`.

  leaves ui                         # vault/ + index/vault.sqlite + runs/ in the current folder
  leaves ui --index path/to/vault.sqlite --vault path/to/vault --runs runs

Opens on a lock screen that runs the same FIDO2 challenge as every other `leaves`
command (leaves/keygate.py), then shows five tabs: Vault, Techniques, Evals, Ask,
and Solve (the category-routed CTF solver, see leaves/tui/solver.py).
"""
from __future__ import annotations

import threading
import time
from datetime import datetime
from pathlib import Path

from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Center, Horizontal, Vertical, VerticalScroll
from textual.screen import Screen
from textual.widgets import (
    DataTable,
    Footer,
    Input,
    Markdown,
    OptionList,
    Static,
    TabbedContent,
    TabPane,
)
from textual.widgets.option_list import Option

from .. import keygate
from ..eval.report import summarize
from .agent import Asker, Callbacks, credentials_hint
from .solver import Challenge, Solver
from .data import Entry, Run, Vault, by_category, event_label, load_runs, slugify, solve_script

CAT_COLORS = {
    "crypto": "#c792ea",
    "pwn": "#ff5f6d",
    "web": "#4fd6e8",
    "rev": "#ffcb6b",
    "forensics": "#82aaff",
    "misc": "#8a9a8f",
}
ACCENT = "#39ff88"
AMBER = "#ffb000"
SPIN = "◜◠◝◞◡◟"

LOGO = r"""
 ╻  ┏━╸┏━┓╻ ╻┏━╸┏━┓
 ┃  ┣╸ ┣━┫┃┏┛┣╸ ┗━┓
 ┗━╸┗━╸╹ ╹┗┛ ┗━╸┗━┛"""


def cat_text(cat: str) -> Text:
    return Text(cat, style=f"bold {CAT_COLORS.get(cat, '#8a9a8f')}")


def bar(n: int, total: int, width: int = 12, color: str = ACCENT) -> Text:
    filled = 0 if total == 0 else round(width * n / total)
    t = Text("▰" * filled, style=color)
    t.append("▱" * (width - filled), style="#2a3a2f")
    return t


# =================================================================== lock screen


class _GateUi:
    """keygate's UI interface, drawn on the lock screen instead of stderr."""

    fancy = False

    def __init__(self, screen: "LockScreen"):
        self.screen = screen
        self._touch = False
        self._pin = ""
        self._pin_ready = threading.Event()

    def _post(self, kind: str, msg: str) -> None:
        self.screen.app.call_from_thread(self.screen.set_status, kind, msg)

    def banner(self, title: str) -> None:
        self._post("wait", title)

    def wait(self, msg: str) -> None:
        self._post("wait", msg)

    def keepalive(self, status: int) -> None:
        from fido2.ctap import STATUS

        if status == STATUS.UPNEEDED and not self._touch:
            self._touch = True
            self._post("touch", "touch your key")

    def ok(self, msg: str) -> None:
        self._post("ok", msg)

    def fail(self, msg: str) -> None:
        self._post("fail", msg)

    def info(self, msg: str) -> None:
        self._post("info", msg)

    def _end_spin(self) -> None:
        pass

    def ask_pin(self) -> str:
        self._pin_ready.clear()
        self.screen.app.call_from_thread(self.screen.show_pin)
        self._pin_ready.wait()
        return self._pin

    def give_pin(self, pin: str) -> None:
        self._pin = pin
        self._pin_ready.set()


class LockScreen(Screen):
    AUTO_FOCUS = None  # the PIN box only takes focus when the key asks for a PIN
    BINDINGS = [Binding("q", "quit_locked", "quit"), Binding("r", "retry", "retry")]

    def __init__(self):
        super().__init__()
        self.kind = "wait"
        self.msg = "starting"
        self.frame = 0
        self.ui: _GateUi | None = None
        self.state = keygate.load_state()

    def compose(self) -> ComposeResult:
        with Center(id="lock-wrap"):
            with Vertical(id="lock"):
                yield Static(LOGO, id="logo")
                yield Static("leaf litter, organized.", id="tagline")
                yield Static(id="gate-title")
                yield Static(id="gate-status")
                yield Input(password=True, placeholder="FIDO2 PIN", id="pin", disabled=True)
                yield Static(id="gate-meta")
                yield Static(id="gate-hint")

    def on_mount(self) -> None:
        self.query_one("#pin").display = False
        self.query_one("#gate-title", Static).update(Text("┌─ hardware key required", style="#5f7466"))
        st = self.state
        if st:
            meta = Text()
            meta.append("  enrolled  ", style="#5f7466")
            meta.append(f"{st.get('device', 'security key')}\n")
            meta.append("  cred fp   ", style="#5f7466")
            meta.append(keygate.fingerprint(st), style=AMBER)
            meta.append("\n  rp id     ", style="#5f7466")
            meta.append(st.get("rp_id", keygate.RP_ID))
            self.query_one("#gate-meta", Static).update(meta)
        self.set_interval(0.09, self._tick)
        self.start()

    def start(self) -> None:
        self.query_one("#logo").remove_class("ok", "fail")
        self.query_one("#gate-hint", Static).update("")
        self.ui = _GateUi(self)
        self.set_status("wait", "looking for your key")
        self._verify()

    @work(thread=True, exclusive=True)
    def _verify(self) -> None:
        try:
            state = keygate.verify(self.ui)
        except keygate.KeyGateError as e:
            self.app.call_from_thread(self.failed, str(e))
            return
        except Exception as e:  # a USB hiccup shouldn't crash the app
            self.app.call_from_thread(self.failed, f"{type(e).__name__}: {e}")
            return
        self.app.call_from_thread(self.unlocked, state)

    def _tick(self) -> None:
        self.frame += 1
        self._render_status()

    def set_status(self, kind: str, msg: str) -> None:
        self.kind, self.msg = kind, msg
        self._render_status()

    def _render_status(self) -> None:
        t = Text("│ ", style="#5f7466")
        if self.kind == "ok":
            t.append("✓ ", style=f"bold {ACCENT}")
            t.append(self.msg, style=ACCENT)
        elif self.kind == "fail":
            t.append("✗ ", style="bold #ff5f6d")
            t.append(self.msg, style="#ff5f6d")
        elif self.kind == "touch":
            pulse = AMBER if (self.frame // 6) % 2 == 0 else "#6b4a00"
            t.append(SPIN[self.frame % len(SPIN)] + " ", style=f"bold {AMBER}")
            t.append("touch your key ", style=f"bold {pulse}")
            t.append("(it's blinking)", style="#5f7466")
        else:
            t.append(SPIN[self.frame % len(SPIN)] + " ", style=f"bold {AMBER}")
            t.append(self.msg)
        self.query_one("#gate-status", Static).update(t)

    def show_pin(self) -> None:
        pin = self.query_one("#pin", Input)
        pin.display = True
        pin.disabled = False
        pin.value = ""
        pin.focus()
        self.set_status("wait", "this key wants its PIN")

    @on(Input.Submitted, "#pin")
    def _pin_submitted(self, event: Input.Submitted) -> None:
        event.input.display = False
        event.input.disabled = True
        self.set_focus(None)
        self.set_status("wait", "checking PIN")
        if self.ui:
            self.ui.give_pin(event.value)

    def unlocked(self, state: dict) -> None:
        self.query_one("#logo").add_class("ok")
        self.app.key_state = state
        self.set_interval(0.9, self._enter, repeat=1)

    def _enter(self) -> None:
        self.app.on_unlocked()
        self.app.pop_screen()

    def failed(self, msg: str) -> None:
        self.set_status("fail", msg)
        self.query_one("#logo").add_class("fail")
        self.query_one("#gate-hint", Static).update(Text("  r retry · q quit", style="#5f7466"))

    def action_retry(self) -> None:
        if self.kind == "fail":
            self.start()

    def action_quit_locked(self) -> None:
        self.app.exit(return_code=2)


# =================================================================== main app


class LeavesApp(App):
    CSS_PATH = "leaves.tcss"
    TITLE = "leaves"
    BINDINGS = [
        Binding("q", "quit", "quit"),
        Binding("slash", "focus_search", "search", key_display="/"),
        Binding("1", "tab('vault')", "vault", show=False),
        Binding("2", "tab('techniques')", "techniques", show=False),
        Binding("3", "tab('evals')", "evals", show=False),
        Binding("4", "tab('ask')", "ask", show=False),
        Binding("5", "tab('solve')", "solve", show=False),
        Binding("o", "open_source", "open source"),
        Binding("c", "copy_solve", "copy solve script"),
        Binding("a", "ask_about", "ask AI about note"),
        Binding("ctrl+l", "clear_chat", "new chat", show=False),
    ]

    def __init__(self, vault: Vault, runs_dir: str | Path = "runs", model: str | None = None,
                 effort: str | None = None, lock: bool = True):
        super().__init__()
        self.vault = vault
        self.runs_dir = Path(runs_dir)
        self.runs: list[Run] = []
        self.asker = Asker(vault, **{k: v for k, v in (("model", model), ("effort", effort)) if v})
        self.lock = lock
        self.key_state: dict | None = None
        self.unlocked_at: datetime | None = None
        self.category: str | None = None
        self.current: Entry | None = None
        self.current_tech: str | None = None
        self._search_timer = None

    # ------------------------------------------------------------------ layout

    def compose(self) -> ComposeResult:
        yield Static(id="topbar")
        with TabbedContent(id="tabs", initial="vault"):
            with TabPane("1 vault", id="vault"):
                with Horizontal():
                    with Vertical(id="sidebar"):
                        yield Static("CATEGORIES", classes="section")
                        yield OptionList(id="cats")
                        yield Static(id="vault-stats")
                    with Vertical(id="center"):
                        yield Input(placeholder="/ search writeups   e.g. format string got overwrite", id="search")
                        yield Static(id="hits")
                        yield DataTable(id="results", cursor_type="row", zebra_stripes=True)
                    with Vertical(id="preview"):
                        yield Static(id="meta")
                        with VerticalScroll(id="note-scroll"):
                            yield Markdown(id="note", open_links=False)
            with TabPane("2 techniques", id="techniques"):
                with Horizontal():
                    with Vertical(id="tech-side"):
                        yield Static("TECHNIQUES", classes="section")
                        yield Input(placeholder="filter", id="tech-filter")
                        yield OptionList(id="tech-list")
                    with Vertical(id="tech-main"):
                        with VerticalScroll(id="tech-scroll"):
                            yield Markdown(id="tech-note", open_links=False)
                        yield Static("USED IN", classes="section")
                        yield DataTable(id="tech-uses", cursor_type="row")
            with TabPane("3 evals", id="evals"):
                with Horizontal():
                    with Vertical(id="run-side"):
                        yield Static("RUNS", classes="section")
                        yield OptionList(id="run-list")
                    with Vertical(id="run-main"):
                        yield Static(id="run-summary")
                        yield DataTable(id="episodes", cursor_type="row", zebra_stripes=True)
                        with VerticalScroll(id="report-scroll"):
                            yield Markdown(id="run-report", open_links=False)
            with TabPane("4 ask", id="ask"):
                with Vertical(id="ask-pane"):
                    yield Static(id="ask-head")
                    with VerticalScroll(id="chat"):
                        yield Static(id="chat-empty")
                    yield Static(id="ask-status")
                    yield Input(placeholder="ask the vault   e.g. heap chall, glibc 2.31, UAF on a note struct. where do I start?",
                                id="ask-input")
            with TabPane("5 solve", id="solve"):
                with Vertical(id="solve-pane"):
                    yield Static(id="solve-head")
                    with Horizontal(id="solve-form"):
                        yield Input(placeholder="challenge name", id="solve-name")
                        yield Input(placeholder="category (auto)", id="solve-cat")
                        yield Input(placeholder="workdir — folder the shell runs in", id="solve-workdir")
                    with VerticalScroll(id="solve-log"):
                        yield Static(id="solve-empty")
                    yield Static(id="solve-status")
                    yield Input(placeholder="paste the challenge prompt, then Enter to solve", id="solve-desc")
        yield Footer()

    def on_mount(self) -> None:
        self.theme = "textual-dark"
        self._fill_categories()
        self._setup_results()
        self._fill_techniques()
        self._load_runs()
        self._setup_ask()
        self._setup_solve()
        self.run_search()
        if self.lock and not keygate.bypass_reason():
            self.push_screen(LockScreen())
        else:
            self.on_unlocked()
        self.set_interval(0.12, self._tick)

    def on_unlocked(self) -> None:
        self.unlocked_at = datetime.now()
        self._render_topbar()
        self.query_one("#results").focus()

    def _render_topbar(self) -> None:
        s = self.vault.stats()
        t = Text()
        t.append(" ▌LEAVES ", style=f"bold #0b0f0c on {ACCENT}")
        t.append("  ")
        t.append(f"{s['writeups']}", style=f"bold {ACCENT}")
        t.append(" writeups  ", style="#8a9a8f")
        t.append(f"{s['techniques']}", style=f"bold {ACCENT}")
        t.append(" techniques  ", style="#8a9a8f")
        t.append(f"{s['events']}", style=f"bold {ACCENT}")
        t.append(" events", style="#8a9a8f")
        if s["years"]:
            t.append(f"  {s['years'][0]}–{s['years'][1]}", style="#8a9a8f")
        t.append("    ")
        reason = keygate.bypass_reason()
        if self.key_state:
            t.append("⚿ ", style=f"bold {AMBER}")
            t.append(f"{self.key_state.get('device', 'key')} ", style=AMBER)
            t.append(keygate.fingerprint(self.key_state), style="#a07a20")
            t.append("  unlocked ", style="#8a9a8f")
            t.append(self.unlocked_at.strftime("%H:%M") if self.unlocked_at else "", style="#8a9a8f")
        elif reason:
            t.append(f"⚿ gate bypassed ({reason})", style="#ff5f6d")
        self.query_one("#topbar", Static).update(t)

    # ------------------------------------------------------------------ vault tab

    def _fill_categories(self) -> None:
        counts = self.vault.categories()
        total = sum(counts.values())
        ol = self.query_one("#cats", OptionList)
        opts = []
        t = Text("all".ljust(10), style="bold")
        t.append(f"{total:>4}", style="#8a9a8f")
        opts.append(Option(t, id="__all__"))
        for cat, n in counts.most_common():
            t = cat_text(cat.ljust(10))
            t.append(f"{n:>4} ", style="#8a9a8f")
            t.append_text(bar(n, max(counts.values()), 6, CAT_COLORS.get(cat, ACCENT)))
            opts.append(Option(t, id=cat))
        ol.add_options(opts)
        ol.highlighted = 0
        stats = Text()
        built = "  index: built from vault/ (cached)\n" if self.vault.built_cache else ""
        stats.append(f"\n{built}", style="#5f7466")
        idx = str(self.vault.index).replace(str(Path.home()), "~")
        stats.append(f"  {idx}", style="#3f5446")
        self.query_one("#vault-stats", Static).update(stats)

    def _setup_results(self) -> None:
        dt = self.query_one("#results", DataTable)
        dt.add_column("id", key="id", width=4)
        dt.add_column("cat", key="cat", width=9)
        dt.add_column("event", key="event", width=20)
        dt.add_column("challenge", key="challenge", width=30)
        dt.add_column("techniques", key="tech")

    @on(OptionList.OptionHighlighted, "#cats")
    def _cat_changed(self, event: OptionList.OptionHighlighted) -> None:
        cid = event.option.id
        self.category = None if cid == "__all__" else cid
        self.run_search()

    @on(Input.Changed, "#search")
    def _search_changed(self) -> None:
        if self._search_timer:
            self._search_timer.stop()
        self._search_timer = self.set_timer(0.12, self.run_search)

    @on(Input.Submitted, "#search")
    def _search_submitted(self) -> None:
        self.run_search()
        self.query_one("#results").focus()

    def run_search(self) -> None:
        q = self.query_one("#search", Input).value
        t0 = time.perf_counter()
        hits = self.vault.search(q, category=self.category)
        ms = (time.perf_counter() - t0) * 1000
        dt = self.query_one("#results", DataTable)
        dt.clear()
        for e in hits:
            ev = Text(event_label(e.ctf, e.year), style="#b8c4bb", overflow="ellipsis", no_wrap=True)
            tech = Text(" ".join(e.techniques), style="#7f9c88", overflow="ellipsis", no_wrap=True)
            dt.add_row(Text(str(e.id), style="#5f7466"), cat_text(e.category), ev,
                       Text(e.challenge, style="bold", overflow="ellipsis", no_wrap=True), tech, key=str(e.id))
        h = Text()
        h.append(f" {len(hits)} ", style=f"bold #0b0f0c on {ACCENT}" if hits else "bold #0b0f0c on #ff5f6d")
        h.append(f" {'match' if len(hits) == 1 else 'matches'}", style="#8a9a8f")
        if q.strip():
            h.append(" for ", style="#8a9a8f")
            h.append(q.strip(), style=AMBER)
            h.append("  · bm25", style="#5f7466")
        if self.category:
            h.append("  in ", style="#8a9a8f")
            h.append_text(cat_text(self.category))
        h.append(f"  · {ms:.1f} ms", style="#5f7466")
        self.query_one("#hits", Static).update(h)
        if hits:
            self.show_entry(hits[0])
        else:
            self.current = None
            self.query_one("#meta", Static).update("")
            self.query_one("#note", Markdown).update("_Nothing matches. Try fewer or different words._")

    @on(DataTable.RowHighlighted, "#results")
    def _row(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key and event.row_key.value:
            e = self.vault.entries.get(int(event.row_key.value))
            if e and e is not self.current:
                self.show_entry(e)

    def show_entry(self, e: Entry) -> None:
        self.current = e
        m = Text()
        m.append(f"{e.challenge}\n", style=f"bold {ACCENT}")
        rows = [
            ("event", Text(event_label(e.ctf, e.year))),
            ("category", cat_text(e.category)),
            ("difficulty", Text(e.difficulty or "-")),
            ("techniques", Text(", ".join(e.techniques) or "-", style=AMBER)),
            ("tools", Text(", ".join(e.tools) or "-")),
            ("source", Text(e.source_url or "-", style="underline #82aaff" if e.source_url else "")),
            ("file", Text(e.path, style="#5f7466")),
        ]
        for k, v in rows:
            m.append(f"{k:<11}", style="#5f7466")
            m.append_text(v)
            m.append("\n")
        self.query_one("#meta", Static).update(m)
        self.query_one("#note", Markdown).update(self.vault.note_markdown(e.id))
        self.query_one("#note-scroll").scroll_home(animate=False)

    @on(Markdown.LinkClicked)
    def _link(self, event: Markdown.LinkClicked) -> None:
        href = event.href
        if href.startswith("technique:"):
            self.show_technique(href.split(":", 1)[1])
            self.action_tab("techniques")
        elif href.startswith(("http://", "https://")):
            self.open_url(href)

    def action_focus_search(self) -> None:
        tabs = self.query_one("#tabs", TabbedContent)
        target = {"vault": "#search", "techniques": "#tech-filter", "ask": "#ask-input",
                  "solve": "#solve-desc"}.get(tabs.active, "#search")
        if tabs.active not in ("vault", "techniques", "ask"):
            tabs.active = "vault"
        self.query_one(target).focus()

    def action_tab(self, tab: str) -> None:
        self.query_one("#tabs", TabbedContent).active = tab
        focus = {"vault": "#results", "techniques": "#tech-list", "evals": "#run-list",
                 "ask": "#ask-input", "solve": "#solve-desc"}[tab]
        self.query_one(focus).focus()

    def action_open_source(self) -> None:
        if self.current and self.current.source_url.startswith(("http://", "https://")):
            self.open_url(self.current.source_url)
            self.notify(f"opened {self.current.source_url}")
        else:
            self.notify("this note has no source URL", severity="warning")

    def action_copy_solve(self) -> None:
        if not self.current:
            return
        script = solve_script(self.vault.body(self.current.id))
        if script:
            self.copy_to_clipboard(script)
            self.notify(f"copied solve script ({len(script.splitlines())} lines) for {self.current.challenge}")
        else:
            self.notify("no solve script in this note", severity="warning")

    def action_ask_about(self) -> None:
        if not self.current:
            return
        e = self.current
        self.action_tab("ask")
        inp = self.query_one("#ask-input", Input)
        inp.value = f"Walk me through #{e.id} {e.challenge}: the key idea, and how I'd spot the same bug in a new challenge."
        inp.cursor_position = len(inp.value)

    def on_key(self, event) -> None:
        if event.key == "escape" and isinstance(self.focused, Input) and self.focused.id in ("search", "tech-filter"):
            self.query_one("#results" if self.focused.id == "search" else "#tech-list").focus()
            event.stop()

    # ------------------------------------------------------------------ techniques tab

    def _fill_techniques(self, flt: str = "") -> None:
        ol = self.query_one("#tech-list", OptionList)
        ol.clear_options()
        techs = sorted(self.vault.techniques.values(), key=lambda t: (-len(t.writeups), t.slug))
        f = flt.lower().strip()
        opts = []
        for t in techs:
            if f and f not in t.slug and f not in t.title.lower():
                continue
            label = Text("● " if t.body else "○ ", style=CAT_COLORS.get(t.category, "#5f7466"))
            label.append(t.slug[:24].ljust(24))
            label.append(f"{len(t.writeups):>3}", style="#8a9a8f")
            opts.append(Option(label, id=t.slug))
        ol.add_options(opts)
        if opts:
            ol.highlighted = 0
        dt = self.query_one("#tech-uses", DataTable)
        if not dt.columns:
            dt.add_column("id", key="id", width=4)
            dt.add_column("cat", key="cat", width=9)
            dt.add_column("event", key="event", width=22)
            dt.add_column("challenge", key="challenge")

    @on(Input.Changed, "#tech-filter")
    def _tech_filter(self, event: Input.Changed) -> None:
        self._fill_techniques(event.value)

    @on(OptionList.OptionHighlighted, "#tech-list")
    def _tech_changed(self, event: OptionList.OptionHighlighted) -> None:
        if event.option.id:
            self.show_technique(event.option.id)

    def show_technique(self, slug: str) -> None:
        slug = slugify(slug)
        self.current_tech = slug
        self.query_one("#tech-note", Markdown).update(self.vault.technique_markdown(slug))
        self.query_one("#tech-scroll").scroll_home(animate=False)
        dt = self.query_one("#tech-uses", DataTable)
        dt.clear()
        t = self.vault.techniques.get(slug)
        for rid in (t.writeups if t else []):
            e = self.vault.entries[rid]
            dt.add_row(Text(str(e.id), style="#5f7466"), cat_text(e.category),
                       event_label(e.ctf, e.year), Text(e.challenge, style="bold"), key=str(e.id))

    @on(DataTable.RowSelected, "#tech-uses")
    def _open_use(self, event: DataTable.RowSelected) -> None:
        e = self.vault.entries.get(int(event.row_key.value))
        if e:
            self.query_one("#search", Input).value = ""
            self.query_one("#cats", OptionList).highlighted = 0
            self.action_tab("vault")
            self.call_after_refresh(self._select_entry, e.id)

    def _select_entry(self, rid: int) -> None:
        dt = self.query_one("#results", DataTable)
        try:
            dt.move_cursor(row=dt.get_row_index(str(rid)))
        except Exception:
            pass
        e = self.vault.entries.get(rid)
        if e:
            self.show_entry(e)

    # ------------------------------------------------------------------ evals tab

    def _load_runs(self) -> None:
        self.runs = load_runs(self.runs_dir)
        ol = self.query_one("#run-list", OptionList)
        dt = self.query_one("#episodes", DataTable)
        for col, w in (("task", 34), ("cond", 9), ("try", 4), ("result", 8), ("steps", 6), ("cost", 7), ("vault", 6), ("end", None)):
            dt.add_column(col, key=col, width=w)
        if not self.runs:
            ol.display = False
            self.query_one("#episodes").display = False
            self.query_one("#report-scroll").display = False
            self.query_one("#run-summary", Static).update(Text.from_markup(
                f"[bold {ACCENT}]No eval runs yet[/]\n\n"
                f"[#8a9a8f]Runs appear here when {self.runs_dir}/<name>/results.jsonl exists. Start one with:[/]\n\n"
                "  leaves eval --bench-root ../NYU_CTF_Bench --slice harness/slices/nyu_test_20.txt \\\n"
                "      --index index/vault.sqlite --attempts 1 --workers 4 --out runs/slice20-a\n"
            ))
            return
        for r in self.runs:
            label = Text(r.name[:22].ljust(22), style="bold")
            for cond in r.conditions:
                s, n = r.rate(cond)
                label.append(f"\n  {cond[:8]:<8} {s:>3}/{n:<3}", style="#8a9a8f")
            ol.add_option(Option(label, id=r.name))
        ol.highlighted = 0

    @on(OptionList.OptionHighlighted, "#run-list")
    def _run_changed(self, event: OptionList.OptionHighlighted) -> None:
        run = next((r for r in self.runs if r.name == event.option.id), None)
        if run:
            self.show_run(run)

    def show_run(self, run: Run) -> None:
        t = Text()
        t.append(f"{run.name}", style=f"bold {ACCENT}")
        t.append(f"   {len(run.rows)} episodes · ${run.cost:,.2f} · {str(run.path).replace(str(Path.home()), '~')}\n\n",
                 style="#5f7466")
        colors = {"baseline": "#8a9a8f", "vault": ACCENT}
        for cond in run.conditions:
            s, n = run.rate(cond)
            t.append(f"  {cond:<9}", style="bold")
            t.append_text(bar(s, n, 30, colors.get(cond, AMBER)))
            t.append(f"  {s}/{n}  {100 * s / n if n else 0:5.1f}%\n")
        cats = by_category(run)
        if cats:
            t.append("\n  by category\n", style="#5f7466")
            for cat in sorted(cats):
                t.append("    ")
                t.append_text(cat_text(cat.ljust(10)))
                for cond in run.conditions:
                    s, n = cats[cat].get(cond, (0, 0))
                    t.append(f"  {cond[:8]:<9}", style="#5f7466")
                    t.append(f"{s}/{n}".ljust(7))
                t.append("\n")
        self.query_one("#run-summary", Static).update(t)
        dt = self.query_one("#episodes", DataTable)
        dt.clear()
        for i, r in enumerate(run.rows):
            ok = bool(r.get("solved"))
            dt.add_row(
                Text(str(r.get("task_id", "?")), overflow="ellipsis", no_wrap=True),
                Text(str(r.get("condition", "?")), style=colors.get(r.get("condition"), AMBER)),
                str(r.get("attempt", "")),
                Text("✓ solved" if ok else "✗ fail", style=f"bold {ACCENT}" if ok else "#ff5f6d"),
                str(r.get("steps", "")),
                f"${float(r.get('cost_usd') or 0):.2f}",
                str(len(r.get("vault_calls") or [])),
                Text(str(r.get("end_reason", "")), style="#5f7466", overflow="ellipsis", no_wrap=True),
                key=str(i),
            )
        conds = run.conditions
        if "baseline" in conds and "vault" in conds:
            try:
                report = summarize(run.rows)
            except Exception as e:
                report = f"(report failed: {e})"
            self.query_one("#run-report", Markdown).update(report)
        else:
            self.query_one("#run-report", Markdown).update("")
        self.query_one("#report-scroll").display = "baseline" in conds and "vault" in conds

    # ------------------------------------------------------------------ ask tab

    def _setup_ask(self) -> None:
        h = Text()
        h.append(" ✦ ask the vault ", style=f"bold #0b0f0c on {AMBER}")
        h.append(f"  {self.asker.model} · effort {self.asker.effort}", style="#8a9a8f")
        h.append("  · tools: vault_search, read_note", style="#5f7466")
        h.append("\n  notes Claude reads are sent to the Anthropic API · ctrl+l new chat", style="#5f7466")
        self.query_one("#ask-head", Static).update(h)
        self.query_one("#chat-empty", Static).update(Text.from_markup(
            "[#5f7466]Ask about a technique, paste a challenge description, or press [b]a[/b] on a writeup.\n"
            "Claude searches the vault, reads the closest notes, and cites them as \\[#id].[/]"
        ))
        self._ask_status = ""
        self._ask_busy = False
        self._frame = 0

    def _tick(self) -> None:
        self._frame += 1
        if self._ask_busy:
            t = Text(f" {SPIN[self._frame % len(SPIN)]} ", style=f"bold {AMBER}")
            t.append(self._ask_status, style="#8a9a8f")
            self.query_one("#ask-status", Static).update(t)
        if getattr(self, "_solve_busy", False):
            t = Text(f" {SPIN[self._frame % len(SPIN)]} ", style=f"bold {AMBER}")
            t.append(self._solve_status, style="#8a9a8f")
            self.query_one("#solve-status", Static).update(t)

    @on(Input.Submitted, "#ask-input")
    async def _ask(self, event: Input.Submitted) -> None:
        q = event.value.strip()
        if not q or self._ask_busy:
            return
        event.input.value = ""
        chat = self.query_one("#chat", VerticalScroll)
        empty = self.query("#chat-empty")
        if empty:
            await empty.remove()
        await chat.mount(Static(Text.assemble(("› ", f"bold {ACCENT}"), (q, "bold")), classes="user-msg"))
        self.run_ask(q)

    @work(exclusive=True, group="ask")
    async def run_ask(self, q: str) -> None:
        chat = self.query_one("#chat", VerticalScroll)
        self._ask_busy = True
        self._ask_status = "thinking"
        state = {"md": None}
        before = len(self.asker.messages)

        async def on_text(s: str) -> None:
            if state["md"] is None:
                state["md"] = Markdown(classes="bot-msg", open_links=False)
                await chat.mount(state["md"])
            self._ask_status = "writing"
            await state["md"].append(s)
            chat.scroll_end(animate=False)

        async def on_tool(name: str, args: dict) -> None:
            state["md"] = None
            arg = args.get("query") or args.get("technique") or (f"#{args['id']}" if "id" in args else "")
            extra = f"  [{args['category']}]" if args.get("category") else ""
            line = Text("  ⟶ ", style=AMBER)
            line.append(name, style=f"bold {AMBER}")
            line.append(f" {arg}{extra}", style="#b8c4bb")
            await chat.mount(Static(line, classes="tool-msg"))
            self._ask_status = f"{name} {arg}"
            chat.scroll_end(animate=False)

        async def on_status(s: str) -> None:
            if s == "thinking":
                self._ask_status = "thinking"
            else:
                await chat.mount(Static(Text(f"  · {s}", style="#5f7466"), classes="tool-msg"))

        try:
            await self.asker.ask(q, Callbacks(text=on_text, tool=on_tool, status=on_status))
        except Exception as e:
            del self.asker.messages[before:]
            await chat.mount(Static(Text(f"  ✗ {credentials_hint(e)}", style="#ff5f6d"), classes="tool-msg"))
        finally:
            self._ask_busy = False
            self.query_one("#ask-status", Static).update("")
            chat.scroll_end(animate=False)

    async def action_clear_chat(self) -> None:
        self.asker.reset()
        chat = self.query_one("#chat", VerticalScroll)
        await chat.remove_children()
        await chat.mount(Static(Text("new conversation", style="#5f7466"), id="chat-empty"))

    # ------------------------------------------------------------------ solve tab

    def _setup_solve(self) -> None:
        h = Text()
        h.append(" ⚔ solve a challenge ", style=f"bold #0b0f0c on {ACCENT}")
        h.append(f"  {self.asker.model}", style="#8a9a8f")
        h.append("  · routes to a category specialist, searches the vault, runs a shell in the workdir",
                 style="#5f7466")
        self.query_one("#solve-head", Static).update(h)
        self.query_one("#solve-empty", Static).update(Text.from_markup(
            "[#5f7466]Name the challenge, point the workdir at its files, paste the prompt, and press Enter.\n"
            "The agent picks a category, pulls writeups from the vault, and works the challenge with a "
            "bounded shell. [b]The shell runs commands on this machine in the workdir.[/][/]"
        ))
        self._solve_status = ""
        self._solve_busy = False

    def _make_solver(self, ch: Challenge) -> Solver:
        return Solver(self.vault, ch, model=self.asker.model)

    @on(Input.Submitted, "#solve-desc")
    async def _solve(self, event: Input.Submitted) -> None:
        desc = event.value.strip()
        if not desc or self._solve_busy:
            return
        name = self.query_one("#solve-name", Input).value.strip() or "challenge"
        cat = self.query_one("#solve-cat", Input).value.strip().lower() or None
        workdir = self.query_one("#solve-workdir", Input).value.strip() or None
        ch = Challenge(name=name, category=cat, description=desc,
                       workdir=Path(workdir) if workdir else None)
        log = self.query_one("#solve-log", VerticalScroll)
        empty = self.query("#solve-empty")
        if empty:
            await empty.remove()
        await log.remove_children()
        head = Text.assemble(("⚔ ", f"bold {ACCENT}"), (name, "bold"))
        await log.mount(Static(head, classes="user-msg"))
        self.run_solve(ch)

    @work(exclusive=True, group="solve")
    async def run_solve(self, ch: Challenge) -> None:
        log = self.query_one("#solve-log", VerticalScroll)
        self._solve_busy = True
        self._solve_status = "routing"
        solver = self._make_solver(ch)
        await log.mount(Static(Text(f"  category: {solver.result.category}", style="#5f7466"), classes="tool-msg"))
        state = {"md": None}

        async def on_text(s: str) -> None:
            if state["md"] is None:
                state["md"] = Markdown(classes="bot-msg", open_links=False)
                await log.mount(state["md"])
            self._solve_status = "writing"
            await state["md"].append(s)
            log.scroll_end(animate=False)

        async def on_tool(name: str, args: dict) -> None:
            state["md"] = None
            arg = args.get("cmd") or args.get("query") or args.get("flag") or args.get("reason") \
                or args.get("technique") or (f"#{args['id']}" if "id" in args else "")
            line = Text("  ⟶ ", style=AMBER)
            line.append(name, style=f"bold {AMBER}")
            line.append(f" {str(arg)[:120]}", style="#b8c4bb")
            await log.mount(Static(line, classes="tool-msg"))
            self._solve_status = f"{name} {str(arg)[:40]}"
            log.scroll_end(animate=False)

        async def on_status(s: str) -> None:
            self._solve_status = s

        try:
            result = await solver.solve(Callbacks(text=on_text, tool=on_tool, status=on_status))
            ok = result.solved
            msg = (f"✓ solved ({result.steps} steps): {result.flag}" if ok
                   else f"✗ not solved ({result.stopped_reason}, {result.steps} steps)")
            await log.mount(Static(Text(f"  {msg}", style=f"bold {ACCENT}" if ok else "#ff5f6d"),
                                   classes="tool-msg"))
        except Exception as e:
            await log.mount(Static(Text(f"  ✗ {credentials_hint(e)}", style="#ff5f6d"), classes="tool-msg"))
        finally:
            self._solve_busy = False
            self.query_one("#solve-status", Static).update("")
            log.scroll_end(animate=False)


def run(index: str, vault_dir: str, runs_dir: str, model: str | None, effort: str | None) -> int:
    try:
        v = Vault(index, vault_dir)
    except FileNotFoundError as e:
        print(f"leaves ui: {e}")
        return 1
    app = LeavesApp(v, runs_dir=runs_dir, model=model, effort=effort)
    app.run()
    return app.return_code or 0
