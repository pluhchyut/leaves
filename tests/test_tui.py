"""Tests for `leaves ui`: the data layer, the Ask agent loop (with a fake client), and the app."""
import asyncio
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("textual")

from leaves import keygate  # noqa: E402
from leaves.tui import agent  # noqa: E402
from leaves.tui.data import (  # noqa: E402
    Vault,
    event_label,
    link_wikilinks,
    load_runs,
    obsidian_to_md,
    solve_script,
)

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def _cache(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))


@pytest.fixture()
def vault(tmp_path):
    return Vault(tmp_path / "no-index.sqlite", FIX / "tui_vault")


# ------------------------------------------------------------------ data


def test_vault_builds_cache_and_skips_templates(vault):
    assert vault.built_cache
    names = sorted(e.challenge for e in vault.entries.values())
    assert names == ["Tiny e", "Win Jump"]
    win = next(e for e in vault.entries.values() if e.challenge == "Win Jump")
    # tags must not leak into techniques (the fallback builder folds them together)
    assert win.techniques == ["ret2win", "stack-buffer-overflow"]
    assert vault.categories() == {"pwn": 1, "crypto": 1}


def test_cache_is_per_vault(tmp_path):
    other = tmp_path / "other"
    (other / "Writeups").mkdir(parents=True)
    (other / "Writeups" / "a.md").write_text("---\nchallenge: A\nyear: 2020\ncategory: web\n---\nbody\n")
    a = Vault(tmp_path / "x.sqlite", FIX / "tui_vault")
    b = Vault(tmp_path / "x.sqlite", other)
    assert a.index != b.index
    assert [e.challenge for e in b.entries.values()] == ["A"]


def test_search_ranks_and_filters(vault):
    assert vault.search("cube root")[0].challenge == "Tiny e"
    assert [e.challenge for e in vault.search("", category="pwn")] == ["Win Jump"]
    assert vault.search("cube root", category="pwn") == []
    assert [e.challenge for e in vault.search("", technique="ret2win")] == ["Win Jump"]
    # empty query lists newest first
    assert [e.year for e in vault.search("")] == [2022, 2019]


def test_ingest_style_index(tmp_path):
    """The ingest pipeline's index uses `id INTEGER PRIMARY KEY` and only holds writeups."""
    import sqlite3

    p = tmp_path / "vault.sqlite"
    con = sqlite3.connect(p)
    con.executescript(
        "CREATE TABLE entries (id INTEGER PRIMARY KEY, path TEXT, ctf TEXT, year INTEGER NOT NULL, challenge TEXT,"
        " category TEXT, difficulty TEXT, techniques TEXT, tools TEXT, source_url TEXT, license TEXT, scrape_date TEXT,"
        " has_runnable_env INTEGER, train_ok INTEGER, summary TEXT, body TEXT);"
        "CREATE VIRTUAL TABLE entries_fts USING fts5(challenge, techniques, tools, summary, body,"
        " content='entries', content_rowid='id', tokenize='porter unicode61');"
    )
    con.execute("INSERT INTO entries (path, ctf, year, challenge, category, techniques, tools, summary, body)"
                " VALUES ('Writeups/pwn/a.md', 'X CTF', 2021, 'Heapy', 'pwn', 'tcache-poisoning', 'gdb', 's', 'tcache body')")
    con.execute("INSERT INTO entries_fts(entries_fts) VALUES('rebuild')")
    con.commit()
    con.close()
    v = Vault(p, tmp_path / "no-vault")
    assert not v.built_cache
    hit = v.search("tcache")[0]
    assert (hit.challenge, hit.techniques) == ("Heapy", ["tcache-poisoning"])
    assert "tcache-poisoning" in v.techniques


def test_markdown_helpers():
    assert link_wikilinks("see [[ret2win]] and [[Stack Buffer Overflow|bof]]") == (
        "see [ret2win](technique:ret2win) and [bof](technique:stack-buffer-overflow)")
    md = obsidian_to_md("> [!warning] Unverified\n> body")
    assert md.startswith("> **⚠ Unverified**") and "[!warning]" not in md
    assert event_label("picoCTF 2023", 2023) == "picoCTF 2023"
    assert event_label("OtherCTF", 2019) == "OtherCTF 2019"


def test_solve_script(vault):
    win = next(e for e in vault.entries.values() if e.challenge == "Win Jump")
    s = solve_script(vault.body(win.id))
    assert s.startswith("from pwn import *") and "p64(0x401196)" in s
    assert solve_script("## Key idea\n```py\nx\n```") is None


def test_techniques(vault):
    t = vault.techniques["ret2win"]
    assert t.title == "Return-to-win" and t.body and len(t.writeups) == 1
    assert "[ret2libc](technique:ret2libc)" in vault.technique_markdown("ret2win")
    assert vault.techniques["stack-buffer-overflow"].body == ""  # referenced only


def test_runs():
    runs = load_runs(FIX / "runs")
    assert [r.name for r in runs] == ["fixture-run"]
    r = runs[0]
    assert r.rate("vault") == (2, 3) and r.rate("baseline") == (1, 3)
    assert r.conditions == ["baseline", "vault"]


# ------------------------------------------------------------------ agent


def test_run_tool_validates(vault):
    out, err = agent.run_tool(vault, "vault_search", {"query": "cube root"})
    assert not err and "Tiny e" in out and out.startswith("[#")
    assert agent.run_tool(vault, "vault_search", {"query": ""})[1]
    assert agent.run_tool(vault, "vault_search", {"query": "x", "category": "nope"})[1]
    assert agent.run_tool(vault, "vault_search", "not a dict")[1]
    win = next(e for e in vault.entries.values() if e.challenge == "Win Jump")
    out, err = agent.run_tool(vault, "read_note", {"id": win.id})
    assert not err and "return into `win`" in out
    out, err = agent.run_tool(vault, "read_note", {"technique": "ret2win"})
    assert not err and "When it applies" in out
    assert agent.run_tool(vault, "read_note", {"id": 9999})[1]
    assert agent.run_tool(vault, "nope", {})[1]


class _FakeStream:
    def __init__(self, texts, message):
        self.texts, self.message = texts, message

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    def __aiter__(self):
        async def gen():
            for t in self.texts:
                yield SimpleNamespace(type="text", text=t)
        return gen()

    async def get_final_message(self):
        return self.message


class _FakeClient:
    def __init__(self, turns):
        self.turns = list(turns)
        self.calls = []
        self.beta = SimpleNamespace(messages=SimpleNamespace(stream=self._stream))

    def _stream(self, **kw):
        self.calls.append({**kw, "messages": list(kw["messages"])})
        return self.turns.pop(0)


def _msg(stop, *blocks):
    return SimpleNamespace(stop_reason=stop, stop_details=None, content=list(blocks))


def test_asker_loop(vault):
    tool = SimpleNamespace(type="tool_use", id="tu_1", name="vault_search", input={"query": "cube root", "category": "crypto"})
    answer = SimpleNamespace(type="text", text="Use the cube root [#2 Tiny e].")
    client = _FakeClient([
        _FakeStream(["Searching."], _msg("tool_use", SimpleNamespace(type="text", text="Searching."), tool)),
        _FakeStream(["Use the cube root ", "[#2 Tiny e]."], _msg("end_turn", answer)),
    ])
    a = agent.Asker(vault)
    a._client = client
    got = {"text": "", "tools": []}

    async def text(s):
        got["text"] += s

    async def tool_cb(name, args):
        got["tools"].append((name, args))

    async def status(s):
        pass

    asyncio.run(a.ask("rsa with e=3?", agent.Callbacks(text=text, tool=tool_cb, status=status)))
    assert got["tools"] == [("vault_search", {"query": "cube root", "category": "crypto"})]
    assert got["text"] == "Searching.Use the cube root [#2 Tiny e]."
    first = client.calls[0]
    assert first["model"] == "claude-opus-5-5" and first["fallbacks"] == "default"
    assert "thinking" not in first  # Opus 5.5: adaptive by default, effort is the control
    assert first["output_config"] == {"effort": "medium"}
    assert all(t.get("eager_input_streaming") for t in first["tools"])
    # second call carries assistant tool_use and the user tool_result
    second = client.calls[1]["messages"]
    assert second[-1]["role"] == "user" and second[-1]["content"][0]["tool_use_id"] == "tu_1"
    assert "Tiny e" in second[-1]["content"][0]["content"]
    assert [m["role"] for m in a.messages] == ["user", "assistant", "user", "assistant"]


def test_asker_refusal(vault):
    client = _FakeClient([_FakeStream([], SimpleNamespace(stop_reason="refusal", content=[],
                                                          stop_details=SimpleNamespace(category="cyber")))])
    a = agent.Asker(vault)
    a._client = client
    out = []

    async def text(s):
        out.append(s)

    async def noop(*a):
        pass

    asyncio.run(a.ask("x", agent.Callbacks(text=text, tool=noop, status=noop)))
    assert "declined" in "".join(out) and "cyber" in "".join(out)


# ------------------------------------------------------------------ app


def _app(vault, **kw):
    from leaves.tui.app import LeavesApp

    return LeavesApp(vault, runs_dir=FIX / "runs", **kw)


def test_app_bypassed_gate_and_tabs(vault, monkeypatch):
    monkeypatch.setenv("LEAVES_NO_KEY", "1")

    async def go():
        app = _app(vault)
        async with app.run_test(size=(150, 44)) as pilot:
            await pilot.pause()
            assert type(app.screen).__name__ != "LockScreen"
            assert "bypassed" in str(app.query_one("#topbar").render())
            await pilot.press("slash")
            for ch in "cube1":
                await pilot.press(ch)
            await pilot.pause(0.3)
            # typing a digit into search must not switch tabs
            assert app.query_one("#tabs").active == "vault"
            await pilot.press("backspace", "enter")
            await pilot.pause(0.2)
            assert app.current and app.current.challenge == "Tiny e"
            await pilot.press("2")
            assert app.query_one("#tabs").active == "techniques"
            await pilot.press("3")
            assert app.query_one("#tabs").active == "evals"
            assert "2/3" in str(app.query_one("#run-summary").render())
            await pilot.press("1")
            app.show_entry(next(e for e in vault.entries.values() if e.challenge == "Win Jump"))
            await pilot.press("a")
            assert app.query_one("#tabs").active == "ask"
            assert "Win Jump" in app.query_one("#ask-input").value

    asyncio.run(go())


def test_lock_screen_unlocks(vault, monkeypatch):
    monkeypatch.delenv("LEAVES_NO_KEY", raising=False)
    monkeypatch.delenv("CI", raising=False)
    state = {"device": "YubiKey 5C NFC", "public_key": "AAAA", "rp_id": "leaves.local", "credential_id": "AA"}
    go_on = threading.Event()

    def fake_verify(ui):
        ui.wait("looking")
        go_on.wait(5)
        ui.ok("verified")
        return state

    monkeypatch.setattr(keygate, "load_state", lambda: state)
    monkeypatch.setattr(keygate, "verify", fake_verify)

    async def go():
        app = _app(vault)
        async with app.run_test(size=(150, 44)) as pilot:
            await pilot.pause(0.2)
            assert type(app.screen).__name__ == "LockScreen"
            await pilot.press("1")  # nothing behind the lock screen reacts
            go_on.set()
            await pilot.pause(1.3)
            assert type(app.screen).__name__ != "LockScreen"
            assert app.key_state == state
            assert "YubiKey 5C NFC" in str(app.query_one("#topbar").render())

    asyncio.run(go())


def test_lock_screen_failure_quits_with_2(vault, monkeypatch):
    monkeypatch.delenv("LEAVES_NO_KEY", raising=False)
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(keygate, "load_state", lambda: None)

    def fail(ui):
        raise keygate.KeyGateError("that isn't the enrolled key")

    monkeypatch.setattr(keygate, "verify", fail)

    async def go():
        app = _app(vault)
        async with app.run_test(size=(150, 44)) as pilot:
            await pilot.pause(0.3)
            assert "enrolled key" in str(app.screen.query_one("#gate-status").render())
            await pilot.press("q")
            await pilot.pause()
        return app.return_code

    assert asyncio.run(go()) == 2


def test_pin_prompt_goes_through_ui(monkeypatch):
    """keygate asks the UI for the PIN when the UI can, instead of getpass."""
    called = {}

    class Ui:
        fancy = False

        def _end_spin(self):
            pass

        def ask_pin(self):
            called["pin"] = True
            return "1234"

    class FakePin:
        def __init__(self, ctap):
            self.protocol = SimpleNamespace(authenticate=lambda t, h: b"mac", VERSION=2)

        def get_pin_token(self, pin, perm, rp):
            assert pin == "1234"
            return b"tok"

    fido2 = pytest.importorskip("fido2.ctap2")
    monkeypatch.setattr(fido2, "ClientPin", FakePin)
    monkeypatch.setattr("getpass.getpass", lambda *a: pytest.fail("getpass used"))
    ctap = SimpleNamespace(info=SimpleNamespace(options={"clientPin": True}))
    out = keygate._pin_kwargs(ctap, Ui(), None, b"h" * 32)
    assert called["pin"] and out["pin_uv_protocol"] == 2


def test_lock_screen_pin_entry(vault, monkeypatch):
    monkeypatch.delenv("LEAVES_NO_KEY", raising=False)
    monkeypatch.delenv("CI", raising=False)
    state = {"device": "YubiKey", "public_key": "AAAA", "rp_id": "leaves.local", "credential_id": "AA"}
    seen = {}

    def fake_verify(ui):
        seen["pin"] = ui.ask_pin()
        return state

    monkeypatch.setattr(keygate, "load_state", lambda: state)
    monkeypatch.setattr(keygate, "verify", fake_verify)

    async def go():
        app = _app(vault)
        async with app.run_test(size=(150, 44)) as pilot:
            await pilot.pause(0.3)
            assert app.focused and app.focused.id == "pin"
            for ch in "1234":
                await pilot.press(ch)
            await pilot.press("enter")
            await pilot.pause(1.3)
            assert type(app.screen).__name__ != "LockScreen"

    asyncio.run(go())
    assert seen["pin"] == "1234"


# ------------------------------------------------------------------ solver


def test_route_and_challenge_json():
    from leaves.tui import solver as S
    assert S.route("anything", "pwn") == "pwn"
    assert S.route("anything", "bogus") == "misc"          # unknown category falls through to triage
    assert S.route("tiny RSA with small e") == "crypto"
    assert S.route("stack buffer overflow, ret2libc") == "pwn"
    assert S.route("no hints here") == "misc"
    ch = S.Challenge.from_json(
        {"name": "C", "category": "pwn", "description": "d", "host": "h", "port": 1, "flag": "flag{a}"})
    assert ch.name == "C" and ch.category == "pwn" and ch.port == 1 and ch.flag == "flag{a}"


def test_solver_tools_and_flag_check(vault, tmp_path):
    from leaves.tui import solver as S
    ch = S.Challenge(name="C", category="crypto", description="rsa", flag="flag{ok}", workdir=tmp_path)
    s = S.Solver(vault, ch)
    names = [t["name"] for t in s.tools()]
    assert "run" in names and "submit_flag" in names and "give_up" in names and "vault_search" in names
    assert "run" not in [t["name"] for t in S.Solver(vault, ch, allow_shell=False).tools()]
    assert "cryptography challenge" in s.system() and "crypto" in s.system()
    # flag gate: empty, instructional, bad format, wrong, then correct
    assert s._check_flag("")[1]
    assert s._check_flag("you would compute the cube root")[1]
    assert s._check_flag("not-a-flag")[1]
    assert s._check_flag("flag{nope}")[1] and not s.result.solved
    msg, err, stop = s._check_flag("flag{ok}")
    assert not err and stop and s.result.solved and s.result.flag == "flag{ok}"


def test_solver_loop_runs_and_submits(vault, tmp_path):
    from leaves.tui import solver as S
    (tmp_path / "chall").write_text("binary")
    ch = S.Challenge(name="Win", category="pwn", description="overflow", flag="flag{pwned}", workdir=tmp_path)
    run_tu = SimpleNamespace(type="tool_use", id="t1", name="run", input={"cmd": "file chall", "timeout": 5})
    sub_tu = SimpleNamespace(type="tool_use", id="t2", name="submit_flag", input={"flag": "flag{pwned}"})
    client = _FakeClient([
        _FakeStream(["Looking."], _msg("tool_use", SimpleNamespace(type="text", text="Looking."), run_tu)),
        _FakeStream(["Got it."], _msg("tool_use", SimpleNamespace(type="text", text="Got it."), sub_tu)),
    ])
    calls = []

    def fake_runner(cmd, cwd, timeout):
        calls.append((cmd, str(cwd), timeout))
        return "ELF 64-bit LSB executable", 0

    s = S.Solver(vault, ch, runner=fake_runner)
    s._client = client
    seen = {"tools": [], "text": ""}

    async def text(x):
        seen["text"] += x

    async def tool(n, a):
        seen["tools"].append(n)

    async def status(x):
        pass

    result = asyncio.run(s.solve(agent.Callbacks(text=text, tool=tool, status=status)))
    assert result.solved and result.flag == "flag{pwned}" and result.stopped_reason == "flag"
    assert calls == [("file chall", str(tmp_path), 5)]
    assert seen["tools"] == ["run", "submit_flag"]
    first = client.calls[0]
    assert first["fallbacks"] == "default" and first["output_config"] == {"effort": "high"}
    assert "run" in [t["name"] for t in first["tools"]]
    # assistant tool_use then user tool_result carrying the shell output
    assert any(m["role"] == "user" and isinstance(m["content"], list)
               and "ELF" in m["content"][0]["content"] for m in s.messages)


def test_solver_give_up(vault, tmp_path):
    from leaves.tui import solver as S
    ch = S.Challenge(name="C", category="misc", description="?", workdir=tmp_path)
    gu = SimpleNamespace(type="tool_use", id="g", name="give_up", input={"reason": "stuck"})
    client = _FakeClient([_FakeStream([], _msg("tool_use", gu))])
    s = S.Solver(vault, ch)
    s._client = client

    async def noop(*a):
        pass

    result = asyncio.run(s.solve(agent.Callbacks(text=noop, tool=noop, status=noop)))
    assert not result.solved and result.stopped_reason == "gave_up"


def test_run_shell_bounds(tmp_path):
    from leaves.tui import solver as S
    out, code = S._run_shell("echo hello", tmp_path, 5)
    assert code == 0 and "hello" in out
    out, code = S._run_shell("sleep 5", tmp_path, 1)
    assert code == -1 and "killed" in out
    big, code = S._run_shell("python3 -c \"print('a'*20000)\"", tmp_path, 5)
    assert code == 0 and len(big) <= S.RUN_OUTPUT_CHARS + 80 and "truncated" in big


def test_app_solve_tab(vault, monkeypatch):
    monkeypatch.setenv("LEAVES_NO_KEY", "1")
    from leaves.tui import solver as S

    captured = {}

    class FakeSolver:
        def __init__(self, vault, ch, **kw):
            captured["ch"] = ch
            self.result = S.Result(category=S.route(ch.description, ch.category))

        async def solve(self, cb):
            await cb.tool("run", {"cmd": "file chall"})
            await cb.text("Found an overflow.")
            self.result.solved = True
            self.result.flag = "flag{done}"
            self.result.steps = 2
            self.result.stopped_reason = "flag"
            return self.result

    async def go():
        app = _app(vault)
        async with app.run_test(size=(150, 44)) as pilot:
            await pilot.pause()
            monkeypatch.setattr(app, "_make_solver", lambda ch: FakeSolver(vault, ch))
            await pilot.press("5")
            assert app.query_one("#tabs").active == "solve"
            app.query_one("#solve-name").value = "Win Jump"
            app.query_one("#solve-desc").value = "stack buffer overflow"
            await app.query_one("#solve-desc").action_submit()
            await pilot.pause(0.2)
            assert captured["ch"].name == "Win Jump"
            log = str(app.query_one("#solve-log").render() if hasattr(app.query_one("#solve-log"), "render") else "")
            assert not app._solve_busy
            # the routed category and the solved flag made it into the log
            kids = " ".join(str(w.render()) for w in app.query("#solve-log Static") if hasattr(w, "render"))
            assert "pwn" in kids and "flag{done}" in kids

    asyncio.run(go())


def test_ensure_note_patches_frontmatter(tmp_path):
    from leaves.tui import solver as S
    ch = S.Challenge(name="Tiny e", category="crypto", host="h", port=1)
    res = S.Result(category="crypto", solved=True, flag="flag{x}")
    # body with no frontmatter -> synthesized, unverified added, h1 added
    note = S._ensure_note("## Key idea\ncube root", ch, res)
    assert note.startswith("---\n") and "challenge: Tiny e" in note and "category: crypto" in note
    assert "[!warning] Unverified" in note and "solved-by-leaves" in note and "# Tiny e" in note
    # body with its own frontmatter -> kept, tag appended, source filled
    given = '---\nchallenge: "Tiny e"\ncategory: crypto\ntags: [rsa]\n---\n\n## Key idea\nx'
    note2 = S._ensure_note(given, ch, res)
    assert "rsa" in note2 and "solved-by-leaves" in note2 and "h:1" in note2


def test_solver_writeup_and_save(vault, tmp_path):
    from leaves.tui import solver as S
    from leaves.tui.data import parse_note as _pn  # noqa
    ch = S.Challenge(name="Win Jump", category="pwn", description="overflow")
    s = S.Solver(vault, ch)
    s.result.solved = True
    s.result.flag = "flag{pwned}"
    note_md = ('---\nchallenge: "Win Jump"\ncategory: pwn\ntechniques: [ret2win]\ntools: [pwntools]\n---\n\n'
               "## Key idea\nOverflow to win().\n\n## Solve script\n```python\nprint('pwn')\n```")
    client = _FakeClient([_FakeStream([note_md], _msg("end_turn", SimpleNamespace(type="text", text=note_md)))])
    s._client = client
    body = asyncio.run(s.writeup())
    assert "Key idea" in body
    # the writeup turn carries no tools and the writeup system prompt
    call = client.calls[0]
    assert call["tools"] == [] and "writeup" in call["system"].lower()
    out = S.save_writeup(tmp_path, ch, s.result, body)
    assert out == tmp_path / "Writeups" / "pwn" / "win-jump.md" and out.is_file()
    from leaves.notes import parse_note
    n = parse_note(out, tmp_path)
    assert n.challenge == "Win Jump" and n.category == "pwn"
    assert "ret2win" in n.tags and "solved-by-leaves" in n.tags
    assert "[!warning] Unverified" in out.read_text()


class _FakeBrowser:
    def __init__(self):
        self.calls = []
        self.closed = False

    def act(self, action, url=None, selector=None, text=None):
        self.calls.append((action, url, selector, text))
        if action == "goto":
            return f"[{url}] page text"
        if action == "refuseme":
            return "refused: out of scope"
        return "ok"

    def login(self, url, username, password):
        self.login_args = (url, username, password)
        return "submitted login.\n[dashboard]"

    def close(self):
        self.closed = True


def test_run_browse_validation():
    from leaves.tui import browser as B
    fb = _FakeBrowser()
    out, err = B.run_browse(fb, {"action": "goto", "url": "https://ctf.example/x"})
    assert not err and "page text" in out and fb.calls[0][0] == "goto"
    assert B.run_browse(fb, {"action": "nope"})[1]          # bad action
    assert B.run_browse(fb, "not a dict")[1]
    # a refused navigation is surfaced as an error result
    fb2 = _FakeBrowser()
    assert B.run_browse(fb2, {"action": "goto", "url": "https://evil/x"}) is not None


def test_browser_scope_hosts():
    from leaves.tui.browser import PlaywrightBrowser, _host
    b = PlaywrightBrowser(allowed_hosts=["ctf.example", None, ""])
    assert b._in_scope("https://ctf.example/login") and not b._in_scope("https://evil.test/x")
    assert _host("https://a.b/c") == "a.b" and _host(None) == ""
    b2 = PlaywrightBrowser(allowed_hosts=[])      # no allow-list -> unscoped
    assert b2._in_scope("https://anything/x")


def test_solver_browse_tool_and_dispatch(vault, tmp_path):
    from leaves.tui import solver as S
    fb = _FakeBrowser()
    ch = S.Challenge(name="webby", category="web", description="login portal", url="https://ctf.example/")
    s = S.Solver(vault, ch, browser=fb)       # injecting a backend turns the tool on
    assert s.allow_browser
    names = [t["name"] for t in s.tools()]
    assert "browse" in names
    assert "browse" in s.system() and "ctf.example" in s.system()
    out, err, stop = s._dispatch("browse", {"action": "goto", "url": "https://ctf.example/login"})
    assert not err and not stop and "page text" in out and fb.calls[0][0] == "goto"
    # browse disabled when no backend and allow_browser False
    s2 = S.Solver(vault, ch)
    assert "browse" not in [t["name"] for t in s2.tools()]
    assert s2._dispatch("browse", {"action": "read"})[1]


# ------------------------------------------------------------------ campaign


def _tu(name, _id, inp):
    return SimpleNamespace(type="tool_use", id=_id, name=name, input=inp)


def test_enumerate_challenges(vault):
    from leaves.tui import campaign as C
    fb = _FakeBrowser()
    browse = _tu("browse", "b1", {"action": "goto", "url": "https://ctf.example/challenges"})
    report = _tu("report_challenges", "r1", {"challenges": [
        {"name": "Tiny e", "category": "crypto", "description": "rsa e=3", "url": "https://ctf.example/c/1"},
        {"name": "Babystack", "category": "pwn", "description": "overflow"},
    ]})
    client = _FakeClient([
        _FakeStream([], _msg("tool_use", browse)),
        _FakeStream([], _msg("tool_use", report)),
    ])
    refs = asyncio.run(C.enumerate_challenges(client, fb, "https://ctf.example/challenges"))
    assert [r.name for r in refs] == ["Tiny e", "Babystack"]
    assert refs[0].category == "crypto" and refs[0].url.endswith("/c/1")
    assert fb.calls[0][0] == "goto"


def test_campaign_run_end_to_end(vault, tmp_path):
    from leaves.tui import campaign as C
    from leaves.tui import solver as S
    fb = _FakeBrowser()
    report = _tu("report_challenges", "r1", {"challenges": [
        {"name": "Win Jump", "category": "pwn", "description": "overflow", "url": "https://ctf.example/c/1"},
        {"name": "Maze", "category": "rev", "description": "vm"},
    ]})
    client = _FakeClient([_FakeStream([], _msg("tool_use", report))])

    made = []

    class FakeSolver:
        def __init__(self, ch):
            self.challenge = ch
            self.result = S.Result(category=ch.category or "misc")
            made.append(ch.name)

        async def solve(self, cb):
            if self.challenge.name == "Win Jump":
                self.result.solved = True
                self.result.flag = "flag{win}"
                self.result.steps = 3
                self.result.stopped_reason = "flag"
            else:
                self.result.stopped_reason = "gave_up"
            return self.result

        async def writeup(self, cb=None):
            return '---\nchallenge: "Win Jump"\ncategory: pwn\n---\n\n## Key idea\npwned'

    camp = C.Campaign(vault, "https://ctf.example/", "ash", "pw-secret-123",
                      out_dir=tmp_path / "run", save_writeups_dir=tmp_path / "vault",
                      browser=fb, solver_factory=lambda ch: FakeSolver(ch))
    camp._client = client
    result = asyncio.run(camp.run())

    assert fb.login_args == ("https://ctf.example/", "ash", "pw-secret-123")
    assert result.enumerated == 2 and result.solved == 1 and made == ["Win Jump", "Maze"]
    # results.jsonl written in the eval Run shape
    rows = [__import__("json").loads(l) for l in (tmp_path / "run" / "results.jsonl").read_text().splitlines()]
    assert len(rows) == 2 and rows[0]["condition"] == "campaign" and rows[0]["solved"] is True
    # writeup saved for the solve
    assert (tmp_path / "vault" / "Writeups" / "pwn" / "win-jump.md").is_file()
    # the password never went to the model
    blob = __import__("json").dumps([{k: str(v) for k, v in c.items()} for c in client.calls])
    assert "pw-secret-123" not in blob
    assert fb.closed


def test_campaign_login_failure_stops(vault, tmp_path):
    from leaves.tui import campaign as C

    class BadLogin(_FakeBrowser):
        def login(self, url, username, password):
            return "login form not found (user=False, pass=False); the page may use a different form"

    camp = C.Campaign(vault, "https://ctf.example/", "ash", "pw", browser=BadLogin())
    camp._client = _FakeClient([])
    result = asyncio.run(camp.run())
    assert result.enumerated == 0 and "login failed" in result.note
