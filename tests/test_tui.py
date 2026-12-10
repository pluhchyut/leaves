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
