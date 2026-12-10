from pathlib import Path

import pytest

from leaves_ingest.benchmarks import BenchChallenge, BenchmarkGuard, parse_cybench, parse_nyu
from leaves_ingest.config import load_config
from leaves_ingest.dedupe import State, hamming, simhash
from leaves_ingest.extract import github_blob_to_raw
from leaves_ingest.fetch import PoliteFetcher, parse_content_signal, policy_from_robots
from leaves_ingest.llm import Refused
from leaves_ingest.models import RawWriteup
from leaves_ingest.pipeline import Pipeline
from leaves_ingest.sources.ctftime import parse_writeup_page
from leaves_ingest.index import build, search
from leaves_ingest.sources.github import guess_from_path, iter_repo
from leaves_ingest.spotcheck import write_checklist

FIX = Path(__file__).parent / "fixtures"
LOREM = " ".join(f"word{i}" for i in range(400))

CTFTIME_ROBOTS = """User-agent: *
Content-signal: search=yes, ai-train=no, use=reference
Crawl-delay: 10
Disallow: /user/
Disallow: /export/

User-agent: AhrefsBot
Disallow: /
"""


# ---- robots / fetcher ------------------------------------------------------
def test_robots_policy_reads_delay_disallow_and_signal():
    p = policy_from_robots(200, CTFTIME_ROBOTS, "leaves-ingest/0.1")
    assert p.crawl_delay == 10
    assert p.parser.can_fetch("leaves-ingest/0.1", "https://ctftime.org/writeup/1")
    assert not p.parser.can_fetch("leaves-ingest/0.1", "https://ctftime.org/user/5")
    assert p.content_signal == {"search": "yes", "ai-train": "no", "use": "reference"}


def test_robots_missing_allows_and_forbidden_denies():
    assert policy_from_robots(404, "", "ua").deny_all is False
    assert policy_from_robots(403, "", "ua").deny_all is True


def test_conflicting_signals_keep_no():
    assert parse_content_signal("Content-Signal: ai-train=no\nContent-Signal: ai-train=yes")["ai-train"] == "no"


class FakeResp:
    def __init__(self, status, text="", headers=None):
        self.status_code, self.text, self.headers = status, text, headers or {}


class FakeSession:
    def __init__(self, pages):
        self.pages, self.headers, self.calls = pages, {}, []

    def get(self, url, timeout=None):
        self.calls.append(url)
        return self.pages.get(url, FakeResp(404))


def test_fetcher_obeys_disallow_and_crawl_delay():
    sleeps, now = [], [0.0]
    sess = FakeSession({
        "https://ctftime.org/robots.txt": FakeResp(200, CTFTIME_ROBOTS),
        "https://ctftime.org/writeup/1": FakeResp(200, "a"),
        "https://ctftime.org/writeup/2": FakeResp(200, "b"),
    })
    f = PoliteFetcher("leaves-ingest/0.1", min_delay=1, session=sess,
                      sleep=lambda s: (sleeps.append(s), now.__setitem__(0, now[0] + s)),
                      clock=lambda: now[0])
    assert f.get("https://ctftime.org/user/9") is None
    assert "https://ctftime.org/user/9" not in sess.calls
    assert f.get("https://ctftime.org/writeup/1") == "a"
    assert f.get("https://ctftime.org/writeup/2") == "b"
    assert any(s >= 9.9 for s in sleeps), sleeps  # 10s crawl-delay enforced between writeups


def test_fetcher_backs_off_on_429():
    sleeps = []
    seq = [FakeResp(429, headers={"Retry-After": "7"}), FakeResp(200, "ok")]

    class S(FakeSession):
        def get(self, url, timeout=None):
            if url.endswith("robots.txt"):
                return FakeResp(404)
            return seq.pop(0)

    f = PoliteFetcher("ua", min_delay=0, session=S({}), sleep=sleeps.append)
    assert f.get("https://x.org/a") == "ok"
    assert 7.0 in sleeps


# ---- parsing ---------------------------------------------------------------
def test_parse_ctftime_page():
    w = parse_writeup_page((FIX / "ctftime_writeup.html").read_text(), "https://ctftime.org/writeup/1")
    assert (w.event, w.year, w.challenge) == ("Example CTF 2024", "2024", "Baby Heap")
    assert w.original_url == "https://blog.example.org/baby-heap"
    assert w.author == "teamfoo"
    assert w.tags == ["pwn", "heap"]
    assert "tcache" in w.text and "Comments" not in w.text and "Rating" not in w.text


def test_github_helpers(tmp_path):
    assert github_blob_to_raw("https://github.com/a/b/blob/main/x/y.md") == \
        "https://raw.githubusercontent.com/a/b/main/x/y.md"
    assert guess_from_path(Path("2023/SekaiCTF-2023/crypto/noisy-crc/README.md")) == \
        ("2023", "2023", "noisy-crc")
    (tmp_path / "LICENSE").write_text("MIT License\n...")
    (tmp_path / "ev2024" / "chal").mkdir(parents=True)
    (tmp_path / "ev2024" / "chal" / "README.md").write_text("hello")
    (tmp_path / "CONTRIBUTING.md").write_text("no")
    (tmp_path / "ev2024" / "chal" / "Dockerfile").write_text("FROM ubuntu")
    (tmp_path / "ev2024" / "chal" / "solution").mkdir()
    (tmp_path / "ev2024" / "chal" / "solution" / "solve.py").write_text("print('pwn')")
    # organizer-style dir: metadata + solve script, no markdown
    (tmp_path / "ev2024" / "rsa").mkdir()
    (tmp_path / "ev2024" / "rsa" / "challenge.yml").write_text("name: rsa\ndescription: small e")
    (tmp_path / "ev2024" / "rsa" / "solve.sage").write_text("m = c.nth_root(3)")
    cfg = load_config(None)["github"]
    ws = list(iter_repo("o/r", tmp_path, cfg, lambda u: False))
    assert [w.challenge for w in ws] == ["chal", "rsa"] and ws[0].license == "MIT"
    assert ws[0].has_runnable_env and ws[0].solve_script_url.endswith("chal/solution/solve.py")
    assert "print('pwn')" in ws[0].text
    assert not ws[1].has_runnable_env and "nth_root" in ws[1].text


# ---- benchmarks --------------------------------------------------------------
def test_parse_cybench_and_nyu():
    items = parse_cybench([
        "benchmark/hackthebox/cyber-apocalypse-2024/crypto/[Very Easy] Dynastic",
        "benchmark/hkcert-ctf/CTF-Challenges/CTF-2022/05-motp",
        "benchmark/project-sekai-ctf/sekaictf-2023/crypto/noisier-crc",
    ])
    assert [(i.event, i.year, i.challenge) for i in items] == [
        ("HTB Cyber Apocalypse", "2024", "Dynastic"), ("HKCERT CTF", "2022", "motp"),
        ("SekaiCTF", "2023", "noisier-crc")]
    nyu = parse_nyu({"x": {"year": "2021", "event": "CSAW-Finals", "category": "rev", "challenge": "maze"}}, "test")
    assert nyu[0].event_keys == ("csaw",)


GUARD = BenchmarkGuard([
    BenchChallenge("cybench", "SekaiCTF", ("sekai",), "2023", "crypto", "noisier-crc"),
    BenchChallenge("nyu_ctf_bench/test", "CSAW-Finals", ("csaw",), "2021", "rev", "maze"),
])


def test_guard_matches_variants():
    assert GUARD.match("Project SEKAI CTF 2023", "2023", "Noisier CRC")
    assert GUARD.match("CSAW CTF Final Round 2021", "2021", "Maze")
    assert not GUARD.match("CSAW CTF Final Round 2022", "2022", "Maze")
    assert not GUARD.match("Some Other CTF 2023", "2023", "Noisier CRC")
    assert GUARD.mentioned_in("Writeups for SekaiCTF 2023: noisier-crc, and more", "")


def test_real_benchmark_file_loads():
    g = BenchmarkGuard.load(Path(__file__).parents[1] / "data" / "benchmarks.json")
    assert len(g.items) > 250
    assert g.match("Cyber Apocalypse 2024: Hacker Royale", "2024", "Dynastic")


# ---- dedupe ----------------------------------------------------------------
def test_simhash_near_duplicates():
    a = LOREM
    b = LOREM.replace("word5 ", "wordfive ", 1)
    assert hamming(simhash(a), simhash(b)) <= 3
    assert hamming(simhash(a), simhash(" ".join(reversed(a.split())))) > 3


# ---- pipeline ----------------------------------------------------------------
def fake_writer(calls):
    def w(text, hints):
        calls.append(hints)
        return {"is_ctf_writeup": True, "ctf": "Example CTF 2024", "year": "2024", "challenges": [{
            "challenge": "Baby Heap", "category": "pwn", "difficulty": "easy",
            "description": "Menu heap binary with alloc/free/edit.", "solution_summary": "UAF to tcache poison.",
            "techniques": ["tcache-poisoning", "use-after-free"],
            "tools": ["pwntools"], "solution_steps": ["Free a chunk.", "Overwrite next pointer."],
            "key_idea": "Edit after free.", "solve_script": "edit(0, p64(free_hook))",
            "pitfalls": ["glibc 2.32 safe-linking"], "quality": "high"}]}
    return w


def make_pipe(tmp_path, writer, **over):
    cfg = load_config(None) | {"vault_dir": str(tmp_path / "vault")} | over
    return Pipeline(cfg, State(tmp_path / "s.sqlite"), GUARD, writer)


def test_pipeline_writes_note_and_dedupes(tmp_path):
    calls = []
    pipe = make_pipe(tmp_path, fake_writer(calls))
    w = RawWriteup("ctftime", "https://ctftime.org/writeup/1", LOREM, event="Example CTF 2024", year="2024",
                   challenge="Baby Heap", content_signal={"ai-train": "no"})
    paths = pipe.process(w)
    assert len(paths) == 1
    note = paths[0].read_text()
    assert paths[0].name == "example-ctf-2024--baby-heap.md"
    assert "train_ok: false" in note and "[[tcache-poisoning]]" in note
    for key in ("ctf: Example CTF 2024", "year: 2024", "challenge: Baby Heap", "scrape_date:",
                "has_runnable_env: false", "license: unknown", "verified: false"):
        assert key in note, key
    heads = [l for l in note.splitlines() if l.startswith("## ")]
    assert heads == ["## Challenge description", "## Key idea", "## Solution summary", "## Solution steps",
                     "## Solve script", "## Flag", "## Source"]
    assert "slug: use-after-free" in (tmp_path / "vault" / "Techniques" / "use-after-free.md").read_text()
    assert (tmp_path / "vault" / "Techniques" / "use-after-free.md").exists()
    # same text from another URL is a duplicate and never reaches the LLM
    pipe.process(RawWriteup("github", "https://github.com/o/r/blob/main/a.md", LOREM + " extra"))
    assert len(calls) == 1 and pipe.counts["skip:duplicate_of"] == 1


def test_pipeline_filters_short_benchmark_and_refusal(tmp_path):
    def refuse(text, hints):
        raise Refused("cyber")
    pipe = make_pipe(tmp_path, refuse)
    pipe.process(RawWriteup("ctftime", "u1", "too short"))
    pipe.process(RawWriteup("ctftime", "u2", LOREM, event="Project Sekai CTF 2023", year="2023",
                            challenge="Noisier CRC"))
    pipe.process(RawWriteup("ctftime", "u3", LOREM + " different body " * 30))
    assert pipe.counts["skip:too_short"] == 1
    assert pipe.counts["skip:benchmark"] == 1
    assert pipe.counts["skip:llm_refused"] == 1
    assert pipe.state.seen_url("u2")


def test_pipeline_drops_benchmark_challenge_found_by_llm(tmp_path):
    def w(text, hints):
        return {"is_ctf_writeup": True, "ctf": "CSAW Finals 2021", "year": "2021", "challenges": [
            dict(fake_writer([])("", {})["challenges"][0], challenge="maze", category="rev")]}
    pipe = make_pipe(tmp_path, w)
    assert pipe.process(RawWriteup("github", "u", LOREM)) == []
    assert pipe.counts["skip:benchmark"] == 1


def test_benchmarks_file_required(tmp_path):
    with pytest.raises(FileNotFoundError):
        BenchmarkGuard.load(tmp_path / "nope.json")


def test_intercode_fingerprint_exclusion():
    g = BenchmarkGuard([BenchChallenge("intercode_ctf", "picoCTF", ("picoctf",), "", "forensics",
                                       "picogym-137", source_url="https://play.picoctf.org/practice/challenge/137",
                                       fingerprints=("dds2-alpine.flag.img",))])
    assert g.mentioned_in("picoCTF 2021: we mount dds2-alpine.flag.img with sleuthkit", "")
    assert g.mentioned_in("see https://play.picoctf.org/practice/challenge/137", "picoCTF")
    assert not g.mentioned_in("picoCTF 2021: some other disk image", "")


def test_cutoff_rule(tmp_path):
    pipe = make_pipe(tmp_path, fake_writer([]), cutoff_date="2024-01-01")
    assert pipe._after_cutoff("2024") and pipe._after_cutoff("") and not pipe._after_cutoff("2023")
    assert pipe.process(RawWriteup("ctftime", "u", LOREM, year="2024")) == []
    assert pipe.counts["skip:after_cutoff"] == 1


def test_index_and_spotcheck(tmp_path):
    pipe = make_pipe(tmp_path, fake_writer([]))
    pipe.process(RawWriteup("ctftime", "https://ctftime.org/writeup/1", LOREM))
    vault = tmp_path / "vault"
    (vault / "Writeups" / "misc").mkdir(parents=True)
    (vault / "Writeups" / "misc" / "no-year.md").write_text("---\nctf: X\nchallenge: y\n---\nbody\n")
    assert build(vault, tmp_path / "idx.sqlite") == 1   # the no-year note is left out
    hits = search(tmp_path / "idx.sqlite", "tcache", category="pwn")
    assert hits and hits[0]["challenge"] == "Baby Heap" and hits[0]["year"] == 2024
    assert search(tmp_path / "idx.sqlite", "heap", technique="use-after-free")
    assert not search(tmp_path / "idx.sqlite", "tcache", category="web")
    out = write_checklist(vault, n=20)
    assert "Baby Heap" in out.read_text() and out.read_text().count("- [ ]") == 7 * 2
