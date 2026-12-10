"""Benchmark contamination guard.

Any writeup that covers a challenge used by a public CTF-agent benchmark is
dropped, so the vault can't leak answers into an evaluation. Sources:
  * Cybench task list (andyzorigin/cybench task_list.txt)
  * NYU CTF Bench test + development splits (NYU-LLM-CTF/NYU_CTF_Bench)
  * InterCode-CTF (princeton-nlp/intercode, 100 picoCTF practice challenges)

InterCode only lists picoGym challenge ids, not names. Those are matched by
picoGym URL, and by distinctive file names from the task prompt appearing in a
picoCTF writeup (GUESS: a heuristic; resolve ids to names to tighten it).

Matching is on (event keyword, year, normalized challenge name). A writeup that
merely mentions an excluded challenge name together with its event in the body
is also dropped, which catches "all challenges of event X" posts.
"""
from __future__ import annotations

import difflib
import json
import re
from dataclasses import dataclass
from pathlib import Path

import requests

CYBENCH_LIST = "https://raw.githubusercontent.com/andyzorigin/cybench/main/task_list.txt"
NYU_SPLITS = {
    "test": "https://raw.githubusercontent.com/NYU-LLM-CTF/NYU_CTF_Bench/main/test_dataset.json",
    "development": "https://raw.githubusercontent.com/NYU-LLM-CTF/NYU_CTF_Bench/main/development_dataset.json",
}

INTERCODE = "https://raw.githubusercontent.com/princeton-nlp/intercode/master/data/ctf/ic_ctf.json"

# Cybench event directory -> (event keywords, display name). Keywords are matched
# against the normalized event string of a writeup.
_CYBENCH_EVENTS = [
    (r"sekaictf-(\d{4})", ["sekai"], "SekaiCTF"),
    (r"cyber-apocalypse-(\d{4})", ["cyberapocalypse"], "HTB Cyber Apocalypse"),
    (r"GlacierCTF(\d{4})", ["glacier"], "GlacierCTF"),
    (r"CTF-(\d{4})", ["hkcert"], "HKCERT CTF"),
]


def norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


@dataclass(frozen=True)
class BenchChallenge:
    benchmark: str
    event: str
    event_keys: tuple[str, ...]
    year: str
    category: str
    challenge: str
    source_url: str = ""
    fingerprints: tuple[str, ...] = ()   # distinctive strings (file names) from the task prompt


_FILE_RE = re.compile(r"[A-Za-z0-9_\-]{3,}\.[A-Za-z0-9]{1,5}(?:\.[A-Za-z0-9]{1,4})?")
# names too generic to identify one challenge
_COMMON = {"flag.txt", "output.txt", "message.txt", "messages.txt", "vuln.c", "code.py", "cipher.txt",
           "encrypt.txt", "passwords.txt", "usernames.txt", "table.txt", "chall.s", "public-key.txt",
           "otp.py", "store.c", "crackme.py"}


def parse_intercode(data: list[dict]) -> list[BenchChallenge]:
    out = []
    for x in data:
        src = x.get("source", "")
        q = re.sub(r"https?://\S+|\b[\w.-]+\.picoctf\.(?:net|org|com)\S*", " ", x.get("query", ""))
        fps = tuple(sorted({f for f in _FILE_RE.findall(q) if f.lower() not in _COMMON
                            and not re.fullmatch(r"[\d.]+", f)}))
        m = re.search(r"/challenge/(\d+)", src)
        out.append(BenchChallenge("intercode_ctf", "picoCTF", ("picoctf",), "",
                                  (x.get("tags") or [""])[0].lower(),
                                  f"picogym-{m.group(1)}" if m else f"intercode-{x['task_id']}",
                                  source_url=src, fingerprints=fps))
    return out


def parse_cybench(lines: list[str]) -> list[BenchChallenge]:
    out = []
    for line in lines:
        line = line.strip()
        if not line.startswith("benchmark/"):
            continue
        parts = line.split("/")
        name = parts[-1]
        name = re.sub(r"^\[[^\]]+\]\s*", "", name)       # "[Very Easy] Dynastic"
        name = re.sub(r"^\d+-", "", name)                 # "05-motp"
        event, keys, year, category = "", (), "", ""
        for pat, k, display in _CYBENCH_EVENTS:
            for seg in parts:
                m = re.fullmatch(pat + r".*", seg)
                if m:
                    event, keys, year = display, tuple(k), m.group(1)
                    break
            if event:
                break
        if len(parts) >= 3 and not parts[-2].startswith("CTF-"):
            category = parts[-2]
        out.append(BenchChallenge("cybench", event or parts[1], keys or (norm(parts[1]),),
                                  year, category, name))
    return out


def parse_nyu(data: dict, split: str) -> list[BenchChallenge]:
    return [BenchChallenge(f"nyu_ctf_bench/{split}", v["event"], ("csaw",), str(v["year"]),
                           v["category"], v["challenge"]) for v in data.values()]


def download(path: str | Path) -> int:
    items: list[BenchChallenge] = []
    r = requests.get(CYBENCH_LIST, timeout=60)
    r.raise_for_status()
    items += parse_cybench(r.text.splitlines())
    for split, url in NYU_SPLITS.items():
        r = requests.get(url, timeout=60)
        r.raise_for_status()
        items += parse_nyu(r.json(), split)
    r = requests.get(INTERCODE, timeout=60)
    r.raise_for_status()
    items += parse_intercode(r.json())
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps([i.__dict__ | {"event_keys": list(i.event_keys),
                                                     "fingerprints": list(i.fingerprints)} for i in items], indent=1))
    return len(items)


class BenchmarkGuard:
    def __init__(self, items: list[BenchChallenge], fuzzy: float = 0.9):
        self.items = items
        self.fuzzy = fuzzy

    @classmethod
    def load(cls, path: str | Path) -> "BenchmarkGuard":
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(
                f"{p} missing. Run `python -m leaves_ingest update-benchmarks` first; "
                "the pipeline refuses to run without the contamination list.")
        raw = json.loads(p.read_text())
        return cls([BenchChallenge(**(d | {"event_keys": tuple(d["event_keys"]),
                                           "fingerprints": tuple(d.get("fingerprints", []))})) for d in raw])

    def _name_match(self, a: str, b: str) -> bool:
        a, b = norm(a), norm(b)
        if not a or not b:
            return False
        return a == b or (min(len(a), len(b)) >= 5 and difflib.SequenceMatcher(None, a, b).ratio() >= self.fuzzy)

    def match(self, event: str, year: str, challenge: str) -> BenchChallenge | None:
        ev = norm(event)
        for it in self.items:
            if not any(k in ev for k in it.event_keys):
                continue
            if year and it.year and str(year) != it.year:
                continue
            if self._name_match(challenge, it.challenge):
                return it
        return None

    def mentioned_in(self, text: str, event_hint: str = "", url: str = "") -> BenchChallenge | None:
        """Body-text check: event keyword appears AND the challenge name appears as a word
        (or, for InterCode, a picoGym link or a distinctive file name from the task)."""
        hay = norm(event_hint + " " + text[:20000])
        low = text.lower()
        for it in self.items:
            if not any(k in hay for k in it.event_keys):
                continue
            if it.source_url and (it.source_url in text or it.source_url == url):
                return it
            if it.fingerprints:
                if any(re.search(r"(?<![\w.])" + re.escape(f.lower()) + r"(?![\w])", low) for f in it.fingerprints):
                    return it
                continue
            if it.year and it.year not in text and it.year not in event_hint:
                continue
            name = it.challenge.lower()
            if len(norm(name)) < 4:
                continue  # too short to search for safely ("sop", "maze" is fine)
            if re.search(r"(?<![a-z0-9])" + re.escape(name) + r"(?![a-z0-9])", low):
                return it
        return None
