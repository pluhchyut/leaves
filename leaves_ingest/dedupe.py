"""Crawl state: URLs already handled, exact and near-duplicate text."""
from __future__ import annotations

import hashlib
import re
import sqlite3
import time
from pathlib import Path


def normalize(text: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[^\w\s]", " ", text.lower())).strip()


def sha(text: str) -> str:
    return hashlib.sha256(normalize(text).encode()).hexdigest()


def simhash(text: str, bits: int = 64) -> int:
    words = normalize(text).split()
    shingles = [" ".join(words[i:i + 3]) for i in range(max(1, len(words) - 2))]
    v = [0] * bits
    for sh in shingles:
        h = int.from_bytes(hashlib.blake2b(sh.encode(), digest_size=8).digest(), "big")
        for i in range(bits):
            v[i] += 1 if (h >> i) & 1 else -1
    return sum(1 << i for i in range(bits) if v[i] > 0)


def hamming(a: int, b: int) -> int:
    return bin(a ^ b).count("1")


class State:
    def __init__(self, path: str | Path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path))
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS urls (url TEXT PRIMARY KEY, status TEXT, reason TEXT, ts REAL);
            CREATE TABLE IF NOT EXISTS texts (sha TEXT PRIMARY KEY, simhash TEXT, url TEXT);
            CREATE TABLE IF NOT EXISTS notes (key TEXT PRIMARY KEY, path TEXT, url TEXT);
        """)
        self._simhashes = [(int(s), u) for s, u in self.db.execute("SELECT simhash, url FROM texts")]

    def seen_url(self, url: str) -> bool:
        return self.db.execute("SELECT 1 FROM urls WHERE url=?", (url,)).fetchone() is not None

    def mark_url(self, url: str, status: str, reason: str = "") -> None:
        self.db.execute("INSERT OR REPLACE INTO urls VALUES (?,?,?,?)", (url, status, reason, time.time()))
        self.db.commit()

    def duplicate_of(self, text: str, max_bits: int) -> str | None:
        row = self.db.execute("SELECT url FROM texts WHERE sha=?", (sha(text),)).fetchone()
        if row:
            return row[0]
        h = simhash(text)
        for other, url in self._simhashes:
            if hamming(h, other) <= max_bits:
                return url
        return None

    def add_text(self, text: str, url: str) -> None:
        h = simhash(text)
        self.db.execute("INSERT OR IGNORE INTO texts VALUES (?,?,?)", (sha(text), str(h), url))
        self.db.commit()
        self._simhashes.append((h, url))

    def note_exists(self, key: str) -> str | None:
        row = self.db.execute("SELECT url FROM notes WHERE key=?", (key,)).fetchone()
        return row[0] if row else None

    def add_note(self, key: str, path: str, url: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO notes VALUES (?,?,?)", (key, path, url))
        self.db.commit()

    def stats(self) -> dict[str, int]:
        return dict(self.db.execute("SELECT status, COUNT(*) FROM urls GROUP BY status").fetchall())
