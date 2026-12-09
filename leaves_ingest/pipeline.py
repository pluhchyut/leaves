"""Glue: sources -> filters -> Claude -> contamination check -> vault."""
from __future__ import annotations

import logging
from collections import Counter
from pathlib import Path

from .benchmarks import BenchmarkGuard
from .dedupe import State
from .extract import word_count
from .llm import Refused
from .models import RawWriteup
from .vault import note_key, write_note

log = logging.getLogger(__name__)


class Pipeline:
    def __init__(self, cfg: dict, state: State, guard: BenchmarkGuard, note_writer, dry_run: bool = False):
        self.cfg = cfg
        self.state = state
        self.guard = guard
        self.note_writer = note_writer
        self.dry_run = dry_run
        self.vault = Path(cfg["vault_dir"])
        self.counts: Counter = Counter()

    def _after_cutoff(self, year: str) -> bool:
        """Eval split rule: the vault only holds material from before the cutoff.
        GUESS: we usually only know the year, so the cutoff year itself and unknown
        years are excluded too (conservative)."""
        cutoff = self.cfg.get("cutoff_date")
        if not cutoff:
            return False
        if not str(year).isdigit():
            return True
        return int(year) >= int(str(cutoff)[:4])

    def _skip(self, w: RawWriteup, reason: str) -> None:
        self.counts[f"skip:{reason.split(':')[0]}"] += 1
        log.info("skip %s (%s)", w.url, reason)
        if not self.dry_run:
            self.state.mark_url(w.url, "skipped", reason)

    def process(self, w: RawWriteup) -> list[Path]:
        if not w.text:
            self._skip(w, "fetch_failed_or_robots")
            return []
        words = word_count(w.text)
        if words < self.cfg["min_words"]:
            self._skip(w, f"too_short:{words}")
            return []
        if len(w.text) > self.cfg["max_chars"]:
            self._skip(w, f"too_long:{len(w.text)}")
            return []
        if self.cfg.get("skip_if_ai_train_no") and w.content_signal.get("ai-train") == "no":
            self._skip(w, "content_signal_ai_train_no")
            return []
        dup = self.state.duplicate_of(w.text, self.cfg["near_duplicate_bits"])
        if dup:
            self._skip(w, f"duplicate_of:{dup}")
            return []
        # cheap contamination checks before spending tokens
        hit = self.guard.match(w.event, w.year, w.challenge) or self.guard.mentioned_in(w.text, w.event, w.url)
        if hit:
            self._skip(w, f"benchmark:{hit.benchmark}:{hit.event} {hit.year}/{hit.challenge}")
            return []
        if w.year and self._after_cutoff(w.year):
            self._skip(w, f"after_cutoff:{w.year}")
            return []
        if self.dry_run:
            self.counts["would_send_to_llm"] += 1
            log.info("dry-run: would process %s (%d words)", w.url, words)
            return []

        try:
            out = self.note_writer(w.text, {"event": w.event, "year": w.year, "challenge": w.challenge,
                                            "tags": ", ".join(w.tags), "url": w.url})
        except Refused as e:
            self._skip(w, f"llm_refused:{e}")
            return []
        except Exception as e:  # noqa: BLE001 - one bad page must not stop the crawl
            log.exception("LLM step failed for %s", w.url)
            self.counts["error"] += 1
            self.state.mark_url(w.url, "error", str(e)[:300])
            return []

        if not out.get("is_ctf_writeup") or not out.get("challenges"):
            self._skip(w, "not_a_writeup")
            return []
        event = out.get("ctf") or w.event
        year = out.get("year") or w.year
        paths = []
        for ch in out["challenges"]:
            hit = self.guard.match(event, year, ch["challenge"]) or self.guard.match(w.event, w.year, ch["challenge"])
            if hit:
                self.counts["skip:benchmark"] += 1
                log.info("drop %s / %s: benchmark %s", w.url, ch["challenge"], hit.benchmark)
                continue
            if self._after_cutoff(year):
                self.counts["skip:after_cutoff"] += 1
                log.info("drop %s / %s: year %r not before cutoff", w.url, ch["challenge"], year)
                continue
            key = note_key(event, year, ch["challenge"])
            # GUESS: a second writeup of the same challenge is kept (different solvers find
            # different routes) but only if its text is not a near-duplicate, checked above.
            p = write_note(self.vault, ch, event, year, w)
            self.state.add_note(key, str(p), w.url)
            paths.append(p)
            self.counts["notes"] += 1
        self.state.add_text(w.text, w.url)
        self.state.mark_url(w.url, "done" if paths else "skipped", "" if paths else "all_challenges_excluded")
        return paths

    def run(self, writeups) -> Counter:
        for w in writeups:
            self.process(w)
        return self.counts
