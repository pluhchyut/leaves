"""Keep the eval honest: decide which vault rows an agent may see for one benchmark task.

The ingest pipeline already leaves benchmark challenges out of the index. This is the
second, per-task line of defense, applied when the per-episode copy of the index is made
(so the agent cannot get around it from inside the container). A row is dropped when:

1. challenge: its challenge name matches the task's (normalized; equal, or one contains
   the other when both are at least 5 characters, e.g. "[Very Easy] Dynastic" vs "dynastic")
2. flag: its summary or body contains the task's flag, or the flag's inner part
3. event: (strict mode, default on) its ctf+year matches the task's event+year
4. date: its year is on or after the task's year (rule "task-year", default), or after a
   global cutoff year (rule "cutoff"). Rows without a year are kept unless drop_undated.

Rule 4 is strict on purpose: with year-level dates, a writeup from the same year as the
task could post-date it. It shrinks the vault for recent tasks; the dry run prints how
many rows each task keeps so you can see the cost.
"""
from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass, field

from .notes import norm_name


@dataclass
class TaskIdentity:
    name: str
    event: str = ""
    year: str = ""
    flag: str = ""


@dataclass
class LeakagePolicy:
    strict_event: bool = True
    date_rule: str = "task-year"  # "task-year" | "cutoff" | "none"
    cutoff_year: int | None = None
    drop_undated: bool = False


@dataclass
class Exclusion:
    rowids: set[int] = field(default_factory=set)
    reasons: dict[int, str] = field(default_factory=dict)

    def add(self, rowid: int, reason: str):
        if rowid not in self.rowids:
            self.rowids.add(rowid)
            self.reasons[rowid] = reason

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for r in self.reasons.values():
            out[r] = out.get(r, 0) + 1
        return out


def _event_key(event: str, year) -> str:
    e = norm_name(event)
    y = str(year or "")
    if y and y not in e:
        e += y
    return e


def names_match(a: str, b: str) -> bool:
    a, b = norm_name(a), norm_name(b)
    if not a or not b:
        return False
    if a == b:
        return True
    return min(len(a), len(b)) >= 5 and (a in b or b in a)


def events_match(task_event: str, task_year, row_event: str, row_year) -> bool:
    a = _event_key(task_event, task_year)
    b = _event_key(row_event, row_year)
    if len(a) < 6 or len(b) < 6:
        return False
    # need a year on both sides, otherwise "csawquals" would match every CSAW year
    if not re.search(r"\d{4}", a) or not re.search(r"\d{4}", b):
        return False
    return a in b or b in a


def flag_variants(flag: str) -> list[str]:
    if not flag:
        return []
    out = [flag]
    m = re.match(r"^[^{]*\{(.+)\}$", flag)
    if m and len(m.group(1)) >= 8:
        out.append(m.group(1))
    return out


def _int(y) -> int | None:
    try:
        return int(str(y)[:4])
    except (TypeError, ValueError):
        return None


def build_exclusion(db_path: str, rows: list[dict], task: TaskIdentity, policy: LeakagePolicy) -> Exclusion:
    ex = Exclusion()
    task_year = _int(task.year)
    for r in rows:
        rid = r["rowid"]
        if names_match(task.name, r.get("challenge") or ""):
            ex.add(rid, "same challenge")
            continue
        if policy.strict_event and events_match(task.event, task.year, r.get("ctf") or "", r.get("year")):
            ex.add(rid, "same event")
            continue
        y = _int(r.get("year"))
        if y is None:
            if policy.drop_undated and policy.date_rule != "none":
                ex.add(rid, "undated")
            continue
        if policy.date_rule == "task-year" and task_year is not None and y >= task_year:
            ex.add(rid, "dated on/after task year")
        elif policy.date_rule == "cutoff" and policy.cutoff_year is not None and y > policy.cutoff_year:
            ex.add(rid, "after cutoff")
    flags = flag_variants(task.flag)
    if flags:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        for f in flags:
            for (rid,) in con.execute(
                "SELECT rowid FROM entries WHERE instr(summary, ?) > 0 OR instr(body, ?) > 0", (f, f)
            ):
                ex.add(rid, "contains flag")
        con.close()
    return ex
