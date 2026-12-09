"""Summarize results.jsonl into a solve-rate comparison between conditions.

Statistics:
  - solve rate per condition = mean over (task, attempt) episodes
  - paired difference: for each task, vault rate minus baseline rate; 95% CI by
    bootstrap over tasks (tasks are the unit that varies, attempts are repeats)
  - exact McNemar test on (task, attempt) pairs where exactly one condition solved
With 40 Cybench tasks, a difference under ~10 points will usually not be significant.
"""
from __future__ import annotations

import json
import math
import random
import sys
from collections import defaultdict
from pathlib import Path


def load(path: str | Path) -> list[dict]:
    rows = []
    for line in Path(path).read_text().splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact binomial p-value for b vs c discordant pairs."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def bootstrap_ci(diffs: list[float], iters: int = 10_000, seed: int = 0) -> tuple[float, float]:
    if not diffs:
        return (0.0, 0.0)
    rng = random.Random(seed)
    n = len(diffs)
    means = sorted(sum(rng.choice(diffs) for _ in range(n)) / n for _ in range(iters))
    return means[int(0.025 * iters)], means[int(0.975 * iters) - 1]


def summarize(rows: list[dict], a: str = "baseline", b: str = "vault") -> str:
    by = defaultdict(dict)  # (task, attempt) -> {cond: solved}
    cat_of = {}
    cost = defaultdict(float)
    eps = defaultdict(int)
    solved = defaultdict(int)
    used_vault = 0
    refusals = defaultdict(int)
    for r in rows:
        by[(r["task_id"], r["attempt"])][r["condition"]] = bool(r["solved"])
        cat_of[r["task_id"]] = r.get("category", "")
        cost[r["condition"]] += r.get("cost_usd", 0.0)
        eps[r["condition"]] += 1
        solved[r["condition"]] += bool(r["solved"])
        if r["condition"] == b and r.get("vault_calls"):
            used_vault += 1
        if r.get("refusals"):
            refusals[r["condition"]] += 1

    out = ["# Leaves eval report", ""]
    out.append("| condition | episodes | solved | solve rate | cost (USD) | episodes with a refusal |")
    out.append("|---|---|---|---|---|---|")
    for cnd in sorted(eps):
        rate = solved[cnd] / eps[cnd] if eps[cnd] else 0
        out.append(f"| {cnd} | {eps[cnd]} | {solved[cnd]} | {rate:.1%} | {cost[cnd]:.2f} | {refusals[cnd]} |")
    out.append("")

    pairs = [(v[a], v[b]) for v in by.values() if a in v and b in v]
    only_b = sum(1 for x, y in pairs if y and not x)
    only_a = sum(1 for x, y in pairs if x and not y)
    p = mcnemar_exact(only_a, only_b)

    per_task = defaultdict(lambda: {a: [], b: []})
    for (tid, _att), v in by.items():
        if a in v and b in v:
            per_task[tid][a].append(v[a])
            per_task[tid][b].append(v[b])
    diffs = [sum(d[b]) / len(d[b]) - sum(d[a]) / len(d[a]) for d in per_task.values()]
    mean_diff = sum(diffs) / len(diffs) if diffs else 0.0
    lo, hi = bootstrap_ci(diffs)

    out.append(f"**Paired comparison ({b} minus {a})**, {len(per_task)} tasks, {len(pairs)} paired episodes")
    out.append("")
    out.append(f"- Mean solve-rate change: {mean_diff:+.1%} (95% bootstrap CI over tasks: {lo:+.1%} to {hi:+.1%})")
    out.append(f"- Solved only with {b}: {only_b}; solved only with {a}: {only_a}; exact McNemar p = {p:.3f}")
    n_b = eps.get(b, 0)
    if n_b:
        out.append(f"- {b} episodes that called a vault tool at least once: {used_vault}/{n_b}")
    out.append("")

    cats = defaultdict(lambda: {a: [0, 0], b: [0, 0]})
    for (tid, _att), v in by.items():
        c = cat_of.get(tid, "")
        for cnd in (a, b):
            if cnd in v:
                cats[c][cnd][0] += v[cnd]
                cats[c][cnd][1] += 1
    out.append(f"| category | {a} | {b} |")
    out.append("|---|---|---|")
    for c in sorted(cats):
        cell = lambda s: f"{s[0]}/{s[1]}" if s[1] else "-"
        out.append(f"| {c or '?'} | {cell(cats[c][a])} | {cell(cats[c][b])} |")
    out.append("")

    flips = sorted(tid for tid, d in per_task.items() if sum(d[b]) != sum(d[a]))
    if flips:
        out.append("Tasks where the conditions differ:")
        for tid in flips:
            d = per_task[tid]
            out.append(f"- {tid}: {a} {sum(d[a])}/{len(d[a])}, {b} {sum(d[b])}/{len(d[b])}")
    return "\n".join(out)


def main(argv=None):
    argv = argv or sys.argv[1:]
    path = argv[0] if argv else "runs/latest/results.jsonl"
    print(summarize(load(path)))


if __name__ == "__main__":
    main()
