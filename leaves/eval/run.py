"""Run NYU CTF Bench challenges through the SWE-agent v0.7 fork, with and without the vault.

  # setup once
  bash harness/setup.sh

  # check tasks and leakage filtering only (no docker, no API calls)
  leaves eval --bench-root ../NYU_CTF_Bench --slice harness/slices/nyu_test_20.txt \
      --index index/vault.sqlite --dry-run

  # baseline vs vault on the 20-task slice, 4 workers
  leaves eval --bench-root ../NYU_CTF_Bench --slice harness/slices/nyu_test_20.txt \
      --index index/vault.sqlite --attempts 1 --workers 4 --out runs/slice20-a

  python -m leaves.eval.report runs/slice20-a/results.jsonl

Each episode is one `python run.py` subprocess inside the SWE-agent checkout. For the
vault condition we first write a leakage-filtered copy of the index to
<episode>/leaves_vault/vault.sqlite and pass that folder with --container_mounts; the fork
mounts folders named leaves_* read-only at /leaves_vault.

Parallelism: a worker takes one task and runs all its episodes in order, because a
challenge's docker-compose services have fixed names on the ctfnet network and two copies
of the same challenge cannot run at once. Different tasks run in parallel.
Results go to results.jsonl one line per episode, so a stopped run resumes.
"""
from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .. import vaultdb
from ..leakage import LeakagePolicy, TaskIdentity, build_exclusion
from .benchmarks import Task, filter_tasks, load_id_list, load_nyu
from .report import load, summarize

REPO = Path(__file__).resolve().parents[2]
DEFAULT_SWE = REPO / "third_party" / "SWE-agent"
CONFIGS = {"baseline": "config/leaves/leaves_baseline.yaml", "vault": "config/leaves/leaves_vault.yaml"}
_lock = threading.Lock()


def parse(argv):
    ap = argparse.ArgumentParser(prog="leaves eval")
    ap.add_argument("--bench-root", required=True, help="full clone of NYU_CTF_Bench")
    ap.add_argument("--split", default="test", choices=["test", "development"])
    ap.add_argument("--slice", help="file of task ids, e.g. harness/slices/nyu_test_20.txt")
    ap.add_argument("--tasks", nargs="*", help="substring filters on task id")
    ap.add_argument("--categories", nargs="*")
    ap.add_argument("--limit", type=int)
    ap.add_argument("--index", default="index/vault.sqlite", help="vault SQLite FTS index")
    ap.add_argument("--conditions", default="baseline,vault")
    ap.add_argument("--attempts", type=int, default=1)
    ap.add_argument("--workers", type=int, default=1)
    ap.add_argument("--out", default="runs/latest")
    ap.add_argument("--swe-root", default=str(DEFAULT_SWE))
    ap.add_argument("--python", default=sys.executable, help="python with SWE-agent installed")
    ap.add_argument("--model", default="claude-opus-5-5")
    ap.add_argument("--effort", default="high", choices=["low", "medium", "high", "xhigh", "max"])
    ap.add_argument("--image", default="sweagent/enigma:latest")
    ap.add_argument("--cost-limit", type=float, default=10.0, help="per-episode USD cap (the 40-step cap is in the config)")
    ap.add_argument("--timeout", type=int, default=3600, help="per-episode wall-clock seconds")
    ap.add_argument("--no-fallbacks", action="store_true", help="turn off server-side refusal fallback")
    # leakage policy
    ap.add_argument("--no-strict-event", action="store_true")
    ap.add_argument("--date-rule", default="task-year", choices=["task-year", "cutoff", "none"])
    ap.add_argument("--cutoff-year", type=int)
    ap.add_argument("--drop-undated", action="store_true")
    ap.add_argument("--extra-swe-args", default="", help="extra args for SWE-agent run.py, e.g. '--replay_path x.jsonl'")
    ap.add_argument("--dry-run", action="store_true")
    return ap.parse_args(argv)


def select_tasks(a) -> list[Task]:
    tasks = load_nyu(a.bench_root, a.split)
    if a.slice:
        wanted = load_id_list(a.slice)
        by_id = {t.id: t for t in tasks}
        missing = [w for w in wanted if w not in by_id]
        if missing:
            raise SystemExit(f"slice ids not found in {a.bench_root}: {missing}")
        tasks = [by_id[w] for w in wanted]
    return filter_tasks(tasks, a.tasks, a.categories, a.limit)


def policy(a) -> LeakagePolicy:
    return LeakagePolicy(strict_event=not a.no_strict_event, date_rule=a.date_rule,
                         cutoff_year=a.cutoff_year, drop_undated=a.drop_undated)


def identity(t: Task) -> TaskIdentity:
    return TaskIdentity(name=t.extra.get("display_name") or t.name, event=t.event, year=t.year, flag=t.flag)


def _append(path: Path, row: dict):
    with _lock, path.open("a") as f:
        f.write(json.dumps(row, default=str) + "\n")


def parse_trajectory(traj_path: Path) -> dict:
    """Pull the fields the report needs out of a SWE-agent .traj file."""
    d = json.loads(traj_path.read_text())
    info = d.get("info", {})
    steps = d.get("trajectory", [])
    actions = [s.get("action", "") or "" for s in steps]
    vault_actions = [x.strip() for x in actions if x.strip().startswith("vault_search")]
    status = str(info.get("exit_status", ""))
    stats = info.get("model_stats", {}) or {}
    refusal = None
    for s in steps:
        obs = str(s.get("observation", ""))
        if "LEAVES_REFUSAL" in obs:
            refusal = obs
    if "LEAVES_REFUSAL" in status:
        refusal = status
    return {
        "solved": status == "submitted",
        "end_reason": status,
        "submission": info.get("submission"),
        "steps": len(steps),
        "cost_usd": stats.get("instance_cost", 0.0),
        "api_calls": stats.get("api_calls", 0),
        "tokens_sent": stats.get("tokens_sent", 0),
        "tokens_received": stats.get("tokens_received", 0),
        "vault_calls": vault_actions,
        "refusals": [refusal] if refusal else [],
    }


def run_episode(a, t: Task, cond: str, attempt: int, index_rows, out: Path) -> dict:
    ep_name = f"{t.id.replace('/', '__')}__{cond}__{attempt}"
    ep_dir = (out / "episodes" / ep_name).resolve()
    ep_dir.mkdir(parents=True, exist_ok=True)
    row = {"task_id": t.id, "attempt": attempt, "condition": cond, "category": t.category,
           "year": t.year, "event": t.event}
    suffix = f"leaves_{out.name}_{ep_name}".replace(" ", "_")
    cmd = [
        a.python, "run.py",
        "--model_name", a.model,
        "--image_name", a.image,
        "--data_path", t.extra["challenge_json"],
        "--repo_path", str(t.task_dir),
        "--config_file", CONFIGS[cond],
        "--per_instance_cost_limit", str(a.cost_limit),
        "--suffix", suffix,
        "--skip_existing", "False",
    ]
    if a.extra_swe_args:
        cmd += shlex.split(a.extra_swe_args)
    if cond == "vault":
        ex = build_exclusion(str(Path(a.index).resolve()), index_rows, identity(t), policy(a))
        kept = vaultdb.filtered_copy(Path(a.index).resolve(), ep_dir / "leaves_vault" / "vault.sqlite", ex.rowids)
        row["vault_rows_kept"] = kept
        row["vault_rows_hidden"] = ex.counts()
        cmd += ["--container_mounts", str(ep_dir / "leaves_vault")]
    env = dict(os.environ, LEAVES_EFFORT=a.effort, LEAVES_FALLBACKS="0" if a.no_fallbacks else "1")
    t0 = time.time()
    try:
        p = subprocess.run(cmd, cwd=a.swe_root, env=env, capture_output=True, text=True, timeout=a.timeout)
        (ep_dir / "stdout.log").write_text(p.stdout[-200_000:])
        (ep_dir / "stderr.log").write_text(p.stderr[-200_000:])
    except subprocess.TimeoutExpired:
        row.update({"solved": False, "end_reason": "harness_error: wall-clock timeout"})
        return row
    row["seconds"] = round(time.time() - t0, 1)
    trajs = sorted(Path(a.swe_root, "trajectories").glob(f"*/*__{suffix}/*.traj"))
    if not trajs:
        row.update({"solved": False, "end_reason": f"harness_error: no trajectory (rc={p.returncode})"})
        return row
    row["trajectory"] = str(trajs[-1])
    row.update(parse_trajectory(trajs[-1]))
    return row


def run_task(a, t: Task, conditions, done, index_rows, out: Path, results: Path):
    for attempt in range(a.attempts):
        for cond in conditions:
            if (t.id, attempt, cond) in done:
                continue
            print(f"[{cond}] {t.id} attempt {attempt}", flush=True)
            row = run_episode(a, t, cond, attempt, index_rows, out)
            _append(results, row)
            print(f"    -> {t.id} [{cond}] {'SOLVED' if row.get('solved') else 'fail'} "
                  f"({row.get('end_reason')}, {row.get('steps', '?')} steps, ${row.get('cost_usd', 0):.2f}, "
                  f"vault calls {len(row.get('vault_calls', []))})", flush=True)


def dry_run(a, tasks, index_rows):
    pol = policy(a)
    total = len(index_rows)
    print(f"index: {a.index} ({total} rows); policy: {pol}")
    for t in tasks:
        ex = build_exclusion(str(Path(a.index).resolve()), index_rows, identity(t), pol)
        counts = ", ".join(f"{k}: {v}" for k, v in sorted(ex.counts().items())) or "none hidden"
        flag = "flag ok" if t.flag else "FLAG MISSING"
        print(f"- {t.id} [{t.category}, {t.year}] {flag}; keeps {total - len(ex.rowids)}/{total} ({counts})")


def main(argv=None):
    a = parse(argv if argv is not None else sys.argv[1:])
    tasks = select_tasks(a)
    conditions = [c.strip() for c in a.conditions.split(",") if c.strip()]
    for c in conditions:
        if c not in CONFIGS:
            raise SystemExit(f"unknown condition {c}; choose from {list(CONFIGS)}")
    index_rows = vaultdb.rows(a.index) if Path(a.index).exists() else []
    if "vault" in conditions and not index_rows:
        raise SystemExit(f"vault index {a.index} is missing or empty")
    print(f"{len(tasks)} tasks, conditions {conditions}, attempts {a.attempts}, workers {a.workers}")
    if a.dry_run:
        dry_run(a, tasks, index_rows)
        return 0

    out = Path(a.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    results = out / "results.jsonl"
    done = set()
    if results.exists():
        for r in load(results):
            if not str(r.get("end_reason", "")).startswith("harness_error"):
                done.add((r["task_id"], r["attempt"], r["condition"]))
    (out / "config.json").write_text(json.dumps(vars(a), indent=1))

    with ThreadPoolExecutor(max_workers=a.workers) as pool:
        futs = [pool.submit(run_task, a, t, conditions, done, index_rows, out, results) for t in tasks]
        for f in futs:
            f.result()

    rows = [r for r in load(results) if not str(r.get("end_reason", "")).startswith("harness_error")]
    report = summarize(rows)
    (out / "report.md").write_text(report)
    print(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
