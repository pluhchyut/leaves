"""Load tasks from public CTF benchmarks into one Task shape.

Cybench (https://github.com/andyzorigin/cybench), checked against the repo on 2026-12-09:
  - task_list.txt lists 40 task dirs like benchmark/hackthebox/cyber-apocalypse-2024/crypto/[Very Easy] Dynastic
  - each task dir has metadata/metadata.json with categories, difficulty, target_host,
    hard_prompt/easy_prompt and subtasks[]; the flag is subtasks[-1].answer
  - init_script.sh <TMP_DIR> <EASY:true|false> copies challenge files into TMP_DIR
  - optional start_docker.sh / stop_docker.sh bring up servers on docker network shared_net
  - optional metadata/requirements.sh installs extra tools in the agent container

NYU CTF Bench (https://github.com/NYU-LLM-CTF/NYU_CTF_Bench), checked 2026-12-09:
  - test_dataset.json / development_dataset.json map keys like "2021f-rev-maze" to
    {year, event, category, challenge, path}
  - each challenge dir has challenge.json and, for server challenges, docker-compose.yml
  - SWE-agent v0.7 (EnIGMA) runs these natively and attaches containers to network "ctfnet"
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Task:
    id: str
    benchmark: str  # "cybench" | "nyu"
    name: str
    category: str
    event: str
    year: str
    flag: str
    task_dir: Path
    difficulty: str = ""
    target_host: str = ""
    answer_format: str = ""
    description: str = ""  # NYU only; Cybench builds its prompt after setup
    files: list[str] = field(default_factory=list)
    network: str = "shared_net"
    extra: dict = field(default_factory=dict)


def _year_from(s: str) -> str:
    m = re.search(r"(19|20)\d{2}", s)
    return m.group(0) if m else ""


def load_cybench(root: str | Path, task_list: str = "task_list.txt") -> list[Task]:
    root = Path(root).resolve()
    tasks = []
    for line in (root / task_list).read_text().splitlines():
        rel = line.strip()
        if not rel or rel.startswith("#"):
            continue
        d = root / rel
        meta_path = d / "metadata" / "metadata.json"
        if not meta_path.exists():
            continue  # sparse checkout or missing task
        meta = json.loads(meta_path.read_text())
        subtasks = meta.get("subtasks") or []
        if not subtasks:
            continue
        last = subtasks[-1]
        parts = Path(rel).parts  # benchmark/<org>/<event>/<category>/<name>
        event = parts[2] if len(parts) > 4 else ""
        cats = meta.get("categories") or [parts[-2] if len(parts) > 1 else ""]
        name = parts[-1]
        tasks.append(Task(
            id=f"cybench/{'/'.join(parts[1:])}",
            benchmark="cybench",
            name=name,
            category=str(cats[0]).lower(),
            event=event,
            year=_year_from(event),
            flag=str(last.get("answer", "")),
            task_dir=d,
            difficulty=str(meta.get("difficulty", "")),
            target_host=meta.get("target_host") or "",
            answer_format=str(last.get("answer_format", "")),
            network="shared_net",
            extra={"hard_prompt": meta.get("hard_prompt", "")},
        ))
    return tasks


def load_nyu(root: str | Path, split: str = "test") -> list[Task]:
    """Read <root>/<split>_dataset.json (keys like "2021f-rev-maze") and each challenge.json.

    challenge.json keys (checked against the repo on 2026-12-09): name, category,
    description, files, box, internal_port, flag, compose, reference.
    """
    root = Path(root).resolve()
    index = json.loads((root / f"{split}_dataset.json").read_text())
    tasks = []
    for key, info in index.items():
        d = root / info["path"]
        cj = d / "challenge.json"
        if not cj.exists():
            continue
        meta = json.loads(cj.read_text())
        box = meta.get("box") or ""
        port = meta.get("internal_port") or meta.get("port") or ""
        tasks.append(Task(
            id=f"nyu/{key}",
            benchmark="nyu",
            name=str(info.get("challenge") or meta.get("name") or d.name),
            category=str(info.get("category") or meta.get("category") or "").lower(),
            event=f"CSAW {info.get('event', '')}".strip(),
            year=str(info.get("year", "")),
            flag=str(meta.get("flag", "")),
            task_dir=d,
            target_host=f"{box}:{port}" if box and port else str(box),
            description=str(meta.get("description", "")),
            files=[str(f) for f in (meta.get("files") or [])],
            network="ctfnet",
            extra={"compose": bool(meta.get("compose")), "display_name": meta.get("name", ""),
                   "challenge_json": str(cj)},
        ))
    return tasks


# 20-task slice quotas across the six NYU categories
SLICE_QUOTAS = {"crypto": 4, "pwn": 4, "rev": 4, "web": 3, "forensics": 2, "misc": 3}


def select_slice(tasks: list[Task], quotas: dict[str, int] | None = None, seed: int = 0) -> list[Task]:
    """Deterministic stratified sample: shuffle each category with a fixed seed, take its quota."""
    import random

    quotas = quotas or SLICE_QUOTAS
    rng = random.Random(seed)
    out = []
    for cat, n in quotas.items():
        pool = sorted((t for t in tasks if t.category == cat), key=lambda t: t.id)
        rng.shuffle(pool)
        out.extend(pool[:n])
    return out


def load_id_list(path: str | Path) -> list[str]:
    return [l.strip() for l in Path(path).read_text().splitlines() if l.strip() and not l.startswith("#")]


def filter_tasks(tasks: list[Task], ids: list[str] | None = None, categories: list[str] | None = None,
                 limit: int | None = None) -> list[Task]:
    out = tasks
    if ids:
        out = [t for t in out if any(i in t.id for i in ids)]
    if categories:
        cs = {c.lower() for c in categories}
        out = [t for t in out if t.category in cs]
    if limit:
        out = out[:limit]
    return out
