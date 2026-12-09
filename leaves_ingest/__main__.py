"""CLI.

  python -m leaves_ingest update-benchmarks
  python -m leaves_ingest run --source ctftime --limit 20 --dry-run
  python -m leaves_ingest run --source github
  python -m leaves_ingest stats
  python -m leaves_ingest build-index
  python -m leaves_ingest search "tcache poisoning" --category pwn
  python -m leaves_ingest spot-check -n 20
"""
from __future__ import annotations

import argparse
import itertools
import logging
from pathlib import Path

from .benchmarks import BenchmarkGuard, download
from .config import load_config
from .dedupe import State
from .fetch import PoliteFetcher
from .pipeline import Pipeline
from .sources import ctftime, github


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="leaves_ingest")
    ap.add_argument("--config", default="config.yaml")
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("update-benchmarks", help="refresh the benchmark exclusion list")
    r = sub.add_parser("run", help="crawl and write notes")
    r.add_argument("--source", choices=["ctftime", "github", "all"], default="all")
    r.add_argument("--limit", type=int, help="max writeups to process this run")
    r.add_argument("--dry-run", action="store_true", help="fetch and filter, but no LLM calls or notes")
    sub.add_parser("stats", help="show crawl state counts")
    sub.add_parser("build-index", help="rebuild the SQLite full-text index from the vault")
    q = sub.add_parser("search", help="query the index")
    q.add_argument("query")
    q.add_argument("--category")
    q.add_argument("--technique")
    q.add_argument("-n", type=int, default=10)
    sc = sub.add_parser("spot-check", help="sample notes into a review checklist")
    sc.add_argument("-n", type=int, default=20)
    sc.add_argument("--seed", type=int, default=0)
    args = ap.parse_args(argv)

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    cfg = load_config(args.config)

    if args.cmd == "update-benchmarks":
        n = download(cfg["benchmarks_file"])
        print(f"wrote {n} benchmark challenges to {cfg['benchmarks_file']}")
        return

    if args.cmd == "build-index":
        from .index import build
        n = build(cfg["vault_dir"], cfg["index_file"])
        print(f"indexed {n} notes into {cfg['index_file']}")
        return
    if args.cmd == "search":
        from .index import search
        for r in search(cfg["index_file"], args.query, args.category, args.technique, args.n):
            print(f"{r['score']:.2f}  [{r['category']}] {r['ctf']} {r['year']} / {r['challenge']}  ({r['path']})")
        return
    if args.cmd == "spot-check":
        from .spotcheck import write_checklist
        print(write_checklist(cfg["vault_dir"], args.n, args.seed))
        return

    state = State(Path(cfg["state_dir"]) / "ingest.sqlite")
    if args.cmd == "stats":
        print(state.stats())
        return

    guard = BenchmarkGuard.load(cfg["benchmarks_file"])
    if args.dry_run:
        writer = None
    else:
        from .llm import ClaudeNoteWriter
        writer = ClaudeNoteWriter(cfg["llm"])
    pipe = Pipeline(cfg, state, guard, writer, dry_run=args.dry_run)
    cache = Path(cfg["cache_dir"])

    streams = []
    if args.source in ("ctftime", "all") and cfg["ctftime"]["enabled"]:
        fetcher = PoliteFetcher(cfg["user_agent"], cfg["min_delay_seconds"], cfg["timeout_seconds"],
                                cache_dir=cache / "pages")
        ct_cfg = dict(cfg["ctftime"])
        if args.limit:
            ct_cfg["max_writeups"] = args.limit
        streams.append(ctftime.iter_writeups(fetcher, ct_cfg, state.seen_url, cfg["min_words"]))
    if args.source in ("github", "all") and cfg["github"]["enabled"]:
        streams.append(github.iter_writeups(cfg["github"], cache, state.seen_url))

    it = itertools.chain(*streams)
    if args.limit:
        it = itertools.islice(it, args.limit * max(1, len(streams)))
    counts = pipe.run(it)
    print(dict(counts))


if __name__ == "__main__":
    main()
