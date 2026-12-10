"""`leaves` command line.

  leaves build-index --vault vault --out index/vault.sqlite   (fallback builder; ingest owns the real one)
  leaves search "rsa small exponent" --index index/vault.sqlite --category crypto
  leaves eval ...                                             (see leaves/eval/run.py)
  leaves key enroll|test|status|forget                       (hardware key gate, see leaves/keygate.py)
  leaves ui                                                  (terminal UI: vault, techniques, evals, ask, solve)
  leaves solve path/to/challenge/                            (route + vault + sandboxed shell; see docs/solve.md)

Every command except `key` needs a tap of the enrolled FIDO2 key. LEAVES_NO_KEY=1 or CI skips it.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import keygate, vaultdb

COMMAND = Path(__file__).resolve().parents[1] / "harness" / "commands" / "vault_search.py"


def main(argv=None):
    ap = argparse.ArgumentParser(prog="leaves")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build-index", help="build the SQLite FTS index from markdown notes (fallback)")
    b.add_argument("--vault", default="vault")
    b.add_argument("--out", default="index/vault.sqlite")
    s = sub.add_parser("search", help="search the index exactly as the agent's vault_search does")
    s.add_argument("query", nargs="*")
    s.add_argument("--index", default="index/vault.sqlite")
    s.add_argument("--category")
    s.add_argument("--k", type=int, default=5)
    s.add_argument("--read", type=int)
    sub.add_parser("eval", help="run the benchmark harness (pass --help after eval)", add_help=False)
    sub.add_parser("solve", help="solve a CTF challenge with the category-routed agent (pass --help after solve)",
                   add_help=False)
    sub.add_parser("run-ctf", help="log into a CTF and solve every challenge unattended (pass --help after)",
                   add_help=False)
    u = sub.add_parser("ui", help="terminal UI over the vault, eval runs and an AI that searches them")
    u.add_argument("--index", default="index/vault.sqlite")
    u.add_argument("--vault", default="vault", help="vault folder (technique notes; fallback index source)")
    u.add_argument("--runs", default="runs", help="folder of eval runs (<name>/results.jsonl)")
    u.add_argument("--model", help="model for the Ask tab (default claude-opus-5-5, or $LEAVES_MODEL)")
    u.add_argument("--effort", choices=["low", "medium", "high", "xhigh", "max"])
    k = sub.add_parser("key", help="manage the hardware key that unlocks leaves")
    k.add_argument("action", choices=["enroll", "test", "status", "forget"])
    args, rest = ap.parse_known_args(argv)

    if args.cmd == "key":
        if rest:
            ap.error(f"unrecognized arguments: {' '.join(rest)}")
        return keygate.cli(args.action)
    if args.cmd == "ui":
        if rest:
            ap.error(f"unrecognized arguments: {' '.join(rest)}")
        try:
            from .tui.app import run as run_ui
        except ImportError as e:
            print(f"leaves ui needs the ui extra: pip install -e '.[ui,key]' ({e})", file=sys.stderr)
            return 1
        return run_ui(args.index, args.vault, args.runs, args.model, args.effort)  # key gate runs on its lock screen
    keygate.require()

    if args.cmd == "eval":
        from .eval.run import main as eval_main
        return eval_main(rest)
    if args.cmd == "solve":
        try:
            from .tui.solver import cli_main as solve_main
        except ImportError as e:
            print(f"leaves solve needs the anthropic SDK: pip install -e '.[ui]' ({e})", file=sys.stderr)
            return 1
        return solve_main(rest)
    if args.cmd == "run-ctf":
        try:
            from .tui.campaign import cli_main as campaign_main
        except ImportError as e:
            print(f"leaves run-ctf needs the ui+browser extras: pip install -e '.[ui,browser]' ({e})", file=sys.stderr)
            return 1
        return campaign_main(rest)
    if rest:
        ap.error(f"unrecognized arguments: {' '.join(rest)}")
    if args.cmd == "build-index":
        n = vaultdb.build_from_markdown(args.vault, args.out)
        print(f"indexed {n} notes into {args.out}")
        return 0
    # run the same code the agent runs in its container
    import importlib.util
    spec = importlib.util.spec_from_file_location("vault_search_cmd", COMMAND)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.DB = args.index
    fwd = list(args.query) + (["--category", args.category] if args.category else []) + ["--k", str(args.k)]
    if args.read is not None:
        fwd += ["--read", str(args.read)]
    mod.main(fwd)
    return 0


if __name__ == "__main__":
    sys.exit(main())
