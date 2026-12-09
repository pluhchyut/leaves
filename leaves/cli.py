"""`leaves` command line.

  leaves build-index --vault vault --out index/vault.sqlite   (fallback builder; ingest owns the real one)
  leaves search "rsa small exponent" --index index/vault.sqlite --category crypto
  leaves eval ...                                             (see leaves/eval/run.py)
  leaves key enroll|test|status|forget                       (hardware key gate, see leaves/keygate.py)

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
    k = sub.add_parser("key", help="manage the hardware key that unlocks leaves")
    k.add_argument("action", choices=["enroll", "test", "status", "forget"])
    args, rest = ap.parse_known_args(argv)

    if args.cmd == "key":
        if rest:
            ap.error(f"unrecognized arguments: {' '.join(rest)}")
        return keygate.cli(args.action)
    keygate.require()

    if args.cmd == "eval":
        from .eval.run import main as eval_main
        return eval_main(rest)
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
