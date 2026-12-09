"""Write the two agent configs used by the eval, derived from SWE-agent v0.7's
config/default_ctf.yaml (the EnIGMA CTF config) so they stay identical except for:

  leaves_baseline.yaml : default_ctf + max_steps
  leaves_vault.yaml    : default_ctf + max_steps + the vault_search command

The command docs are injected by SWE-agent through {command_docs}, so the vault
condition's prompt differs only by that one command's documentation.

usage: python harness/make_configs.py <swe-agent-root> [--max-steps 40]
"""
import argparse
import shutil
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("swe_root")
    ap.add_argument("--max-steps", type=int, default=40)
    a = ap.parse_args()
    root = Path(a.swe_root).resolve()
    base = yaml.safe_load((root / "config" / "default_ctf.yaml").read_text())
    out_dir = root / "config" / "leaves"
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd_dst = root / "config" / "commands" / "vault_search.py"
    shutil.copyfile(HERE / "commands" / "vault_search.py", cmd_dst)
    cmd_dst.chmod(0o755)

    baseline = dict(base, max_steps=a.max_steps)
    vault = dict(base, max_steps=a.max_steps)
    vault["command_files"] = list(base["command_files"]) + ["config/commands/vault_search.py"]

    for name, cfg in (("leaves_baseline.yaml", baseline), ("leaves_vault.yaml", vault)):
        (out_dir / name).write_text(yaml.safe_dump(cfg, sort_keys=False, allow_unicode=True, width=10_000))
        print(f"wrote {out_dir / name}")


if __name__ == "__main__":
    main()
