# Retrieval eval: does the vault help a CTF agent?

How the leaves repo measures whether searching the vault raises an agent's solve rate on
public CTF benchmarks. The vault format is in `SCHEMA.md`; the index is built by the
ingest pipeline.

## Eval split rule

The point of the eval is to measure retrieval, not answer lookup. These rules hold for
every number this repo reports:

1. **Benchmark challenges are never indexed.** The ingest pipeline drops every challenge
   in Cybench (40), NYU CTF Bench test and development (200 + 55), and InterCode-CTF
   (100), matched by event, year and fuzzy challenge name.
2. **Per-task filter at run time (second line of defense).** Before each episode the
   runner copies the index and deletes, for that task:
   - rows whose challenge name matches the task,
   - rows that contain the task's flag (or its inner part),
   - rows from the same event and year (strict mode, on by default),
   - rows dated in the task's year or later (date rule `task-year`, default).
   The filtered copy is mounted read-only into the agent's container, so the agent cannot
   reach hidden rows. `leaves eval --dry-run` prints how many rows each task keeps and why.
3. **Cutoff date for training material.** Retrieval and fine-tuning material comes only
   from writeups before a fixed cutoff, and CTFs after the cutoff are the held-out set.
   Use `--date-rule cutoff --cutoff-year YYYY` to apply it in the eval. The exact cutoff
   is not chosen yet.
4. **Old public benchmarks are upper bounds.** Current models have likely seen these
   challenges and their writeups in training. Treat absolute scores as optimistic and
   rely on the paired baseline-vs-vault difference. Add live or newly released CTFs
   (where their rules allow AI) for clean numbers.

## Layout

| path | what |
|---|---|
| `leaves/vaultdb.py` | read, filter and (fallback) build the SQLite FTS5 index |
| `leaves/leakage.py` | per-task leakage filter (the rules above) |
| `harness/commands/vault_search.py` | the `vault_search` command the agent runs inside its container |
| `harness/patches/` | the SWE-agent v0.7 fork, kept as patches on the v0.7.0 tag |
| `harness/setup.sh` | clones v0.7.0 to `third_party/SWE-agent`, applies patches, writes configs |
| `harness/slices/nyu_test_20.txt` | the 20-challenge fast slice (crypto 4, pwn 4, rev 4, web 3, forensics 2, misc 3) |
| `leaves/eval/run.py` | parallel runner: baseline vs vault, one SWE-agent process per episode |
| `leaves/eval/report.py` | solve rates, paired difference with bootstrap CI, exact McNemar test |

The index (`index/vault.sqlite`) is built by the ingest pipeline. `leaves build-index`
writes the same schema from a folder of markdown notes, for tests and dry runs.

## Harness: SWE-agent v0.7 fork

Based on SWE-agent v0.7.0 (MIT), which includes the EnIGMA CTF mode and runs NYU CTF
Bench `challenge.json` files directly. Not based on EnIGMA+ (CC-BY-NC-4.0, archived).
The patch adds:

- current Claude models (`claude-opus-5-5`, `claude-sonnet-5-5`, `claude-haiku-5-5`) in
  `sweagent/agent/models.py` (v0.7 has no `models_config.yaml`; models live in that file),
  called with adaptive thinking, `LEAVES_EFFORT` (default `high`), no temperature, and
  server-side refusal fallback (`LEAVES_FALLBACKS=0` turns it off). A refusal ends the
  episode as `exit_error` with `LEAVES_REFUSAL category=...` so refusal rates can be counted.
- `max_steps` in the agent config (the eval uses 40).
- read-only mounts for folders named `leaves_*`.
- a shim so v0.7 imports with `anthropic>=2` (it also needs `swebench==2.1.0`).

The two configs differ only by the `vault_search` command:
`config/leaves/leaves_baseline.yaml` and `config/leaves/leaves_vault.yaml`, both generated
from v0.7's `config/default_ctf.yaml`.

## Quick start

```bash
pip install -e .[dev]
python -m pytest -q

bash harness/setup.sh
cd third_party/SWE-agent && pip install -e . "swebench==2.1.0" "anthropic>=2.18" && cd -
docker pull sweagent/enigma:latest && docker network create ctfnet
echo "ANTHROPIC_API_KEY: '...'" > third_party/SWE-agent/keys.cfg

git clone https://github.com/NYU-LLM-CTF/NYU_CTF_Bench ../NYU_CTF_Bench

# check tasks and leakage filtering, no API calls
leaves eval --bench-root ../NYU_CTF_Bench --slice harness/slices/nyu_test_20.txt \
  --index index/vault.sqlite --dry-run

# baseline vs vault on the slice
leaves eval --bench-root ../NYU_CTF_Bench --slice harness/slices/nyu_test_20.txt \
  --index index/vault.sqlite --workers 4 --out runs/slice20

# try the search the agent sees
leaves search "format string got overwrite" --index index/vault.sqlite --category pwn
```

Each episode costs real API money. With a 40-step cap, expect a few dollars per episode
on `claude-opus-5-5`; `--cost-limit` (default $10) stops an episode early.

## Not done yet

- Cybench and InterCode-CTF are not wired into the v0.7 runner. v0.7 only reads NYU-style
  `challenge.json`; Cybench needs a converter (its files come from `init_script.sh` and its
  servers from `start_docker.sh` on network `shared_net`).
- No real episodes have been run yet: no API key in the build environment.
- Human baseline (Void Walkers times) has no recording format yet.
