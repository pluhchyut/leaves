# `leaves ui`

A terminal UI over the vault, the eval runs, and Claude. Local only: nothing is
served or hosted.

```bash
pip install -e '.[ui,key]'
leaves ui                       # uses ./index/vault.sqlite, ./vault and ./runs
leaves ui --index ~/leaves/index/vault.sqlite --vault ~/leaves/vault --runs ~/leaves/runs
```

If there is no index yet but there is a `vault/` folder, the UI builds a private
index under `~/.cache/leaves/` and rebuilds it when notes change.

## Lock screen

It opens on a lock screen that runs the same FIDO2 challenge as every other
`leaves` command (`leaves/keygate.py`): tap the key, type the PIN if the key asks
for one, and the vault opens. `r` retries, `q` quits with status 2. With
`LEAVES_NO_KEY=1` or `CI` set the lock screen is skipped and the top bar says the
gate is bypassed.

![lock screen](img/ui-0-lock.png)

## Tabs

| key | tab | what it does |
|---|---|---|
| `1` | vault | BM25 search over writeups (same tokenizing as the agent's `vault_search`), category filter, note preview. `[[wikilinks]]` are clickable. |
| `2` | techniques | every technique note and every technique referenced by a writeup, with the writeups that use it. `enter` on a writeup opens it. |
| `3` | evals | every `runs/<name>/results.jsonl`: solve rate per condition, by category, per episode, and the `leaves.eval.report` summary. |
| `4` | ask | chat with Claude. It has two tools, `vault_search` and `read_note`, and cites notes as `[#id]`. |

Other keys: `/` search, `o` open the note's source URL, `c` copy the note's solve
script, `a` ask Claude about the selected writeup, `ctrl+l` new chat, `q` quit.

## Ask tab

Uses `claude-opus-5-5` at effort `medium` (override with `--model`/`--effort` or
`LEAVES_MODEL`/`LEAVES_EFFORT`), with server-side refusal fallback on. Credentials
come from `ant auth login` or `ANTHROPIC_API_KEY`. The notes Claude chooses to
read are sent to the Anthropic API as tool results; nothing else leaves the
machine.
