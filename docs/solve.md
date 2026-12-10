# `leaves solve`: a category-routed CTF-solving agent

Leaves started as a vault plus a retrieval eval. `solve` is the step the vault was
built for: an agent that reads from the vault and actually tries to solve a
challenge, in the TUI's `5 solve` tab or headless from the command line.

```bash
pip install -e '.[ui,key]'

# from a CSAW-style challenge.json (name, category, description, files, flag, host, port)
leaves solve path/to/challenge/           # folder containing challenge.json
leaves solve chall/challenge.json --index index/vault.sqlite

# or describe it inline
leaves solve --name "Tiny e" --category crypto \
    --description "RSA, e=3, three recipients" --workdir ./tiny-e
```

Like every command except `key`, it needs a tap of the enrolled FIDO2 key
(`LEAVES_NO_KEY=1` or `CI` skips it).

## Where the design comes from

This is a clean-room reimplementation of the ideas in SPL's **Squid Agent**
([writeup](https://spl.team/blog/squid-agent-csaw/)), which scored 44/50 at the
CSAW Agentic Automated CTF final. No Squid source is published; only the ideas are
ported:

| Squid Agent | Leaves `solve` |
|---|---|
| orchestrator routes a challenge to a per-category subagent | `route()` picks a category (given one wins, else keyword triage) and loads that specialist's strategy into the system prompt |
| each subagent keeps a category-specific RAG of techniques / solve templates | the vault — `vault_search` + `read_note` over the writeup index, which Leaves already had |
| sandboxed Docker workdir, `run_exploit_and_capture_flag`, `test_exploit_locally` | the `run` tool: a bounded shell scoped to the challenge's workdir |
| `final_answer_checks` / `_reject_instructional_final` | the `submit_flag` validation gate (format + optional known-flag + reject-non-answer) |
| `max_steps=30` | `--max-steps`, default 30 |
| specialists: pwn, rev, web, crypto, forensics, misc | the same six, each with its own prompt in `SPECIALIST` |

## The loop and its tools

One streamed tool-use loop (`leaves.tui.agent.drive`, shared with the Ask pane).
The agent is given:

- **`vault_search` / `read_note`** — the knowledge base. The specialist prompt tells
  it to read a writeup with the same primitive before guessing.
- **`run`** — `cmd` (plus optional `timeout`) run with the shell in the workdir.
  Output is combined stdout+stderr, capped at 8000 chars; each call is bounded by a
  timeout (default 30s, max 120s) and a long-running server is killed.
- **`submit_flag`** — validated before a solve is accepted. The flag must match the
  challenge's `flag_format` (default `flag{…}`-style), must not read as a description
  of a method, and, when the challenge carries a known `flag`, must equal it.
  Otherwise the agent is told to keep working.
- **`browse`** (with `--browser`) — a scoped headless browser for web challenges and
  login portals: `goto`, `read`, `url`, `links`, `click`, `type`, `submit`. Backed by
  Chromium via Playwright (`pip install 'leaves[browser]' && playwright install
  chromium`). Navigation is **scope-enforced** — a `goto` to any host other than the
  challenge/portal host is refused — so an unattended run can't wander off the target.
  A desktop companion app isn't a reliable automation surface; this needs no screen and
  runs headless. The backend is a protocol, so computer-use or another driver can be
  swapped in. Point it with `--url` (or `url` in `challenge.json`).
- **`give_up`** — a clean stop after real attempts, with a reason.

The run ends when a flag is accepted, the agent gives up, the step cap is hit, or the
model refuses.

## The shell, and its bounds

`run` executes commands **on the machine you run `leaves solve` on**, in the
challenge's workdir — that is the point of a solver, and it is real code execution.
So:

- it is **opt-in**: `--no-shell` (or `allow_shell=False`) drops the tool entirely and
  the agent reasons from the listed files and the vault only;
- every command is bounded by a per-call timeout and an output cap;
- the working directory is the challenge folder you point it at (or the current
  directory). Point it at a scratch copy of the challenge, and prefer a throwaway VM
  or container for untrusted binaries — the bounds limit runaway commands, not a
  deliberately hostile one.

## Saving solves back into the vault

The vault exists to feed the solver, and a solve is new knowledge, so `solve` can
close the loop:

```bash
leaves solve chall/ --save-writeups            # on a solve, write a note into vault/Writeups/
leaves solve chall/ --save-writeups --writeups-dir ~/leaves/vault
```

After a flag is accepted, the agent turns its own transcript into a vault note —
frontmatter (challenge, category, techniques, tools), `## Key idea`, `## Steps`, and
the `## Solve script` it actually ran — saved to
`<vault>/Writeups/<category>/<slug>.md`. Every saved note is tagged
`solved-by-leaves` and carries an **Unverified** callout: it was machine-generated
and should be confirmed before it is trusted, exactly like a scraped writeup. The
frontmatter's required keys and that callout are enforced whatever the model emits.
Re-indexing the vault then makes the new note searchable for the next solve.

## Models

`claude-opus-5-5` by default (override with `--model`), effort `high` (`--effort`,
or `LEAVES_EFFORT`), server-side refusal fallback on. Credentials come from
`ant auth login` or `ANTHROPIC_API_KEY`. Nothing leaves the machine except the
prompt, the vault notes the agent reads, and the command output it chooses to send
back as tool results.

## Running a whole CTF unattended (`leaves run-ctf`)

The end-to-end flow — one link, a username, and a password, and it solves the whole CTF:

```bash
pip install -e '.[ui,key,browser]'
leaves run-ctf https://yourctf.example/ --user ash --save-writeups
#   password via --password, or set LEAVES_CTF_PASSWORD to keep it out of shell history
```

What it does:

1. **Logs in** — deterministic form fill in the local browser. The password stays in the
   browser and is never sent to the model. If the login form isn't recognised it stops and
   says so rather than guessing.
2. **Enumerates the challenges adaptively** — a recon agent browses the portal and reports
   the list (name, category, description, URL). This is agentic, not a per-platform scraper,
   because CTF platforms differ and the target changes.
3. **Solves each** with the full solver (shell + the shared, logged-in browser + the vault),
   capped at `--max-challenges`.
4. **Saves each solve** back into the vault as a writeup (`--save-writeups`), closing the loop.

Results are written to `<out>/results.jsonl` in the same shape as an eval run, so a campaign
shows up in the TUI's **Evals** tab next to benchmark runs. Every run of the model costs API
tokens, and an unattended campaign runs many solves — start with a small `--max-challenges`.
