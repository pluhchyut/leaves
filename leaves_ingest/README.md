# leaves_ingest

Collects CTF writeups, turns each one into a structured vault note with Claude, and
builds the SQLite full-text index the eval harness reads.

```
pip install -r requirements.txt
cp config.example.yaml config.yaml          # edit repos, cutoff_date, user_agent
export ANTHROPIC_API_KEY=...                # or `ant auth login`
python -m leaves_ingest update-benchmarks   # refresh the contamination list (committed in data/)
python -m leaves_ingest run --source ctftime --limit 20 --dry-run   # fetch + filter only, no LLM cost
python -m leaves_ingest run --source all --limit 20
python -m leaves_ingest build-index         # -> index/vault.sqlite
python -m leaves_ingest search "padding oracle" --category crypto
python -m leaves_ingest spot-check -n 20    # -> vault/Spot checks/spot-check-<date>.md
```

## What happens to each writeup

1. **Fetch**, politely. robots.txt is read per host: Disallow rules are obeyed, Crawl-delay
   is honored (CTFtime asks for 10s), a host whose robots.txt can't be read is skipped,
   and 429/503 trigger backoff. Raw pages are cached in `cache/` (gitignored).
   GitHub repos are shallow-cloned rather than crawled.
2. **Clean** HTML to markdown (CTFtime page chrome removed; if CTFtime only has a stub, the
   "Original writeup" link is followed, subject to that site's robots.txt).
3. **Filter**: too short (`min_words`, default 150), too long (`max_chars`, skipped, never
   truncated), exact or near duplicate (simhash), after the `cutoff_date`, or a benchmark
   challenge. These checks all run before any LLM call.
4. **Extract** with Claude (`claude-opus-5-5`, structured JSON output, server-side refusal
   fallback on). One note per challenge covered. The prompt forbids flags and wargame passwords.
5. **Re-check** the challenge names Claude found against the benchmark list and cutoff, then
   write the note and any missing technique stubs.

## Benchmark exclusion

`data/benchmarks.json` lists 397 challenges: Cybench (40), NYU CTF Bench test (200) and
development (57), and InterCode-CTF (100 picoCTF practice problems). A writeup is dropped when
its CTF keyword + year + fuzzy challenge name match, or when its body names an excluded
challenge alongside that CTF. InterCode only gives picoGym ids, so those are matched by picoGym
link or by distinctive file names from the task (weaker; see below).

## Entry schema (frontmatter)

Follows the repo's SCHEMA.md. Required: `challenge, ctf, year, category, difficulty, techniques,
tools, source_url, license, scrape_date, has_runnable_env, train_ok, verified` (always `false`
from the pipeline until a human checks it). Optional: `original_url, solve_script_url, author,
content_signal, status, tags`. Body: Challenge description, Key idea (with `[[technique]]` links),
Solution summary (with pitfalls), Solution steps, Solve script, Flag (never recorded), Source.
Files: `vault/Writeups/<category>/<ctf-slug>-<year>--<challenge-slug>.md`, technique stubs in
`vault/Techniques/<slug>.md`.

`train_ok` is false when the source's robots.txt says `ai-train=no` (CTFtime does). Keep those
notes out of any fine-tuning set; `skip_if_ai_train_no: true` drops them entirely.

## Index

`index/vault.sqlite`: table `entries` (integer `year`, always set; notes without a year are left
out) and FTS5 table `entries_fts(challenge, techniques, tools, summary, body)` with
`content=entries`. Rebuilt from the vault each time.

## Known guesses

- The CTFtime page parser keys off visible text ("Tags:", "Rating:", "Original writeup",
  "Comments"); it was built without access to live HTML. Run `--dry-run -v` on a few pages first.
- `min_words: 150`, simhash distance 3, and the starter GitHub repo list are first guesses.
- With only a year known, the cutoff year itself and unknown years are excluded.
- InterCode matching by file name catches only 30 of 100 tasks beyond direct picoGym links.
