# Resume demo

A store-backed scan checkpoints its progress:

- after the crawl, the archived pages are saved and `phase:crawl = done`
- after passive checks, the consolidated findings snapshot is saved and
  `phase:passive = done`
- active findings are persisted and the run is marked finished only at the end

If the scan is cancelled (Ctrl-C in the CLI, or a cancelled token when
embedding the runner), the run stays unfinished with whatever phase
checkpoints were reached. Re-running the same command with `--resume`:

- continues the target's newest unfinished run (same run id)
- **skips the crawl** and rehydrates the archived pages from the blob store
- **skips passive checks** when that phase completed, reloading the saved
  findings
- runs the remaining active stage, consolidates, finishes the run, and prints
  the delta as usual

## Run

```sh
# terminal 1 — target
python3 examples/resume-demo/target.py 18089

# terminal 2 — start a store-backed scan
cargo build --release
rm -f /tmp/vane-resume.db
./target/release/vane scan http://127.0.0.1:18089/ \
  --preset examples/resume-demo/preset.toml \
  --store /tmp/vane-resume.db --out /tmp/resume-run1
```

Press **Ctrl-C** once `· active audit: 9 checks over insertion points` appears.
The CLI prints `scan cancelled: run #1 left unfinished …` and exits non-zero;
crawl and passive checkpoints are already in the database.

```sh
# terminal 2 — resume the unfinished run
./target/release/vane scan http://127.0.0.1:18089/ \
  --preset examples/resume-demo/preset.toml \
  --store /tmp/vane-resume.db --resume --out /tmp/resume-run2
```

Expected on the resumed run: progress lines `resume: continuing unfinished run
#1`, `resume: rehydrated 3 page(s) from run #1; crawl skipped`, and
`resume: loaded N finding(s) from completed passive stage; passive skipped`,
then the two high-severity **Cross-site scripting (reflected)** findings on
`/vuln` and `/notes`, `store: run #1 … [resumed]`, and
`delta: first recorded run for this target`.

If you interrupt during the passive stage instead, only `phase:crawl` is
marked done: resume skips the crawl but re-runs passive before active.

The test equivalent is `crates/vane-audit/tests/e2e_resume.rs`.
