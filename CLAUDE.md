# ai-tools-backup-sync

`aisync` backs up and syncs the user-level configuration of AI coding tools. The specification is in `openspec/`. This repository is public.

## Keep `docs/providers.md` current

`docs/providers.md` lists each provider, harness, and app. For each one, it shows what syncs, what does not sync, and the important facts. Users rely on it to know what leaves their machine.

Update it in the same change when one of these things changes:

- An adapter file in `src/aisync/adapters/`, or code that sets a sync class, for example `claude.py` and `herdr.py`.
- Support for a provider, a feature, or an operating system, including the status of a planned feature.
- A fact about how a provider stores its data.

The rule tables come from the adapter files. Run `uv run python scripts/update_providers.py` to write them. A test fails if they are old. No test covers the text around the tables, so read it and correct it by hand.

## Rules

- Do not put real configuration, account names, host names, or home paths in code, tests, or documents. Use invented data.
- Output, logs, and errors never show a configuration value that can be a secret or a marker.
- Before a commit, run `uv run ruff check`, `uv run ruff format --check`, `uv run mypy`, and `uv run pytest`.
- Write documents in plain English: short sentences, active voice, no contractions.
