## 1. Project base

- [x] 1.1 Create the Python package with uv, ruff, pytest, and the `aisync` command
- [x] 1.2 Add a test fixture that builds fake home folders for macOS, Linux, WSL, and Windows
- [x] 1.3 Add CI on macOS, Linux, and native Windows, with the full test suite on each
- [x] 1.4 Add a gitleaks scan in CI, and a rule that fixtures use invented data only
- [x] 1.5 Test the install with uv from the public repository on a machine with no GitHub sign-in
- [x] 1.6 Add `aisync doctor` with checks for `git`, `gh`, `gitleaks`, and the keychain
- [x] 1.7 Add a license after the owner picks one

## 2. Inventory

- [x] 2.1 Define the adapter data format with paths, classes, key rules, and ownership rules
- [x] 2.2 Write JSON and TOML readers and writers that keep unknown keys, key order, and TOML comments
- [x] 2.3 Write the Claude Code adapter, with imports, referenced scripts, and `synced` folders
- [x] 2.4 Write the Herdr adapter, with the FNV-1a check for shipped mods
- [x] 2.5 Find where Herdr stores saved SSH machines, and where both Herdr programs keep files on Windows. Update the inventory
- [x] 2.6 Test that no `never` item reaches the output, with a fixture full of fake credentials
- [x] 2.7 Add `aisync inventory`, with `--all` and `--json`

## 3. Rules and rendering

- [x] 3.1 Write path variables with longest match, symlink resolution, and escape of placeholder text
- [x] 3.2 Write capture and render, with the round trip check
- [x] 3.3 Write the layers for operating system, role, and machine, with write-back to the correct layer
- [x] 3.4 Write the rule store in `aisync.toml` and the machine profiles

## 4. Analysis

- [x] 4.1 Write the finding model, severities, `check`, `--target`, and `--json`
- [x] 4.2 Write the checks for paths and machine-specific values
- [x] 4.3 Write the checks for shells, scripts, line endings, file names, programs, and versions
- [x] 4.4 Write `aisync resolve`
- [x] 4.5 Write the account classes, the marker list, and the marker scan
- [x] 4.6 Turn the rows of `docs/portability-cases.md` into tests, without the two rows that need groups 8 and 9
- [x] 4.7 Add `docs/providers.md` with generated rule tables, and a test that keeps them current

## 5. Key bindings

- [x] 5.1 Write the common key form and the readers for Claude Code, Herdr, and the Herdr app
- [x] 5.2 Write the reserved key tables for each operating system and tool
- [x] 5.3 Write key maps and collision checks
- [x] 5.4 Find the default keys, then write the difference step. A clean `HERDR_APP_HOME` stays empty until the app opens a window, so the tool reads the defaults from the program file

## 6. Secrets and vault

- [x] 6.1 Write detection with gitleaks, key names, and MCP values, with masked output
- [x] 6.2 Write placeholders, the keychain store, and the file fallback
- [x] 6.3 Write the hidden prompt, skip, and `secrets fill`
- [x] 6.4 Write the vault with `pyrage`: create, open, merge, and password change
- [x] 6.5 Test that the public `age` program opens the vault
- [x] 6.6 Test that no secret and no Master Password appears in the output or in the shared configuration
- [x] 6.7 Repeat this test for snapshot names, logs, and git objects, after group 7 adds them

## 7. Sync engine

- [x] 7.1 Write the state store, the lock, and the last synced version
- [x] 7.2 Write the three-way merge for JSON, TOML, lists, and text
- [x] 7.3 Write status, diff, push, and pull with a plan
- [x] 7.4 Write conflict handling, first sync, and the deletion limits
- [x] 7.5 Write approval for executable content
- [x] 7.6 Write atomic writes, the compare step, snapshots, and undo
- [x] 7.7 Write the Windows file layer: access lists, locked files, copies for symlinks, and paths without case

## 8. Storage and archive

- [x] 8.1 Write `init` with account choice, repository creation, and pinned IDs
- [x] 8.2 Write the visibility check and the format version check
- [x] 8.3 Write the optional private repository and the opt-in for one item
- [x] 8.4 Test that the portable repository and its history hold no account item, machine value, or vault
- [x] 8.5 Write export and restore, with checksum and path checks, and the encrypted full archive

## 9. Skills, plugins, and styling

- [x] 9.1 Write complete skill folders with requirement checks
- [x] 9.2 Write plugin and marketplace sync, with the public visibility check
- [x] 9.3 Write the sync of self-made plugins and mods through a managed local marketplace
- [x] 9.4 Write styling items with linked icons and sounds, and the font check on each operating system

## 10. Workstation setup

- [x] 10.1 Write `setup` from a repository and from an archive, with `--only`
- [x] 10.2 Write guest mode and test that each write path to a repository is off
- [x] 10.3 Write the detection of managed settings on each operating system
- [x] 10.4 Write `remove` and test that a fake home folder is the same as before the setup
- [x] 10.5 Test the contractor case from start to end on clean macOS, Linux, and Windows machines in CI

## 11. Plugin

- [x] 11.1 Write the plugin manifest and the four skills
- [x] 11.2 Write the session start notice with a background fetch
- [x] 11.3 Test that the plugin run cannot approve code or ask for a secret

## 12. Trial and documentation

- [x] 12.1 Run `check` and `export` against the real first machine, read-only, and review the archive by hand
- [x] 12.2 Restore the archive into an empty home folder in a Linux container
- [ ] 12.3 Do the first push after the owner approves it
- [x] 12.4 Write the user guide: setup, new machine, contractor case, conflicts, lost password, leaked secret

## 13. Low findings of the reviews

- [ ] 13.1 Keep a short secret in a text file secret if its line moves, changes, or is copied, and if the file gets a new name
- [ ] 13.2 Warn in the plan of a push if a place that held a secret gets a plain value
- [ ] 13.3 Plugin options without the plugin files: find numbers and key names in a marked list, a secret in a table below a secret name, and a secret that is a JSON number
- [ ] 13.4 Do not count a secret with a plain name as a mark of the plugin if no plugin marked it
- [ ] 13.5 Keep the name of a secret after a change of its value, also if the old value stands at another place
- [ ] 13.6 Compare lists in their order when the names of secrets come from the last sync, and make the comparison of very long texts faster
- [ ] 13.7 Give the last synced state to `aisync check` and `aisync resolve`, so that they show the same findings as a push
- [ ] 13.8 Take the lock in `aisync secrets fill` and `aisync secrets backup`, and look for guest mode after the lock in `aisync export`
- [ ] 13.9 Keep a new vault if a pull waits at a question at the same time
- [ ] 13.10 `aisync remove`: name a value of the user that another machine changed, before it goes away
- [ ] 13.11 Names that differ only in case: let a push continue after the answer `l`, complete a renamed skill in one pull, and name an item that a pull leaves out
- [ ] 13.12 Correct two messages: "not sent" after a private item becomes portable, and the reason for a file that the user creates after a stopped pull
