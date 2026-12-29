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

- [x] 13.1 Keep a short secret in a text file secret if its line moves, changes, or is copied, and if the file gets a new name
- [x] 13.2 Warn in the plan of a push if a place that held a secret gets a plain value
- [x] 13.3 Plugin options without the plugin files: find numbers and key names in a marked list, a secret in a table below a secret name, and a secret that is a JSON number
- [x] 13.4 Do not count a secret with a plain name as a mark of the plugin if no plugin marked it
- [x] 13.5 Keep the name of a secret after a change of its value, also if the old value stands at another place
- [x] 13.6 Compare lists in their order when the names of secrets come from the last sync, and make the comparison of very long texts faster
- [x] 13.7 Give the last synced state to `aisync check` and `aisync resolve`, so that they show the same findings as a push
- [x] 13.8 Take the lock in `aisync secrets fill` and `aisync secrets backup`, and look for guest mode after the lock in `aisync export`
- [x] 13.9 Keep a new vault if a pull waits at a question at the same time
- [x] 13.10 `aisync remove`: name a value of the user that another machine changed, before it goes away
- [x] 13.11 Names that differ only in case: let a push continue after the answer `l`, complete a renamed skill in one pull, and name an item that a pull leaves out
- [x] 13.12 Correct two messages: "not sent" after a private item becomes portable, and the reason for a file that the user creates after a stopped pull

## 14. Open low points of the reviews of group 13

None of these points blocks a release. Each one is rare, or it leads to a question too many.

- [x] 14.1 Warn if a line gets a new variable and also a plain password in the place of the secret
- [x] 14.2 Find a password of two or more words in a new line that is indented below the old one, and give no warning for a new heading there
- [x] 14.3 Keep the note of a moved line while the other repository has a conflict or an item that waits
- [x] 14.4 Find an old short value in a line with a home path if the line moves in the push that changes the password
- [x] 14.5 Use each old line only once if two secrets have one value and both lines get new words
- [x] 14.6 After a push that stops, give a stored value another name if a different machine took its name
- [x] 14.7 Show the warning "held the secret" in `aisync check` too
- [x] 14.8 Settle an item whose name got a different case on two machines
- [x] 14.9 Warn about a short file with a new name if three or more secrets in one line become plain text
- [x] 14.10 Find a number as a secret under the names `SMSPIN` and `oneTimePass`
- [x] 14.11 Keep the old value in a line that one machine moves while another machine changes the password
- [x] 14.12 Keep all files of an item in the repository while its new name in another case waits
- [x] 14.13 Find an old short value in a line if another machine deletes this line before the push
- [x] 14.14 Settle a folder or a file inside a skill whose name got a different case on two machines
- [x] 14.15 Show both texts in the question if one machine renamed the file only in case
- [x] 14.16 Keep the file of a Mac if a Linux machine adds or renames the same folder in upper or lower case
- [ ] 14.17 Ask about the name if two machines changed its case in different ways, and the scan stopped the item on one of them. Nothing is lost, but the user must rename the item by hand
- [x] 14.18 Keep two secrets apart if their names end in a number, such as `PASS_1` and `PASS_2`
- [x] 14.19 Store a value that a pull replaces, if a text here still has it
- [ ] 14.20 Do not ask for a value that a machine already has. If a machine used one value for two servers and then changes one of them, the other server can get a new name for the same value
- [ ] 14.21 Warn if a theme file gets a different case in its name and also plain text in the place of a secret. A theme file normally has no secret
- [ ] 14.22 Give each line the right name if two secrets have one value here, and the user moves both lines to another file in a different order, or to a file that already has one of them
- [x] 14.23 Find a new password in a new text if the user did not push it, and a pull then removes its setting. The store has only the older password at that time
- [x] 14.24 Find a value in a text of the private repository if a pull of the portable repository replaces this value
- [ ] 14.25 Settle a file on a Mac if the repository had two names for it before the first pull, and somebody deletes the one that the Mac changed. Nothing is lost, but the user must rename the file by hand
- [x] 14.26 Store a value that a restore replaces, and a new password that a text gets when it arrives, while the store has only the older one
- [ ] 14.27 Find a value in a text if `aisync undo` takes it away from its setting. The user must change the password after a pull, write it in a text too, and undo the pull
- [ ] 14.28 Ask for a value if a restore asked for a secret, and the repository uses its name for another one
- [ ] 14.29 Ask for a value if another machine removes a secret and uses its name for a new one
- [ ] 14.30 Ask for a value if the store has a password of a setting that another machine removed, and a new setting here gets this password
- [ ] 14.31 Keep a value that a pull took away if the user adds its setting again with a third value
- [ ] 14.32 Ask no conflict question if two machines change a password and a text keeps the earlier one, whose name waits here
- [ ] 14.33 Ask for no value if a push arrived, the program then stopped, and the user changed the same item before the next pull
