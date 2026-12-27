## Why

The configuration of Claude Code and Herdr, with its skills, plugins, and styling, lives in several folders on one machine, mixed with credentials, caches, and session data. If the machine fails, the configuration is lost. A plain copy to a second machine breaks, because the files hold absolute paths, macOS key names, shell commands, and values that are true for one machine only.

The owner uses macOS, Windows, and Linux. The main test case is a contractor who starts at a new company. The contractor wants the personal setup on a new workstation with little effort. Nothing from an earlier client can arrive there, and nothing from the new client can flow back.

## What Changes

- Add a command-line tool, `aisync`, that finds the user-level configuration of Claude Code and Herdr and sorts each item into a sync class.
- Move skills, plugins, self-made mods, and styling as complete units, with the programs and fonts that they need.
- Keep items that belong to an account, an employer, or a client out of the sync by default.
- Add a one-command setup for a new workstation, with a read-only guest mode and a clean removal.
- Add an analysis step that runs before each push, pull, and restore. It finds hardcoded paths, key binding problems, shell and platform problems, missing programs, and secrets.
- Add rules that resolve each finding once: path variables, key maps, and items for some operating systems, one role, or one machine. The repository can also hold separate values for an operating system. A command for them follows later.
- Add secret handling. Secrets become named placeholders. A restore or pull asks the user for each missing value. An optional vault, encrypted with a Master Password, backs up the values.
- Add push, pull, status, three-way merge, conflict handling, snapshots, and undo.
- Store the configuration in a private GitHub repository, with checks on the account and on the visibility.
- Add export to an archive file and restore from it, with no GitHub account needed.
- Add a Claude Code plugin that shows the sync status at session start and starts the same commands.

The change does not include these items. `docs/roadmap.md` holds the plan for them.

- Adapters for Codex and Cursor.
- Automatic push and pull without a user action.
- GitHub gist storage.
- Session transcripts, prompt history, and credentials that a tool creates at sign-in.

## Capabilities

### New Capabilities

- `config-inventory`: finds the configuration items of each tool and gives each item a sync class.
- `extensions-and-styling`: moves skills, plugins, self-made mods, themes, and other styling.
- `account-boundary`: keeps account, employer, and client content out of the portable set.
- `workstation-setup`: sets up a new machine with one command, guest mode, and removal.
- `portability-analysis`: finds content that breaks on another machine and blocks unsafe operations.
- `portability-rules`: stores the decisions that make content portable, and applies them in both directions.
- `secret-handling`: detects secrets, asks for missing values, and manages the vault with the Master Password.
- `sync-engine`: does status, push, pull, merge, conflict handling, snapshots, and undo.
- `github-storage`: creates and checks the private repository.
- `backup-archive`: exports to a file and restores from a file.
- `claude-plugin`: gives access to the tool from Claude Code.

### Modified Capabilities

None.

## Impact

- New Python package in this repository, and a plugin folder in the same repository.
- The tool writes to `~/.claude`, `~/.claude.json`, `~/.config/herdr`, and `~/.config/herdr-app`. A snapshot comes before each write.
- The user needs `git`, `uv`, `gitleaks` for a push, and an authenticated `gh` for GitHub storage. A guest setup from an archive needs only `uv`.
- The configuration goes to a second repository, `ai-tools-config`, which is private. An optional second private repository, `ai-tools-config-private`, holds account items, machine values, and the vault. The code repository is public and holds no personal configuration.
