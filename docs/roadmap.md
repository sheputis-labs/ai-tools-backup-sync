# Roadmap

Each row is one OpenSpec change. The order can change after the open questions in `design.md` have answers.

| Order | Change | Content |
|---|---|---|
| 1 | `add-backup-sync-core` | Claude Code and Herdr, skills, plugins, styling, analysis, rules, account boundary, secrets, vault, GitHub repositories, archive, guest setup, plugin. Runs on macOS, Linux, WSL, and native Windows |
| 2 | `add-codex-adapter` | Codex items, shared `AGENTS.md` links, trust steps |
| 3 | `add-cursor-adapter` | Cursor editor and Cursor CLI items, extension list |
| 4 | `add-auto-sync` | Background push of safe items, optional pull of items without code |
| 5 | `add-secret-providers` | Bitwarden and 1Password as sources for placeholders |

## Next small steps

- A command that stores a separate value for one operating system, for example another status line on Windows. Until then, the user puts the value in `layers/os/<os>` of the repository.

## Ideas without a plan

- A Herdr mod that shows the sync state.
- A setup script for cloud sessions and containers, with a small safe subset of items.
- Sync of project-level files that git ignores, for example `.claude/settings.local.json`.
- Named profiles that the user can switch on one machine.
- An encrypted gist as a second storage type.
