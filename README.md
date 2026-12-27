# ai-tools-backup-sync

This project is a tool that backs up the user-level configuration of AI coding tools and keeps it in sync between machines. The first tools are Claude Code and Herdr. Codex and Cursor follow later. It runs on macOS, Windows, and Linux.

The tool moves instructions, skills, plugins, styling, key bindings, and settings. Items that belong to an account, an employer, or a client stay on the machine by default. A guest mode sets up a workstation at another company, with no way to push from it.

The project is at an early stage. It can list and analyze your configuration. Push and pull exist, but they have no connection to GitHub yet. These commands only read files:

```
uvx --from git+https://github.com/sheputis-labs/ai-tools-backup-sync aisync inventory
uvx --from git+https://github.com/sheputis-labs/ai-tools-backup-sync aisync check
uvx --from git+https://github.com/sheputis-labs/ai-tools-backup-sync aisync doctor
uvx --from git+https://github.com/sheputis-labs/ai-tools-backup-sync aisync status
```

`aisync resolve`, `aisync classify`, and `aisync marker` store your decisions in `~/.local/state/aisync`, or in `%LOCALAPPDATA%\aisync` on Windows. They do not change the files of a tool.

`aisync secrets` manages secret values. They stay in the keychain of the machine, and a Master Password can encrypt a backup of them. Install [gitleaks](https://github.com/gitleaks/gitleaks) first, because the secret scan needs it.

The output does not hold secrets, but it can hold paths, server names, and plugin names. Read it before you share it.

- [Proposal](openspec/changes/add-backup-sync-core/proposal.md): the reason and the scope.
- [Design](openspec/changes/add-backup-sync-core/design.md): the decisions, risks, and open questions.
- [Specs](openspec/changes/add-backup-sync-core/specs): the requirements and scenarios.
- [Tasks](openspec/changes/add-backup-sync-core/tasks.md): the build steps.
- [Providers](docs/providers.md): what syncs and what does not, for each tool.
- [Options analysis](docs/options-analysis.md): probable and improbable options.
- [Roadmap](docs/roadmap.md): later changes.

## Development

```
uv sync
uv run pytest
uv run ruff check
uv run ruff format --check
```

Tests use fake home folders with invented data. Do not add real configuration to this repository, because it is public.

## License

[MIT](LICENSE)
