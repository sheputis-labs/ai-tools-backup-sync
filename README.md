# ai-tools-backup-sync

This project is a tool that backs up the user-level configuration of AI coding tools and keeps it in sync between machines. The first tools are Claude Code and Herdr. Codex and Cursor follow later. It runs on macOS, Windows, and Linux.

The tool moves instructions, skills, plugins, styling, key bindings, and settings. Items that belong to an account, an employer, or a client stay on the machine by default. On a workstation at another company, use the guest mode. Nothing can leave that machine, and one command removes everything again.

The project is at an early stage. Install it with [uv](https://docs.astral.sh/uv/). It also needs `git`, [gh](https://cli.github.com), and [gitleaks](https://github.com/gitleaks/gitleaks):

```
uv tool install git+https://github.com/sheputis-labs/ai-tools-backup-sync
```

These commands only read your files:

```
aisync doctor       check the programs that aisync needs
aisync inventory    list all items and their class
aisync check        find problems before a sync
aisync status       show what a push and a pull would change
```

To connect a private repository and send your configuration, run these commands:

```
aisync init
aisync push --dry-run
aisync push
```

On another machine, run `aisync init` and `aisync pull`. To bring back the files from before a pull, run `aisync undo`.

To work without GitHub, use an archive:

```
aisync export backup.aisync.zip
aisync restore backup.aisync.zip
```

On a workstation of a client, take the archive with you, and run:

```
aisync setup backup.aisync.zip --guest --dry-run
aisync setup backup.aisync.zip --guest
```

A repository works too: `aisync setup OWNER/NAME --guest`. To take only some groups, add for example `--only skills,styling`. At the end of your work there, run `aisync remove`. It brings back the files from before the setup.

`aisync resolve`, `aisync classify`, and `aisync marker` store your decisions in `~/.local/state/aisync`, or in `%LOCALAPPDATA%\aisync` on Windows. They do not change the files of a tool.

`aisync secrets` manages secret values. They stay in the keychain of the machine, and a Master Password can encrypt a backup of them. The secret scan needs `gitleaks`.

## The plugin for Claude Code

The plugin is optional. Install it in Claude Code, after `aisync` itself:

```
/plugin install aisync --marketplace sheputis-labs/ai-tools-backup-sync
```

It adds `/aisync:status`, `/aisync:check`, `/aisync:push`, and `/aisync:pull`. At the start of a session, it shows one line if items wait for a pull or a push. Claude cannot approve code, decide a conflict, or enter a secret. For these steps, use `aisync` in a terminal.

## More

The [user guide](docs/guide.md) shows each step: the first machine, the next machine, a workstation at a client, conflicts, a lost Master Password, and a leaked secret.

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
uv run mypy
```

`uv run pre-commit install` adds a hook that searches each commit for secrets. The hook runs Gitleaks.

Tests use fake home folders with invented data. Do not add real configuration to this repository, because it is public.

## License

[MIT](LICENSE)
