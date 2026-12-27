# Configuration inventory

This file lists what each tool stores and the proposed sync class. `design.md` defines the classes. The inventory uses the files on the first machine (macOS, 2026-12-26) and the public documentation of each tool.

## Claude Code

`CLAUDE_CONFIG_DIR` can move the folder, so the tool reads that variable first.

| Item | Class | Notes |
|---|---|---|
| `~/.claude/CLAUDE.md`, `AGENTS.md` | sync | Follow each `@` import. An import outside the folder needs a decision |
| `rules/`, `agents/`, `commands/`, `output-styles/`, `themes/`, `workflows/` | sync | Not present on the first machine |
| `skills/<name>/` | sync | The complete folder. No user-made skill on the first machine. Leave out `skills/synced/` (from claude.ai) and `skills/.trash/` |
| `keybindings.json` | sync | Key analysis. Not present on the first machine |
| `settings.json` | sync by key | See the next table |
| Status line script | sync | Found through `statusLine.command`, not through a fixed name |
| `hooks/` and other scripts that settings name | sync | Leave out scripts that another program manages |
| `dev-mods/<id>/<name>/` | sync, self-made | The first machine has one. It has no marketplace, so the tool must copy its source |
| `agent-memory/`, `projects/<project>/memory/` | account | Private facts. The folder name comes from the absolute project path, so it changes on each machine. Match by git remote |
| `~/.claude.json`: `mcpServers` | sync, or account for a private host | `env` and `headers` values are secrets |
| `~/.claude.json`: project `mcpServers` | account | Match the project by git remote |
| `~/.claude.json`: trust choices | never | Each machine makes its own trust choice |
| `~/.claude.json`: all other keys | never | Account data, IDs, caches, counters |
| `plugins/` | reinstall | Settings name the plugins. Plugins from claude.ai in `plugins/synced/` stay out. `plugins/data/` and `plugins/store/` are `ask` |
| `.credentials.json`, macOS keychain entry | never | Sign in again |
| `projects/*.jsonl`, `history.jsonl`, `sessions/`, `file-history/`, caches, `*.bak*` | never | Transcripts can take hundreds of megabytes |

### Keys in `settings.json`

| Key | Class | Reason |
|---|---|---|
| `model`, `effortLevel`, `modelSettings`, `tui`, `attribution` | sync | Plain preferences |
| `enabledPlugins`, `extraKnownMarketplaces` | sync, or account for a private marketplace | Claude Code installs the plugins at start. A Swift plugin needs a macOS or Linux Swift tool |
| `permissions` | sync | Paths and commands differ for each operating system. A change needs approval |
| `hooks` | sync by entry | Leave out the entry that Herdr manages |
| `statusLine` | sync | Path and shell |
| `env` | by variable: sync, machine, or account | Known variables have a class. Telemetry, proxy, and endpoint values are `account`. Unknown variables are `ask` |
| `autoMode` | account | Describes the user's environment, with paths |
| `apiKeyHelper` and other command helpers | sync | Executable content |

## Herdr

Two programs have separate folders. On Windows, the Herdr documentation gives `%APPDATA%\herdr\config.toml` for the first one.

| Item | Class | Notes |
|---|---|---|
| `~/.config/herdr/config.toml` | sync | Theme, keys, commands, `default_shell`, `new_cwd`. Keep comments. `HERDR_CONFIG_PATH` can move it |
| `~/.config/herdr/session.json`, snapshots, logs, sockets | never | State with absolute paths |
| Saved SSH machines (`herdr machine list`) | account | Host names and user names. The file location is not documented, so the tool reads the command output |
| Herdr plugins (`herdr plugin list`) | reinstall | From GitHub. A plugin linked from a local folder needs a copy of its source |
| Installed integrations (`herdr integration status`) | reinstall | Claude and Codex hooks on the first machine |
| `~/.config/herdr-app/settings.json` | sync | `core`, sound files, and `worktrees.directory` hold paths |
| `keys.json` | sync, differences only | An edited file gets no new defaults |
| `layouts/<name>.json`, `mods/<name>/` | sync if user-made or changed | See the note on hashes |
| `themes/`, `programs.json`, `AGENTS.local.md`, user icons | sync | `programs.json` `run` entries are executable content |
| `shared.json` | ask by key | `layout` is a preference. Space colors use local IDs |
| `AGENTS.md`, `*.d.ts`, `frame/`, `icons/` | never | Herdr writes them again at start |
| `view.json`, `window.json`, `seen.json`, `installed.json`, `data/`, `telemetry/`, caches, sockets | never | State |

`installed.json` holds a hash for each shipped file. For mods, the hash is 64-bit FNV-1a of the file. All 334 mod files on the first machine matched, so the tool can detect a changed shipped mod. The three layout hashes did not match any simple hash of the file. The tool must treat an unmatched layout as `ask`. Herdr does not record `keys.json` and `themes/`, so they are `ask` too. It adds `jsconfig.json` and `gpui-kit.d.ts` to mod folders without a record, and the tool ignores these files.

## Codex (later change)

| Item | Class | Notes |
|---|---|---|
| `~/.codex/AGENTS.md` | sync | A symlink to the Claude file on the first machine. Store the link, not the content |
| `config.toml` | sync by key | Preferences sync. `projects`, `hooks.state`, `marketplaces` with local sources, `notify`, and app-managed MCP servers do not |
| `<profile>.config.toml`, `prompts/`, `rules/`, `keybindings.json`, user skills | sync | Leave out `skills/.system/` |
| `hooks.json` | sync by entry | Leave out the Herdr entry. Codex asks for trust again, because the trust record holds the path |
| `memories/` | account | Private facts |
| `auth.json`, SQLite files, sessions, logs, caches | never | Credentials and state |

## Cursor (later change)

| Item | Class | Notes |
|---|---|---|
| `User/settings.json`, `keybindings.json`, `snippets/` | sync | The folder differs for each operating system |
| `~/.cursor/mcp.json` | sync | Secrets in `env` and `headers` |
| `~/.cursor/cli-config.json` | sync by key | Can hold state next to permissions |
| `~/.cursor` commands, skills, hooks | sync | The public sources disagree on the paths. Test on a real install |
| Extension list | reinstall | `cursor --list-extensions` |
| User rules in the Cursor settings window | not possible now | Not found as a plain file. The user copies them by hand |

## Styling

Styling is a group that the user can select alone in a setup.

| Tool | Items |
|---|---|
| Claude Code | `themes/`, the theme preference, `output-styles/`, the status line and its script, `tui` |
| Herdr | `[theme]` in `config.toml` |
| Herdr app | `themes/`, changed `layouts/`, fonts, `colors`, `appearance`, `zoom`, user icons, sound files, `programs.json` tiles |
| Codex and Cursor (later) | TUI theme, editor theme and its extension, fonts, snippets |

The window size and the display ID do not sync. A layout holds `traffic_lights`, which is a macOS window setting, so the Windows and Linux result needs a test.

## Related items outside the tools

The tool reports these items, but does not sync them: programs that scripts call (`jq`, `git`, `bash`), shell files with tool variables, terminal key settings, launch agents, and `~/.config/anthropic`. The Claude desktop MCP file is a possible later adapter.

## Findings on the first machine

These are real cases. Each one is a test case for the analysis.

| Finding | Proposed resolution |
|---|---|
| `settings.json` calls the status line script with an absolute home path | `variable: claude_home` |
| `settings.json` holds the hook entry that Herdr manages | `reinstall` |
| `AGENTS.md` names an absolute temp folder in prose, twice | `variable: home` |
| `AGENTS.md` states a fact about macOS (`/tmp` cleanup) | `warn`. A person decides if the rule is true on Linux |
| `env` holds the host name of this machine in `OTEL_RESOURCE_ATTRIBUTES` | `machine` |
| `env` sends telemetry to a collector on `127.0.0.1`, started by a launch agent | `account`. Other machines have no collector |
| The status line script needs `bash`, `jq`, `git`, and `hostname -s` | `warn` for a target without them. On Windows, it needs Git Bash or a second script |
| `~/Projects` is a symlink to `~/Documents/Projects` | One path variable with the resolved path |
| Six auto mode entries hold paths | `account`. They stay local |
| A self-made mod exists only in `dev-mods/` | Sync the source files |
| `swift-lsp` needs a Swift language server | `warn` for a target without it |
| More than one GitHub account can be signed in | Pin the account at setup |
| `~/.claude` holds two dated backup copies of `settings.json` | `never`. An old copy can hold old secrets |
