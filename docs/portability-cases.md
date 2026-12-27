# Portability cases

These cases come from a real macOS machine. The tests in `tests/` use them with invented data.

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

Two cases are not complete yet. The check for programs that a plugin needs comes with task group 9. The account pin comes with task group 8.
