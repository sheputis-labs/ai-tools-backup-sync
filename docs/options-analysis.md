# Options analysis

Each option has a rating: probable (recommended), possible (later or in a special case), or improbable (rejected).

## Build or use an existing tool

| Option | Rating | Reason |
|---|---|---|
| New tool with adapters | Probable | No tool that was found covers Herdr, key binding analysis, and prompts for secrets together |
| chezmoi with templates | Possible | Mature, with templates for each machine, age encryption, and password manager support. It knows nothing about these tools, so the user writes each rule by hand |
| claude-code-sync (Rust, MIT) | Possible as a reference | Has path placeholders, three-way comparison, and undo. Covers Claude Code only. Its page names no built-in encryption |
| claude-nomad (TypeScript, MIT) | Possible as a reference | Has host files, a gitleaks scan, and Windows support. Covers Claude Code only, and does not sync hooks or agents |
| Plain dotfiles repository with symlinks | Improbable | No secret check, no differences for each machine, and tools overwrite links |

If the need shrinks to "copy text files between two Macs", use chezmoi and stop this project. The value of a new tool is in the analysis, the key-level classes, and the Herdr support.

The facts about other tools come from their public pages on 2026-12-26. Nobody tested the tools for this analysis.

## Storage

| Option | Rating | Reason |
|---|---|---|
| Private GitHub repository | Probable | Access control, folders, history, and merge support |
| Archive file | Probable | Works without a network or an account. Serves as manual export and restore |
| Any private git remote | Possible | The same engine works. The visibility check needs a replacement |
| Secret GitHub gist | Improbable | Not private: anyone with the URL can read it, with no sign-in. Gists have no folders. Reconsider only if the whole content is encrypted |
| iCloud, Dropbox, Syncthing | Improbable | No merge, and a partial sync can reach live files. An archive file can still go there |
| claude.ai sync | Improbable as the base | It sends skills and plugins from claude.ai to a machine. Local items do not go up, and settings are not covered |

## Separation of account data

| Option | Rating | Reason |
|---|---|---|
| Portable repository plus an optional private one | Probable | A guest machine never downloads account data. Read access can cover the portable part alone |
| One repository with role filters | Improbable | Each clone holds all items and the full history |
| One repository with a branch for each role | Improbable | The same credential can read each branch, and changes need merges between branches |
| Encryption of account items in one repository | Possible | Safe content, but names and history stay visible on a guest machine |

## New workstation at another company

| Option | Rating | Reason |
|---|---|---|
| Archive file, guest mode | Probable | No personal sign-in on the machine, and it works without GitHub |
| Read-only deploy key, guest mode | Probable | Also gets later updates. The user can cancel the key after the contract |
| Full sign-in with the personal account | Improbable | Leaves a personal credential on a company machine, and allows a push of client data |

## Shape of the tool

| Option | Rating | Reason |
|---|---|---|
| CLI plus a thin Claude Code plugin | Probable | Works on a new machine and in every tool |
| Plugin only | Improbable | A new machine must restore before Claude Code is set up. Herdr and Codex cannot use it |
| Background service | Improbable | More risk for a small gain, because configuration changes rarely |
| Herdr mod with a sync panel | Possible | A later addition on top of the CLI |

## When to sync

| Option | Rating | Reason |
|---|---|---|
| Manual push and pull, with a notice at session start | Probable | The user sees each change |
| Automatic push of safe items | Possible | Later. `SessionEnd` hooks share a budget of 1.5 seconds, so a separate process must do the push |
| Automatic pull of items without code | Possible | Later, after the approval step has proved itself |
| Automatic pull of hooks and other code | Improbable | One bad push runs code on every machine |

## Secrets

| Option | Rating | Reason |
|---|---|---|
| Placeholder, prompt, and keychain | Probable | Default. No secret leaves the machine |
| Vault with a Master Password, in the age format | Probable, opt-in | Restores all values with one password. A public tool can open it |
| Password manager as the source (Bitwarden, 1Password) | Possible | Good later addition. Placeholders already allow it |
| Encryption of the whole repository | Possible | Hides everything, but removes readable differences and merge on GitHub |
| Own encryption format | Improbable | High risk and no gain |
| Secrets in plain text in a private repository | Improbable | One wrong setting exposes them, and git history keeps them |

## Language

| Option | Rating | Reason |
|---|---|---|
| Python 3.12 with uv | Probable | `tomlkit` keeps comments in TOML, uv installs Python, and the owner uses this stack |
| Go | Possible | One fast binary. Needs signing, and TOML edits that keep comments are harder |
| TypeScript | Possible | Good JSON support. Needs Node on each machine |
| Bash | Improbable | Does not run on native Windows without extra tools, and merges are hard |

## Sources

- https://github.com/perfectra1n/claude-code-sync
- https://github.com/funkadelic/claude-nomad
- https://www.chezmoi.io/user-guide/manage-machine-to-machine-differences/
- https://docs.github.com/en/get-started/writing-on-github/editing-and-sharing-content-with-gists/creating-gists
- https://code.claude.com/docs/en/claude-directory.md
- https://code.claude.com/docs/en/keybindings.md
- https://code.claude.com/docs/en/hooks.md
- https://code.claude.com/docs/en/statusline.md
- https://code.claude.com/docs/en/plugins/install.md
- https://developers.openai.com/codex/config-reference
- https://cursor.com/docs/cli/reference/configuration
