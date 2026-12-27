## Context

`docs/providers.md` lists what each tool stores. `docs/portability-cases.md` lists the problems found on the first machine. `docs/options-analysis.md` compares the storage, engine, and language options. This design records the decisions.

Five facts shape the design:

- Tools mix configuration with state in one file. `~/.claude.json` holds personal MCP servers next to account data and more than 100 cache keys. A file-level copy is not safe.
- Tools write to their own configuration files while they run. A symlink or a git checkout in place breaks, or fills with noise.
- Some files belong to another program. Herdr writes its own hook script and its own hook entry in `settings.json`. A copy of that entry holds the wrong path and an old version.
- An untouched Herdr app `keys.json` gets new default shortcuts on upgrade. An edited file does not. A copy of an untouched file stops these upgrades on the target.
- A pulled hook, status line, MCP server, or mod is code that runs on the target machine.

## Goals / Non-Goals

**Goals:**

- A new machine reaches a working setup with one command and a list of the remaining manual steps.
- A change on one machine reaches the others without breakage, and the user sees every risk before a write.
- Each portability decision is made once and stored. A decision that a text is not a secret is an exception: each machine makes it, see decision 19.
- Each write can be undone.

**Non-Goals:**

- A general dotfiles manager. Shell files, terminal files, and git files stay out of scope.
- Translation of configuration between tools, for example from Claude Code hooks to Codex hooks.
- Use by several people on one repository.

## Decisions

### 1. Copy and render, with a portable form in the repository

The repository holds a portable form of each item. `capture` turns a live file into the portable form. `render` turns the portable form into a live file for one machine. Live files stay normal files.

A push runs capture, then renders the result for the same machine. The rendered result must have the same meaning as the live file: the same bytes for text files, and the same parsed data for JSON and TOML files. If it does not, the push stops for that item. This check catches a wrong substitution before it spreads.

Alternatives: symlinks into a repository, or `~/.claude` as a git repository. Rejected, because neither can change content for each machine, and both put state files next to a `git add`.

### 2. A sync class for each item, at key level

| Class | Meaning |
|---|---|
| `sync` | Goes to the repository and to every machine |
| `machine` | Stays on the machine. With the private repository, it is backed up and returns only to the same machine. A single hook has no name, so it has no backup |
| `account` | Belongs to an account, an employer, or a client. Stays on the machine unless the user opts in |
| `ask` | Is unknown. The user picks a class once |
| `reinstall` | Does not sync. The owner program installs it again, and a pull names the command |
| `never` | Is never read into the repository |

Each adapter is a data file with paths, classes, and key-level rules, plus a small Python module for special cases. `settings.json` syncs the keys that the adapter lists. From `~/.claude.json`, only `mcpServers` and two preference keys leave the file. An unknown file or key gets the class `ask`, so a new tool version cannot leak a new cache or credential.

### 3. Path variables

Built-in variables are `home`, `claude_home`, `herdr_home`, and `herdr_app_home`. The user adds others, for example `projects`. The text form is `${aisync:projects}`. The prefix prevents a clash with shell variables and template syntax. Capture replaces the longest matching path first. It also matches the path with symlinks resolved, because `~/Projects` and `~/Documents/Projects` can be the same folder. That spelling gets the form `${aisync:projects:real}`, so each file returns with the same bytes. A Windows path with backslashes gets the form `${aisync:back:projects/x}`. The text `${aisync:` in a live file becomes `${aisync:escape}`.

Render uses forward slashes on Windows, because Git Bash and the Claude Code status line accept them. A path that had backslashes keeps them on Windows.

Each path finding has one of these resolutions:

- `variable`: use a path variable. A path below a known folder gets its variable without a question.
- `machine`: use the item on this machine only. The private repository gets a copy as a backup.
- `literal`: accept the path as it is, for example in an example inside a skill.
- `limit`: send the item only to the systems where it works.

### 4. Layers for differences

The order is base, operating system, role, machine. A later layer wins. JSON and TOML files merge by key. Text files use a full replacement in a layer. Roles are names that the user picks, for example `personal` and `work`. A role also limits what a machine receives.

When the user changes a value that comes from a layer, the push writes the change to that layer. A new key goes to the base layer. The tool writes the operating system layer by itself only for key bindings that one system has. For another difference between systems, the user puts a file or a key in `layers/os/<os>` of the repository. No command does this in the first version.

### 5. Key bindings

The analysis reads each binding into a common form: modifiers, key, context, and action. Then it applies the rules of the target:

- The target has no Cmd key, or the terminal does not report it.
- The key is reserved by the tool or by the operating system.
- The key takes a control letter that terminal programs need.
- The key uses Ctrl+Alt, which is AltGr on many Windows keyboards.
- Two bindings become the same key after a modifier change.

A plain change from Cmd to Ctrl is not safe. On the first machine, the default Herdr app keys give 10 direct collisions, for example `cmd-1` with `ctrl-1` and `cmd-v` with `ctrl-v`. It also takes `ctrl-d` and `ctrl-w` from the shell. So the tool proposes a key map, and the user confirms it. Without a confirmed map, a binding with Cmd stays on macOS, and a pull on another system names it. The other problems of a key are warnings, because the binding still works on some keyboards.

For Herdr app keys, only the differences from the defaults sync. The installed Herdr program contains its default files, so the tool reads them from the program file and opens no window. The program holds the defaults of some earlier versions too, and the tool uses the set that is closest to the live file. If the program is not on the machine, the user decides about the file.

### 6. Findings

Each finding has a rule ID, a severity, a location, and a proposed resolution.

- `block`: the operation does not write this item. Examples: a secret, invalid JSON, an unresolved key collision.
- `warn`: the operation continues after the user agrees. Examples: a program that is missing on the target, an unknown path in prose.
- `info`: no action is needed.

A push checks against macOS, Linux, and Windows each time, and against each known machine profile. A pull checks the new content against the real machine and names each problem in the plan. `aisync check --target windows` checks one target. In a run without a terminal, `warn` counts as `block` for that item, unless a stored rule accepts it. A warning about an older tool version on another machine is an exception, because it does not belong to one item.

### 7. Secrets, prompts, and the vault

Detection uses three sources: `gitleaks`, key names such as `token` and `authorization`, and MCP `env` and `headers` values. A detected secret becomes `${aisync:secret:NAME}`. The live value goes to the operating system keychain through `keyring`, or to a file with mode 0600 when no keychain exists. On native Windows, the fallback uses a file with an access list for the user only.

The last synced state is a fourth source. It tells which places held a placeholder, so a short or plain value stays secret there. The tool compares each line of a text with the lines of the last sync, in the form that this machine has. An equal line gets its old form back. In a changed line, the tool replaces each known value of 4 characters or more, but only as a complete word. A shorter value stays plain in such a line, because it is part of too many other words. The plan of the push then names that place. The same rule applies to each text in a setting.

A machine can have two repositories, so each engine also reads the last synced state of the other one. An item can move from one to the other. If the other repository does not have the item yet, the push notes its portable text in `moved.json`. The note goes away when the other repository has the item. A user can also move one line of a text. So the push also notes each line with a placeholder that left its repository, and the next push of the other repository removes these lines.

A new value keeps the name of its place, so this place does not change on the other machines. If the old value is still in use, the old value gets the next free name. Each other machine then asks once for the value with the new name.

A restore or pull finds each placeholder without a local value. It then uses this order:

1. The keychain of this machine.
2. The vault, if one exists. The tool asks for the Master Password once.
3. A prompt for each value that is still missing. The prompt shows the name and the items that need it. The user can enter the value or skip it.

An item with a skipped secret is not written, because an empty value fails in ways that are hard to trace. The final report lists it, and `aisync secrets fill` completes it later.

The vault is one file, `vault/secrets.age` in the private repository, in the standard age format with a passphrase. The user opts in. age derives the key with scrypt and encrypts with ChaCha20-Poly1305. The standard format matters: the user can open the vault with the public `age` program if `aisync` no longer works. The tool does no cryptography of its own.

Rules for the Master Password:

- The tool accepts it only from a hidden terminal prompt. It rejects a command argument and an environment variable, because both can end up in logs and transcripts.
- Claude never handles it. The plugin tells the user to run the command in a separate terminal.
- The minimum is 16 characters. The tool offers a generated passphrase of 6 words.
- Nobody can recover it. A user who forgets it creates a new vault from a machine that still has the values.
- A password change does not protect old vault copies in the git history. After a suspected leak, the user must replace the secrets themselves.

Sign-in tokens never enter the vault. Claude Code and Codex renew them, so an old copy fails or signs out the other machine. The user signs in again on each machine.

### 8. Three-way merge

Each machine keeps the last synced version as the base, in `~/.local/state/aisync` (or `%LOCALAPPDATA%\aisync`). JSON and TOML merge by key. A table that is one item, for example a theme or an MCP server, makes no sense in parts. So if one side deleted it and the other side changed it, the complete table is one conflict. Known lists, for example permission rules, merge as sets. Other lists are one value. Text merges by line with `git merge-file`.

A conflict never puts conflict markers in a live file. The live file stays as it is until the user picks local, remote, or an edited result. A pull with one conflict still applies the other items.

On the first pull, no base exists. The tool shows each difference and asks. A deletion spreads only if the base has the item. If a push deletes more than 5 items, the tool stops and asks. If a whole tool folder is missing, the tool deletes nothing and names `aisync pull`.

### 9. Safe writes

A pull runs these steps: get a lock, fetch, check, show the plan, ask for approvals and secrets, take a snapshot, write. Each file write is atomic. Before each write, the tool compares the live file with the version it read. If a running tool changed the file, the item stops and the user runs the pull again. The tool keeps the last 20 snapshots, and `aisync undo` brings back the files of the last command.

After a pull that changes the Herdr configuration, `herdr config check` and `herdr server reload-config` run.

The tool reads the repository from git objects and never from files that git writes. It refuses a path that leaves the tool folder, a credential file, and each item that never syncs. So write access to the repository gives no write access to other files. A file outside the tool folder, for example an import from `~/notes`, needs approval each time it changes.

If an item stays unchanged after a pull, the last synced version of this item stays too. The next pull offers it again, and a push does not report it as deleted.

### 10. Approval for executable content

A pull compares each executable item with the last approved hash on this machine. It keeps one hash for each item. With a list of old hashes, somebody can bring back an older version that has a known problem. Executable items are hooks, the status line, MCP server commands, `apiKeyHelper` and similar commands, plugin sources, Herdr mods, Herdr custom commands, and scripts in skills. Changes to permission rules and to auto mode rules count too, because they widen what the agent can do. A new or changed item needs approval, with the complete difference shown. `--yes` does not cover it.

The question shows the live text, so a variable cannot hide a part of a command. A value of a variable cannot hold a character that a shell reads as a command. A shared value counts only if it is a folder below the home folder.

A change that takes a limit away needs approval each time, with no stored hash. This covers the removal of a `deny` or `ask` rule, another permission mode, each change of the sandbox, and the removal of a hook or of a script that a setting names. An approval of the same content from an earlier time does not count. It also covers a plugin that is turned on again, the removal of a self-made plugin, and an installed plugin with hooks that is turned off. A hook in a plugin can be a check too.

### 11. Two repositories, one of them optional

| Repository | Content | Created |
|---|---|---|
| `ai-tools-config` | Portable items with class `sync`, and the layers for operating system and role | At `init` |
| `ai-tools-config-private` | Account items that the user opted in, machine values, machine profiles, and the vault | At the first opt-in |

Both are private on GitHub. The split exists for the guest case. A clone puts every file and the full history on the disk of the client, even if the tool does not apply them. A separate repository keeps account data off that disk and allows read access to the portable part alone. Branches or folders in one repository do not give this protection.
 
Setup pins the account and the repository ID. This matters, because a user can have a personal and a work account signed in. Before each push, the tool asks GitHub for the visibility. If the repository is not private, the push stops. If GitHub does not answer, the push stops too.

Git gets the token of the pinned account through its environment. The tool also turns off credential helpers and address rules from the git configuration of the user, because both can lead to another account.

Each repository says in `aisync.toml` which of the two it is, and `init` refuses the wrong one. An item belongs to exactly one repository on a machine. If the private repository holds an item, the portable side leaves it alone.

`docs/options-analysis.md` explains why a gist is not in this change. In short, a secret gist is not private: anyone with the URL can read it.

The owner of a configuration repository can be a user account or an organization. In an organization, other members can have read access to a private repository. So `init` shows who can read the repository, and asks for confirmation if the user is not the only one.

The code repository, `sheputis-labs/ai-tools-backup-sync`, is public. A new machine can then install the tool with uv and no sign-in. It holds no personal configuration, and its tests use invented data only. CI scans each change for secrets.

### 12. Reinstall instead of copy

Claude Code installs enabled plugins from `enabledPlugins` and `extraKnownMarketplaces` in user settings when it starts. So the tool syncs these keys and never copies the plugin cache. It does not record plugin versions. If a new machine has Herdr but not its hook, the first pull proposes `herdr integration install claude`. Skills and plugins below a `synced` folder come from claude.ai and stay out.

### 13. Python with uv

Python 3.12 with uv. `tomlkit` keeps comments in TOML files, which matters for `config.toml` in Codex and Herdr. `pyrage` gives age encryption. uv installs Python itself, so a new machine needs only uv. Alternative: one Go binary. It starts faster, but it needs signing for macOS and Windows, and its TOML libraries are weaker at edits that keep comments.

### 14. Plugin as a thin layer

The CLI does all the work. The plugin adds skills for status, check, push, and pull, and one `SessionStart` hook. The hook compares local hashes and the last fetched state, starts a fetch in the background, and prints one line only if there is something to do. It never writes configuration. The hook is synchronous, because Claude Code does not show the message of an asynchronous hook to the user. The fetch takes the lock, and other commands wait for it for some seconds.

The program itself refuses questions in a session of an agent, also if the agent gives it a terminal. The text of a skill alone is not enough for this. The program reads the variables that agents set for their commands. A new machine has no Claude Code plugin yet, so restore must work from the CLI alone.

### 15. Account items stay local by default

The class `account` covers these items:

- Auto memories and agent memories.
- Auto mode environment rules.
- Telemetry targets, proxy values, and other endpoints in `env`.
- MCP servers with a private host, or with a sign-in to a company service.
- Plugins from a marketplace that is not public.
- SSH machines, project entries, and organization IDs.
- Skills and plugins that claude.ai supplies. They follow the account by themselves.

Portable files can also hold account content in prose. For example, a skill can name a client. So the tool builds a list of markers from this machine: email addresses, GitHub account names, organization names in git remotes, host names, and terms that the user adds. A marker in a portable item is a `block` finding until the user removes it, accepts it, or moves the text to an account item. The list itself is sensitive, so it stays on the machine and never enters the portable repository.

`status` gives the number of items that stay local, so the user knows that they have no backup. `aisync inventory` lists them. An opt-in is for one item and needs a role, for example `personal`. One hook has no fixed name, so it cannot be opted in.

Claude Code names a project folder after its full path, so the name holds the user name. The portable form uses `projects/@home-...` for a project in the home folder. The memory of a project then reaches the correct folder on another machine.

### 16. Setup and guest mode

A new machine needs one command. `aisync setup <source>` takes a repository or an archive. It checks the machine, applies the portable set, and ends with a short list of manual steps. Claude Code itself installs the plugins that `settings.json` names, at its next start.

With `--guest`, these rules also apply:

- Items arrive only through `aisync setup`. Each other command that exchanges data is off, and no account layer applies. A new command is off in guest mode until somebody adds it to a list.
- The source is the portable repository or an archive. The tool does not need a personal GitHub sign-in on the machine. An archive works with no GitHub access. For updates, a read-only deploy key for the portable repository is enough.
- The local state holds no account name, no repository address, and no marker list. So an update needs the source again.
- Settings that the company manages win. The tool reads them, reports each clash, and never tries to go around them.
- Existing files on the machine stay. The first-sync rules in decision 8 apply.

`aisync remove` ends the use of a machine. It puts back the files from before the setup, removes the plugins, skills, and secrets that the tool added, and deletes the local state. It asks before it touches a file that changed after the setup.

Snapshots are for `aisync undo`, and the tool deletes old ones. So the removal has its own record. For each file, it holds the content from before the first write, and the last content that `aisync` wrote. For `~/.claude.json`, it holds only the top-level keys that `aisync` writes, because the rest is account data. With both contents, the tool can take back its own values and keep later changes of the user.

An export holds only the portable set by default, so an archive is safe to carry to a client. An archive is a zip file with the repository layout and a manifest. The tool checks all paths and checksums before it uses one file. A full archive is the same zip file, encrypted in the age format. A restore has no last synced version to compare with, so it asks about each item that is different on the machine.

### 17. Skills, plugins, mods, and styling as units

A skill is a folder, so it moves as a folder: instructions, scripts, references, and executable flags. The analysis checks its scripts, and also the programs and MCP servers that it names.

A plugin from a public marketplace moves as a name and a source. A plugin or mod that exists only on the machine has no source to install from. The first machine has one in `~/.claude/dev-mods`. The tool copies the source files of these items, without build output, and flags them as executable content. It installs them on the target through a local marketplace folder that `aisync` manages.

Claude Code loads a mod from `dev-mods` only in the session that made it, and deletes the folder after some time. So a copy at the same place has no use on another machine. The portable name of a self-made plugin is `claude/@plugins/<name>`. On a target, the files go to `~/.claude/aisync-plugins/<name>`, and `aisync` writes the catalog file of that marketplace. Two entries in `settings.json` declare the marketplace and turn the plugin on. Claude Code then loads the plugin at its next start, with no install command. This was tested with version 2.1.358. A mod that Claude Code deleted does not count as a deletion by the user.

A marketplace is public if one of four public hosts gives its content without a sign-in. The question uses an empty home folder, so no stored credential can change the answer. All other sources count as private. The answers stay in the state folder, so `status` needs no network.

Build output does not sync, unless a file of the plugin names it, for example `dist/server.js`.

Styling means Claude Code themes, output styles, and status line, plus Herdr themes, layouts, icons, sounds, fonts, and colors. The tool does not copy font files, because of licenses. It reports a font that is missing on the target. A sound or an icon that a setting of the Herdr app names moves with the setting. A sound that `config.toml` of the terminal names does not move, because the user can select it again with one line.

### 18. Native Windows from the first version

- Drive letters and both slash types are valid input. Names that differ only in case or in their Unicode form stop with a message.
- If the user cannot create symlinks, the tool writes a copy of a linked file and keeps the link in the portable form. A link to a folder is left out, with a message.
- A locked file stops its item with a clear message.
- Access lists replace file modes for private files.
- Shell scripts keep LF line endings. The executable flag comes from the portable form.
- A Bash status line works only with Git Bash. Without it, the tool proposes to send the status line only to the other systems. It does not translate scripts.
- WSL and Windows on one computer count as two machines.

### 19. What a repository can decide

Somebody who can write to the repository, or an error on another machine, must not widen what this machine sends or runs. So the tool reads the shared rules with these limits:

- A shared rule can hold an item back, but it cannot make an item sync that is local or unknown by default. The user confirms this one time on each machine. The confirmation is in the local state. A pull confirms an unknown item by itself if the user accepted its content in the plan. The rules of the private repository have the same limit.
- A shared rule cannot accept a secret, a marker, or a machine value. A hash of a short secret is also easy to guess, so it does not go to the repository.
- A shared rule never names an item that stays local, or a marker.
- A setting from another machine can name any file. So a file outside the tool folder never syncs before the user picks a class for it on this machine. A file in the tool folder that is unknown, that is there at the time of the pull, and that only a pulled setting names, waits for the same answer. The tool writes a record before the first write of a pull, so this is also true after a pull that stopped in the middle.
- A pull never deletes a file outside the tool folder. It never replaces something that the comparison did not see.

The last check of a push reads the final files, their names, and the rules. It searches them for stored secrets and markers, so an error in an earlier step does not reach the repository.

## Commands

```
aisync init                 create or connect the repository, name this machine
aisync setup <source>       set up a new machine, with --guest for a read-only machine
aisync remove               bring back the files from before aisync, or --keep-files
aisync inventory            list the items and their classes, with no values
aisync status [--json]      show local, remote, and conflicting changes
aisync check [--target X]   run the analysis only
aisync resolve              decide each open finding and store the rule
aisync classify ITEM CLASS  set the class of one item
aisync marker               add a term, for example a client name, that must not leave
aisync opt-in ITEM          send one account item to the private repository
aisync role [NAME]          show the roles of this machine, or add one
aisync push | pull          sync one way, with a plan before each write
aisync notice               print the line for the start of a session, for the plugin
aisync diff [item]          show differences in portable form
aisync undo                 bring back the files of the last pull or restore
aisync export | restore     write or read an archive file
aisync secrets list | fill | backup | change-password | new-vault | forget NAME
aisync doctor               check the programs that aisync needs
```

## Repository layout

```
ai-tools-config
  aisync.toml               format version, rules, variables, role names
  base/claude/...  base/herdr/...
  base/files.json           executable flags and links, one such file in each layer
  base/claude/@plugins/...  source of self-made plugins and mods
  layers/os/<os>/...  layers/role/<role>/...

ai-tools-config-private     optional
  account/<role>/...        opted-in account items
  layers/machine/<id>/...
  machines/<id>.toml        operating system, roles, tool versions, missing programs
  vault/secrets.age
```

## Risks / Trade-offs

- [A secret is not detected and reaches git history] → Three detection sources, a class of `ask` for unknown keys, a private repository, and a text on how to replace a secret. Detection is never complete.
- [Personal data reaches a work machine, for example memories or auto mode rules] → These items have the class `account` and stay local by default. Markers catch account content in portable files. A marker list is never complete, so the user reviews the first push.
- [The adapter falls behind a new tool version] → Unknown keys do not sync, and `status` lists them. The machine profile records tool versions, and an older target gets a warning.
- [Someone gets the repository and attacks the vault offline] → scrypt, a 16-character minimum, and a generated passphrase option.
- [Someone who can write to the repository runs code on every machine] → Approval for executable content, and a pinned repository ID.
- [Claude Code rewrites `settings.json` during a pull] → The compare step before each write.
- [Client data flows from a workstation to the personal repository] → Guest mode has no push.
- [A company forbids personal tools or personal configuration] → The tool states this at guest setup. The user must follow the company rules.
- [`machine` and `account` items have no backup by default] → `status` gives their number, and the private repository is one step away.
- [The approval step becomes a habit] → Approval appears only for a changed hash, or for a change that takes a limit away.

## Migration Plan

The first run on the first machine only reads: `init`, `check`, `resolve`. The first push creates the repository. A second machine starts with `pull` and a snapshot. To go back, run `aisync undo` and delete the repository. No tool depends on `aisync` at run time.

## Resolved Questions

- Platforms: macOS, Windows, and Linux, so native Windows is in this change.
- Account items, memories included: not synced by default.
- The code repository is public. Both configuration repositories are private.

## Open Questions

1. Answered in task 5.4: a clean `HERDR_APP_HOME` stays empty until the app opens a window. The default files are in the program file. This was tested on macOS only, so Windows and Linux need the same test.
2. Does the Herdr app use `~/.config/herdr-app` on Windows too? Its documentation names no other folder. A test on Windows must confirm it.
