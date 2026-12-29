# Providers

This file lists each provider, harness, and app that `aisync` knows. For each one, it shows what syncs, what does not sync, and what is important. `CLAUDE.md` holds the rule to keep it current.

## Status

| Provider | Inventory | Analysis | Push, pull, and backup |
|---|---|---|---|
| Claude Code | Works | Works | Works, in an early version |
| Herdr (terminal) | Works | Works | Works, in an early version |
| Herdr app (desktop) | Works | Works | Works, in an early version |
| Codex | Planned | Planned | Planned |
| Cursor | Planned | Planned | Planned |

Nothing leaves your machine before you run `aisync init` and `aisync push`. "Syncs" means that the item is part of a push.

## What the results mean

| Result | Meaning |
|---|---|
| Syncs | Goes to your private repository and to your other machines |
| Installed again on each machine | Does not sync. The owner program installs the item, and the tool names the command |
| Stays local: account, employer, or client | Stays on this machine, unless you opt in for the item |
| Stays local: this machine only | Is true for one machine only |
| You decide first | Does not sync until you pick a class. Each unknown item starts here |
| Never syncs | Credentials, state, caches, and history |

`aisync classify` and `aisync resolve` change the class of an item. The class of an item that can hold credentials cannot change. State of a tool, for example its history, can never sync.

Most decisions go to the repository, so that you answer one time. These decisions stay on each machine:

- An item that stays local or has no class by default. If another machine syncs it, this machine asks you first. An exception is an item without a class that a pull wrote after you accepted the plan.
- A decision that a text is not a secret, not a marker, or not a value of this machine.
- A decision that an item stays local, and a decision about a program that is missing on one machine. They can name private things.

A marker is a term that must not leave this machine, for example a client name. The tool finds your email address, GitHub accounts, host name, and git organizations by itself. Add other terms with `aisync marker`. The list stays on this machine.

The tables below come from the adapter files. The first rule that matches wins, and an earlier rule for something inside a folder wins over a later rule for the folder.

## Push and pull

This applies to all three tools.

- A push and a pull show a plan first. `--dry-run` stops after the plan.
- Changes on two machines join by key, by line, or by list entry. If both machines changed the same place, the pull asks you. Your file never gets conflict marks.
- If one machine deletes a theme, a server, or another setting with several parts, and the other machine changes a part of it, the pull asks you too. It never keeps only the changed part.
- Content that can run code needs your approval in a terminal, and `--yes` does not count. Examples are hooks, the status line, MCP servers, skills, mods, permission rules, and environment values. The question shows the complete change, with the real folders in place of the variables. The approval counts for the last version only, so an older version needs a new one.
- A change that removes a limit needs your approval too, each time. Examples are the removal of a `deny` rule or a hook, another permission mode, a change of the sandbox, a self-made plugin that goes away, a plugin with hooks that is turned off, and a plugin that is turned on again.
- A push checks all items before it sends them. If an item has a problem, the push leaves it out, continues with the others, and ends with an exit code that is not zero. Without a terminal, an open warning also stops its item. A warning about an older tool on another machine does not.
- If Herdr is not on this machine, its items do not arrive. The items of Claude Code arrive also without it. The pull says so in one line. If you do not accept a script, a setting that needs the script does not arrive either. A permission rule arrives, because it can be a limit.
- A pull names problems of the new content on this machine: folders and programs that do not exist here, commands of another system, and keys that this system does not get.
- Before each write, the tool keeps a copy of the old file. `aisync undo` brings back the files of the last pull. The tool keeps 20 snapshots.
- A snapshot holds the live files, so it can hold secrets. Only your user can read it.
- An item without a class, or with a local class, stays as it is on both sides.
- A deletion spreads to your other machines. If a push deletes more than 5 items, the tool asks again. If the folder of a tool is missing, the tool deletes nothing.
- A file that aisync cannot read is not a deleted file. Examples are a closed folder, a configuration file with a syntax error, and a plugin with a damaged `plugin.json`. This is also true for the files that such a file names.
- If a pull brings a setting or an import that names a file of this machine, the file stays here. It syncs after you decide so with `aisync resolve`. A file that you create after the pull is different: the setting names it already, so the next push sends it.
- If you delete the old copy of an item in the repository, the item on this machine stays, also if you sync it again later.
- A pull never deletes a file outside the folder of a tool, and never the source folder of a plugin that you develop.
- If a file is at the place of a new item, and the tool did not compare it, the pull leaves both as they are. This includes names that differ only in case. If another machine changed only the case of a name, the pull changes it here too.
- On macOS and Windows, two names that differ only in case are one file. If you changed an item, and another machine changed the case of its name, the pull asks you. After the answer `l`, your version and your name stay, and the next push gives the item your name again. After the answer `r`, the item gets the version and the name of the repository. If two machines both changed the case of a name, the last push decides the name. If the new name cannot leave this machine yet, for example because of a secret, the repository keeps the item under its old name. If one file of a renamed folder waits, the complete folder waits.
- If the repository holds two names that differ only in case, a Mac or a Windows computer takes the first one. The pull names the other one, and a push does not delete it. This is also true for two folders, but each file that the computer synced before stays there, in the folder with the first name. On such a computer, you can change the text of the item, but a push does not send a deletion or a new name. Correct the names on Linux or on GitHub first.
- A repository or an archive cannot write to places that hold credentials or that start programs, for example `~/.ssh`, `~/.zshrc`, or `~/Library/LaunchAgents`. Outside the folders of the tools, a name such as `.credentials.json` or `id_ed25519` is closed in each folder. A script in `~/bin` or `~/.local/bin` can arrive after your approval, because a status line can live there.
- Images and sounds sync without a secret scan. Any other binary file gives a warning, because the tool cannot search it. Text that is not UTF-8 is searched, but its paths and secrets cannot change for another machine.
- The markers also count in names of files, servers, and variables. If you accept a marker, only that line or name is accepted.
- Before anything leaves the machine, a last check searches the final files and their names for stored secrets and markers.

## GitHub

This applies to all three tools.

- `aisync init` creates a private repository, or connects to one. If more than one GitHub account is signed in, it asks you to pick one.
- The tool always uses the account that you picked, also if another account is active in `gh`.
- Before each push, and again after the last question, the tool asks GitHub if the repository is still private. If it is not private, or if GitHub does not answer, the push stops.
- An internal repository of a company does not count as private.
- The owner can be an organization. `aisync init` then shows how many members it has and what access they get.
- `aisync init --read-only URL` connects with a deploy key. That machine can pull, but it cannot push.

## The second repository, for private items

This applies to all three tools. It is optional, and the tool asks before it creates it.

| Content | When it goes to the second repository |
|---|---|
| One account item, for example a memory folder | After `aisync opt-in ITEM --role ROLE` |
| Values of this machine | With each push, after you connect the second repository. They return only to the same machine. A single hook has no name, so it has no backup |
| Name, system, roles, tool versions, and missing common programs of each machine | With each push |
| The encrypted vault | With each push, after `aisync secrets backup` |

- Only machines with the role get an opted-in item. `aisync role NAME` gives a role to a machine.
- To take an item back, run `aisync classify ITEM account`. The next push removes it from the repository, but the git history keeps it. Each machine keeps its files.
- A single hook, an MCP server of one project, a credential, and an item that aisync cannot read cannot be opted in. A hook that stays local has no backup in this repository.
- If you pushed an item and it becomes an account item later, the first repository still has a copy. The next push in a terminal offers to delete it. Your other machines then delete the item too, and the git history keeps old versions.
- Without such an earlier push, the first repository never holds this content.

## A new workstation, and guest mode

This applies to all three tools.

- `aisync setup SOURCE` takes an archive, `OWNER/NAME` on GitHub, or a git address. It shows the plan, writes the portable items, and lists the steps that remain, for example the sign-in.
- It never replaces a file or a setting that exists without your answer. For `CLAUDE.md`, you can keep yours, take the other one, or keep both texts in one file.
- `--only` limits the setup to items or groups: instructions, skills, plugins, styling, keys, and settings.
- A second setup from the same source changes nothing. A setup from a newer source changes only what is new.
- With `--guest`, nothing can leave the machine. Push, pull, export, `init`, `opt-in`, `role`, `marker`, `classify`, `restore`, and `aisync secrets backup` are off until `aisync remove`. To bring an archive, use `aisync setup`.
- A guest gets no account items, no values of another machine, and no vault. If an MCP server needs a secret, the tool asks for a value for this machine, or leaves the server out.
- The state of a guest machine holds no account name, no repository address, and no list of markers. For updates, run the setup again with the same source. A machine with a connected repository cannot become a guest before `aisync remove --keep-files`.

## Settings that a company manages

This applies to Claude Code only. The tool reads these settings, and never changes them.

| System | Places |
|---|---|
| macOS | `/Library/Application Support/ClaudeCode/`, the managed preferences `com.anthropic.claudecode` |
| Linux, WSL | `/etc/claude-code/` |
| Windows | `C:\Program Files\ClaudeCode\`, the registry key `SOFTWARE\Policies\ClaudeCode` |
| All | The copy of the server settings, `~/.claude/remote-settings.json` |

- The plan names each item that these settings override or turn off, for example your own hooks or a model.
- If the settings do not allow a marketplace, the tool leaves out its plugins and names the reason.
- If the tool cannot read one of these places, it says so. Then the list of clashes can have gaps.

## The end of the use

- `aisync remove` brings back the files from before the first write of aisync, on a guest machine and on your own machines. It also deletes the stored secrets, the snapshots, and the state.
- It removes the downloads and the data of plugins that aisync added. Plugins that you had before stay.
- In `~/.claude.json`, it changes only the MCP servers. Claude Code changes this file all the time, so the rest stays as it is.
- If you changed a file after its first write by aisync, the tool names the changed settings and asks what to do. This is also true if a later pull, setup, or undo wrote the file again. You can remove only what aisync wrote, bring back the earlier file, or keep the file. The question can also show the difference. If a pull replaced a value that you added, the tool names it, because the removal cannot bring it back.
- If you keep your later changes, your entries in lists stay, for example a permission rule or a hook, and the entries of aisync go. A status line, a server, or a hook that came with aisync goes completely, also if you changed one of its options. If you gave it another command, it stays.
- If an update changed the name of a file from upper to lower case, or the other way, and you keep the new file, the earlier file does not come back.
- If a file changes while the question is open, the tool leaves it as it is and says so.
- If a step does not work, the state stays. An example is a secret in a keychain that the session cannot open, for example over SSH. You can run the command again.
- `aisync remove --keep-files` ends the sync and keeps all items.
- The repository and your other machines do not change.

## The plugin for Claude Code

- The plugin only calls the `aisync` program. The program must be on the `PATH` of Claude Code. Without it, the session starts as usual, and the skills show how to install it.
- At the start of a session, it compares your files with the state of the last fetch. It shows one line if items wait. This takes about one second and does not wait for the network.
- If the last fetch is older than 15 minutes, a separate process gets the new state. The next session shows it.
- If Claude Code or another agent starts `aisync`, the program asks no questions. So items with code, conflicts, and items with a missing secret stay as they are. The program finds out through the variables `CLAUDECODE` and `AI_AGENT`. An agent that sets neither one, and that gives the program a terminal, looks like a user.
- This is a limit for an agent that follows its instructions. A program that runs as your user can always change your files.
- An agent cannot give an item the class `sync` or `machine`, because the item can then leave this machine. It can give the class `account`. It also cannot add a role, or run `aisync remove`, because the earlier files can have fewer limits.
- A session can start in a foreign project. The hook does not load code from that folder.
- `/aisync:push` and `/aisync:pull` start only if you type them. They show the plan first.

## Archives

This applies to all three tools. An archive needs no GitHub account.

- `aisync export FILE` writes the items that sync. It holds the names of secrets, but no values. Without `gitleaks`, the export stops.
- If a problem stops an item, the archive holds the version from the repository, or no version. The command names the item and ends with an exit code that is not zero.
- `--with-secrets` adds the values in an encrypted vault.
- `--full` adds account items and values of this machine, after a list and a question. It names the hooks and the project MCP servers that it leaves out. The complete file is encrypted with your password. The public `age` program opens it too.
- Credentials and state are never in an archive.
- `aisync restore FILE` works like a pull, with the same questions and the same undo. `--only ITEM` restores one item.
- If one file in the archive was changed, the restore stops and writes nothing.

## Key bindings

This applies to all three tools.

- The Cmd key exists only on macOS. A binding with Cmd goes to Windows or Linux only through a key map that you confirm. Without a map, it stays on macOS.
- A pull names the bindings that this system does not get.
- `aisync resolve` proposes a key map. It avoids keys that are in use, keys of the operating system, and keys that terminal programs need.
- If two bindings get the same key, the sync stops until you change the map.
- On Windows, Ctrl+Alt is the AltGr key on many keyboards and types characters. The analysis gives a warning, and the binding still syncs.

## Secrets

This applies to all three tools.

- The repository gets a placeholder such as `${aisync:secret:NAME}`, and never the value. The value stays in the keychain of the machine. Without a keychain, it goes to a file that only you can read.
- The tool looks at key names, MCP `env`, `headers`, arguments, and web addresses. It does this also in complete JSON and TOML files, for example in the `.mcp.json` of a plugin. It also runs `gitleaks` on all text. Without `gitleaks`, a push stops.
- In a complete JSON or TOML file, for example of a skill, a value is a secret if it looks random, or if the name is clear, such as `password`, and the value is not made of plain words. A name such as `tokenizer` is fine.
- In MCP `env`, plain words such as `us-east-1` or `production` are not secrets, unless the name says so. All other values get a placeholder.
- The name of a variable decides for names such as `PGPASS`, `DB_LOGIN`, `SIGNING_KEY`, or `VAULT_PIN`. Then also a value of plain words is a secret. A path, a web address without a password, and a switch such as `1` or `true` are not.
- No detection is complete. Read the plan of the first push.
- A secret in plain text, for example in `CLAUDE.md`, stops the push until you decide.
- A secret in a JSON or TOML file can be a number. A placeholder cannot take the place of a number, so the item stays here, and the push asks you to write the value in quotes. The tool finds such a number only by a clear name. For a password or a PIN, 4 digits are enough in a setting, and 6 digits in a file of a skill. For a name such as `api_key`, the number must have 8 digits. In a table of environment variables, names such as `DB_LOGIN` count too. A limit or a time, such as `maxTokens`, is no secret.
- If you replace a secret, the new value keeps the name. If the old value is still at another place, also in your other repository, the old value gets a new name, such as `NAME_2`. If the name comes from that other place, the old value keeps the name, and the new value gets a new one. A new name is never one that your repository uses for another secret.
- If a push stops, this machine keeps the new names and their values. If another machine then uses such a name for another secret, the next pull or push gives the value here a new name, such as `NAME_2`, and tells you.
- If another machine replaces a secret and keeps the old value in a text, the old value has a new name there. This machine takes the new name for its own old value if you moved the line to another file, or if you replaced the secret here too.
- If a pull or a restore replaces or removes a setting with a secret, a text on this machine can still have the value that was there. So aisync keeps this value in the store of this machine, also if you never pushed it. The next push sends a placeholder in the text, also to your other repository. If your other machines know an older value for the name of the secret, the value here gets a new name, such as `NAME_2`. A guest machine does not keep such a value.
- A value of 4 to 7 characters is too short for a search in all files. The tool knows such a value from the last sync. In a text, it stays secret if its line moves, changes, or goes to another file, also in your other repository. If you cut the line, push, and paste it into the other repository later, this works until the next push that changes that repository. A push with a conflict or with an item that waits does not end it. If another machine deletes the line before your push, your copy of the line still counts. In a setting, it stays secret at its place and in its list. A changed line in a copy of a file is an exception: there, the value stays secret only if it has letters and digits. A value of fewer than 4 characters stays secret only in a line that did not change.
- If a place held a secret and gets plain text, the plan of the push names the place and the secret. Without a terminal, the item does not leave the machine. A deleted secret, an empty value, and the name of a variable such as `${TOKEN}` are no plain text. `aisync check` shows the same warning before the push. If this search is not possible, for example because the repository needs a newer version of the tool, the command says so and shows its other findings.
- A pull and a restore take missing values from the vault first, and then ask for the others with hidden input. You can skip a value. The items that need it then stay as they are.
- `aisync secrets forget NAME` removes a stored value from this machine, for example a value that is no secret. It first names the items that hold the value, because the next push can send them as plain text.
- `aisync secrets fill` asks for the values that are still missing, also after a restore from an archive.
- `aisync secrets backup` writes an encrypted vault for your private repository. Your Master Password opens it, and nobody can recover that password. The public `age` program opens the vault too. On a very slow or busy computer, the tool cannot open the vault, and says so.
- `aisync secrets new-vault` replaces a vault whose password is lost. The new vault holds the values of this machine, and the next push replaces the one in the repository.
- Sign-in credentials never go to the repository or the vault.

## Claude Code

Folder: `~/.claude`, or the folder in `CLAUDE_CONFIG_DIR`. The file `.claude.json` is in the home folder by default.

<!-- rules:claude -->
| Result | Items |
|---|---|
| Syncs | `CLAUDE.md`<br>`AGENTS.md`<br>`rules/*`<br>`keybindings.json`<br>`skills/*`<br>`agents/*`<br>`commands/*`<br>`workflows/*`<br>`output-styles/*`<br>`themes/*`<br>`@plugins/*` (self-made plugins and mods, from `dev-mods` or a local marketplace)<br>`settings.json > $schema`<br>`settings.json > model`<br>`settings.json > effortLevel`<br>`settings.json > attribution`<br>`settings.json > includeCoAuthoredBy`<br>`settings.json > language`<br>`settings.json > cleanupPeriodDays`<br>`settings.json > switchModelsOnFlag`<br>`settings.json > agentPushNotifEnabled`<br>`settings.json > alwaysThinkingEnabled`<br>`settings.json > autoMemoryEnabled`<br>`settings.json > modelSettings > *`<br>`settings.json > theme`<br>`settings.json > tui`<br>`settings.json > outputStyle`<br>`settings.json > statusLine`<br>`settings.json > permissions` (changes what the agent can do)<br>`settings.json > apiKeyHelper`<br>`settings.json > awsAuthRefresh`<br>`settings.json > awsCredentialExport`<br>`settings.json > otelHeadersHelper`<br>`settings.json > env > CLAUDE_CODE_*`<br>`settings.json > env > DISABLE_*`<br>`.claude.json > theme`<br>`.claude.json > editorMode` |
| Stays local: account, employer, or client | `cc-plugin-*` (data that a mod stored)<br>`agent-memory/*`<br>`projects/*/memory`<br>`plugins/data/*` (data that a plugin stored)<br>`plugins/store/*` (data that a mod stored)<br>`settings.json > autoMode` (describes the environment of the user)<br>`settings.json > env > OTEL_*` (endpoint or telemetry target)<br>`settings.json > env > CLAUDE_CODE_ENABLE_TELEMETRY` (endpoint or telemetry target)<br>`settings.json > env > *_URL` (endpoint or telemetry target)<br>`settings.json > env > *_ENDPOINT` (endpoint or telemetry target)<br>`settings.json > env > *_PROXY` (endpoint or telemetry target)<br>`settings.json > env > *_proxy` (endpoint or telemetry target) |
| You decide first | `dev-mods/*/*` (a mod without a valid plugin.json)<br>`hooks/*` (no setting names this file)<br>`settings.json > env > *TOKEN*` (the name suggests a secret)<br>`settings.json > env > *SECRET*` (the name suggests a secret)<br>`settings.json > env > *PASSWORD*` (the name suggests a secret)<br>`settings.json > env > *API_KEY*` (the name suggests a secret)<br>`settings.json > env > *CREDENTIAL*` (the name suggests a secret) |
| Never syncs | `skills/synced` (claude.ai supplies these skills)<br>`skills/.*`<br>`aisync-plugins` (aisync writes this folder)<br>`projects/*/*`<br>`projects/*`<br>`plugins/*` (settings.json names the plugins)<br>`.credentials.json*`<br>`.DS_Store`<br>`.last-*`<br>`*.bak*`<br>`*.lock`<br>`backups`<br>`cache`<br>`daemon`<br>`daemon-*`<br>`debug`<br>`downloads`<br>`file-history`<br>`history.jsonl`<br>`ide`<br>`jobs`<br>`logs`<br>`mcp-needs-auth-cache.json`<br>`paste-cache`<br>`plans`<br>`session-env`<br>`sessions`<br>`shell-snapshots`<br>`state`<br>`stats-cache.json`<br>`statsig`<br>`tasks`<br>`teams`<br>`telemetry`<br>`todos`<br>`usage-data`<br>`rm-guard`<br>`.claude.json > projects` (trust choices and history)<br>`.claude.json > *` |
<!-- end -->

The tool decides these items by their content:

| Item | Result |
|---|---|
| Status line script, and scripts that a hook or a helper names | Sync, also without a rule for the file name |
| Files that `CLAUDE.md` or a file in `rules/` imports with `@` | Sync inside the Claude folder. For other files in your home folder, you decide first. Files outside your home folder stay local |
| Hooks in `settings.json` | Sync, one by one. A hook that Herdr manages is installed again with `herdr integration install claude` |
| `enabledPlugins`, `extraKnownMarketplaces`, and `pluginConfigs` | Sync if the marketplace is public. All others stay local. An enabled and a disabled plugin both keep their state |
| A marketplace that is a folder on this machine | Stays local. For the source files of each plugin in it, you decide first |
| Self-made plugins and mods in `dev-mods/` | Sync as source files. On another machine they go to `aisync-plugins/`, and Claude Code loads them at its next start |
| MCP servers of the user | A local command syncs. If its address, an argument, or a variable names a private host or a private network address, it stays local. This includes an address that is only a variable. For another remote server, and for a server that `ssh` starts, you decide first |
| MCP servers of one project | Stay local, and have no backup in the second repository |
| `enabledPlugins` and `pluginConfigs` of a self-made plugin or a skill | Follow the class of that plugin or skill |

Important:

- Sign in to Claude Code again on each machine. Credentials never sync.
- Memories stay local by default, because they can hold private facts. They have no backup until you opt in.
- Claude Code downloads the enabled plugins at start, so the plugin cache does not sync.
- To find out if a marketplace is public, the tool asks GitHub, GitLab, Bitbucket, or Codeberg without a sign-in. The commands `check`, `resolve`, `push`, `pull`, and `export` do this one time each day. Other hosts count as private. An answer counts for 30 days.
- To sync a private marketplace, run `aisync classify "claude/settings.json > extraKnownMarketplaces > NAME" sync`. Its plugins follow.
- An option in `pluginConfigs` that its plugin marks as sensitive, or that has a name such as `smtp_pass`, `pin`, or `login_key`, goes to the repository only as a placeholder. If the files of the plugin are not on this machine yet, the tool uses the marks from the last sync.
- Claude Code keeps sensitive plugin options in its own store. `aisync check` names them. Set them on each machine with `claude plugin configure`.
- If two machines have different skills with the same name, the pull asks which one to keep. It never mixes their files.
- The analysis names the programs and MCP servers that a skill needs, as far as its scripts and its first block name them.
- Links inside a skill do not sync. The analysis reports them. A skill that is itself a link syncs as a link, with a warning if its target does not sync.
- Font files inside a skill do not sync.
- Skills and plugins from claude.ai follow your account by themselves.
- Claude Code deletes old folders in `dev-mods/`. After a push, the repository has a copy, and a pull brings the mod back.
- Dependencies, test caches, and build output of a self-made plugin do not sync. A build folder syncs if a file of the plugin names it.
- A folder in a skill or a plugin does not sync if its own `.gitignore` holds only `*`. A program made this folder and makes it again. An example is `.claude-plugin/types/`, which Claude Code writes into a mod.
- On Windows, the status line runs in Git Bash, or in PowerShell without Git Bash.
- `keybindings.json` syncs. Claude Code keeps some keys for itself, for example Ctrl+C, and the analysis reports a binding for one of them.

## Herdr (terminal)

Folder: `~/.config/herdr` on macOS and Linux, `%APPDATA%\herdr` on Windows. `HERDR_CONFIG_PATH` can move the file `config.toml`.

<!-- rules:herdr -->
| Result | Items |
|---|---|
| Syncs | `config.toml > theme`<br>`config.toml > keys > command`<br>`config.toml > keys > *`<br>`config.toml > terminal > default_shell` (program path)<br>`config.toml > terminal > *`<br>`config.toml > ui`<br>`config.toml > update`<br>`config.toml > worktrees`<br>`config.toml > session`<br>`config.toml > advanced`<br>`config.toml > experimental` |
| Installed again on each machine | `plugins.json` (see: herdr plugin list) |
| Stays local: account, employer, or client | `endpoints.json` (saved SSH machines)<br>`config.toml > remote` (remote access)<br>`config.toml > server` (network access) |
| Never syncs | `endpoint-selection.json`<br>`.plugins.lock`<br>`session*.json`<br>`session-snapshots`<br>`*.log`<br>`*.sock*`<br>`.DS_Store`<br>`release-notes.json`<br>`product-announcements.json`<br>`config.toml > onboarding` |
<!-- end -->

Important:

- Saved SSH machines stay local. Herdr does not document their file, so a later version reads `herdr machine list`.
- After a pull that changes `config.toml`, the tool runs `herdr config check` and loads the new configuration.
- A Herdr plugin that is linked from a local folder needs a copy of its source.
- Comments in `config.toml` stay in place.

## Herdr app (desktop)

Folder: `~/.config/herdr-app`, or the folder in `HERDR_APP_HOME`. The Windows folder is not confirmed yet.

<!-- rules:herdr-app -->
| Result | Items |
|---|---|
| Syncs | `AGENTS.local.md`<br>`shared.json > layout`<br>`settings.json > zoom`<br>`settings.json > sounds`<br>`settings.json > theme`<br>`settings.json > colors`<br>`settings.json > appearance`<br>`settings.json > font`<br>`settings.json > font_size`<br>`settings.json > font_weight`<br>`settings.json > font_weight_bold`<br>`settings.json > ui_font`<br>`settings.json > font_ligatures`<br>`settings.json > minimum_contrast`<br>`settings.json > pane_scrollbars`<br>`settings.json > terminal_line_height`<br>`settings.json > terminal_cell_width`<br>`settings.json > terminal_scroll_speed`<br>`settings.json > terminal_opacity`<br>`settings.json > terminal_padding`<br>`settings.json > worktrees`<br>`settings.json > core`<br>`settings.json > option_as_alt`<br>`settings.json > clipboard_write`<br>`settings.json > copy_on_select`<br>`settings.json > telemetry`<br>`programs.json > programs`<br>`programs.json > shells`<br>`programs.json > interpreters` |
| You decide first | `keys.json` (cannot tell if this shipped file has changes)<br>`themes/*` (cannot tell if this shipped file has changes)<br>`mods/*`<br>`layouts/*` |
| Never syncs | `AGENTS.md`<br>`CLAUDE.md`<br>`*.d.ts`<br>`fonts` (font files do not sync)<br>`frame`<br>`icons`<br>`view.json`<br>`window.json`<br>`windows.json`<br>`seen.json`<br>`installed.json`<br>`data`<br>`telemetry`<br>`update-notes*`<br>`*.sock`<br>`*.error`<br>`*.reset-*`<br>`*.corrupt-*`<br>`.DS_Store`<br>`shared.json > *` (state of this machine) |
<!-- end -->

The tool compares mods and layout names with `installed.json`, the record of the shipped files:

| Item | Result |
|---|---|
| Mod that Herdr shipped, with no change | Never syncs |
| Mod that you made, or a shipped mod with changes | Syncs |
| Layout that you made | Syncs |

For `keys.json`, `themes/`, and layouts with a shipped name, the tool looks in the installed Herdr program, which contains a copy of each file that it ships:

| Item | Result |
|---|---|
| The program contains the same file | Never syncs, because you made no changes |
| `keys.json` with changes | Only your changes sync. Each machine keeps the default keys of its own system |
| Theme or layout with changes | Syncs |
| The program is not on this machine | You decide first |

Important:

- An untouched `keys.json` gets new default shortcuts on a Herdr upgrade. An edited file does not.
- Herdr writes `AGENTS.md`, `*.d.ts`, `frame/`, and `icons/` again at each start. Put your notes in `AGENTS.local.md`.
- Mods, `programs.json`, and the setting `core` can start programs. A pull asks for approval. It does not ask for look settings, for example a font.
- Sounds, icons, and images in the Herdr folder sync if a setting, a layout, or `programs.json` names them. For a file in another folder of your home folder, you decide first on each machine. A setting from another machine can then never send one of your pictures.
- Sounds that `config.toml` of the terminal version names do not sync.
- `settings.json` and `programs.json` sync by key. A setting that this version of aisync does not know waits for your decision.
- Font files never sync, also not inside a mod. If a machine does not have a font that a layout or a setting names, the check and the pull report it.
- Herdr adds `jsconfig.json` and `gpui-kit.d.ts` to mod folders. The tool ignores these files.

## Codex

Planned as `add-codex-adapter`. This table is the plan and not the current behavior.

| Item | Class | Notes |
|---|---|---|
| `~/.codex/AGENTS.md` | sync | A symlink to the Claude file. Store the link, not the content |
| `config.toml` | sync by key | Preferences sync. `projects`, `hooks.state`, `marketplaces` with local sources, `notify`, and app-managed MCP servers do not |
| `<profile>.config.toml`, `prompts/`, `rules/`, `keybindings.json`, user skills | sync | Leave out `skills/.system/` |
| `hooks.json` | sync by entry | Leave out the Herdr entry. Codex asks for trust again, because the trust record holds the path |
| `memories/` | account | Private facts |
| `auth.json`, SQLite files, sessions, logs, caches | never | Credentials and state |

## Cursor

Planned as `add-cursor-adapter`. This table is the plan and not the current behavior.

| Item | Class | Notes |
|---|---|---|
| `User/settings.json`, `keybindings.json`, `snippets/` | sync | The folder differs for each operating system |
| `~/.cursor/mcp.json` | sync | Secrets in `env` and `headers` |
| `~/.cursor/cli-config.json` | sync by key | Can hold state next to permissions |
| `~/.cursor` commands, skills, hooks | sync | The public sources disagree on the paths. Test on a real install |
| Extension list | reinstall | `cursor --list-extensions` |
| User rules in the Cursor settings window | not possible now | Not found as a plain file. The user copies them by hand |

## Styling

Styling is a group that you can select alone: `aisync setup SOURCE --only styling`.

| Tool | Items |
|---|---|
| Claude Code | `themes/`, the theme preference, `output-styles/`, the status line and its script, `tui` |
| Herdr | `[theme]` in `config.toml` |
| Herdr app | `themes/`, changed `layouts/`, fonts, `colors`, `appearance`, `zoom`, user icons, sound files, `programs.json` tiles |
| Codex and Cursor (later) | TUI theme, editor theme and its extension, fonts, snippets |

The window size and the display ID do not sync. A layout holds `traffic_lights`, which is a macOS window setting, so the Windows and Linux result needs a test.

## Not covered

The tool does not sync these items: programs that scripts call (`jq`, `git`, `bash`), font files, shell files, terminal key settings, launch agents, `~/.config/anthropic`, and the configuration of the Claude desktop app.
