## ADDED Requirements

### Requirement: Find configuration items
The system SHALL find the user-level configuration items of each installed tool. It SHALL use the folder that the tool uses, including a folder set with `CLAUDE_CONFIG_DIR`, `HERDR_CONFIG_PATH`, or `HERDR_APP_HOME`. A missing tool MUST NOT cause an error.

#### Scenario: Moved Claude folder
- **WHEN** `CLAUDE_CONFIG_DIR` points to another folder
- **THEN** the inventory lists the items in that folder

#### Scenario: Tool not installed
- **WHEN** Herdr is not installed on the machine
- **THEN** the inventory lists the Claude Code items and shows Herdr as not installed

### Requirement: Sync class for each item
The system SHALL give each item one class: `sync`, `machine`, `account`, `ask`, `reinstall`, or `never`. For JSON and TOML files, the class SHALL apply to single keys. The user SHALL be able to change a class, except for the class `never`.

#### Scenario: One file with two classes
- **WHEN** `~/.claude.json` holds `mcpServers` and account data
- **THEN** only `mcpServers` is available for a push

#### Scenario: Credential override
- **WHEN** the user tries to set the credentials file to `sync`
- **THEN** the system refuses and gives the reason

### Requirement: Unknown items do not sync
An unknown file or key SHALL get the class `ask`. The system MUST NOT push it before the user picks a class.

#### Scenario: New key after a tool upgrade
- **WHEN** a new Claude Code version adds an unknown key to `settings.json`
- **THEN** `aisync status` lists the key as undecided and a push leaves it out

### Requirement: Content owned by another program
The system SHALL detect content that another program manages and SHALL give it the class `reinstall`. After the first pull, it SHALL show the install command for a missing item.

#### Scenario: Herdr hook in Claude settings
- **WHEN** `settings.json` holds the hook entry that Herdr installed
- **THEN** the push leaves the entry out, and a pull on a new machine proposes `herdr integration install claude`

### Requirement: Unchanged shipped files
The system SHALL leave out a file that a tool shipped and the user did not change. If the system cannot tell, the item SHALL get the class `ask`.

#### Scenario: Shipped Herdr mod
- **WHEN** the hash of each file in a mod matches `installed.json`
- **THEN** the inventory leaves the mod out

### Requirement: Linked and referenced files
The system SHALL follow `@` imports in `CLAUDE.md` and in rule files, and script paths in settings. It SHALL store a symlink between two managed items as a link. If the target machine does not support symlinks, the system SHALL write a copy of a linked file. A link whose target does not sync SHALL be a finding.

#### Scenario: Status line script
- **WHEN** `statusLine.command` names a script in the Claude folder
- **THEN** the inventory includes the script

#### Scenario: Import outside the managed folders
- **WHEN** `CLAUDE.md` imports a file outside the managed folders
- **THEN** the system asks the user to include it or leave it out
