## ADDED Requirements

### Requirement: Account items stay local by default
The system SHALL give the class `account` to items that belong to an account, an employer, or a client. These include memories, auto mode environment rules, telemetry targets, private MCP servers, plugins from private marketplaces, SSH machines, and project entries. A push or a default export MUST NOT include them.

#### Scenario: Memories
- **WHEN** the user pushes with the default settings and has auto memories
- **THEN** no memory file leaves the machine

#### Scenario: Private marketplace
- **WHEN** an enabled plugin comes from a marketplace that is not public
- **THEN** the plugin and the marketplace stay local, and status lists both

#### Scenario: Unknown visibility
- **WHEN** the system cannot tell if a marketplace is public
- **THEN** the system treats it as private

#### Scenario: Import that arrives
- **WHEN** a pull brings a `CLAUDE.md` that imports a file which exists only on this machine
- **THEN** the file stays here until the user decides that it syncs

### Requirement: Visible local-only items
Status SHALL list the account items and machine values that have no backup.

#### Scenario: Local-only list
- **WHEN** the user runs `aisync status`
- **THEN** the output shows the number of local-only items and the command that lists them

### Requirement: Opt-in for one item
The user SHALL be able to opt in one account item at a time. The system SHALL ask for a role and SHALL store the item in the private repository only. A single hook and an MCP server of one project cannot be opted in.

#### Scenario: Sync one memory folder
- **WHEN** the user opts in one memory folder with the role `personal`
- **THEN** only machines with that role get it

### Requirement: Old copies of account items
If an item becomes an account item after a push, the next push SHALL say that the portable repository still has a copy. In a terminal, it SHALL offer to delete the copy. An archive MUST NOT hold the copy.

#### Scenario: Skill for a client
- **WHEN** the user pushed a skill, gives it the class `account`, and pushes again
- **THEN** the system asks if it deletes the copy, and the skill stays on this machine

### Requirement: Account markers in portable content
The system SHALL scan portable items for account markers: email addresses, GitHub account names, organization names from git remotes, host names, and terms from the user. The scan SHALL include the names of files, servers, variables, and link targets. A match SHALL be a `block` finding until the user decides.

#### Scenario: Client name in a skill
- **WHEN** a skill contains a term from the marker list
- **THEN** the push stops for that skill and the finding shows the line

#### Scenario: Accepted marker
- **WHEN** the user accepts the match in one line
- **THEN** the push continues and other matches still stop

### Requirement: Marker list stays local
The system MUST NOT write the marker list to the portable repository or to a default archive.

#### Scenario: Push with markers
- **WHEN** the user has 5 markers and runs a push
- **THEN** the portable repository holds none of the 5 terms from the list
