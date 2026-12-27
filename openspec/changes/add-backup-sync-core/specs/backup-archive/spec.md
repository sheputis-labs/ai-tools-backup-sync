## ADDED Requirements

### Requirement: Export
The system SHALL write the portable form of the configuration to one archive file with a manifest. The manifest SHALL hold the format version, the source operating system, the tool versions, and a checksum for each file. Export SHALL work without GitHub. By default, an archive SHALL hold only portable items. `--full` SHALL add machine values and account items, after a list and a confirmation.

#### Scenario: Export without a repository
- **WHEN** the user runs `aisync export backup.aisync.zip` before any setup of GitHub
- **THEN** the system writes an archive with all portable items

### Requirement: Secrets in an archive
An archive SHALL hold placeholders and no plain secret. If the user asks for secrets, the system SHALL add a vault file with the same Master Password rules.

#### Scenario: Default export
- **WHEN** the user exports without an option for secrets
- **THEN** the archive holds no secret value, and the report lists the secret names

#### Scenario: Export with a vault
- **WHEN** the user runs `aisync export --with-secrets`
- **THEN** the system asks for a Master Password and adds the encrypted vault

### Requirement: Restore
The system SHALL restore all items or selected items from an archive. A restore SHALL use the same analysis, approval, prompts, and snapshot as a pull.

#### Scenario: Restore one item
- **WHEN** the user runs `aisync restore backup.aisync.zip --only claude/CLAUDE.md`
- **THEN** the system changes only that item

#### Scenario: Restore on another operating system
- **WHEN** an archive from macOS is restored on Linux
- **THEN** the analysis runs for Linux before each write

### Requirement: Archive safety
Before a write, the system SHALL check each checksum and each path. It MUST NOT write outside the managed folders, except to a file in the home folder. Such a file needs approval, and it MUST NOT be in a place that holds credentials or starts programs.

#### Scenario: Changed archive
- **WHEN** a file in the archive does not match its checksum
- **THEN** the restore stops and changes nothing

#### Scenario: Path that leaves the folder
- **WHEN** an archive entry contains `../`
- **THEN** the restore stops and names the entry

### Requirement: Full backup
A full archive SHALL hold the items of class `sync`, `machine`, and `account`. Single hooks that stay local and MCP servers of one project have no fixed place, so the system SHALL leave them out and name them. The system SHALL encrypt a full archive with a password.

#### Scenario: Backup before a new laptop
- **WHEN** the user runs `aisync export --full`
- **THEN** the system lists the account items, asks for a password, and writes an encrypted archive
