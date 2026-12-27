## ADDED Requirements

### Requirement: One-command setup
`aisync setup <source>` SHALL set up a machine from a repository or an archive. It SHALL check the machine, show the plan, apply the portable set, and print the remaining manual steps. It SHALL work on macOS, Linux, WSL, and native Windows, and MUST NOT need administrator rights.

#### Scenario: New Windows workstation
- **WHEN** the user runs the setup from an archive on Windows with no administrator rights
- **THEN** the portable items are in place and the report lists the skipped items and the sign-in steps

#### Scenario: Setup runs again
- **WHEN** the user runs the same setup a second time
- **THEN** the system changes nothing

### Requirement: Guest mode
With `--guest`, the machine SHALL receive portable items, and only through `aisync setup`. The system MUST NOT push, open or create a vault, apply account items, or store the name of a personal account or the address of the repository. The mode SHALL stay active until the user removes the setup.

#### Scenario: Push from a guest
- **WHEN** the user runs `aisync push` on a guest machine
- **THEN** the system refuses and explains guest mode

#### Scenario: No GitHub access
- **WHEN** the client network blocks GitHub and the user has an archive
- **THEN** the setup works from the archive

#### Scenario: Secret on a guest
- **WHEN** a portable MCP server needs a secret
- **THEN** the system asks for a value for this machine or skips the server

### Requirement: Company-managed settings
The system SHALL detect settings that a company manages and SHALL report each portable item that they override or block. It MUST NOT change managed settings or try to avoid them.

#### Scenario: Marketplace not allowed
- **WHEN** managed settings do not allow a marketplace in the portable set
- **THEN** the setup skips its plugins and names the reason

#### Scenario: Place that cannot be read
- **WHEN** the system cannot read one place of managed settings
- **THEN** the setup names the place and says that the report can have gaps

### Requirement: Existing configuration
The setup MUST NOT replace existing content without an answer from the user.

#### Scenario: Company CLAUDE.md
- **WHEN** the workstation already has a user-level `CLAUDE.md`
- **THEN** the system offers to keep it, replace it, or combine both

### Requirement: Selection
The user SHALL be able to limit a setup to groups: instructions, skills, plugins, styling, keys, and settings.

#### Scenario: Styling and skills only
- **WHEN** the user runs `aisync setup <source> --only skills,styling`
- **THEN** the system applies only these groups

### Requirement: Removal
`aisync remove` SHALL put back the state from before the setup. It SHALL remove the plugins, skills, keychain entries, snapshots, and state that the tool added. It SHALL ask before it changes a file that changed after the setup. If a step fails, the state SHALL stay, so that the user can run the command again.

#### Scenario: End of a contract
- **WHEN** the user runs `aisync remove` on a guest machine and no file changed after the setup
- **THEN** no item, secret, or state of `aisync` is left, and the earlier files are back

#### Scenario: File with later changes
- **WHEN** the user changed `settings.json` after the setup
- **THEN** the system names each changed setting, can show the difference, and asks what to keep
