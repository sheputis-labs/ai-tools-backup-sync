## ADDED Requirements

### Requirement: Create or connect the repository
`aisync init` SHALL create a private repository for portable items or connect to an existing one through the signed-in `gh` account. If more than one account is signed in, the system SHALL ask which one to use.

#### Scenario: Two accounts
- **WHEN** a personal and a work account are signed in
- **THEN** the system shows both, asks for one, and stores the choice

### Requirement: Pinned account and repository
The system SHALL store the account name and the repository ID. If the current values differ, a push and a pull MUST stop.

#### Scenario: Active account changed
- **WHEN** the user switched the active `gh` account to another one
- **THEN** the push uses the pinned account or stops with an explanation

### Requirement: Private visibility
Before each push, the system SHALL ask GitHub for the visibility of the repository. If the repository is not private, or if the check fails, the push MUST stop.

#### Scenario: Repository became public
- **WHEN** the repository visibility is public
- **THEN** the push stops, and the output explains how to make it private and replace exposed values

### Requirement: Format version
The repository SHALL hold a format version. An older `aisync` MUST NOT write to a repository with a newer format.

#### Scenario: Old version on one machine
- **WHEN** the repository format is newer than the installed version supports
- **THEN** the system stops and proposes an upgrade

### Requirement: Work without a network
Status, check, undo, and export SHALL work without a network connection.

#### Scenario: Offline status
- **WHEN** GitHub is not reachable
- **THEN** status shows local changes and the time of the last fetch

### Requirement: Separate private repository
The system SHALL keep opted-in account items, machine values, machine profiles, and the vault in a second private repository. It SHALL create this repository only if the user asks for it, with an opt-in or with `aisync init --private`. The system MUST NOT write any of this content to the portable repository. An exception is an item that the user pushed before it became an account item, see "Old copies of account items".

#### Scenario: First opt-in
- **WHEN** the user opts in one memory folder and no second repository exists
- **THEN** the system asks for permission to create it, and the portable repository stays unchanged

#### Scenario: No opt-in
- **WHEN** the user never opts in
- **THEN** only the portable repository exists

### Requirement: Read-only access
The system SHALL pull from the portable repository with a read-only credential.

#### Scenario: Deploy key
- **WHEN** a machine has only a read-only deploy key for the portable repository
- **THEN** pull works and push is not available

### Requirement: Repository in an organization
The user SHALL be able to select a user account or an organization as the owner of a configuration repository. If other people can read the repository, `aisync init` SHALL show this and SHALL ask for confirmation.

#### Scenario: Organization with other members
- **WHEN** the user selects an organization whose members can read private repositories
- **THEN** the system names the access level and asks for confirmation before it creates the repository
