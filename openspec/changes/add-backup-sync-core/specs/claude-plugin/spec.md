## ADDED Requirements

### Requirement: Commands in Claude Code
The plugin SHALL offer skills for status, check, push, and pull. Each skill SHALL call the CLI and MUST NOT read or write configuration in another way.

#### Scenario: Status from a session
- **WHEN** the user starts the status skill
- **THEN** Claude shows the result of `aisync status --json` in plain words

### Requirement: Notice at session start
The plugin SHALL print one line at session start if the repository has changes to pull or if local changes are not backed up. Otherwise it SHALL print nothing. It MUST NOT change a file or wait for the network.

#### Scenario: Remote changes
- **WHEN** the last fetch found 3 changed items
- **THEN** the session shows one line with the number and the command

#### Scenario: No connection
- **WHEN** the machine is offline
- **THEN** the session starts without a delay and without an error

### Requirement: No approval by Claude
The plugin MUST NOT approve executable content, conflicts, or `block` findings for the user. It SHALL tell the user to run these steps in a terminal. If an agent starts the CLI, the CLI MUST NOT ask a question, also if the agent gives it a terminal.

#### Scenario: Pull with a new hook
- **WHEN** a pull from the plugin brings a new hook
- **THEN** the hook is skipped, and Claude shows the command that the user runs in a terminal

#### Scenario: Agent with a terminal
- **WHEN** an agent runs `aisync pull` in a terminal that it controls
- **THEN** the CLI asks nothing and leaves out each item that needs an answer

#### Scenario: Agent removes aisync
- **WHEN** an agent runs `aisync remove`, also with `--yes`
- **THEN** the CLI refuses, because the earlier files can have fewer limits for the agent

#### Scenario: Session in a foreign project
- **WHEN** a session starts in a project folder that holds a Python module with the name `aisync` or `json`
- **THEN** the hook does not run code from that folder

#### Scenario: Agent changes a class so that an item can leave the machine
- **WHEN** an agent runs `aisync classify` with the class `sync` or `machine` for an item with another class
- **THEN** the CLI refuses, and says that the user must run the command in a terminal

#### Scenario: Agent removes a limit
- **WHEN** an agent runs `aisync classify` with the class `sync` for an item that goes only to the private repository, to one role, or to some operating systems
- **THEN** the CLI refuses, because the class also removes this limit

### Requirement: No secrets in a session
The plugin MUST NOT ask for a secret or for the Master Password. CLI output for the plugin MUST NOT contain a secret value.

#### Scenario: Missing secret
- **WHEN** a pull from the plugin needs a secret value
- **THEN** Claude names the secret and tells the user to run `aisync secrets fill` in a separate terminal

### Requirement: Missing CLI
If the CLI is not installed, the plugin SHALL show the install command and MUST NOT cause an error at session start.

#### Scenario: Plugin without the CLI
- **WHEN** the plugin is active and `aisync` is not on the path
- **THEN** the status skill shows the install command
