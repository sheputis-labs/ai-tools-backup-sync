## ADDED Requirements

### Requirement: Analysis before each operation
The system SHALL run the analysis before each push, pull, export, and restore. Each finding SHALL have a rule ID, a severity, a location, and a proposed resolution. The user SHALL be able to run the analysis alone, with no write.

#### Scenario: Check only
- **WHEN** the user runs `aisync check`
- **THEN** the system prints the findings and changes no file

#### Scenario: Machine-readable result
- **WHEN** the user runs `aisync check --json`
- **THEN** the output is valid JSON with one entry for each finding

### Requirement: Severity rules
A `block` finding SHALL stop the write of its item. A `warn` finding SHALL need the agreement of the user or a stored rule. Other items SHALL continue. Without a terminal, an open `warn` finding SHALL stop its item.

#### Scenario: One blocked item
- **WHEN** one item has a `block` finding and four items have none
- **THEN** the four items continue, the blocked item stays unchanged, and the exit code is not zero

### Requirement: Target selection
The system SHALL check a push against macOS, Linux, and Windows, and against each registered machine. It SHALL check a pull against the current machine. The user SHALL be able to select one target: `macos`, `linux`, `wsl`, or `windows`.

#### Scenario: Windows target from macOS
- **WHEN** the user runs `aisync check --target windows` on macOS
- **THEN** the findings show what breaks on Windows

### Requirement: Hardcoded paths
The system SHALL find absolute paths in structured values, scripts, and prose. This includes home folders of macOS, Linux, and Windows, Homebrew folders, application folders, and temp folders. It SHALL propose a path variable if the path is below a known folder.

#### Scenario: Home path in settings
- **WHEN** `statusLine.command` holds an absolute path below the home folder
- **THEN** the finding proposes the matching path variable

#### Scenario: Path in prose
- **WHEN** `AGENTS.md` names an absolute folder in a sentence
- **THEN** the finding shows the line and proposes a path variable

#### Scenario: Path of another user
- **WHEN** a file holds a home path of a different user name
- **THEN** the finding has severity `warn` and no automatic resolution

### Requirement: Key bindings
The system SHALL check each key binding against the target operating system, reserved keys, terminal control letters, AltGr use, and collisions after a modifier change. It MUST NOT change a modifier without a key map that the user confirmed.

#### Scenario: Collision after a modifier change
- **WHEN** a file binds `cmd-1` and `ctrl-1`, and the proposed map changes Cmd to Ctrl
- **THEN** the system reports a `block` finding with both bindings

#### Scenario: Terminal control letter
- **WHEN** the map changes `cmd-d` to `ctrl-d`
- **THEN** the system reports that `ctrl-d` ends the input of terminal programs

#### Scenario: Same operating system
- **WHEN** the source and the target both run macOS
- **THEN** the system reports no modifier finding

### Requirement: Shell and platform
The system SHALL find commands and scripts that the target cannot run. It SHALL check the shell, the script type, line endings, the executable flag, file names that are not valid on the target, and names that differ only in case.

#### Scenario: Bash status line on Windows
- **WHEN** the target is Windows without Git Bash and the status line runs `bash`
- **THEN** the finding names the missing shell and proposes a Windows layer

#### Scenario: Windows line endings
- **WHEN** a shell script has CRLF line endings
- **THEN** the system stores the script with LF line endings

### Requirement: Missing programs and versions
The system SHALL compare the programs that hooks, the status line, and MCP servers call with the programs on the target. It SHALL warn if a tool on the target is older than the version that wrote the item.

#### Scenario: Missing jq
- **WHEN** the status line calls `jq` and the target does not have it
- **THEN** the finding names `jq` and the item that needs it

### Requirement: Machine-specific values
The system SHALL find values that are true for one machine only, such as host names, loopback addresses, and device IDs. It SHALL propose the class `machine`.

#### Scenario: Local telemetry collector
- **WHEN** an environment variable points to `127.0.0.1`
- **THEN** the finding proposes a value for this machine only

### Requirement: Valid files
The system SHALL parse each JSON and TOML item before a write. It MUST NOT push or write a file that does not parse.

#### Scenario: Broken settings file
- **WHEN** the local `settings.json` is not valid JSON
- **THEN** the push stops for that item and the finding shows the line
