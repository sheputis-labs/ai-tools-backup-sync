## ADDED Requirements

### Requirement: Stored decisions
The system SHALL store each decision about a finding as a rule. A rule for a portable item SHALL go to the portable repository. A rule that holds account or machine data SHALL stay local or go to the private repository. It MUST NOT ask again for the same item and finding on another machine, unless the rule belongs to one machine. A decision about a secret, a marker, or a machine value SHALL belong to one machine.

#### Scenario: Decision used on a second machine
- **WHEN** the user resolved a path finding on the first machine
- **THEN** a pull on the second machine applies the rule with no question

#### Scenario: Changed content
- **WHEN** the content changes so that a stored rule no longer matches
- **THEN** the system reports the finding again

### Requirement: Limits of shared rules
A rule from a repository or an archive MUST NOT make an item sync that is local or unknown by default, until the user confirms it on this machine. A pull SHALL count as this confirmation for an unknown item that it wrote after the user accepted the plan.

#### Scenario: Rule for a private item
- **WHEN** the repository holds a rule that gives `autoMode` the class `sync`, and this machine has its own `autoMode`
- **THEN** a push leaves `autoMode` out, and `aisync resolve` asks the user

#### Scenario: Setting that names a file
- **WHEN** a pull brings a wallpaper setting that names a picture in the home folder
- **THEN** no push sends the picture before the user picks a class for it

### Requirement: Path variables
The system SHALL replace paths with named variables in the repository and SHALL put the value of the current machine back in live files. Each machine SHALL be able to set its own value for a user-defined variable. A value MUST NOT hold a character that a shell reads as a command. A shared value SHALL count only if it is a folder below the home folder.

#### Scenario: Different project folders
- **WHEN** `projects` is `~/Projects` on one machine and `D:/Code` on another
- **THEN** each live file holds the path of its own machine

#### Scenario: Variable without a value
- **WHEN** a pull needs a user-defined variable that has no value on this machine
- **THEN** the system asks for the value before it writes the item

#### Scenario: Symlinked folder
- **WHEN** a variable points to a symlink and a file holds the resolved path
- **THEN** capture finds the match and uses the variable

### Requirement: Exact round trip
After capture, the system SHALL render the item for the same machine and compare it with the live file. Text files SHALL have the same bytes, after line ending rules. JSON and TOML files SHALL have the same data. If they differ, the push MUST stop for that item.

#### Scenario: Text that looks like a placeholder
- **WHEN** a live file already contains the text `${aisync:home}`
- **THEN** the system escapes it and the render returns the original text

### Requirement: Layers
The system SHALL combine the base layer with the layers for the operating system, the role, and the machine, in this order. A later layer SHALL win. JSON and TOML files SHALL combine by key.

#### Scenario: Status line for Windows
- **WHEN** the Windows layer holds another `statusLine` key
- **THEN** a Windows machine gets that key and all other keys from the base

#### Scenario: Change to a layered value
- **WHEN** the user changes a live value that comes from the machine layer
- **THEN** the push updates the machine layer and leaves the base unchanged

### Requirement: Roles
Each machine SHALL have zero or more roles. An item with a role limit SHALL go only to machines with that role.

#### Scenario: Personal item and work machine
- **WHEN** an opted-in memory item has the role `personal` and the machine has the role `work`
- **THEN** the pull does not write the item, and `status` shows it as limited by role

### Requirement: Key maps
The system SHALL store a confirmed key map for each tool and operating system. Without a map, a binding that uses Cmd SHALL sync only to machines with macOS, and a pull on another system SHALL name it.

#### Scenario: No confirmed map
- **WHEN** a Linux machine pulls macOS bindings and no map exists
- **THEN** the Linux key file stays unchanged and the report names the skipped bindings

#### Scenario: Default keys
- **WHEN** the user changed 2 Herdr app bindings and left the others at the default
- **THEN** only the 2 changes go to the repository
