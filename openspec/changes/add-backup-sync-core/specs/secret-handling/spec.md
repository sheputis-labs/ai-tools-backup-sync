## ADDED Requirements

### Requirement: Secret detection
The system SHALL scan each item for secrets before it writes to the repository or to an archive. It SHALL use gitleaks, secret key names, and the `env` and `headers` values of MCP servers. If gitleaks is not available, the push MUST stop.

#### Scenario: One value for two secrets
- **WHEN** a machine has the same value for two secrets that have different values on another machine, and it pushes another change
- **THEN** each place in the repository keeps the name of its own secret

#### Scenario: Token in an MCP server
- **WHEN** an MCP server has an `Authorization` header with a token
- **THEN** the repository gets a placeholder and not the token

#### Scenario: Secret in prose
- **WHEN** an instruction file contains an API key
- **THEN** the finding has severity `block`, and the output shows only the location and a masked value

#### Scenario: False positive
- **WHEN** the user marks a detected value as not secret
- **THEN** the system stores a rule with a fingerprint of the value and does not store the value

### Requirement: Placeholders and local values
The system SHALL replace each secret with a named placeholder. It SHALL keep the value in the operating system keychain. If no keychain exists, it SHALL use a file that only the user can read, and it SHALL tell the user.

#### Scenario: Changed secret
- **WHEN** the user replaces a token in the live file
- **THEN** the next push updates the local value and the placeholder stays the same

#### Scenario: Stored value that is no secret
- **WHEN** a stored value is also the name of a file, so that the last check of a push stops
- **THEN** the message names the secret and the command `aisync secrets forget`, which removes the value from this machine

#### Scenario: Forgotten value in an item
- **WHEN** the user runs `aisync secrets forget NAME` and an item that syncs holds the value
- **THEN** the command names the item, and tells the user that the next push can send the value as plain text, before it asks

### Requirement: Prompt for missing values
During a pull or restore, the system SHALL ask for each secret that has no local value and no vault value. The prompt SHALL show the name and the items that need it, and the purpose if this machine knows it. The input MUST be hidden. The user SHALL be able to skip a value.

#### Scenario: New machine without a vault
- **WHEN** a restore needs 2 secrets and no vault exists
- **THEN** the system asks for both values and writes the items with these values

#### Scenario: Skipped value
- **WHEN** the user skips a secret
- **THEN** the system does not write the item that needs it, and the report lists the item and the command `aisync secrets fill`

#### Scenario: No terminal
- **WHEN** a pull runs without a terminal and a secret is missing
- **THEN** the system skips the item, reports it, and does not wait for input

### Requirement: Vault with a Master Password
The system SHALL offer an optional vault that holds the secret values, encrypted with a Master Password that the user picks. The vault SHALL use the age passphrase format. The system MUST NOT create a vault without the consent of the user.

#### Scenario: Create a vault
- **WHEN** the user runs `aisync secrets backup` and enters the same password twice
- **THEN** the private repository gets an encrypted vault file, and no repository gets a plain value

#### Scenario: Restore from the vault
- **WHEN** a new machine that is not a guest pulls, a vault exists, and the user enters the correct password
- **THEN** the system fills all secrets in the vault and asks only for values that the vault does not hold

#### Scenario: Wrong password
- **WHEN** the user enters a wrong password 3 times
- **THEN** the system changes nothing in the vault and offers the prompt for each value

#### Scenario: Open without aisync
- **WHEN** the user runs `age -d` on the vault file and enters the Master Password
- **THEN** the output is readable JSON with the names and values

### Requirement: Protection of the Master Password
The system SHALL accept the Master Password only from a hidden terminal prompt. It MUST NOT accept it as an argument, from an environment variable, or through the Claude Code plugin. It MUST NOT store or log it. It SHALL require at least 16 characters and SHALL offer a generated passphrase.

#### Scenario: Short password
- **WHEN** the user enters a password with 9 characters
- **THEN** the system refuses it and offers a generated passphrase

#### Scenario: Warning before creation
- **WHEN** the user creates a vault
- **THEN** the system states that nobody can recover a forgotten password, and asks for confirmation

### Requirement: Password change
The system SHALL encrypt the vault again with a new password after the user enters the old one. It SHALL state that old copies in the git history still open with the old password.

#### Scenario: Change the password
- **WHEN** the user runs `aisync secrets change-password` with the correct old password
- **THEN** the new vault opens only with the new password, and the output shows the history warning

#### Scenario: Lost password
- **WHEN** the user runs `aisync secrets new-vault` and confirms
- **THEN** a new vault with the values of this machine and a new password replaces the old vault

### Requirement: Merge of vault changes
If the vault changed on two machines, the system SHALL decrypt both versions after a password prompt and merge them by name. For a name with two different values, it SHALL ask the user and MUST NOT show the full values.

#### Scenario: Two new secrets
- **WHEN** each machine added a different secret
- **THEN** the merged vault holds both

### Requirement: Sign-in credentials stay out
The system MUST NOT put sign-in credentials of a tool in the repository, the vault, or an archive. After the first pull and after a restore, it SHALL list the tools that need a sign-in.

#### Scenario: Claude Code sign-in
- **WHEN** the user restores on a new machine
- **THEN** the report tells the user to sign in to Claude Code
