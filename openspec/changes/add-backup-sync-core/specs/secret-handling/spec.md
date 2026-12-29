## ADDED Requirements

### Requirement: Secret detection
The system SHALL scan each item for secrets before it writes to the repository or to an archive. It SHALL use gitleaks, secret key names, and the `env` and `headers` values of MCP servers. If gitleaks is not available, the push MUST stop.

#### Scenario: One value for two secrets
- **WHEN** a machine has the same value for two secrets that have different values on another machine, and it pushes another change
- **THEN** each place in the repository keeps the name of its own secret

#### Scenario: Short value in a text that changed
- **WHEN** the last synced text of one of the two repositories holds a placeholder, its value on this machine has 4 to 7 characters, and its line moves, changes, or goes to another file
- **THEN** the repository gets the placeholder and not the value

#### Scenario: Short value in a setting
- **WHEN** a hook, a theme, or a list holds a short secret, and the user changes another entry
- **THEN** the repository keeps the placeholder

#### Scenario: Plain text in the place of a secret
- **WHEN** a place in the repository holds a placeholder, and a push sends plain text for it
- **THEN** the plan names the place and the secret, and without a terminal the item stays on the machine

#### Scenario: Plain text before a push
- **WHEN** a place in the repository holds a placeholder, this machine has plain text for it, and the user runs `aisync check`
- **THEN** the findings name the place and the secret, and they do not show the text

#### Scenario: New name for a file that held a secret
- **WHEN** a push deletes a file with a placeholder and adds a similar file with plain text in this place
- **THEN** the plan names the new file and the secret, and without a terminal the new file stays on the machine

#### Scenario: Secret that is a number
- **WHEN** a value with a clear secret name, such as `password`, is a JSON or TOML number
- **THEN** the finding has severity `block` and tells the user to write the value in quotes

#### Scenario: Number that is a limit or a time
- **WHEN** a number has a name such as `maxTokens` or `last_access_token`
- **THEN** there is no finding

#### Scenario: Same word as a short secret
- **WHEN** a setting holds a secret of 4 to 7 characters, and the user writes the same word in a text that never held this secret
- **THEN** the text keeps the word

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

#### Scenario: Changed secret with its old value at another place
- **WHEN** the user replaces a token at the place that gave the name, and the old value is still at another place, also in the other repository
- **THEN** the new value keeps the name, the old value gets a free name, and the machine stores both values

#### Scenario: Stored name that another machine takes
- **WHEN** a push stops after it stored a new secret, and another machine pushes a different secret with the same name
- **THEN** the next pull gives the stored value another name, and it asks for the value of the other secret

#### Scenario: Value that a pull replaces
- **WHEN** a pull replaces the value of a setting, and a text on this machine still has the old value
- **THEN** the next push sends a placeholder in this text, and not the old value

#### Scenario: New value whose setting another machine removes
- **WHEN** the user replaces a secret on this machine and does not push it, a new text here has the new value, and a pull then removes the setting
- **THEN** the machine stores the new value, and the next push sends a placeholder in the text

#### Scenario: Name with an older value on other machines
- **WHEN** a pull removes a setting with a new value that no push sent, and the user then gives this value to another setting
- **THEN** the old name keeps its older value, the new value has a name of its own, and another machine asks for it

#### Scenario: Text that arrives before a push of the new value
- **WHEN** the user replaces a secret and does not push it, and a pull then brings a text with this secret
- **THEN** the text gets the new value, and the machine stores the older value and the new one

#### Scenario: Undo of such a pull
- **WHEN** the user runs `aisync undo` after a pull that removed a setting with a new value, and then pulls again
- **THEN** the pull offers the same change again, and shows no conflict

#### Scenario: Name in an archive and in the repository
- **WHEN** a restore stores a value that this machine had, and the repository uses the same name for another secret
- **THEN** the next pull gives the stored value another name, and it asks for the value of the other secret

#### Scenario: Replaced value in a text of the other repository
- **WHEN** a pull of one repository replaces the value of a setting, and a text of the other repository on this machine still has the old value
- **THEN** no push sends the old value to one of the two repositories

#### Scenario: Value that a restore replaces
- **WHEN** a restore from an archive replaces the value of a setting, and a text on this machine still has the old value
- **THEN** the next push sends a placeholder in this text, and a guest machine does not store the old value

#### Scenario: Two secrets whose names end in a number
- **WHEN** this machine has one value for `PASS_1` and `PASS_2`, and the user changes only the indentation of the lines that have them
- **THEN** each line keeps its own placeholder

#### Scenario: Copied line that another machine deletes
- **WHEN** this machine copies a line with a short value to a new file, another machine deletes the line, and this machine pulls and pushes
- **THEN** the new file in the repository has the placeholder, and not the value

#### Scenario: Old value in a line that moved
- **WHEN** one machine replaces a secret and keeps the old value in a text, and another machine moves this line to a new file
- **THEN** the new file gets the name of the old value, so no machine gets the new value in this line

#### Scenario: New name for a secret
- **WHEN** a machine needs a name for a new secret, and the repository uses this name for another secret
- **THEN** the machine takes the next free name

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

### Requirement: One run at a time for secrets
Each command that changes the stored values or the vault SHALL take the lock of the sync engine before it reads them. After the lock, it SHALL read the state again.

#### Scenario: New vault during a pull
- **WHEN** a pull waits for an answer, and the user runs `aisync secrets new-vault`
- **THEN** the second command stops with a message, and the vault stays as the pull writes it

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
