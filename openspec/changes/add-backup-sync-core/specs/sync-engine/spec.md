## ADDED Requirements

### Requirement: Status
The system SHALL show local changes, remote changes, conflicts, undecided items, and open findings for each tool. Status MUST NOT change a live file.

#### Scenario: Two commands at the same time
- **WHEN** a push waits for a pull in another window, and the pull decides that a file stays on this machine
- **THEN** the push reads the decisions again after the wait, and does not send the file

#### Scenario: Both sides changed
- **WHEN** one item changed locally and another item changed in the repository
- **THEN** status lists the first as ready to push and the second as ready to pull

### Requirement: Plan before a write
A push and a pull SHALL show the planned changes and ask for confirmation. `--dry-run` SHALL stop after the plan. `--yes` SHALL accept the plan, but not `block` findings, conflicts, or executable content.

#### Scenario: Dry run
- **WHEN** the user runs `aisync pull --dry-run`
- **THEN** the system shows the plan and changes no live file

### Requirement: Three-way merge
The system SHALL compare local, remote, and the last synced version. It SHALL merge JSON and TOML by key, permission lists as sets, and text by line.

#### Scenario: Different keys
- **WHEN** one machine changed `model` and another changed `tui`
- **THEN** the pull keeps both changes with no question

### Requirement: Conflicts
The system MUST NOT write conflict markers to a live file. A conflicting item SHALL stay unchanged until the user picks local, remote, or an edited result. Other items SHALL continue.

#### Scenario: Same key changed twice
- **WHEN** two machines set `model` to different values
- **THEN** the pull reports a conflict, keeps the local value, and applies the other items

#### Scenario: Deleted on one machine and changed on another
- **WHEN** one machine deletes a theme or an MCP server, and another machine changes one key in it
- **THEN** the complete theme or server is one conflict, and no version with only the changed key exists

### Requirement: First sync with local content
If no last synced version exists and the machine has its own configuration, the system SHALL show each difference and ask. It MUST NOT overwrite local content without an answer.

#### Scenario: Second machine with its own CLAUDE.md
- **WHEN** the first pull finds a different local `CLAUDE.md`
- **THEN** the system offers local, remote, or a merged result

### Requirement: Deletions
The system SHALL spread a deletion only if the last synced version holds the item. If a push deletes more than 5 items, the system SHALL stop and ask. If the whole folder of a tool is missing, the system SHALL delete nothing for this tool and SHALL propose a pull. A file that the system cannot read, or that a broken configuration file named, MUST NOT count as deleted. A pull MUST NOT delete a file outside the tool folder, or the source folder of a plugin. After the user deletes the old copy of a local item in the repository, a pull MUST NOT delete the item on this machine.

#### Scenario: Missing folder
- **WHEN** `~/.claude` does not exist and the user runs a push
- **THEN** the system does not delete the items in the repository, and it proposes a pull

#### Scenario: Name in another case
- **WHEN** another machine renames `rules/Style.md` to `rules/style.md`, and a Mac pulls
- **THEN** the file has the new name and stays

#### Scenario: Name in another case with a local change
- **WHEN** another machine renames a skill only in case, this Mac changed the skill, and the user keeps the local version
- **THEN** the local name and content stay after one pull, and the next push leaves only the local name in the repository

#### Scenario: Name in another case with a change on the other machine
- **WHEN** this Mac renames a skill only in case, another machine changed the skill, and the user takes the version of the repository
- **THEN** the skill has the content and the name of the repository after one pull, and the other files of the skill stay

#### Scenario: Two machines change the case of a name
- **WHEN** one machine renames `rules/Tool.md` to `rules/tool.md`, another one renames it to `rules/TOOL.md`, and both sync
- **THEN** both machines and the repository have the file under the name of the last push

#### Scenario: New name in another case that cannot leave
- **WHEN** this machine renames an item only in case, and a finding stops the item under its new name
- **THEN** the push deletes nothing, and the repository keeps the item under its old name

#### Scenario: Two names of one folder in the repository
- **WHEN** the repository gets a second name of a folder that differs only in case, and a Mac or a Windows computer pulls
- **THEN** each file that this computer synced before stays there, in the folder with the first name

#### Scenario: Renamed folder with one file that cannot leave
- **WHEN** this machine renames a folder only in case, and one file of the folder cannot leave
- **THEN** all files of the folder stay in the repository under the old name, and the other changes of the push leave

#### Scenario: Two names that differ in case
- **WHEN** the repository holds `rules/Style.md` and `rules/style.md`, and a Mac pulls
- **THEN** the pull writes one of them and names the other one, and no push from this Mac deletes or replaces one of the two

### Requirement: Approval for executable content
A pull or restore SHALL show each new or changed executable item and SHALL ask for approval before it writes the item. Executable items SHALL include hooks, status line commands, MCP server commands, command helpers, plugin sources, Herdr mods and commands, scripts in skills, and changes to permission rules. The question SHALL show the complete change with the values of the path variables. A change that removes a permission rule, a hook, or another limit SHALL need approval each time.

#### Scenario: Changed hook
- **WHEN** a pull brings a hook with a new command
- **THEN** the system shows the difference and writes it only after approval

#### Scenario: Approved before
- **WHEN** the hash of the item matches the last approved hash on this machine
- **THEN** the system does not ask again

#### Scenario: Older version
- **WHEN** the repository goes back to a version of a hook script that the user approved before the current one
- **THEN** the system asks for approval again

#### Scenario: Plugin with a check
- **WHEN** a pull turns off an installed plugin that has hooks, or deletes a self-made plugin
- **THEN** the system asks for approval, also with `--yes`

#### Scenario: No terminal
- **WHEN** a pull with `--yes` runs without a terminal and brings a new hook
- **THEN** the system skips the hook and reports it

### Requirement: Snapshot and undo
The system SHALL take a snapshot of each live file before it changes the file. It SHALL keep the last 20 snapshots, with access for the user only. `aisync undo` SHALL restore the state before the last write.

#### Scenario: Undo a pull
- **WHEN** the user runs `aisync undo` after a pull
- **THEN** each changed file has its old content, and files that the pull created are gone

### Requirement: Safe writes
The system SHALL write each file in one atomic step and keep its permissions. It SHALL allow one run at a time. If a live file changed after the system read it, the system MUST NOT overwrite it. If something that the comparison did not see is at the place of a new file, the system MUST NOT overwrite it.

#### Scenario: Tool writes during a pull
- **WHEN** Claude Code changes `settings.json` between the read and the write
- **THEN** the system leaves the file unchanged and asks the user to run the pull again

#### Scenario: Partial file ownership
- **WHEN** a pull updates `mcpServers` in `~/.claude.json`
- **THEN** all other keys in the file keep their values

### Requirement: Remote changed during a push
If the repository has newer commits, the push SHALL stop and propose a pull. The system MUST NOT force a push.

#### Scenario: Push from an old state
- **WHEN** another machine pushed after the last pull
- **THEN** the push stops and the repository stays unchanged
