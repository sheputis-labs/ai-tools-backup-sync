## ADDED Requirements

### Requirement: Complete skills
The system SHALL sync each user-made skill as a complete folder, with scripts, references, and executable flags. It SHALL leave out skills that claude.ai supplies, skills that a plugin supplies, and deleted skills.

#### Scenario: Skill with a script
- **WHEN** a skill holds `SKILL.md` and a script
- **THEN** the target has both files and the script can run

#### Scenario: Name clash
- **WHEN** the target has a different skill with the same name
- **THEN** the system reports a conflict for the complete folder, keeps the local skill, and does not mix the files

### Requirement: Skill requirements
The system SHALL report the programs and MCP servers that a skill needs and the target does not have, as far as its scripts and front matter name them.

#### Scenario: Missing program
- **WHEN** a script in a skill calls `ffmpeg` and the target does not have it
- **THEN** the report names the skill and the program

### Requirement: Plugins from a public marketplace
The system SHALL sync the marketplace source, the plugin name, and the enabled or disabled state. The target SHALL install the plugin from its source. The system MUST NOT copy the plugin cache.

#### Scenario: Disabled plugin
- **WHEN** a plugin is installed but disabled on the source machine
- **THEN** it is disabled on the target

#### Scenario: Plugin for one operating system
- **WHEN** a plugin needs a program that does not exist on the target
- **THEN** the system warns, and the user can send the plugin only to the other systems

### Requirement: Plugin configuration
The system SHALL sync plugin options that are not secret. It SHALL use the secret rules for sensitive options.

#### Scenario: Secret in the settings
- **WHEN** `pluginConfigs` in `settings.json` holds an API key
- **THEN** the repository gets a placeholder, and the target asks for the value

#### Scenario: Option with a short or plain secret
- **WHEN** an option has a name such as `smtp_pass` or `pin`, or its plugin marks it as sensitive, and `settings.json` holds its value
- **THEN** the repository gets a placeholder, also if the value is short or made of plain words

#### Scenario: Push before the plugin arrives
- **WHEN** a machine pulled a sensitive option, Claude Code did not download the plugin yet, and the user runs `aisync push`
- **THEN** the repository keeps the placeholder

#### Scenario: Option in the credential store
- **WHEN** a plugin marks an option as sensitive, so Claude Code keeps the value in its credential store
- **THEN** the system does not read the value, and the analysis names the option and the command that sets it

### Requirement: Self-made plugins and mods
The system SHALL find plugins and mods that exist only on this machine and SHALL offer to sync their source files. It MUST NOT include dependencies, test caches, build output that no file of the plugin names, or a folder with a `.gitignore` that holds only `*`. A plugin with a damaged manifest MUST NOT count as deleted.

#### Scenario: Local Claude Code mod
- **WHEN** a mod exists in `~/.claude/dev-mods` and in no marketplace
- **THEN** the inventory lists it as self-made, and after a sync Claude Code loads it on the target

#### Scenario: Claude Code deletes an old mod
- **WHEN** a mod is no longer in `~/.claude/dev-mods` and the user runs a push
- **THEN** the copy in the repository stays, and a pull brings the mod back

#### Scenario: Local marketplace path
- **WHEN** a marketplace source is a folder on the source machine
- **THEN** the system offers to include the folder, and does not write the old path on the target

### Requirement: Styling
The system SHALL sync Claude Code themes, output styles, and the status line. It SHALL sync Herdr themes, changed layouts, icons, sounds, and font and color settings. It SHALL include each file in the tool folder that a styling item of the Herdr app names. Sound files that `config.toml` of the Herdr terminal names do not sync. For a file outside the tool folder, it SHALL ask the user first.

#### Scenario: Theme and layout
- **WHEN** the user has a custom Herdr theme and a layout that uses it
- **THEN** the target has both files and shows the layout

#### Scenario: Custom sound
- **WHEN** a setting of the Herdr app names a sound file outside the Herdr folder
- **THEN** the system asks the user, and then includes the file and changes the path for the target

#### Scenario: Another file at the same place
- **WHEN** the target has a different file at the place of a file outside the tool folder
- **THEN** the system does not replace it, and the report names it

### Requirement: Missing fonts
The system SHALL report a font that a styling item names and the target does not have. It MUST NOT copy font files.

#### Scenario: Font not installed
- **WHEN** a layout names a font that the target does not have
- **THEN** the report names the font, and the layout still syncs
