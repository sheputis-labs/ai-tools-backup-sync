# ai-tools-backup-sync

This project is a tool that backs up the user-level configuration of AI coding tools and keeps it in sync between machines. The first tools are Claude Code and Herdr. Codex and Cursor follow later. It runs on macOS, Windows, and Linux.

The tool moves instructions, skills, plugins, styling, key bindings, and settings. Items that belong to an account, an employer, or a client stay on the machine by default. A guest mode sets up a workstation at another company, with no way to push from it.

The project has a specification and no code yet.

- [Proposal](openspec/changes/add-backup-sync-core/proposal.md): the reason and the scope.
- [Design](openspec/changes/add-backup-sync-core/design.md): the decisions, risks, and open questions.
- [Specs](openspec/changes/add-backup-sync-core/specs): the requirements and scenarios.
- [Tasks](openspec/changes/add-backup-sync-core/tasks.md): the build steps.
- [Configuration inventory](docs/config-inventory.md): what syncs, what does not, and why.
- [Options analysis](docs/options-analysis.md): probable and improbable options.
- [Roadmap](docs/roadmap.md): later changes.
