---
name: status
description: Show which Claude Code and Herdr configuration items wait for a push or a pull. Use when the user asks if their configuration, skills, plugins, or settings are backed up or in sync.
allowed-tools: Bash(aisync status --json)
---

# Sync status

Run `aisync status --json`, and tell the user the result in plain words.

- Start with the answer: is everything in sync, or how many items wait?
- `pull` lists items that are newer in the repository. `push` lists items that are newer on this machine. `conflicts` lists items that changed on both sides.
- Name the items if there are ten or fewer. Else give the count for each group, for example skills or settings.
- The result shows the state of the last fetch. Give its time from `last_fetch`.
- If `connected` is false, say that nothing is backed up. The user connects a repository with `aisync init` in a terminal.
- If `guest` is true, say that nothing can leave this machine.
- `undecided` lists items that do not sync until the user decides. The command is `aisync resolve`, in a terminal.
- If items wait, name the next step: `/aisync:pull` first, then `/aisync:push`.

## Limits

- Use only the `aisync` commands of this skill. Do not read or change the configuration files or the state folder of `aisync` in another way.
- Never approve code, answer a conflict, or accept a finding for the user. `aisync` refuses these steps in a session. Do not try to give it a terminal, and do not change `CLAUDECODE` or `AI_AGENT`.
- Never ask for a secret value or for the Master Password, and do not accept one in the chat. The user types them only into `aisync` in a separate terminal.
- If the shell does not find `aisync`, show this command and stop: `uv tool install git+https://github.com/sheputis-labs/ai-tools-backup-sync`
