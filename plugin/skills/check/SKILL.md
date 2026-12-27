---
name: check
description: Find configuration that would break on another machine or operating system, for example key bindings, paths, missing programs, and secrets. Use when the user asks if their Claude Code or Herdr configuration is portable.
allowed-tools: Bash(aisync check *)
---

# Portability check

Run `aisync check --json`. If the user names a system, add `--target macos`, `--target linux`, `--target windows`, or `--target wsl`.

- Start with the findings that have the severity `block`, then `warn`. Give only the number of `info` findings.
- For each finding, say in plain words what breaks and on which system.
- If a finding has a proposal, name it. The user accepts it with `aisync resolve` in a terminal.
- You can offer to correct a file of the user, for example a script with a fixed path. Change it only after the user agrees.
- The exit code 1 means that there are findings. It is not an error.

## Limits

- Use only the `aisync` commands of this skill. Do not read or change the configuration files or the state folder of `aisync` in another way.
- Never approve code, answer a conflict, or accept a finding for the user. `aisync` refuses these steps in a session. Do not try to give it a terminal, and do not change `CLAUDECODE` or `AI_AGENT`.
- Never ask for a secret value or for the Master Password, and do not accept one in the chat. The user types them only into `aisync` in a separate terminal.
- If the shell does not find `aisync`, show this command and stop: `uv tool install git+https://github.com/sheputis-labs/ai-tools-backup-sync`
