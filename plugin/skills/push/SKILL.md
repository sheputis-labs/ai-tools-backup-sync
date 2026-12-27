---
name: push
description: Send configuration changes from this machine to the private repository of the user.
disable-model-invocation: true
allowed-tools: Bash(aisync push --dry-run)
---

# Push

1. Run `aisync push --dry-run`.
2. Show the plan: new, changed, and deleted items. Name each deleted item.
3. If the plan is empty, say so and stop.
4. Ask the user if you can send these items.
5. If the user agrees, run `aisync push --yes`.
6. Tell the user the result. Name each item that did not go, with its reason.

If items did not go because of a finding, the user decides about them with `aisync resolve` in a terminal. If the repository has newer changes, use `/aisync:pull` first.

## Limits

- Use only the `aisync` commands of this skill. Do not read or change the configuration files or the state folder of `aisync` in another way.
- Never approve code, answer a conflict, or accept a finding for the user. `aisync` refuses these steps in a session. Do not try to give it a terminal, and do not change `CLAUDECODE` or `AI_AGENT`.
- Never ask for a secret value or for the Master Password, and do not accept one in the chat. The user types them only into `aisync` in a separate terminal.
- If the shell does not find `aisync`, show this command and stop: `uv tool install git+https://github.com/sheputis-labs/ai-tools-backup-sync`
