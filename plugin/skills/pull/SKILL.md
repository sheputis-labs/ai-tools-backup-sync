---
name: pull
description: Bring configuration changes from the private repository to this machine.
disable-model-invocation: true
allowed-tools: Bash(aisync pull --dry-run)
---

# Pull

1. Run `aisync pull --dry-run`.
2. Show the plan: new, changed, and deleted items, and what the new items need on this machine.
3. If the plan is empty, say so and stop.
4. Ask the user if you can write these items.
5. If the user agrees, run `aisync pull --yes`.
6. Tell the user the result. Name each item that stayed as it was, with its reason.

Some items stay as they are, because only the user can decide about them:

- An item can run code, or it changes what an agent can do. The user reads and approves it with `aisync pull` in a terminal.
- An item changed on both sides. The user decides with `aisync pull` in a terminal.
- An item needs a secret value. Name the secret. The user runs `aisync secrets fill` in a separate terminal, and then `aisync pull`.

`aisync undo` in a terminal brings back the files from before the last pull. New skills and settings can need a new session.

## Limits

- Use only the `aisync` commands of this skill. Do not read or change the configuration files or the state folder of `aisync` in another way.
- Never approve code, answer a conflict, or accept a finding for the user. `aisync` refuses these steps in a session. Do not try to give it a terminal, and do not change `CLAUDECODE` or `AI_AGENT`.
- Never ask for a secret value or for the Master Password, and do not accept one in the chat. The user types them only into `aisync` in a separate terminal.
- If the shell does not find `aisync`, show this command and stop: `uv tool install git+https://github.com/sheputis-labs/ai-tools-backup-sync`
