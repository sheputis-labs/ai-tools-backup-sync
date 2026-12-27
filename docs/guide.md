# User guide

This guide shows how to use `aisync` from the first machine to the last day at a client. For the list of items that sync, see [Providers](providers.md).

## Before you start

Install the program and the tools that it needs, as the [README](../README.md) shows. Then run:

```
aisync doctor
```

It names each program that is missing. Without `gitleaks`, nothing can leave your machine.

Each item of your configuration has a class:

| Class | What happens |
|---|---|
| `sync` | It goes to the repository and to your other machines. |
| `machine` | It is true for this machine only, for example an address on this machine. No other machine gets it. If you have a second, private repository, a push sends it there as a backup. |
| `account` | It belongs to an account, an employer, or a client. It stays here. |
| `ask` | The tool does not know it. It stays here until you decide. |
| `reinstall` | Another program installs it. |
| `never` | It is a credential or the state of a tool. |

## The first machine

1. Look at the items and the problems. These commands change nothing:

   ```
   aisync inventory
   aisync check
   ```

2. Add each name that must not leave this machine, for example the name of a client:

   ```
   aisync marker
   ```

3. Decide about the open items and warnings:

   ```
   aisync resolve
   ```

4. Create the private repository. If you have more than one GitHub account, the tool asks which one to use:

   ```
   aisync init
   ```

5. Read the plan, and then send it:

   ```
   aisync push --dry-run
   aisync push
   ```

No search for secrets is complete. Read the plan of the first push with care.

## Each day

```
aisync status
aisync pull
aisync push
```

A pull shows a plan before it writes. Content that can run code, for example a hook or a skill, needs your answer each time that it changes. If you do not want the result, run `aisync undo`.

The plugin for Claude Code shows one line at the start of a session if items wait. The README shows how to install it.

## Your next machine

1. Install Herdr first, if you use it there. The tool leaves out the items of Herdr if it is not on the machine. The items of Claude Code arrive also before you install it.
2. Get your configuration:

   ```
   aisync setup OWNER/NAME
   ```

3. Answer the questions. The tool asks for each missing secret with hidden input. You can skip one, and run `aisync secrets fill` later.
4. Follow the steps at the end. Examples are the sign-in and programs to install.

The new machine can have another operating system. The tool changes the home folder in paths by itself. A binding with the Cmd key goes to Windows or Linux only after you confirm a key map with `aisync resolve`.

If an item does not work on one system, `aisync resolve` offers to sync it only to the systems where it works.

## A workstation at a client

Guest mode brings your skills, plugins, and styling to a machine that is not yours. Nothing can leave that machine. First make sure that the client allows this.

1. On your own machine, write an archive:

   ```
   aisync export setup.zip
   ```

2. Take the file to the workstation. Look at the plan, and then run the setup:

   ```
   aisync setup setup.zip --guest --dry-run
   aisync setup setup.zip --guest
   ```

   To take only a part, add for example `--only skills,styling`.

3. If the client has a `CLAUDE.md` there already, the tool asks what to do. You can keep both texts in one file.
4. If a secret is missing, enter a value that belongs to this client, or skip it. Do not enter a personal value on a machine that is not yours.
5. On your last day, run:

   ```
   aisync remove
   ```

The removal brings back the files from before the setup. It deletes the secrets that the tool stored there. If you changed a file later, the tool asks what to do with your changes. If a pull replaced a value that you added, the tool names it, because the removal cannot bring it back.

Items of your own account do not go into the archive, for example memories and private MCP servers. The state on the workstation does not hold your account name or the address of your repository.

If the client manages Claude Code with company settings, those settings win. The plan names each item that they turn off.

## Changes on two machines

The tool joins changes by key and by line. If both machines changed the same place, the pull asks:

| Answer | Result |
|---|---|
| `l` | Your file stays. The next push sends it. |
| `r` | The version of the repository replaces it. |
| `e` | An editor opens with both versions. |
| `s` | Nothing changes, and the next pull asks again. |
| `b` | Both texts stay in your file, one after the other. The tool offers this only for an instruction file that is new on both machines. |

`ll` and `rr` give the same answer for all conflicts that remain. Your files never get conflict marks.

If a push says that the repository has newer changes, pull first.

## Items of your account

A few account items can be useful on a second machine of yours, for example a memory folder. They go to a second private repository, and only to machines with the same role:

```
aisync init --private
aisync opt-in "claude/agent-memory/NAME" --role personal
aisync push
```

On the other machine, run `aisync init --private`, `aisync role personal`, and `aisync pull`.

## Secrets and the Master Password

The repository gets a placeholder for each secret, and never the value. To back up the values too, run:

```
aisync secrets backup
```

You choose a Master Password, or the tool makes one. The password encrypts the values in one file, the vault. The vault goes to your second private repository with the next push. A new machine then needs only the password.

### You lost the Master Password

Nobody can recover it. The values on your machines are not lost, because each machine has its own copy. On a machine that has the values, run:

```
aisync secrets new-vault
aisync push
```

If the push says that the repository has newer changes, run `aisync pull` first. The new vault then replaces the one in the repository, so nobody needs the lost password.

A value that no machine has any more is lost. Create a new one at the service that gave it to you.

### Somebody knows the Master Password

1. Replace the secrets themselves at each service. A new password does not protect old copies of the vault in the git history.
2. Put the new values into your configuration.
3. Run `aisync secrets change-password`, then `aisync secrets backup`, and then `aisync push`.

### A secret is in the repository

A secret that reached GitHub is not secret any more, also in a private repository. Do the steps in this order:

1. Replace the secret at the service that gave it to you. This is the only step that makes you safe.
2. Put the new value into your configuration, and run `aisync check`. If the tool does not find the value, put it into the `env` table of the item, or keep the item on this machine with `aisync classify ITEM account`. Do not use the class `machine` for this, because a push sends such an item to your second private repository.
3. Run `aisync push`. If you used the class `account`, the push asks if it can delete the old copy. Answer `y`. The new version of the repository then has no secret.
4. The git history still holds the old value. To remove it, change to a new repository. Do not run `aisync remove` for this, because the tool then forgets which items belong to a client.

   1. On each other machine, run `aisync pull`. Do not leave out a machine, because its next push can send its old copy. If the pull shows a conflict for this item, take the version of the repository with `r`.
   2. Delete the repository on GitHub.
   3. On one machine, run `aisync init`. Answer `y` to the question about another repository, and create a new one. Then run `aisync push`.
   4. On each other machine, run `aisync init`, answer `y`, and pick the new repository. Then run `aisync pull`.
   5. If you used the class `account` in step 2 and want the item on another machine too, first create it there by hand. Then run `aisync classify ITEM account` on that machine, before the next push.

If the secret is in your second, private repository, use `aisync init --private` in these steps.

## Without GitHub

An archive holds the same items as the repository:

```
aisync export backup.zip
aisync restore backup.zip
```

`aisync export backup.zip --with-secrets` adds the encrypted secrets. `aisync export backup.zip --full` also adds the items of your account and of this machine, and it encrypts the complete file.

## If something is wrong

- `aisync undo` brings back the files from before the last pull or restore.
- `aisync check` names the line of a problem and what to do.
- If a push stops with the name of a secret that is no secret, run `aisync secrets forget NAME`.
- To end the use on a machine and keep all items, run `aisync remove --keep-files`.
- To end the use and get the files from before the first pull, run `aisync remove`.
