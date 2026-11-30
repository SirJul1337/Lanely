# Encryption

With encryption on, the hub stores an account's task content without being able to read it. The keys
are held by the owner's devices and machines only. It builds on [signing](SIGNING.md).

## What is sealed, and what isn't

| Sealed (the hub can't read it) | Readable by the hub |
|---|---|
| Task text, replies and instructions, the agent's messages, its plan steps, commands and tool calls, approval requests and their input, changed file names, accept and deploy logs, error texts from a machine | Task titles, project and machine names, machine hardware and agents, status and stage, timestamps, which model ran, lanes, thoughts and backlogs, account and device names |

Labels stay readable on purpose: the hub routes tasks by project and machine, AI apps can still say
what is running where, and notifications can still name the task. A title is never taken from the
task text once encryption is on; write your own or it becomes "Task in <project>".

## Turning it on

Settings > Signing > Encryption > **Turn on encryption**, on a device that signs. Then press **Share
the key** for each machine (and each other device). A machine without the key can't read your tasks
and refuses them with that explanation.

- What is already stored is sealed at that moment.
- It can't be turned off: there is no way to give the hub back what it can't read.
- `lanely runner signers` on a machine shows "This machine's own key" (compare it with what the board
  shows when you share) and whether it has the content key.

## How it works

- **Content key:** one AES-256 key per account, made in the browser. Devices and machines seal with it
  (`enc1:` tokens, AES-GCM).
- **Each device and machine has its own key pair** (P-256). To share the content key, a device seals
  it for the receiver's public key (`enc2:` tokens: ephemeral ECDH, HKDF-SHA256, AES-GCM) and signs
  that. A machine only accepts a content key signed by a device it trusts, so the hub can't hand it a
  key the hub knows. A device's second key is signed by its signing key.
- **The account also has a key pair.** The hub knows the public half and uses it to seal anything that
  reaches it readable: a task an AI app starts, a reply from an app, a report from a machine that
  doesn't have the content key yet. Only devices and machines can open those.
- **Tokens can sit inside a longer text.** The hub still writes lines like "Wants to run: enc1:..."; the
  board opens the sealed part when it shows them.
- **Signing covers the sealed text**, so the hub can't swap a sealed task for another one.

## What others see

- **AI apps and scripts** (anything using a token): labels as before, and
  "[encrypted: only your own devices can read this]" where content would be. They can still start
  tasks and reply; what they send is sealed as soon as it reaches the hub.
- **Phone notifications** name the task by its title and use general wording instead of quoting content.
- **The Omarchy widget** shows titles and status, not content.

## What it does not cover

- **In transit from an AI app.** What Claude.ai or ChatGPT sends passes through the hub readable for a
  moment before it is sealed. Only what the board and your machines send is never readable there.
- **Labels and thoughts**, as listed above.
- **The board comes from the hub**, as with signing: someone in control of the hub could change the
  page your browser runs.
- **A device takes the content key on trust the first time it gets it.** After that it keeps its own
  copy and takes no other from the hub, and it refuses to send anything in the clear if the hub claims
  encryption is off. When you share the key, the board points out a device this browser hasn't dealt
  with before: check its key on that device first.
- **A machine or device you share the key with can read everything.** Sharing can't be taken back;
  there is no key rotation yet.
- **Losing every device and machine that holds the key** loses the content. There is no recovery key.
- **Length and timing** of content are visible to the hub.

Code: `crates/protocol/src/seal.rs`, `crates/runner/src/trust.rs`, `crates/hub/src/signing.rs`, the
"sealed content" part of `crates/hub/web/app.js`. Test: `python scripts/signing-check.py`.
