# Signed requests

With signing on, a machine only does work that one of its owner's own devices signed. The hub carries
requests; it can't write them. This is what lets someone use a hub they don't run.

## Turning it on

Board > Settings > Signing > **Turn on signing**, in a browser on HTTPS (or on the hub's own PC). That
browser makes a key and becomes the account's first signing device. Machines that are online take the
key at once; the others get it when they connect. From then on each machine refuses unsigned work.

- **More devices:** on the new device, Settings > Signing > Add this device. Then approve it on a
  device that already signs. Compare the key shown on both.
- **Check a machine:** `lanely runner signers` lists the keys it trusts. They should match the board.
- **Turn it off, or lost every signing device:** `lanely runner signers --reset` on each machine, then
  restart its runner. Only the machine itself can give up its keys. Then Settings > Signing > Turn
  signing off.

## What is signed

| Needs the owner's signature | Never needs one (it can only make a machine do less) |
|---|---|
| Start a task, reply to it, allow a step, accept, reject, move it to another machine, run the deploy command, update a runner, trust another device, let an app run unsigned | Stop a task, deny a step, ask a machine for its limits |

The device signs a small JSON text (the *intent*) that says exactly what is asked: for a task, the
project, the whole task text, the mode, and the machine if one was named; for an accept, the task and
exactly what accepting does (merge, push, the command). The machine checks the signature against its
trusted keys, checks that the hub's frame says the same as the intent, and uses each intent once.

## AI apps

Claude.ai, ChatGPT and scripts with a token talk to the hub, so they can't sign.

- A task they start is **held on the hub**, under Needs you, until the owner presses Confirm on a
  signing device. Confirming signs the task as the owner sees it.
- Per app, the owner can choose "Let it run at once" (Settings > AI apps). That choice is signed too.
  It means the machines take that app's requests on the hub's word that they came from it, so for
  that app the hub is trusted again. Deploy commands and runner updates are never covered by this.

## What it does not cover

- **The board comes from the hub.** Signing happens in the page the hub serves. Someone in control of
  the hub could change that page and have your browser sign something you didn't mean, while you are
  using it. Signing stops a hub (or a thief with its database) from acting on its own; it doesn't
  stop an attack on your browser session. A board that doesn't come from the hub would close this.
- **What accepting runs is a setting kept on the hub.** The board shows the full command and asks before
  you sign an accept, a confirm, or a task that finishes by itself, so read it: a hub could have
  changed the setting. Apps and scripts can't change it.
- **A task you signed without naming a machine can be started on each of your machines**, once per
  machine. A reply, accept or reject is tied to the signed request its task was started with, so it
  can't be turned on another task, but it would fit that same task started a second time elsewhere.
  Name the machine to rule this out.
- **The first key is taken on trust.** A machine believes the keys it gets when it is paired, or the
  first key offered while it has none. Compare `lanely runner signers` with the board afterwards, or
  set `trust_first_key = false` in runner.toml so the first key must come with pairing.
- **A hub can hold things back.** It can delay or drop a request, including the removal of a key.
- **Runner updates** are signed by the owner, but the program itself still comes from the hub.
- **Reading is a separate switch.** Signing decides who can make a machine work. Whether the hub can read
  your task content is [Encryption](ENCRYPTION.md).

## What an app or script can never do

Whatever the signing settings: a token (an AI app, the Omarchy widget, a script) can't make sign-in
links, add passkeys or devices, pair or remove machines, make more tokens, approve other apps, or
touch signing and encryption. Those are for a person in a signed-in browser.

A machine also keeps to this once it demands signatures:
- A reply, accept, reject or move must name the signed request its task was started with on that machine.
- A yes to a step must carry a fingerprint of the words the machine asked, so you can't be shown one
  command and approve another.
- A task that finishes by itself is accepted only right after it finished cleanly, once.
- A new name for the machine (Machines > rename on the board) is signed like everything else.
- A "no" to a step needs no signature, but then its note is dropped: only a signed note reaches the agent.
- When you named no AI or model, the machine picks its own default, not the hub's.
- Pairing a machine again never changes the keys it trusts. Only `lanely runner signers --reset` does.
- A removed key or a withdrawn "let it run at once" can't be brought back by sending the old request again.
- An app you let run unsigned still can't accept work that runs a command.

## runner.toml

```toml
require_signed = false    # true: refuse unsigned work even before any key is trusted, and take no first key from the hub
trust_first_key = true    # false: never take a first key from the hub after pairing
```

Code: `crates/protocol/src/sign.rs` (intents, checks), `crates/runner/src/trust.rs` (a machine's keys),
`crates/hub/src/signing.rs` (the hub's part). Test: `python scripts/signing-check.py`.
