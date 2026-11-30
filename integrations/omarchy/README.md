# Lanely for Omarchy

Your Lanely board in the Omarchy bar. A lamp shows the state of your coding agents:

- **amber** with a count: tasks need you (a question or an approval)
- **green**: tasks are running
- **dim**: nothing running, or the hub can't be reached (hover for why)

Click the lamp for the panel. It lists what needs you, with **Allow / Deny** for approvals, then
what's running (machine, model, step), what's ready for review, what's queued for an offline
machine, and your machines. Click a task to open it on the board. Right-click the lamp to open the
board, and middle-click to refresh. In the panel, **R** refreshes and **O** opens the board.

When a task newly needs you or is ready for review, you also get a desktop notification. You can
turn these off in the widget's settings.

![The Lanely panel in the Omarchy bar](preview.png)

## Install

Easiest: in Lanely, open **Settings > Omarchy**, name the computer and press **Make install command**.
Run the command it shows in a terminal on the Omarchy computer (it works once, for 10 minutes). It
installs the widget, turns it on and connects it to your hub with an access token for that computer,
which you can revoke in the same place.

By hand: **Settings > Omarchy > download the plugin files**, unpack them to
`~/.config/omarchy/plugins/ai.lanely.board/`, then:

```bash
omarchy-shell shell rescanPlugins
omarchy plugin enable ai.lanely.board
```

It lands in the right side of the bar.

## Point it at your hub

If the hub runs on this machine with the default port, it just works. Otherwise:

```bash
omarchy bar set ai.lanely.board hubUrl http://192.168.1.20:7420    # or your tunnel's https address
omarchy bar set ai.lanely.board token th_...                        # from: lanely hub token create omarchy
```

A hub elsewhere needs `[auth] mode = "token"` in its `lanely.toml`. The token is stored in plain
text in `~/.config/omarchy/shell.json`. Use a token made for this machine, so you can revoke it on
its own.

## Settings

| Key | Default | |
|---|---|---|
| `hubUrl` | `http://127.0.0.1:7420` | The hub's address |
| `token` | empty | API token, needed unless the hub is on this machine |
| `refreshIntervalSec` | `15` | How often it asks the hub |
| `desktopNotifications` | `On` | Notify on Needs you / Ready for review |

## Tested

Tested on Omarchy 4.0.0 (alpha) in a VM against a Lanely hub on the host, through
`http://10.0.2.2:7430` with a token:
- the lamp and count
- the panel with every section
- **Allow** with a real click, recorded on the hub as allowed "from Omarchy"
- live updates when tasks change
- desktop notifications

It uses inline panel content and avoids newer-only properties, so it loads on both older and newer
4.0 shells.
