import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import Quickshell
import qs.Commons
import qs.Commons as Commons
import qs.Ui

// Lanely in the Omarchy bar: the Lanely mark (three lanes and a lamp). The lamp: amber when a task needs you, green while tasks run, dim when
// idle or when the hub can't be reached. The panel lists what needs you (with Allow / Deny for
// approvals), what's running, what's ready for review, and your machines. It reads the hub's REST API
// (/api/overview) every few seconds; nothing runs on this machine except the requests.
Panel {
  id: root
  moduleName: "ai.lanely.board"
  ipcTarget: "ai.lanely.board"
  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  readonly property color foreground: bar ? bar.foreground : Commons.Color.foreground
  readonly property color urgent: bar ? bar.urgent : Commons.Color.urgent
  readonly property color dim: Qt.darker(foreground, 1.55)
  readonly property string fontFamily: bar ? bar.fontFamily : Style.font.family
  readonly property color amber: "#F0B429"
  readonly property color green: "#4CC27F"

  readonly property string hubUrl: String(setting("hubUrl", "http://127.0.0.1:7420")).replace(/\/+$/, "")
  readonly property string token: String(setting("token", ""))
  readonly property int refreshSec: Math.max(5, Number(setting("refreshIntervalSec", 15)) || 15)
  readonly property bool notifyOn: String(setting("desktopNotifications", "On")) !== "Off"

  property var tasks: []
  property var approvals: []
  property var machines: []
  property string error: ""
  property bool loaded: false
  property var seen: ({})          // task id -> stage we already told the user about
  property bool firstLoad: true
  property string busyApproval: ""
  property double lastOk: 0
  property double nowMs: Date.now()

  readonly property var needsYou: tasks.filter(function(t) { return t.stage === "needs_you" })
  readonly property var running: tasks.filter(function(t) { return t.stage === "in_progress" })
  readonly property var queued: tasks.filter(function(t) { return t.stage === "queued" })
  readonly property var review: tasks.filter(function(t) { return t.stage === "review" })
  readonly property int onlineCount: machines.filter(function(m) { return m.online }).length

  readonly property color lampColor: error !== "" ? dim : needsYou.length > 0 ? amber : running.length > 0 ? green : dim
  readonly property string summary: {
    if (error !== "") return error
    if (!loaded) return "Connecting to " + hubUrl
    var parts = []
    if (needsYou.length) parts.push(needsYou.length + " need" + (needsYou.length === 1 ? "s" : "") + " you")
    if (running.length) parts.push(running.length + " running")
    if (review.length) parts.push(review.length + " to review")
    if (queued.length) parts.push(queued.length + " queued")
    if (!parts.length) parts.push("Nothing waiting")
    return parts.join(", ")
  }
  // The hero line: the two things that matter most, so it never gets cut off.
  readonly property string shortSummary: {
    if (error !== "" || !loaded) return summary
    var parts = []
    if (needsYou.length) parts.push(needsYou.length + " need" + (needsYou.length === 1 ? "s" : "") + " you")
    if (running.length) parts.push(running.length + " running")
    if (parts.length < 2 && review.length) parts.push(review.length + " to review")
    if (parts.length < 2 && queued.length) parts.push(queued.length + " queued")
    return parts.length ? parts.join(", ") : "Nothing waiting"
  }
  readonly property string updatedText: lastOk === 0 ? "" : ago(lastOk / 1000)
  readonly property color reviewColor: "#6EA0F0"

  function ago(t) {
    if (!t) return ""
    var s = Math.max(0, nowMs / 1000 - t)
    return s < 45 ? "just now" : s < 5400 ? Math.round(s / 60) + " min ago" : s < 129600 ? Math.round(s / 3600) + " h ago" : Math.round(s / 86400) + " d ago"
  }

  function railColor(stage) {
    return stage === "needs_you" ? amber : stage === "in_progress" ? green : stage === "review" ? reviewColor : dim
  }

  // ------------------------------------------------------------------ hub requests

  function request(method, path, body, done) {
    var xhr = new XMLHttpRequest()
    xhr.onreadystatechange = function() {
      if (xhr.readyState !== XMLHttpRequest.DONE) return
      var data = null
      try { data = JSON.parse(xhr.responseText || "null") } catch (e) {}
      if (xhr.status >= 200 && xhr.status < 300) done(null, data)
      else if (xhr.status === 0) done("Can't reach the hub at " + root.hubUrl, null)
      else if (xhr.status === 401 || xhr.status === 403) done("The hub wants a token (set it in the widget's settings)", null)
      else done((data && data.error) || ("Hub answered " + xhr.status), null)
    }
    xhr.open(method, root.hubUrl + path)
    xhr.setRequestHeader("Content-Type", "application/json")
    if (root.token !== "") xhr.setRequestHeader("Authorization", "Bearer " + root.token)
    xhr.send(body === undefined ? null : JSON.stringify(body))
  }

  function refresh() {
    request("GET", "/api/overview", undefined, function(err, data) {
      if (err) { root.error = err; return }
      root.error = ""
      root.tasks = data.tasks || []
      root.approvals = data.approvals_waiting || []
      root.machines = data.machines || []
      root.loaded = true
      root.lastOk = Date.now()
      root.announce()
    })
  }

  // Desktop notification for tasks that newly need you or are newly ready for review.
  function announce() {
    var next = {}
    for (var i = 0; i < tasks.length; i++) {
      var t = tasks[i]
      next[t.id] = t.stage
      if (firstLoad || !notifyOn || seen[t.id] === t.stage) continue
      if (t.stage === "needs_you") notify("Needs you: " + t.title, t.needs || "It's waiting for you.")
      else if (t.stage === "review") notify("Ready for review: " + t.title, "On " + (t.machine || "a machine"))
    }
    seen = next
    firstLoad = false
  }

  function notify(title, body) {
    // Through sh: a direct execDetached of notify-send showed nothing on Omarchy 4.0 (tested in a VM).
    // Title and body are passed as $0/$1, never pasted into the command.
    Quickshell.execDetached(["sh", "-c", "notify-send -a Lanely \"$0\" \"$1\"", title, body])
  }

  function answer(approvalId, allow) {
    busyApproval = approvalId
    request("POST", "/api/approvals/" + encodeURIComponent(approvalId), { allow: allow, note: "from Omarchy" }, function(err) {
      busyApproval = ""
      if (err) root.error = err
      root.refresh()
    })
  }

  function openBoard(taskId) {
    Quickshell.execDetached(["xdg-open", root.hubUrl + (taskId ? "/#/task/" + taskId : "/")])
    root.close()
  }

  function approvalFor(taskId) {
    for (var i = 0; i < approvals.length; i++) if (approvals[i].task_id === taskId) return approvals[i]
    return null
  }

  function whereText(t) {
    var model = t.model && t.agent && t.model.indexOf(t.agent) === 0 ? t.model : [t.agent, t.model].filter(function(x) { return !!x }).join(" ")
    return [t.machine || "no machine yet", model].filter(function(x) { return !!x }).join("  ")
  }

  Timer {
    interval: root.refreshSec * 1000
    running: true
    repeat: true
    triggeredOnStart: true
    onTriggered: root.refresh()
  }
  onOpenedChanged: if (opened) refresh()
  Timer { interval: 10000; running: root.opened; repeat: true; onTriggered: root.nowMs = Date.now() }

  // The lanes of the Lanely mark: three lines that meet where the lamp sits. Drawn on a 64-unit grid,
  // the same as the logo (crates/hub/web/icons/logo.svg), at twice the size and scaled down so it stays sharp.
  component Lanes: Item {
    id: lanes
    property color ink: "white"
    Canvas {
      id: drawing
      width: lanes.width * 2; height: lanes.height * 2
      scale: 0.5
      transformOrigin: Item.TopLeft
      property color ink: lanes.ink
      onInkChanged: requestPaint()
      onWidthChanged: requestPaint()
      onHeightChanged: requestPaint()
      onPaint: {
        var c = getContext("2d")
        var k = width / 64
        c.reset()
        c.lineWidth = Math.max(3, 5 * k)
        c.lineCap = "round"
        c.strokeStyle = ink
        c.beginPath()
        c.moveTo(10 * k, 14 * k); c.bezierCurveTo(28 * k, 14 * k, 30 * k, 32 * k, 46 * k, 32 * k)
        c.moveTo(10 * k, 32 * k); c.lineTo(46 * k, 32 * k)
        c.moveTo(10 * k, 50 * k); c.bezierCurveTo(28 * k, 50 * k, 30 * k, 32 * k, 46 * k, 32 * k)
        c.stroke()
      }
    }
  }

  // ------------------------------------------------------------------ bar lamp

  BarIconButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    tooltipText: "Lanely: " + root.summary
    iconComponent: Component {
      Item {
        // The Lanely mark: three lanes and a lamp. The lamp is amber when a task needs you,
        // green while tasks run, and dim when all is quiet or the hub can't be reached.
        id: mark
        readonly property real s: Math.round(button.opticalSize * 1.05)
        width: s; height: s
        x: (parent.width - width) / 2
        y: (parent.height - height) / 2
        readonly property color ink: root.error !== "" ? root.dim : root.foreground
        Lanes { anchors.fill: parent; ink: mark.ink }
        Rectangle {
          visible: root.needsYou.length > 0 && root.error === ""
          readonly property real d: mark.s * 0.56
          width: d; height: d; radius: d / 2
          x: mark.s * 0.75 - d / 2; y: mark.s * 0.5 - d / 2
          color: Qt.rgba(root.amber.r, root.amber.g, root.amber.b, 0.22)
        }
        Rectangle {
          readonly property real d: Math.round(mark.s * 0.32)
          width: d; height: d; radius: d / 2
          x: mark.s * 0.75 - d / 2; y: mark.s * 0.5 - d / 2
          color: root.error !== "" || (root.needsYou.length === 0 && root.running.length === 0) ? "transparent" : root.lampColor
          border.width: Math.max(1.5, d * 0.2)
          border.color: root.lampColor
        }
        // How many tasks need you, small, beside the lamp (works on every shell version).
        Text {
          visible: root.needsYou.length > 0 && root.error === ""
          text: String(root.needsYou.length)
          color: root.amber
          font.family: root.fontFamily
          font.pixelSize: Math.round(button.opticalSize * 0.55)
          font.bold: true
          x: mark.s * 0.98
          y: -mark.s * 0.16
        }
      }
    }
    onPressed: function(code) {
      if (code === Qt.RightButton) root.openBoard(0)
      else if (code === Qt.MiddleButton) root.refresh()
      else root.toggle()
    }
  }

  // ------------------------------------------------------------------ panel

  KeyboardPanel {
    id: panel
    anchorItem: button
    owner: root
    bar: root.bar
    open: root.opened
    focusTarget: keyCatcher
    contentWidth: panel.fittedContentWidth(Style.space(400))
    contentHeight: panel.fittedContentHeight(column.implicitHeight, Style.space(860))

    // Inline content (not `content:`), so it works on shells with and without lazy panel content.
    PanelKeyCatcher {
      id: keyCatcher
      anchors.fill: parent
      onCloseRequested: root.close()
      onTabRequested: function(direction) { root.switchPanel(direction) }
      onTextKey: function(t) {
        if (t === "r" || t === "R") root.refresh()
        else if (t === "o" || t === "O") root.openBoard(0)
      }

      Flickable {
        id: flick
        anchors.fill: parent
        contentWidth: width
        contentHeight: column.implicitHeight
        clip: true
        boundsBehavior: Flickable.StopAtBounds
        interactive: contentHeight > height
        ScrollBar.vertical: ScrollBar { policy: ScrollBar.AsNeeded }

        Column {
          id: column
          width: flick.width
          spacing: Style.space(12)

          PanelHero {
            width: parent.width
            title: "Lanely"
            meta: root.shortSummary
            detail: root.loaded && root.error === "" ? root.onlineCount + "/" + root.machines.length + " online" : ""
            foreground: root.foreground
            fontFamily: root.fontFamily
            iconComponent: Component {
              Item {
                id: hmark
                readonly property real s: Math.round(Style.font.display * 0.9)
                width: s; height: s
                Lanes { anchors.fill: parent; ink: root.foreground }
                Rectangle {
                  readonly property real d: Math.round(hmark.s * 0.32)
                  width: d; height: d; radius: d / 2
                  x: hmark.s * 0.75 - d / 2; y: hmark.s * 0.5 - d / 2
                  color: root.lampColor === root.dim ? "transparent" : root.lampColor
                  border.width: Math.max(2, d * 0.2)
                  border.color: root.lampColor
                }
              }
            }
            trailingControl: Component {
              PanelActionButton {
                iconText: "󰏌"
                tooltipText: "Open the board (O)"
                foreground: root.foreground
                fontFamily: root.fontFamily
                onClicked: root.openBoard(0)
              }
            }
          }

          Section { title: "Needs you"; items: root.needsYou; showAsk: true }
          Section { title: "Running"; items: root.running; showProgress: true }
          Section { title: "Ready for review"; items: root.review }
          Section { title: "Queued"; items: root.queued; showAsk: true }

          Text {
            visible: root.loaded && root.error === "" && root.needsYou.length + root.running.length + root.review.length + root.queued.length === 0
            width: parent.width
            text: "All quiet. Start a task from the board, or ask your AI app to start one."
            color: root.dim
            font.family: root.fontFamily
            font.pixelSize: Style.font.body
            wrapMode: Text.WordWrap
          }

          PanelSeparator { foreground: root.foreground; visible: root.machines.length > 0 }

          Column {
            visible: root.machines.length > 0
            width: parent.width
            spacing: Style.space(8)
            PanelSectionHeader { text: "MACHINES"; foreground: root.foreground; fontFamily: root.fontFamily }
            Repeater {
              model: root.machines
              RowLayout {
                required property var modelData
                width: parent.width
                spacing: Style.space(8)
                Rectangle {
                  Layout.leftMargin: Style.space(10)
                  Layout.preferredWidth: Style.space(9); Layout.preferredHeight: Style.space(9)
                  radius: width / 2
                  color: modelData.online ? root.green : "transparent"
                  border.width: 2
                  border.color: modelData.online ? root.green : root.dim
                }
                Text {
                  text: modelData.name
                  color: modelData.online ? root.foreground : root.dim
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.body
                }
                Text {
                  Layout.fillWidth: true
                  textFormat: Text.PlainText
                  text: modelData.online ? (modelData.agents || []).join(", ") : "offline"
                  color: root.dim
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.caption
                  elide: Text.ElideRight
                }
                Text {
                  visible: (modelData.active_tasks || 0) > 0
                  Layout.rightMargin: Style.space(10)
                  text: modelData.active_tasks + " active"
                  color: root.green
                  font.family: root.fontFamily
                  font.pixelSize: Style.font.caption
                }
              }
            }
          }

          PanelSeparator { foreground: root.foreground }

          RowLayout {
            width: parent.width
            spacing: Style.space(8)
            Button {
              text: "Open board"
              iconText: "󰏌"
              foreground: root.foreground
              fontFamily: root.fontFamily
              bordered: true
              onClicked: root.openBoard(0)
            }
            Button {
              text: "Refresh"
              iconText: "󰑐"
              foreground: root.foreground
              fontFamily: root.fontFamily
              bordered: true
              onClicked: root.refresh()
            }
            Text {
              Layout.fillWidth: true
              horizontalAlignment: Text.AlignRight
              text: root.updatedText !== "" ? "Updated " + root.updatedText : ""
              color: root.dim
              font.family: root.fontFamily
              font.pixelSize: Style.font.caption
            }
          }
        }
      }
    }
  }

  // One titled list of task rows.
  component Section: Column {
    id: section
    property string title: ""
    property var items: []
    property bool showAsk: false
    property bool showProgress: false
    visible: items.length > 0
    width: parent ? parent.width : 0
    spacing: Style.space(6)

    PanelSectionHeader {
      text: section.title.toUpperCase() + "  " + section.items.length
      foreground: section.title === "Needs you" ? root.amber : root.foreground
      fontFamily: root.fontFamily
    }

    Repeater {
      model: section.items
      TaskRow {
        required property var modelData
        width: section.width
        task: modelData
        showAsk: section.showAsk
        showProgress: section.showProgress
      }
    }
  }

  component TaskRow: CursorSurface {
    id: row
    property var task: ({})
    property bool showAsk: false
    property bool showProgress: false
    readonly property var approval: showAsk ? root.approvalFor(task.id) : null
    foreground: root.foreground
    implicitHeight: body.implicitHeight + Style.spacing.rowPaddingX + Style.space(4)

    // The stage rail, the same colours as the board.
    Rectangle {
      anchors.left: parent.left
      anchors.top: parent.top
      anchors.bottom: parent.bottom
      anchors.topMargin: Style.space(7)
      anchors.bottomMargin: Style.space(7)
      width: Style.space(3)
      radius: 0
      color: root.railColor(row.task.stage)
    }

    MouseArea {
      anchors.fill: parent
      hoverEnabled: true
      cursorShape: Qt.PointingHandCursor
      onEntered: row.hasCursor = true
      onExited: row.hasCursor = false
      onClicked: root.openBoard(row.task.id)
    }

    ColumnLayout {
      id: body
      anchors.left: parent.left
      anchors.right: parent.right
      anchors.verticalCenter: parent.verticalCenter
      anchors.leftMargin: Style.space(14)
      anchors.rightMargin: Style.space(10)
      spacing: Style.space(3)

      Text {
        Layout.fillWidth: true
        textFormat: Text.PlainText
        text: row.task.title || ""
        color: root.foreground
        font.family: root.fontFamily
        font.pixelSize: Style.font.body
        elide: Text.ElideRight
      }
      Text {
        Layout.fillWidth: true
        textFormat: Text.PlainText
        text: root.whereText(row.task) + (row.showProgress && row.task.progress && row.task.progress.total
              ? "   step " + row.task.progress.done + " of " + row.task.progress.total : "")
              + (row.task.updated ? "   " + root.ago(row.task.updated) : "")
        color: root.dim
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
        elide: Text.ElideRight
      }
      // Progress for running tasks.
      Rectangle {
        visible: row.showProgress && !!row.task.progress && row.task.progress.total > 0
        Layout.fillWidth: true
        Layout.topMargin: Style.space(3)
        Layout.preferredHeight: Style.space(3)
        radius: 0
        color: Qt.rgba(root.foreground.r, root.foreground.g, root.foreground.b, 0.12)
        Rectangle {
          height: parent.height
          radius: parent.radius
          width: row.task.progress && row.task.progress.total ? parent.width * row.task.progress.done / row.task.progress.total : 0
          color: root.green
        }
      }
      Text {
        visible: row.showAsk && !!row.task.needs
        Layout.fillWidth: true
        textFormat: Text.PlainText
        text: row.task.needs || ""
        color: row.task.stage === "queued" ? root.dim : root.amber
        font.family: root.fontFamily
        font.pixelSize: Style.font.caption
        wrapMode: Text.WordWrap
        maximumLineCount: 3
        elide: Text.ElideRight
      }
      RowLayout {
        visible: !!row.approval
        spacing: Style.space(8)
        Layout.topMargin: Style.space(4)
        Button {
          text: root.busyApproval === (row.approval ? row.approval.approval_id : "") ? "Sending" : "Allow"
          iconText: "󰄬"
          foreground: root.green
          background: Qt.rgba(root.green.r, root.green.g, root.green.b, 0.16)
          fontFamily: root.fontFamily
          bordered: true
          enabled: root.busyApproval === ""
          onClicked: root.answer(row.approval.approval_id, true)
        }
        Button {
          text: "Deny"
          iconText: "󰅖"
          foreground: root.foreground
          fontFamily: root.fontFamily
          bordered: true
          enabled: root.busyApproval === ""
          onClicked: root.answer(row.approval.approval_id, false)
        }
      }
    }
  }
}
