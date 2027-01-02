// SPDX-FileCopyrightText: (c) 2027 Daniel Duris, dusoft@staznosti.sk
// SPDX-License-Identifier: LGPL-3.0-or-later

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import Mailove.Core

// Settings' AI clients page: the read-only MCP server. Every control fronts
// an [mcp] key in advanced.conf through Mcp (McpController), so the file stays
// the one place these live and the Advanced page shows each change. Vendor
// neutral on purpose: clients are only named in the optional examples.
QQC2.ScrollView {
    id: page
    // A fixed natural size: behind a Loader the page is sized from its
    // implicit width, and deriving that from the content (whose width is
    // availableWidth) was a binding loop. The StackLayout stretches it anyway.
    implicitWidth: Kirigami.Units.gridUnit * 30
    implicitHeight: Kirigami.Units.gridUnit * 20
    contentWidth: availableWidth
    clip: true

    /// Bumped on every Mcp.statusChanged (which also follows every save), so
    /// the function-call bindings below re-read the settings.
    property int rev: 0
    Connections {
        target: Mcp
        function onStatusChanged() { page.rev++ }
    }

    property bool showExamples: false
    /// Accounts whose folder list is open, by id.
    property var expandedIds: ({})

    /// Runs a writer and flashes "Saved", or reverts the control on failure.
    function apply(err, revert) {
        if (err !== "") {
            errorLabel.text = err
            if (revert)
                revert()
        } else {
            errorLabel.text = ""
            savedFlashTimer.restart()
        }
    }

    readonly property string statusText: {
        page.rev
        if (!Mcp.enabled)
            return "Off. Nothing is listening."
        if (Mcp.error !== "")
            return "Not running: " + Mcp.error
        if (!Mcp.running)
            return "Starting…"
        return Mcp.transportName === "http"
            ? "Running at " + Mcp.url
            : "Running on a Unix socket only you can reach."
    }

    Kirigami.FormLayout {
        width: page.availableWidth

        // --- Server ---------------------------------------------------------
        Kirigami.Separator {
            Kirigami.FormData.label: "Server"
            Kirigami.FormData.isSection: true
        }
        QQC2.CheckBox {
            id: enabledBox
            Kirigami.FormData.label: "MCP server:"
            text: "Let local AI clients read my mail"
            checked: { page.rev; return Mcp.enabled }
            onToggled: page.apply(Mcp.setEnabled(checked),
                                  () => enabledBox.checked = !enabledBox.checked)
        }
        QQC2.Label {
            Kirigami.FormData.label: ""
            Layout.maximumWidth: Kirigami.Units.gridUnit * 24
            text: "Read-only: list, search and read cached mail in the accounts and "
                  + "folders allowed. No write operations. Client runs only while "
                  + "Mailove is open."
            wrapMode: Text.Wrap
            opacity: 0.8
            font.pointSize: Kirigami.Theme.smallFont.pointSize
        }
        QQC2.Label {
            Kirigami.FormData.label: "Status:"
            Layout.maximumWidth: Kirigami.Units.gridUnit * 24
            text: page.statusText
            wrapMode: Text.Wrap
            color: Mcp.enabled && Mcp.error !== "" ? Kirigami.Theme.negativeTextColor
                                                   : Kirigami.Theme.textColor
        }
        QQC2.ComboBox {
            id: transportBox
            Kirigami.FormData.label: "Connection:"
            model: ["Unix socket (recommended)", "HTTP on 127.0.0.1"]
            currentIndex: { page.rev; return Mcp.transportName === "http" ? 1 : 0 }
            onActivated: page.apply(Mcp.setTransport(currentIndex === 1 ? "http" : "socket"))
        }
        QQC2.Label {
            Kirigami.FormData.label: ""
            Layout.maximumWidth: Kirigami.Units.gridUnit * 24
            text: transportBox.currentIndex === 1
                  ? "Opens a port on 127.0.0.1. Clients must send the access token; "
                    + "it is kept in the system wallet."
                  : "No port, no token. Clients start the bridge command below."
            wrapMode: Text.Wrap
            opacity: 0.8
            font.pointSize: Kirigami.Theme.smallFont.pointSize
        }

        // --- Connect --------------------------------------------------------
        Kirigami.Separator {
            Kirigami.FormData.label: "Connect a client"
            Kirigami.FormData.isSection: true
        }
        RowLayout {
            Kirigami.FormData.label: "Command:"
            visible: transportBox.currentIndex === 0
            SelectableValue {
                Layout.maximumWidth: Kirigami.Units.gridUnit * 20
                text: Mcp.command + " --mcp-stdio"
                font.family: "monospace"
            }
            QQC2.ToolButton {
                icon.name: "edit-copy"
                QQC2.ToolTip.text: "Copy"
                QQC2.ToolTip.visible: hovered
                onClicked: Mcp.copyToClipboard(Mcp.command + " --mcp-stdio")
            }
        }
        QQC2.Label {
            Kirigami.FormData.label: ""
            visible: transportBox.currentIndex === 0
            Layout.maximumWidth: Kirigami.Units.gridUnit * 24
            text: "Add a stdio server in your client with this command and the "
                  + "argument --mcp-stdio."
            wrapMode: Text.Wrap
            opacity: 0.8
            font.pointSize: Kirigami.Theme.smallFont.pointSize
        }
        RowLayout {
            Kirigami.FormData.label: "URL:"
            visible: transportBox.currentIndex === 1
            SelectableValue {
                text: { page.rev; return Mcp.url !== "" ? Mcp.url : "(shown while running)" }
                font.family: "monospace"
            }
            QQC2.ToolButton {
                icon.name: "edit-copy"
                enabled: Mcp.url !== ""
                QQC2.ToolTip.text: "Copy"
                QQC2.ToolTip.visible: hovered
                onClicked: Mcp.copyToClipboard(Mcp.url)
            }
        }
        RowLayout {
            Kirigami.FormData.label: "Access token:"
            visible: transportBox.currentIndex === 1
            QQC2.Button {
                text: "Copy header"
                icon.name: "edit-copy"
                enabled: Mcp.running
                QQC2.ToolTip.text: "Copy the Authorization header for HTTP clients."
                QQC2.ToolTip.visible: hovered
                onClicked: Mcp.copyAuthHeader()
            }
            QQC2.Button {
                text: "New token"
                icon.name: "view-refresh"
                QQC2.ToolTip.text: "Replace the token. Every client must be set up again."
                QQC2.ToolTip.visible: hovered
                onClicked: page.apply(Mcp.rotateToken())
            }
        }
        QQC2.CheckBox {
            Kirigami.FormData.label: ""
            text: "Show examples"
            checked: page.showExamples
            onToggled: page.showExamples = checked
        }
        ColumnLayout {
            Kirigami.FormData.label: ""
            id: examplesColumn
            visible: page.showExamples
            Layout.maximumWidth: Kirigami.Units.gridUnit * 28
            spacing: Kirigami.Units.largeSpacing

            // One client at a time: pick it, see and copy only its snippet.
            readonly property var examples: { page.rev; return Mcp.examples(true) }
            readonly property var current: examples.length > 0
                                           ? examples[Math.min(clientBox.currentIndex, examples.length - 1)]
                                           : null
            RowLayout {
                Layout.fillWidth: true
                QQC2.ComboBox {
                    id: clientBox
                    model: examplesColumn.examples.map(e => e.name)
                }
                QQC2.Label {
                    text: examplesColumn.current ? examplesColumn.current.where : ""
                    opacity: 0.7
                    elide: Text.ElideMiddle
                    Layout.fillWidth: true
                }
                QQC2.ToolButton {
                    icon.name: "edit-copy"
                    QQC2.ToolTip.text: "Copy"
                    QQC2.ToolTip.visible: hovered
                    onClicked: if (examplesColumn.current) Mcp.copyToClipboard(examplesColumn.current.text)
                }
            }
            QQC2.TextArea {
                Layout.fillWidth: true
                readOnly: true
                selectByMouse: true
                wrapMode: TextEdit.NoWrap
                font.family: "monospace"
                font.pointSize: Kirigami.Theme.smallFont.pointSize
                text: examplesColumn.current ? examplesColumn.current.text : ""
            }
            QQC2.Label {
                Layout.fillWidth: true
                text: "Client configuration formats change between releases. If a client "
                      + "rejects one, check its documentation for adding an MCP server."
                wrapMode: Text.Wrap
                opacity: 0.8
                font.pointSize: Kirigami.Theme.smallFont.pointSize
            }
        }

        // --- Access ---------------------------------------------------------
        Kirigami.Separator {
            Kirigami.FormData.label: "What clients can see"
            Kirigami.FormData.isSection: true
        }
        QQC2.CheckBox {
            id: allBox
            Kirigami.FormData.label: "Accounts:"
            text: "All accounts, including ones added later"
            checked: { page.rev; return Mcp.allAccounts }
            onToggled: page.apply(Mcp.setAllAccounts(checked),
                                  () => allBox.checked = !allBox.checked)
        }
        // One fixed column: FormLayout appends items created later at its end,
        // so rows a Repeater rebuilds on each save would drop below the rest.
        ColumnLayout {
            Kirigami.FormData.label: ""
            spacing: 0
        Repeater {
            model: { page.rev; return Mcp.accessAccounts() }
            delegate: ColumnLayout {
                id: accountRow
                required property var modelData
                // Kept on the page: every save rebuilds these rows.
                readonly property bool expanded: page.expandedIds[modelData.id] === true
                spacing: 0

                RowLayout {
                    QQC2.CheckBox {
                        id: accountBox
                        // Named as the Settings account list names it; an
                        // imported archive has no address, so it says so.
                        text: accountRow.modelData.label
                              + (accountRow.modelData.local ? " (archive)" : "")
                        enabled: !allBox.checked
                        checked: accountRow.modelData.enabled
                        onToggled: page.apply(Mcp.setAccountEnabled(accountRow.modelData.id, checked),
                                              () => accountBox.checked = !accountBox.checked)
                    }
                    QQC2.ToolButton {
                        text: accountRow.expanded ? "Hide folders" : "Folders…"
                        icon.name: accountRow.expanded ? "go-up" : "go-down"
                        onClicked: {
                            const m = Object.assign({}, page.expandedIds)
                            m[accountRow.modelData.id] = !accountRow.expanded
                            page.expandedIds = m
                        }
                    }
                }
                // One checkbox per cached folder: ticked = clients can read it.
                // Toggling writes the fewest rules that give that result, the
                // same call as the folder list's right-click toggle.
                ColumnLayout {
                    visible: accountRow.expanded
                    Layout.leftMargin: Kirigami.Units.gridUnit * 1.5
                    spacing: 0

                    Repeater {
                        model: { page.rev; return accountRow.expanded ? Mcp.folders(accountRow.modelData.id) : [] }
                        delegate: QQC2.CheckBox {
                            id: folderBox
                            required property var modelData
                            text: modelData.folder
                            checked: modelData.visible
                            onToggled: page.apply(Mcp.setFolderVisible(accountRow.modelData.id,
                                                                       modelData.folder, checked),
                                                  () => folderBox.checked = !folderBox.checked)
                        }
                    }
                }
                QQC2.Label {
                    visible: accountRow.expanded && Mcp.folders(accountRow.modelData.id).length === 0
                    Layout.leftMargin: Kirigami.Units.gridUnit * 1.5
                    text: "No folders yet. Open the account once to list them."
                    opacity: 0.7
                }
            }
        }
        } // accounts column
        QQC2.CheckBox {
            id: junkBox
            Kirigami.FormData.label: "Junk and Trash:"
            text: "Include Junk/Spam and Trash folders"
            checked: { page.rev; return Mcp.includeJunkTrash }
            onToggled: page.apply(Mcp.setIncludeJunkTrash(checked),
                                  () => junkBox.checked = !junkBox.checked)
        }
        QQC2.Label {
            id: errorLabel
            Kirigami.FormData.label: ""
            visible: text !== ""
            Layout.maximumWidth: Kirigami.Units.gridUnit * 24
            wrapMode: Text.Wrap
            color: Kirigami.Theme.negativeTextColor
        }
    }
}
