// SPDX-FileCopyrightText: (c) 2026 Daniel Duris, dusoft@staznosti.sk
// SPDX-License-Identifier: LGPL-3.0-or-later

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Dialogs
import QtQuick.Layouts
import QtWebEngine
import org.kde.kirigami as Kirigami
import Mailove.Core

/// The composer. A tab page, not a window: the tab strip in Main.qml hosts it.
/// See the page contract there — title, present(), closeRequested.
Item {
    id: sheet

    /// Tab page contract (see Main.qml). The title doubles as the tab label,
    /// which is why the open*() functions set titleBase to Reply/Forward/Draft.
    property string titleBase: "Compose"
    /// Once there is a recipient the tab says who the message is going to —
    /// several open composers all reading "Compose" are indistinguishable.
    /// Only the first recipient, and its display name in preference to the
    /// address, since a tab has no room for more.
    property string title: {
        const first = toField.text.split(",")[0].trim()
        if (first === "")
            return titleBase
        const named = first.match(/^\s*"?([^"<]*[^"<\s])"?\s*</)
        const who = named ? named[1] : first
        return titleBase + " to: " + (Demo.on ? Demo.text(who) : who)
    }
    /// The same, plus the identity the message will be sent as. Only the
    /// window placement uses it: a title bar has room to say which account is
    /// writing, and with several composers open across accounts that is the
    /// one thing the recipient alone does not tell you. The tab strip keeps
    /// the short title — its labels are already elided at ~14 grid units.
    /// indexOf, not a plain emptiness test: with neither an address nor a
    /// login configured the fallback derives a bare "@", which is worse than
    /// saying nothing.
    readonly property string windowTitle: Mail.accountSendAddress.indexOf("@") > 0
        ? title + " (" + (Demo.on ? Demo.text(Mail.accountSendAddress) : Mail.accountSendAddress) + ")"
        : title
    signal presentRequested()
    signal closeRequested()

    /// False when the composer is a window of its own rather than a tab (the
    /// Look and feel setting). Window-wide shortcuts are gated on the tab
    /// being the visible one, which is never true outside a StackLayout.
    property bool inTab: true
    readonly property bool pageActive: !inTab || StackLayout.isCurrentItem

    // Resolved from the content layout's Window color set (chrome gray), so
    // the page fill matches the panel. bgColor override still wins.
    Rectangle {
        anchors.fill: parent
        color: sheet.panelColor
    }

    /// The uiSettings object from Main.qml (Look settings).
    property var ui: null

    // The panel/chrome follows the Window color set (chrome gray); the
    // colorSet is applied on the content ColumnLayout below (Kirigami.Theme
    // attaches to Items, not the Window). Input fields opt back into the
    // View set (white). A user bgColor override still wins.
    // Custom background inverted in dark mode (see Main.qml's panelColor).
    readonly property bool darkMode: { Advanced.text; return Advanced.get("view/darkMode") === true }
    /// In dark mode the custom background is shown as its direct opposite,
    /// each of red, green and blue flipped (#fefefe becomes #010101). Computed
    /// on the fly: the stored color never changes, so switching back to light
    /// shows the original again.
    function inverted(c) {
        const q = Qt.color(c)
        return Qt.rgba(1 - q.r, 1 - q.g, 1 - q.b, q.a)
    }
    readonly property color panelColor: !ui || ui.bgColor === ""
        ? content.Kirigami.Theme.backgroundColor
        : (darkMode ? inverted(ui.bgColor) : ui.bgColor)

    property list<url> attachments
    property bool focusBodyOnOpen: false
    // True from the moment Send is triggered until the send resolves. Drives
    // the Send button's "Sending…" state; cleared on failure, and the window
    // closes outright on success.
    property bool sending: false

    // --- Bulk sending --------------------------------------------------------
    //
    // A "secret" mode: nothing of it is on screen until compose/bulkSend is
    // switched on in the advanced settings. Checked, the To field becomes a
    // list — one address per line, or comma-separated — and Send becomes
    // hold-to-send: every address gets its own separate message, queued
    // through the Outbox and sent one after another.

    /// compose/bulkSend, re-read whenever the advanced settings are saved.
    property bool bulkAvailable: Advanced.get("compose/bulkSend") === true
    property int bulkHoldMs: 1000 * (Advanced.get("compose/bulkHoldSecs") || 3)
    Connections {
        target: Advanced
        function onReloaded() {
            sheet.bulkAvailable = Advanced.get("compose/bulkSend") === true
            sheet.bulkHoldMs = 1000 * (Advanced.get("compose/bulkHoldSecs") || 3)
            if (!sheet.bulkAvailable)
                sheet.bulkMode = false
        }
    }
    /// The checkbox. Only ever true while bulkAvailable is.
    property bool bulkMode: false
    /// The addresses in the bulk field, split the way the send splits them.
    readonly property var bulkList: bulkMode ? Mail.bulkAddresses(bulkField.text) : []
    /// Entries in the bulk field that are not addresses at all. Checked here
    /// so the send is refused with the list in front of the user, not with
    /// the first bad one from C++.
    readonly property var bulkInvalid: {
        const out = []
        for (let i = 0; i < bulkList.length; ++i) {
            const a = bulkList[i]
            const at = a.indexOf("@")
            if (at < 1 || at === a.length - 1 || a.indexOf("@", at + 1) >= 0
                    || a.indexOf(".", at) < 0)
                out.push(a)
        }
        return out
    }
    /// What the To field has to say for Send to be enabled at all.
    readonly property bool haveRecipient: bulkMode
        ? bulkList.length > 0
        : toField.text.trim().length > 0

    // --- OpenPGP -----------------------------------------------------------

    /// Sign / encrypt this message. Initialised from the account defaults when
    /// the window opens; both stay switchable per message.
    property bool pgpSign: false
    property bool pgpEncrypt: false

    /// True when encryption was switched off by a missing key rather than by
    /// the user. Only then may it switch itself back on — an explicit "off"
    /// from the user has to stay off.
    property bool pgpEncryptSuppressed: false

    /// address -> fingerprint for every recipient typed so far, "" where no
    /// usable key is available. Recomputed as the fields are edited, because it is
    /// what decides whether encryption is possible at all.
    property var pgpRecipientKeys: ({})

    readonly property bool pgpAvailable: Pgp.available && Mail.accountPgpKeyFp !== ""

    /// The bare addresses in the recipient fields, display names stripped:
    /// a key lookup for "Name <a@b.com>" has to ask about a@b.com, not about
    /// the whole string. Anything without an "@" is an address still being
    /// typed and is left out — there is no key to look up for it yet.
    function recipientList() {
        if (bulkMode)
            return bulkList.slice()
        const all = (toField.text + "," + ccField.text + "," + bccField.text).split(",")
        const out = []
        for (let i = 0; i < all.length; ++i) {
            let a = all[i].trim()
            const lt = a.lastIndexOf("<")
            const gt = a.lastIndexOf(">")
            if (lt >= 0 && gt > lt)
                a = a.substring(lt + 1, gt).trim()
            if (a.indexOf("@") > 0 && out.indexOf(a) < 0)
                out.push(a)
        }
        return out
    }

    /// Recipients we hold no encryption key for.
    function missingKeys() {
        const out = []
        const list = recipientList()
        for (let i = 0; i < list.length; ++i) {
            if (!pgpRecipientKeys[list[i]])
                out.push(list[i])
        }
        return out
    }

    /// Addresses already looked up this session, so a field being typed into
    /// does not fire a lookup per keystroke — and so an address with no
    /// published key is asked about once, not forever.
    property var pgpLookedUp: ({})

    function refreshRecipientKeys() {
        if (!pgpAvailable) {
            pgpRecipientKeys = ({})
            return
        }
        pgpRecipientKeys = Pgp.encryptionKeysFor(recipientList())
        const missing = missingKeys()
        // A recipient whose key is missing must not leave encryption armed:
        // the send would be refused, which is worse than the toggle going off
        // in front of the user.
        if (pgpEncrypt && missing.length > 0) {
            pgpEncrypt = false
            // Remember that it was the missing key that turned it off, not the
            // user — so it can come back on by itself below.
            pgpEncryptSuppressed = true
        } else if (pgpEncryptSuppressed && missing.length === 0
                   && Mail.accountPgpEncryptByDefault) {
            // The recipient changed to one we do have a key for. The account
            // says encrypt by default, so honour that rather than leaving the
            // message quietly unencrypted because of a recipient who is no
            // longer on it.
            pgpEncrypt = true
            pgpEncryptSuppressed = false
        }
        if (missing.length === 0 && !pgpEncrypt)
            pgpEncryptSuppressed = false
        if (Mail.accountPgpAutoWkd)
            autoWkdTimer.restart()
    }

    /// Automatic WKD, once the typing settles. Only WKD: it asks the
    /// recipient's own domain, which mailing them tells anyway. A keyserver
    /// lookup would tell a third party who is about to be written to, so it
    /// stays a deliberate click in the key manager (doc/openpgp.md §7).
    Timer {
        id: autoWkdTimer
        interval: 1200
        onTriggered: {
            if (!sheet.pgpAvailable || !Mail.accountPgpAutoWkd)
                return
            const missing = sheet.missingKeys()
            for (let i = 0; i < missing.length; ++i) {
                const a = missing[i]
                // Only complete-looking addresses: half-typed ones would send
                // a query per keystroke to domains that do not exist.
                if (sheet.pgpLookedUp[a] || a.indexOf("@") < 1 || a.indexOf(".") < 0)
                    continue
                sheet.pgpLookedUp[a] = true
                Pgp.lookupWkd(a)
            }
        }
    }

    Connections {
        target: Pgp
        function onKeysChanged() { sheet.refreshRecipientKeys() }
    }

    // Single send entry point for the button and the Ctrl+Enter shortcut.
    function doSend() {
        if (!haveRecipient || sending)
            return
        if (bulkMode && bulkInvalid.length > 0) {
            sendErrorDialog.heading = "Bulk list not sent"
            sendErrorDialog.errorText = "These entries are not e-mail addresses:\n\n"
                + bulkInvalid.join("\n")
            sendErrorDialog.open()
            return
        }
        // Never a silent downgrade: if encryption is on and a key is missing,
        // the user decides what happens (doc/openpgp.md §9).
        if (pgpEncrypt) {
            const missing = missingKeys()
            if (missing.length > 0) {
                missingKeyDialog.addresses = missing
                missingKeyDialog.open()
                return
            }
        }
        // A large draft still streaming in is completed synchronously first —
        // a send must never carry half a body.
        docHandler.flushQuoteStream()
        sending = true
        if (bulkMode)
            Mail.sendBulk(bulkField.text, subjectField.text, bodyEdit.text, attachments,
                          pgpSign, pgpEncrypt, resolvedAppendQuote(), appendStrip)
        else
            Mail.sendMail(toField.text, ccField.text, bccField.text,
                          subjectField.text, bodyEdit.text, attachments,
                          pgpSign, pgpEncrypt, resolvedAppendQuote(), appendStrip,
                          replyInReplyTo, replyReferences)
        markForwardedSource()
    }

    /// Marks the message this was a forward of, once — a composer reopened
    /// from the outbox or reused for another mail has already cleared these.
    function markForwardedSource() {
        if (forwardedFolder === "" || !forwardedUids || forwardedUids.length === 0)
            return
        Mail.markForwarded(forwardedFolder, forwardedUids)
        forwardedFolder = ""
        forwardedUids = []
    }

    /// The deferred quote as the send should carry it: with remote off the
    /// strip runs C++-side (appendStrip); with remote on, images that
    /// finished prefetching are swapped to local files so they get embedded.
    /// Never both — embedding into a quote about to be stripped would smuggle
    /// the images past the user's remote-off decision.
    function resolvedAppendQuote() {
        if (appendQuote.length === 0 || appendStrip)
            return appendQuote
        return docHandler.embedFetchedImages(appendQuote)
    }

    /// Draft saves read the body too, so they need the same completed body —
    /// and the deferred quote goes into the draft just like into a send.
    function saveDraftNow() {
        docHandler.flushQuoteStream()
        Mail.saveDraft(draftTo(), ccField.text, bccField.text,
                       subjectField.text, bodyEdit.text, attachments,
                       sourceDraftUid, pgpSign, pgpEncrypt, resolvedAppendQuote(), appendStrip,
                       replyInReplyTo, replyReferences)
    }

    /// The To of a saved draft. In bulk mode the list is what the user is
    /// working on and the hidden To field is stale, so the list goes in —
    /// reopened, it comes back as an ordinary To the user can re-bulk.
    function draftTo() {
        return bulkMode ? bulkList.join(", ") : toField.text
    }

    // ── Autosave: the local journal ─────────────────────────────────────
    // A composer with unsaved edits writes its state to a local file within
    // seconds of a change (Mail.journalCompose, see ComposeJournal) — nothing
    // goes to the server. A crash, a killed session or a misclick then costs
    // at most those seconds: on the next start the leftover entry is offered
    // back. The
    // entry goes when the message does — sent, saved as a draft, discarded,
    // or closed with nothing to lose. Closing and quitting still ask first.
    //
    // Never for a message set to be encrypted: that one goes through the key
    // checks, and its text is not to sit in the clear on disk.

    /// This composer session's journal entry; a new one per open*().
    property string journalId: ""
    /// snapshot() as of the last write, so an unchanged composer is not
    /// written again.
    property var journalState: null
    /// Set by openJournal(): a restored message counts as unsaved work from
    /// the start, so closing it asks instead of dropping it silently.
    property bool restored: false

    function resetJournal() {
        journalGapMs = 0
        journalLastWrite = 0
        journalId = Mail.newComposeJournalId()
        journalState = null
        restored = false
    }
    function dropJournal() {
        if (journalId !== "")
            Mail.dropComposeJournal(journalId)
        journalState = null
    }

    function journalTick() {
        if (sending || closingConfirmed || docHandler.quoteStreaming)
            return
        if (pgpEncrypt) {
            // Switched to encrypted after an entry was written: that entry
            // is plain text of a message that is not to be, so it goes.
            if (journalState)
                dropJournal()
            return
        }
        if (!isModified())
            return // an untouched reply or resumed draft is not worth an entry
        if (journalState && !differsFrom(journalState))
            return
        // The checks above are free (field strings, the document's revision
        // counter); the write is not. The body's HTML is read on the GUI
        // thread — the document is being edited there, and handing a worker a
        // copy costs more than the serialization itself. On an ordinary
        // message that is a millisecond, so it is written on the next check
        // after any change. A newsletter-sized quote makes it a felt stall, so
        // it is timed: a slow write spaces the next one out (30 s, doubling
        // up to 5 min), a quick one removes the spacing. The file write
        // itself is off-thread.
        const now = Date.now()
        if (now - journalLastWrite < journalGapMs)
            return
        const snap = snapshot()
        Mail.journalCompose(journalId, journalEntry())
        const took = Date.now() - now
        journalGapMs = took > journalSlowMs
            ? Math.min(Math.max(journalGapMs * 2, journalSlowGapMs), journalMaxGapMs)
            : 0
        journalLastWrite = Date.now()
        journalState = snap
    }

    function urlStrings(list) {
        const out = []
        for (let i = 0; i < list.length; ++i)
            out.push(list[i].toString())
        return out
    }

    /// Everything openJournal() needs to put the composer back as it was.
    function journalEntry() {
        return {
            titleBase: titleBase,
            to: toField.text,
            cc: ccField.text,
            bcc: bccField.text,
            bulkMode: bulkMode,
            bulk: bulkField.text,
            subject: subjectField.text,
            body: bodyEdit.text,
            attachments: urlStrings(attachments),
            appendQuote: appendQuote,
            appendStrip: appendStrip,
            inReplyTo: replyInReplyTo,
            references: replyReferences,
            sourceDraftUid: sourceDraftUid,
            pgpSign: pgpSign
        }
    }

    /// A reused composer is about to be overwritten by open*(): what the user
    /// had typed is put in Drafts rather than lost to a click on Reply. Its
    /// journal entry stays until the server has the copy, so offline it is
    /// still offered back on the next start. An encrypted one is not stashed
    /// (see above) — and is lost, as it was before.
    function stashBeforeReuse() {
        if (openedState && !closingConfirmed && !sending && isModified() && !pgpEncrypt) {
            docHandler.flushQuoteStream()
            Mail.journalCompose(journalId, journalEntry())
            if (Mail.hasDraftsFolder)
                Mail.stashDraft(draftTo(), ccField.text, bccField.text,
                                subjectField.text, bodyEdit.text, attachments,
                                sourceDraftUid, resolvedAppendQuote(), appendStrip,
                                replyInReplyTo, replyReferences, journalId)
        } else {
            dropJournal()
        }
        resetJournal()
    }

    /// How often a change is looked for; the write follows on the next look.
    readonly property int journalCheckMs: 2000
    /// A write this long on the GUI thread is one the user felt.
    readonly property int journalSlowMs: 100
    /// Spacing after a slow write, and its ceiling.
    readonly property int journalSlowGapMs: 30000
    readonly property int journalMaxGapMs: 300000
    property real journalGapMs: 0
    property real journalLastWrite: 0

    Timer {
        id: journalTimer
        interval: sheet.journalCheckMs
        repeat: true
        running: !sheet.sending && !sheet.closingConfirmed
        onTriggered: sheet.journalTick()
    }

    /// The quoted original of a reply/forward too heavy for the editor: held
    /// here untouched and appended to the outgoing message by C++ at send or
    /// draft-save time. The banner above the body says so; nothing about it
    /// lives in the document, so there is no placeholder text to accidentally
    /// edit or send.
    property string appendQuote: ""
    property bool appendStrip: false
    /// The threading headers of a reply (In-Reply-To, References), exactly as
    /// replyData() handed them out; given back on Send and on a draft save.
    /// Empty for anything that answers nothing — a new message, a forward.
    property string replyInReplyTo: ""
    property string replyReferences: ""
    /// Full-fidelity read-only rendering of appendQuote: a mailove: URL into
    /// the viewer's sandboxed pipeline, shown in the WebEngine preview pane —
    /// the user writes against what they are quoting without the editor
    /// paying for the HTML. The slot is the scheme-handler context serving
    /// it; this sheet owns it and must release it when done.
    property string quotePreviewUrl: ""
    property real quotePreviewSlot: 0
    /// User-adjustable preview height (the splitter above the pane). Set per
    /// open from the persisted divider position of this composer kind —
    /// reply and forward each remember their own; the release handler writes
    /// drags back to the matching setting.
    property real quotePreviewHeight: Kirigami.Units.gridUnit * 12
    function savedPreviewHeight() {
        const saved = !ui ? 0
            : titleBase === "Forward" ? ui.composeQuoteSplitForward
                                      : ui.composeQuoteSplitReply
        return saved > 0 ? saved : Kirigami.Units.gridUnit * 12
    }

    function releasePreview() {
        if (quotePreviewSlot > 0)
            Mail.releaseQuotePreview(quotePreviewSlot)
        quotePreviewSlot = 0
        quotePreviewUrl = ""
    }

    /// The banner's "Don't include": drop the deferred original entirely —
    /// the send carries only what is in the editor. An inline quote needs no
    /// such button; it sits in the editor and deletes like any other text.
    function clearAppendQuote() {
        appendQuote = ""
        appendStrip = false
        releasePreview()
    }
    Component.onDestruction: releasePreview()

    /// Set while closing deliberately (sent, draft saved, discard confirmed),
    /// so close() lets it through instead of asking again.
    property bool closingConfirmed: false

    function hasContent() {
        return toField.text.trim() !== "" || bulkField.text.trim() !== ""
            || ccField.text.trim() !== ""
            || bccField.text.trim() !== "" || subjectField.text.trim() !== ""
            || bodyEdit.text.trim() !== "" || attachments.length > 0
    }

    /// The fields exactly as the composer was opened (captured in present()),
    /// so closing can tell "untouched" from "work in progress". A reply's
    /// quoted body or a resumed draft counts as untouched until the user
    /// actually edits something.
    property var openedState: null
    function captureOpenedState() {
        openedState = snapshot()
    }
    function snapshot() {
        return {
            to: toField.text,
            bulk: bulkField.text,
            cc: ccField.text,
            bcc: bccField.text,
            subject: subjectField.text,
            // The document's revision counter, not its text: reading
            // bodyEdit.text re-serializes the whole rich-text document,
            // which on a newsletter-sized quote blocks the GUI for ~1s.
            bodyRevision: docHandler.documentRevision(),
            attachCount: attachments.length
        }
    }
    function isModified() {
        if (restored)
            return true
        if (!openedState)
            return hasContent()
        return differsFrom(openedState)
    }
    function differsFrom(state) {
        return toField.text !== state.to
            || bulkField.text !== state.bulk
            || ccField.text !== state.cc
            || bccField.text !== state.bcc
            || subjectField.text !== state.subject
            // A quote still streaming bumps the revision without the user
            // touching anything; the fields above still catch real edits,
            // and the revision baseline is re-taken when the stream ends.
            || (!docHandler.quoteStreaming
                && docHandler.documentRevision() !== state.bodyRevision)
            || attachments.length !== state.attachCount
    }

    /// Whether closing this composer now would ask first — what the main
    /// window checks before it lets the app quit.
    function needsCloseConfirm() {
        return !closingConfirmed && !sending && isModified()
    }
    /// The close this composer was asked for did not happen (Keep editing, or
    /// the save meant to end it failed).
    signal closeCancelled()

    // Escape closes the tab, which routes through close() below — so an edited
    // message gets the same confirmation as the tab's close button, and an
    // untouched one just closes.
    Shortcut {
        sequence: "Esc"
        // Only the visible tab may act on a window-wide shortcut. While the
        // find bar is open Esc belongs to it: closing the tab from under a
        // search is not what the key meant.
        enabled: sheet.pageActive && !sheet.findActive
        onActivated: sheet.close()
    }

    // Find in the body: the same bar the message viewer has, over the
    // editor's own document. The match is selected, so closing the bar
    // leaves the caret on it ready to edit.
    readonly property bool findActive: findBar.visible
    property int findMatches: 0
    property int findCurrent: 0

    function openFind() {
        findBar.visible = true
        findField.forceActiveFocus()
        findField.selectAll() // repeat presses replace the old term
        if (findField.text.length > 0)
            findRun(false)
    }
    function closeFind() {
        findBar.visible = false
        findMatches = 0
        findCurrent = 0
        bodyEdit.forceActiveFocus()
    }
    /// Next (or previous) match from the current selection: the as-you-type
    /// search starts at the selection's start so a longer term stays on the
    /// match it already had, Enter moves on from its end.
    function findRun(backward, fromSelectionEnd) {
        if (findField.text.length === 0) {
            findMatches = 0
            findCurrent = 0
            return
        }
        const from = backward ? bodyEdit.selectionStart
                   : (fromSelectionEnd ? bodyEdit.selectionEnd : bodyEdit.selectionStart)
        const r = docHandler.findText(findField.text, from, backward, findCase.checked)
        findMatches = r.total
        findCurrent = r.found ? r.index : 0
        if (r.found)
            bodyEdit.select(r.start, r.end)
    }
    Shortcut {
        sequences: [sheet.ui ? sheet.ui.shortcutFind : "Ctrl+F"]
        enabled: sheet.pageActive
        onActivated: sheet.openFind()
    }
    Shortcut {
        sequence: "Esc"
        enabled: sheet.pageActive && sheet.findActive
        onActivated: sheet.closeFind()
    }
    Shortcut {
        sequence: "F3"
        enabled: sheet.pageActive && sheet.findActive
        onActivated: sheet.findRun(false, true)
    }
    Shortcut {
        sequence: "Shift+F3"
        enabled: sheet.pageActive && sheet.findActive
        onActivated: sheet.findRun(true, false)
    }

    /// Closing only asks when there is something to lose: a composer the user
    /// has not typed into (empty new message, unedited reply/forward/draft)
    /// closes silently — nothing the user wrote is being thrown away, and a
    /// resumed draft stays in the Drafts folder untouched. When it does ask,
    /// closeRequested is withheld: the tab stays until the dialog resolves.
    function close() {
        if (closingConfirmed || sending || !isModified()) {
            // Nothing to lose (or already dealt with): no entry to offer back.
            if (!sending)
                dropJournal()
            closeRequested()
            return
        }
        // Raise the tab rather than call present(): a question must not be
        // asked off-screen, but this is not a fresh open, so none of the
        // open-time state below may be reset.
        presentRequested()
        discardDialog.open()
    }

    function present() {
        sending = false                  // never reopen stuck in "Sending…"
        closingConfirmed = false
        // Fields are fully populated by the open*() caller at this point —
        // this snapshot is what "unchanged, close silently" compares against.
        captureOpenedState()
        presentRequested()
        if (focusBodyOnOpen) {
            bodyEdit.forceActiveFocus()
            bodyEdit.cursorPosition = 0
        } else {
            toField.forceActiveFocus()
        }
    }

    function openNew() {
        stashBeforeReuse()
        docHandler.cancelQuoteStream() // reused sheet: whatever was streaming is gone
        // A reused composer must not carry the last forward's origin into an
        // unrelated draft — that would mark a message nobody forwarded.
        forwardedFolder = ""
        forwardedUids = []
        appendQuote = ""
        appendStrip = false
        replyInReplyTo = ""
        replyReferences = ""
        releasePreview()
        sourceDraftUid = -1
        forwardedFolder = ""
        forwardedUids = []
        titleBase = "Compose"
        toField.text = ""
        bulkField.text = ""
        bulkMode = false
        ccField.text = ""
        bccField.text = ""
        subjectField.text = ""
        bodyEdit.text = Mail.newMessageBody() // "" or cursor line + signature
        attachments = []
        content.ccExpanded = false
        focusBodyOnOpen = false
        // The account's defaults, then the recipient scan — which may switch
        // encryption back off if a key turns out to be missing.
        pgpSign = Mail.accountPgpSignByDefault
        pgpEncrypt = Mail.accountPgpEncryptByDefault
        pgpEncryptSuppressed = Mail.accountPgpEncryptByDefault
        refreshRecipientKeys()
        present()
    }

    /// uid of the Drafts message this composer was opened from, so the stale
    /// copy can be removed once its replacement is stored. -1 for a new message.
    property real sourceDraftUid: -1

    /// What this composer is a forward OF, straight from the forward prefill:
    /// the folder and the uids of the messages it carries. Handed back to
    /// Mail.markForwarded() when the mail is actually sent, which is what puts
    /// the $Forwarded arrow on the original. Empty for every other composer.
    property string forwardedFolder: ""
    property var forwardedUids: []

    /// A mailto: link clicked in a message: a new message with the fields
    /// the link asks for. The body is plain text from the link, so it goes
    /// in as text — ahead of the signature openNew() put there.
    function openMailto(link) {
        const m = Mail.mailtoData(link)
        if (!m || m.to === undefined)
            return
        openNew()
        toField.text = m.to
        ccField.text = m.cc
        bccField.text = m.bcc
        subjectField.text = m.subject
        if (m.cc.length > 0 || m.bcc.length > 0)
            content.ccExpanded = true
        if (m.body.length > 0) {
            // Line breaks as paragraphs; the rest escaped so a "<" in the
            // link's text stays a "<".
            const escaped = m.body.replace(/&/g, "&amp;").replace(/</g, "&lt;")
                                  .replace(/>/g, "&gt;")
            bodyEdit.text = "<p>" + escaped.split(/\r?\n/).join("</p><p>") + "</p>"
                            + bodyEdit.text
        }
        // openNew() captured an empty composer; what the link filled in is
        // the starting point, not an edit to ask about on close.
        captureOpenedState()
        if (m.to.length === 0)
            toField.forceActiveFocus()
        else if (m.subject.length === 0)
            subjectField.forceActiveFocus()
        else
            bodyEdit.forceActiveFocus()
    }

    /// e = an entry of Mail.composeJournal(): a message a previous session
    /// left unsent in its composer, put back exactly as it was and under the
    /// same journal entry, so further edits keep updating that one.
    function openJournal(e) {
        if (!e || e.id === undefined)
            return
        openNew()
        journalId = e.id
        restored = true
        titleBase = e.titleBase || "Compose"
        toField.text = e.to || ""
        ccField.text = e.cc || ""
        bccField.text = e.bcc || ""
        bulkField.text = e.bulk || ""
        bulkMode = e.bulkMode === true && bulkAvailable
        subjectField.text = e.subject || ""
        bodyEdit.text = e.body || ""
        attachments = e.attachments || []
        appendQuote = e.appendQuote || ""
        appendStrip = e.appendStrip === true
        replyInReplyTo = e.inReplyTo || ""
        replyReferences = e.references || ""
        sourceDraftUid = e.sourceDraftUid !== undefined ? e.sourceDraftUid : -1
        if (e.pgpSign !== undefined)
            pgpSign = e.pgpSign === true
        if (ccField.text.length > 0 || bccField.text.length > 0)
            content.ccExpanded = true
    }

    /// d = Mail.draftData(): {to, cc, bcc, subject, body, uid}. Nothing is
    /// quoted or prefixed — the draft is resumed exactly as it was saved.
    function openDraft(d) {
        if (!d || d.subject === undefined)
            return
        stashBeforeReuse()
        docHandler.cancelQuoteStream() // reused sheet: whatever was streaming is gone
        appendQuote = ""
        appendStrip = false
        releasePreview()
        titleBase = "Draft"
        bulkField.text = ""
        bulkMode = false
        toField.text = d.to
        ccField.text = d.cc
        bccField.text = d.bcc
        subjectField.text = d.subject
        bodyEdit.text = d.body
        attachments = []
        replyInReplyTo = d.inReplyTo ? d.inReplyTo : ""
        replyReferences = d.references ? d.references : ""
        sourceDraftUid = d.uid
        content.ccExpanded = d.cc.length > 0 || d.bcc.length > 0
        focusBodyOnOpen = true
        present()
        // A large draft arrives split: the body above was empty and the real
        // content streams in without freezing the sheet (it stays editable —
        // just slower, which the status line has warned about).
        if (d.bodyChunks && d.bodyChunks.length > 0)
            docHandler.startQuoteStream(d.bodyChunks, false)
    }

    /// r = Mail.replyData(): {to, cc, subject, body} — empty when no message.
    function openReply(r) {
        if (!r || r.to === undefined)
            return
        stashBeforeReuse()
        const t0 = Date.now()
        sourceDraftUid = -1
        forwardedFolder = ""
        forwardedUids = []
        titleBase = "Reply"
        replyInReplyTo = r.inReplyTo ? r.inReplyTo : ""
        replyReferences = r.references ? r.references : ""
        bulkField.text = ""
        bulkMode = false
        toField.text = r.to
        ccField.text = r.cc
        bccField.text = ""
        subjectField.text = r.subject
        const t1 = Date.now()
        bodyEdit.text = r.body
        const t2 = Date.now()
        attachments = []
        // Reveal Cc/Bcc when a reply pre-fills Cc, so it isn't hidden.
        content.ccExpanded = r.cc.length > 0
        focusBodyOnOpen = true
        present()
        startQuote(r)
        console.log("openReply: fields=" + (t1 - t0) + "ms bodyAssign=" + (t2 - t1)
                    + "ms present=" + (Date.now() - t2) + "ms body=" + r.body.length + " chars")
    }

    /// Takes over a reply/forward's deferred quote (or clears it). A small
    /// forward with allowed remote images streams into the editor while they
    /// download; a deferred forward prefetches them in the background so the
    /// send can embed them.
    function startQuote(r) {
        docHandler.cancelQuoteStream()
        releasePreview()
        appendQuote = r.appendQuote ? r.appendQuote : ""
        appendStrip = r.appendStrip === true
        quotePreviewUrl = r.quotePreviewUrl ? r.quotePreviewUrl : ""
        quotePreviewSlot = r.quotePreviewSlot ? r.quotePreviewSlot : 0
        quotePreviewHeight = savedPreviewHeight() // per composer kind
        if (r.quoteChunks && r.quoteChunks.length > 0)
            docHandler.startQuoteStream(r.quoteChunks, false)
        if (appendQuote.length > 0 && r.prefetchImages === true)
            docHandler.prefetchQuoteImages(appendQuote)
    }

    /// r = Mail.forwardData(): {to, cc, subject, body, attachments} — empty
    /// when no message. The original's attachments come along as temp-file
    /// URLs, already listed in the tray and removable like any other.
    function openForward(r) {
        if (!r || r.to === undefined)
            return
        stashBeforeReuse()
        const t0 = Date.now()
        sourceDraftUid = -1
        forwardedFolder = ""
        forwardedUids = []
        titleBase = "Forward"
        replyInReplyTo = ""
        replyReferences = ""
        // A forward goes to the To below, not to a bulk list left over from
        // the last message this composer held.
        bulkField.text = ""
        bulkMode = false
        toField.text = r.to
        ccField.text = r.cc
        bccField.text = ""
        subjectField.text = r.subject
        const t1 = Date.now()
        bodyEdit.text = r.body
        const t2 = Date.now()
        attachments = r.attachments ? r.attachments : []
        forwardedFolder = r.origFolder ? r.origFolder : ""
        forwardedUids = r.origUids ? r.origUids : []
        const t3 = Date.now()
        content.ccExpanded = r.cc.length > 0
        focusBodyOnOpen = false // recipient is still to be chosen
        present()
        startQuote(r)
        console.log("openForward: fields=" + (t1 - t0) + "ms bodyAssign=" + (t2 - t1)
                    + "ms attachAssign=" + (t3 - t2) + "ms present=" + (Date.now() - t3)
                    + "ms body=" + r.body.length + " chars")
    }

    // Recipient field with autocompletion from previously used addresses.
    // Suggestions match the address token under the cursor; Up/Down pick,
    // Enter/Tab or a click insert, Esc dismisses.
    component AddressField: QQC2.TextField {
        id: addrField

        property var suggestions: []
        property bool suppressCompletion: false

        function refreshSuggestions() {
            if (suppressCompletion || !activeFocus) {
                suggestionPopup.close()
                return
            }
            const token = text.substring(0, cursorPosition).split(",").pop().trim()
            let list = token.length > 0 ? Mail.recipientSuggestions(token) : []
            const present = text.toLowerCase()
            list = list.filter(a => !present.includes(a.toLowerCase()))
            suggestions = list
            if (list.length > 0) {
                suggestionList.currentIndex = 0
                suggestionPopup.open()
            } else {
                suggestionPopup.close()
            }
        }

        function acceptSuggestion() {
            if (!suggestionPopup.visible || suggestionList.currentIndex < 0)
                return false
            const addr = suggestions[suggestionList.currentIndex]
            suppressCompletion = true
            const head = text.substring(0, cursorPosition)
            const tail = text.substring(cursorPosition)
            const cut = head.lastIndexOf(",")
            const newHead = (cut >= 0 ? head.substring(0, cut + 1) + " " : "") + addr
            text = newHead + tail
            cursorPosition = newHead.length
            suppressCompletion = false
            suggestionPopup.close()
            return true
        }

        onTextChanged: refreshSuggestions()
        onActiveFocusChanged: {
            if (!activeFocus)
                suggestionPopup.close()
        }

        Keys.onDownPressed: event => {
            if (suggestionPopup.visible)
                suggestionList.currentIndex =
                    Math.min(suggestionList.currentIndex + 1, suggestions.length - 1)
            else
                event.accepted = false
        }
        Keys.onUpPressed: event => {
            if (suggestionPopup.visible)
                suggestionList.currentIndex = Math.max(suggestionList.currentIndex - 1, 0)
            else
                event.accepted = false
        }
        Keys.onReturnPressed: event => {
            if (!acceptSuggestion())
                event.accepted = false
        }
        Keys.onTabPressed: event => {
            if (!acceptSuggestion())
                event.accepted = false
        }
        Keys.onEscapePressed: event => {
            if (suggestionPopup.visible)
                suggestionPopup.close()
            else
                event.accepted = false
        }

        QQC2.Popup {
            id: suggestionPopup
            y: addrField.height
            width: addrField.width
            padding: 0
            focus: false // keep typing in the field
            closePolicy: QQC2.Popup.CloseOnPressOutsideParent

            contentItem: ListView {
                id: suggestionList
                implicitHeight: Math.min(contentHeight, Kirigami.Units.gridUnit * 10)
                clip: true
                model: addrField.suggestions
                delegate: QQC2.ItemDelegate {
                    required property string modelData
                    required property int index
                    width: suggestionList.width
                    text: modelData
                    highlighted: suggestionList.currentIndex === index
                    onHoveredChanged: {
                        if (hovered)
                            suggestionList.currentIndex = index
                    }
                    onClicked: {
                        suggestionList.currentIndex = index
                        addrField.acceptSuggestion()
                    }
                }
            }
        }
    }

    Connections {
        target: Mail
        // No "is this composer open?" guard on any of these any more: the page
        // is created when the composer opens and destroyed when it closes, so
        // simply existing to receive the signal is the guard.
        function onMailSent() {
            // The draft this was resumed from is superseded — without this,
            // sending an edited draft leaves the old one behind.
            Mail.discardDraft(sheet.sourceDraftUid)
            sheet.dropJournal()
            sheet.closingConfirmed = true
            sheet.close()
        }
        function onDraftSaved() {
            sheet.dropJournal() // the server has it now
            // The superseded copy is removed by saveDraft() itself, in
            // sequence with the append — doing it from here raced the
            // refresh and briefly showed both.
            sheet.closingConfirmed = true
            sheet.close()
        }
        // Sending failed: revert the Send button, keep this tab open, and show
        // the full server error in a dismissible dialog.
        function onSendFailed(error) {
            // Whatever close was waiting on this (a save from the discard
            // prompt, e.g. while quitting) is off.
            sheet.closeCancelled()
            sheet.sending = false
            sendErrorDialog.heading = "Message not sent"
            sendErrorDialog.errorText = error
            sendErrorDialog.open()
        }
    }

    /// Reached only when encryption is on and a recipient has no key. Three
    /// ways out, and none of them is "send it in the clear without saying so"
    /// (doc/openpgp.md §9).
    QQC2.Dialog {
        id: missingKeyDialog
        parent: QQC2.Overlay.overlay
        anchors.centerIn: parent
        modal: true
        title: "No key for every recipient"

        property var addresses: []
        /// Set while a lookup started from here is running, so the dialog can
        /// report what came of it instead of closing on a silence.
        property bool looking: false

        footer: QQC2.DialogButtonBox {
            QQC2.Button {
                text: "Look up the key"
                icon.name: "download"
                enabled: Pgp.available && !missingKeyDialog.looking
                QQC2.DialogButtonBox.buttonRole: QQC2.DialogButtonBox.ActionRole
                onClicked: {
                    missingKeyDialog.looking = true
                    // WKD only: it asks the recipient's own domain, which
                    // mailing them tells anyway. A keyserver would tell a third
                    // party who is about to be written to, so that stays a
                    // separate, deliberate action in the key manager.
                    for (let i = 0; i < missingKeyDialog.addresses.length; ++i)
                        Pgp.lookupWkd(missingKeyDialog.addresses[i])
                }
            }
            QQC2.Button {
                text: "Send unencrypted"
                QQC2.DialogButtonBox.buttonRole: QQC2.DialogButtonBox.DestructiveRole
                onClicked: {
                    missingKeyDialog.close()
                    sheet.pgpEncrypt = false
                    sheet.sending = true
                    if (sheet.bulkMode)
                        Mail.sendBulk(bulkField.text, subjectField.text, bodyEdit.text,
                                      sheet.attachments, sheet.pgpSign, false)
                    else
                        Mail.sendMail(toField.text, ccField.text, bccField.text,
                                      subjectField.text, bodyEdit.text, sheet.attachments,
                                      sheet.pgpSign, false,
                                      sheet.resolvedAppendQuote(), sheet.appendStrip,
                                      sheet.replyInReplyTo, sheet.replyReferences)
                    sheet.markForwardedSource()
                }
            }
            QQC2.Button {
                text: "Cancel"
                QQC2.DialogButtonBox.buttonRole: QQC2.DialogButtonBox.RejectRole
                onClicked: missingKeyDialog.close()
            }
        }

        Connections {
            target: Pgp
            enabled: missingKeyDialog.looking
            function onKeysChanged() {
                sheet.refreshRecipientKeys()
                if (sheet.missingKeys().length === 0) {
                    missingKeyDialog.looking = false
                    missingKeyDialog.close()
                    sheet.pgpEncrypt = true
                    sheet.doSend()
                }
            }
            function onLookupFinished(address, found, source) {
                if (!found)
                    missingKeyDialog.looking = false
            }
        }

        contentItem: QQC2.Label {
            width: Kirigami.Units.gridUnit * 22
            text: {
                const who = missingKeyDialog.addresses.join(", ")
                if (missingKeyDialog.looking)
                    return "Looking for a published key for " + who + "…"
                return "This message is set to be encrypted, but no OpenPGP key "
                     + "is available for " + who + ".\n\n"
                     + "Mailove will not encrypt to the others and quietly leave "
                     + who + " out, and it will not send in the clear without "
                     + "asking. Look the key up, send this one unencrypted, or "
                     + "cancel and deal with it later."
            }
            wrapMode: Text.Wrap
        }
    }

    QQC2.Dialog {
        id: discardDialog
        parent: QQC2.Overlay.overlay
        anchors.centerIn: parent
        modal: true
        title: "Discard this message?"

        /// Set by "Save as draft": the close is still on, pending the save.
        property bool savingToClose: false
        onAboutToShow: savingToClose = false
        // However the prompt went away — Keep editing, Esc, a click outside —
        // unless it was Discard or a save now under way, the close is off.
        onClosed: {
            if (!sheet.closingConfirmed && !savingToClose)
                sheet.closeCancelled()
        }

        // Discarding a resumed draft removes it outright — not to Trash.
        // Keeping it would mean "Discard" left the message sitting in
        // Drafts, which is the opposite of what it says. A no-op for a
        // message that was never a draft.
        function confirmDiscard() {
            Mail.discardDraft(sheet.sourceDraftUid)
            sheet.dropJournal()
            sheet.closingConfirmed = true
            discardDialog.close()
            sheet.close()
        }

        footer: QQC2.DialogButtonBox {
            QQC2.Button {
                text: "Discard"
                icon.name: "edit-delete"
                QQC2.DialogButtonBox.buttonRole: QQC2.DialogButtonBox.DestructiveRole
                onClicked: discardDialog.confirmDiscard()
            }
            QQC2.Button {
                text: "Save as draft"
                icon.name: "document-save"
                enabled: Mail.hasDraftsFolder
                // No closingConfirmed here: the window closes on draftSaved,
                // once the server has actually taken it. Closing first would
                // throw the message away if the APPEND failed.
                onClicked: {
                    discardDialog.savingToClose = true
                    discardDialog.close()
                    sheet.saveDraftNow()
                }
            }
            QQC2.Button {
                text: "Keep editing"
                QQC2.DialogButtonBox.buttonRole: QQC2.DialogButtonBox.RejectRole
            }
        }

        contentItem: QQC2.Label {
            // Deleting an existing draft is not the same act as abandoning an
            // unsaved message, so it does not get the same wording.
            text: sheet.titleBase === "Draft"
                ? "This draft will be deleted from the Drafts folder.\n"
                  + "It does not go to Trash and cannot be recovered."
                : "This message has not been sent."
            wrapMode: Text.Wrap
        }
    }

    QQC2.Dialog {
        id: sendErrorDialog
        property string errorText: ""
        /// What went wrong, as the dialog's title. Sending is what it is
        /// usually reporting; a paste that could not be inserted is the other
        /// case, and it is not a message that failed to send.
        property string heading: "Message not sent"
        parent: QQC2.Overlay.overlay
        anchors.centerIn: parent
        modal: true
        width: Math.min(sheet.width - Kirigami.Units.gridUnit * 4,
                        Kirigami.Units.gridUnit * 30)
        title: heading
        standardButtons: QQC2.Dialog.Close

        contentItem: QQC2.Label {
            text: sendErrorDialog.errorText
            wrapMode: Text.Wrap
            textFormat: Text.PlainText
        }
    }

    DocumentHandler {
        id: docHandler
        document: bodyEdit.textDocument
        // An edit made through the handler's own cursor leaves the editor's
        // caret where it was; a link just inserted wants it after itself.
        onCaretMoveRequested: position => bodyEdit.cursorPosition = position
        cursorPosition: bodyEdit.cursorPosition
        selectionStart: bodyEdit.selectionStart
        selectionEnd: bodyEdit.selectionEnd
        // The streamed quote is part of "as opened", not a user edit — fold
        // it into the baseline so an untouched composer still closes silently.
        // Only the body revision: the user may have edited recipients
        // meanwhile, and those must keep counting as modifications.
        onQuoteStreamFinished: {
            if (sheet.openedState)
                sheet.openedState.bodyRevision = docHandler.documentRevision()
        }
        // A streamed draft starts from an empty body, so the first insert
        // drags the caret (and with it the viewport) toward the end — put it
        // back on top, but only while it is still riding the end; a user who
        // has already clicked or typed somewhere keeps their position.
        onQuoteStreamContentArrived: {
            if (bodyEdit.cursorPosition === bodyEdit.length)
                bodyEdit.cursorPosition = 0
        }
        // A paste that does nothing looks like a broken keyboard; say why.
        onImagePasteFailed: message => {
            sendErrorDialog.heading = "Image not pasted"
            sendErrorDialog.errorText = message
            sendErrorDialog.open()
        }
    }

    FileDialog {
        id: attachDialog
        fileMode: FileDialog.OpenFiles
        // Use the platform (KDE/Breeze) native picker — with the
        // org.kde.desktop Controls style there is no styled QtQuick file
        // dialog, so the native one is the one that matches the app.
        onAccepted: {
            for (const f of selectedFiles)
                sheet.attachments.push(f)
        }
    }

    // Attach shortcut (configurable in Settings → Shortcuts; default Ctrl+Shift+A).
    Shortcut {
        sequence: sheet.ui ? sheet.ui.shortcutAttach : "Ctrl+Shift+A"
        // Window-wide shortcuts belong to whichever tab is on screen.
        enabled: sheet.pageActive
        onActivated: attachDialog.open()
    }

    // List shortcuts. The formatting toolbar is out of the Tab chain, so these
    // are how a list is made without the mouse; they only act while the body
    // has focus, since that is the only place a list means anything. The
    // sequences are the ones mail clients already use.
    Shortcut {
        sequence: "Ctrl+Shift+8"
        enabled: sheet.pageActive && bodyEdit.activeFocus
        onActivated: docHandler.toggleBulletList()
    }
    Shortcut {
        sequence: "Ctrl+Shift+7"
        enabled: sheet.pageActive && bodyEdit.activeFocus
        onActivated: docHandler.toggleOrderedList()
    }
    Shortcut {
        sequence: "Ctrl+K"
        enabled: sheet.pageActive && bodyEdit.activeFocus
        onActivated: linkDialog.openForCursor()
    }

    /// Text and target, editable separately: "our site" pointing at the URL.
    /// Opened on an existing link it edits that one, whole; on a selection it
    /// links the selection; on a bare caret it inserts a new link.
    QQC2.Dialog {
        id: linkDialog
        parent: QQC2.Overlay.overlay
        anchors.centerIn: parent
        modal: true
        title: editing ? "Edit link" : "Insert link"
        width: Math.min(sheet.width - Kirigami.Units.gridUnit * 4,
                        Kirigami.Units.gridUnit * 28)

        property int rangeStart: 0
        property int rangeEnd: 0
        property bool editing: false

        function openForCursor() {
            const l = docHandler.linkAtCursor()
            rangeStart = l.start
            rangeEnd = l.end
            editing = l.href.length > 0
            linkText.text = l.text
            linkTarget.text = l.href
            open()
            // The target is the one thing always worth typing; the text is
            // usually already there from the selection.
            if (linkTarget.text.length === 0)
                linkTarget.forceActiveFocus()
            else
                linkText.forceActiveFocus()
        }
        function apply() {
            let target = linkTarget.text.trim()
            // A bare "example.com" is meant as a web address, not a relative
            // path — the same completion the autolink does.
            if (target.length > 0 && target.indexOf(":") < 0) {
                target = (target.indexOf("@") > 0 ? "mailto:" : "https://") + target
            }
            docHandler.setLink(rangeStart, rangeEnd, linkText.text, target)
            close()
            bodyEdit.forceActiveFocus()
        }

        contentItem: ColumnLayout {
            spacing: Kirigami.Units.smallSpacing
            QQC2.Label { text: "Text" }
            QQC2.TextField {
                id: linkText
                Layout.fillWidth: true
                placeholderText: "Shown in the message (empty: the address itself)"
                onAccepted: linkDialog.apply()
            }
            QQC2.Label { text: "Link to" }
            QQC2.TextField {
                id: linkTarget
                Layout.fillWidth: true
                placeholderText: "https://… or name@example.com"
                onAccepted: linkDialog.apply()
            }
        }

        footer: QQC2.DialogButtonBox {
            // The way out of a link being typed: the editor keeps extending
            // a link at its end with whatever comes next, and there is no
            // key for "stop". This puts the caret after the link and makes
            // the next thing typed plain.
            QQC2.Button {
                text: "End link"
                visible: linkDialog.editing
                QQC2.DialogButtonBox.buttonRole: QQC2.DialogButtonBox.ActionRole
                QQC2.ToolTip.text: "Keep the link and continue writing after it, unlinked."
                QQC2.ToolTip.visible: hovered
                onClicked: {
                    docHandler.endLink()
                    linkDialog.close()
                    bodyEdit.forceActiveFocus()
                }
            }
            QQC2.Button {
                text: "Remove link"
                visible: linkDialog.editing
                QQC2.DialogButtonBox.buttonRole: QQC2.DialogButtonBox.DestructiveRole
                onClicked: {
                    docHandler.setLink(linkDialog.rangeStart, linkDialog.rangeEnd,
                                       linkText.text, "")
                    linkDialog.close()
                    bodyEdit.forceActiveFocus()
                }
            }
            QQC2.Button {
                text: linkDialog.editing ? "Save" : "Insert"
                enabled: linkTarget.text.trim().length > 0
                QQC2.DialogButtonBox.buttonRole: QQC2.DialogButtonBox.AcceptRole
                onClicked: linkDialog.apply()
            }
            QQC2.Button {
                text: "Cancel"
                QQC2.DialogButtonBox.buttonRole: QQC2.DialogButtonBox.RejectRole
                onClicked: linkDialog.close()
            }
        }
    }

    // Send shortcut (configurable; default Ctrl+Return). Also accepts the
    // numeric-keypad Enter alongside the configured sequence, and honours the
    // Send button's guard.
    Shortcut {
        sequences: sheet.ui ? [sheet.ui.shortcutSend, "Ctrl+Enter"]
                            : ["Ctrl+Return", "Ctrl+Enter"]
        // Not in bulk mode: there the hold on the button is the safeguard,
        // and a shortcut would be a way around it.
        enabled: sheet.pageActive && !sheet.bulkMode
                 && sheet.haveRecipient && !sheet.sending
        onActivated: sheet.doSend()
    }

    ColumnLayout {
        id: content
        anchors.fill: parent
        anchors.margins: Kirigami.Units.largeSpacing
        spacing: Kirigami.Units.smallSpacing

        // Chrome-gray panel; individual input fields override back to View.
        Kirigami.Theme.colorSet: Kirigami.Theme.Window
        Kirigami.Theme.inherit: false

        RowLayout {
            Layout.fillWidth: true
            spacing: Kirigami.Units.smallSpacing

            AddressField {
                id: toField
                visible: !sheet.bulkMode
                Layout.fillWidth: true
                // Which recipients we hold keys for decides whether encryption is
                // even possible, so it follows the field as it is typed.
                onTextChanged: sheet.refreshRecipientKeys()
                placeholderText: "To (comma-separated)"
                // White field on the gray panel.
                Kirigami.Theme.colorSet: Kirigami.Theme.View
                Kirigami.Theme.inherit: false
            }
            // The bulk list. A TextArea in a ScrollView so a pasted thousand
            // lines scroll inside a field of fixed height rather than pushing
            // the body off the bottom of the window.
            QQC2.ScrollView {
                id: bulkScroll
                visible: sheet.bulkMode
                Layout.fillWidth: true
                Layout.preferredHeight: Kirigami.Units.gridUnit * 5
                Layout.maximumHeight: Kirigami.Units.gridUnit * 5
                clip: true
                QQC2.TextArea {
                    id: bulkField
                    placeholderText: "Bulk To - one address per line, or comma-separated"
                    wrapMode: TextEdit.NoWrap
                    textFormat: TextEdit.PlainText
                    onTextChanged: sheet.refreshRecipientKeys()
                    Kirigami.Theme.colorSet: Kirigami.Theme.View
                    Kirigami.Theme.inherit: false
                }
            }
            QQC2.CheckBox {
                id: bulkCheck
                visible: sheet.bulkAvailable
                Layout.alignment: Qt.AlignTop
                text: "Bulk"
                checked: sheet.bulkMode
                enabled: !sheet.sending
                onToggled: {
                    sheet.bulkMode = checked
                    if (checked) {
                        // Whatever was in To is the start of the list; Cc and
                        // Bcc have no place in one-message-per-address.
                        if (bulkField.text.trim().length === 0 && toField.text.trim().length > 0)
                            bulkField.text = toField.text
                        content.ccExpanded = false
                        bulkField.forceActiveFocus()
                    } else {
                        toField.forceActiveFocus()
                    }
                    sheet.refreshRecipientKeys()
                }
                QQC2.ToolTip.text: "Send one separate message to each address in the "
                                   + "list, one after another. Hold the Send button to start."
                QQC2.ToolTip.visible: hovered
            }
        }
        // The count is the check on a pasted list: it is what says whether
        // the split read the file the way the user did.
        QQC2.Label {
            visible: sheet.bulkMode
            Layout.fillWidth: true
            opacity: 0.8
            font.pointSize: Kirigami.Theme.smallFont.pointSize
            color: sheet.bulkInvalid.length > 0 ? Kirigami.Theme.negativeTextColor
                                                : Kirigami.Theme.textColor
            text: {
                const n = sheet.bulkList.length
                let t = n === 1 ? "1 recipient" : n + " recipients"
                t += " - each gets a separate message"
                if (sheet.bulkInvalid.length > 0)
                    t += " · " + sheet.bulkInvalid.length + " not an address: "
                       + sheet.bulkInvalid.slice(0, 3).join(", ")
                       + (sheet.bulkInvalid.length > 3 ? ", …" : "")
                return t
            }
            elide: Text.ElideRight
        }

        // Cc/Bcc are collapsed by default behind a single clickable row.
        property bool ccExpanded: false
        // Left inset the toggle arrow occupies — Bcc aligns to it so its field
        // starts exactly under the Cc field. Measured from the button rather
        // than from the icon size: a ToolButton is its icon *plus* padding, so
        // assuming the icon alone left Bcc short by that padding.
        readonly property real ccArrowInset:
            ccToggleButton.width + Kirigami.Units.smallSpacing

        // Row 1: collapsed → "[>] Cc + Bcc" toggle; expanded → "[⌄] <Cc field>".
        // The arrow stays put on the left in both states and toggles on click.
        // Neither row in bulk mode: every message there has exactly one
        // recipient, so a shared Cc is meaningless and a Bcc has nothing to hide.
        RowLayout {
            visible: !sheet.bulkMode
            Layout.fillWidth: true
            spacing: Kirigami.Units.smallSpacing

            // Focusable toggle: reachable by Tab, and Space/Enter opens or
            // collapses it (standard button-key behaviour).
            QQC2.ToolButton {
                id: ccToggleButton
                icon.name: content.ccExpanded ? "arrow-down" : "arrow-right"
                icon.width: Kirigami.Units.iconSizes.small
                icon.height: Kirigami.Units.iconSizes.small
                activeFocusOnTab: true
                onClicked: {
                    content.ccExpanded = !content.ccExpanded
                    // Opening from the keyboard: drop straight into the Cc field.
                    if (content.ccExpanded)
                        ccField.forceActiveFocus()
                }
                QQC2.ToolTip.text: content.ccExpanded ? "Hide Cc/Bcc" : "Show Cc/Bcc"
                QQC2.ToolTip.visible: hovered
            }
            QQC2.Label {
                visible: !content.ccExpanded
                text: "Cc + Bcc"
                opacity: 0.8
                Layout.fillWidth: true
                // Clicking the label is the same as the toggle button.
                TapHandler { onTapped: content.ccExpanded = !content.ccExpanded }
            }
            AddressField {
                id: ccField
                visible: content.ccExpanded
                Layout.fillWidth: true
                placeholderText: "Cc"
                Kirigami.Theme.colorSet: Kirigami.Theme.View
                Kirigami.Theme.inherit: false
            }
        }
        AddressField {
            id: bccField
            visible: content.ccExpanded && !sheet.bulkMode
            Layout.fillWidth: true
            // Align under the Cc field (past the arrow inset).
            Layout.leftMargin: content.ccArrowInset
            placeholderText: "Bcc"
            Kirigami.Theme.colorSet: Kirigami.Theme.View
            Kirigami.Theme.inherit: false
        }

        QQC2.TextField {
            id: subjectField
            Layout.fillWidth: true
            placeholderText: "Subject"
            Kirigami.Theme.colorSet: Kirigami.Theme.View
            Kirigami.Theme.inherit: false
        }

        // Formatting toolbar.
        //
        // Tab order through the composer is the order a message is written in:
        // recipients, subject, how it is sent (encrypt/sign), what goes with it
        // (Attach), then the message itself. The formatting buttons are the one
        // thing deliberately left out — Tab would land on five icons nobody is
        // reaching for on the way to the body — so they carry shortcuts instead
        // (Ctrl+B/I, Ctrl+Shift+8 and Ctrl+Shift+7, handled in the body below)
        // and set activeFocusOnTab explicitly rather than leaving it to the
        // style's focus policy.
        RowLayout {
            Layout.fillWidth: true
            spacing: Kirigami.Units.smallSpacing

            // Encryption and signing sit with the formatting buttons because
            // they are the same kind of thing: choices about this one message.
            QQC2.ToolButton {
                id: encryptButton
                activeFocusOnTab: true
                visible: sheet.pgpAvailable
                // A padlock, not the "mail-encrypted" envelope: next to the
                // signing envelope the two were indistinguishable at 16px.
                icon.name: "object-locked"
                checkable: true
                checked: sheet.pgpEncrypt
                // Encrypting to a recipient whose key we do not hold is not
                // possible, so the button says so rather than failing on send.
                enabled: sheet.missingKeys().length === 0
                         || sheet.recipientList().length === 0
                onClicked: {
                    sheet.pgpEncrypt = checked
                    // From here the user has said what they want; nothing
                    // switches it back on their behalf.
                    sheet.pgpEncryptSuppressed = false
                }
                QQC2.ToolTip.text: {
                    const missing = sheet.missingKeys()
                    if (missing.length > 0)
                        return "No OpenPGP key available for " + missing.join(", ")
                             + ". Look one up in Settings → Encryption → Manage keys."
                    return "Encrypt this message. The subject line is never "
                         + "encrypted - it travels in the clear."
                }
                QQC2.ToolTip.visible: hovered
            }
            QQC2.ToolButton {
                id: signButton
                activeFocusOnTab: true
                visible: sheet.pgpAvailable
                icon.name: "mail-signed"
                checkable: true
                checked: sheet.pgpSign
                onClicked: sheet.pgpSign = checked
                QQC2.ToolTip.text: "Sign this message with your OpenPGP key, so "
                                   + "recipients can tell it really came from you."
                QQC2.ToolTip.visible: hovered
            }
            // Key status for whoever is in the recipient fields. It lives
            // beside the toggles it explains rather than in the header block,
            // where it pushed the Subject field around as addresses were
            // typed. Elided: this is a hint, not a paragraph.
            // A key lookup is a network round trip to the recipient's domain,
            // so it needs to look like one.
            Spinner {
                running: sheet.pgpAvailable && Pgp.busy
                         && sheet.recipientList().length > 0
                Layout.alignment: Qt.AlignVCenter
            }
            QQC2.Label {
                visible: sheet.pgpAvailable && sheet.recipientList().length > 0
                Layout.maximumWidth: Kirigami.Units.gridUnit * 16
                elide: Text.ElideRight
                font.pointSize: Kirigami.Theme.smallFont.pointSize
                opacity: 0.8
                text: {
                    const missing = sheet.missingKeys()
                    if (missing.length > 0 && Pgp.busy)
                        return "looking for a key…"
                    if (missing.length === 0)
                        return "key available for every recipient"
                    return missing.length === 1
                        ? "no key available for " + missing[0]
                        : "no key available for " + missing.length + " recipients"
                }
                QQC2.ToolTip.text: {
                    const missing = sheet.missingKeys()
                    if (missing.length === 0)
                        return "An OpenPGP key is available for every recipient, so "
                             + "this message can be encrypted."
                    return "No OpenPGP key available for " + missing.join(", ")
                         + (Mail.accountPgpAutoWkd
                            ? " - Mailove is asking their domain for one."
                            : " - encryption is unavailable for this message.")
                }
                QQC2.ToolTip.visible: hovered
                HoverHandler { id: keyStatusHover }
                property bool hovered: keyStatusHover.hovered
            }

            // Fixed height, never fillHeight: this row sits in a ColumnLayout,
            // and a separator that fills it stretches the whole toolbar down
            // the window.
            Kirigami.Separator {
                visible: sheet.pgpAvailable
                Layout.preferredHeight: Kirigami.Units.gridUnit
                Layout.alignment: Qt.AlignVCenter
            }
            QQC2.ToolButton {
                activeFocusOnTab: false
                icon.name: "format-text-bold"
                checkable: true
                checked: docHandler.bold
                onClicked: docHandler.bold = checked
                QQC2.ToolTip.text: "Bold (Ctrl+B)"
                QQC2.ToolTip.visible: hovered
            }
            QQC2.ToolButton {
                activeFocusOnTab: false
                icon.name: "format-text-italic"
                checkable: true
                checked: docHandler.italic
                onClicked: docHandler.italic = checked
                QQC2.ToolTip.text: "Italic (Ctrl+I)"
                QQC2.ToolTip.visible: hovered
            }
            QQC2.SpinBox {
                // A SpinBox is three focusable things in a trenchcoat: taking
                // the control itself out of the chain leaves its inner editor
                // in it, which is what still caught Tab here. NoFocus settles
                // it for the whole control, editor included.
                focusPolicy: Qt.NoFocus
                activeFocusOnTab: false
                Component.onCompleted: if (contentItem) contentItem.activeFocusOnTab = false
                from: 6
                to: 48
                value: docHandler.fontSize
                onValueModified: docHandler.fontSize = value
                QQC2.ToolTip.text: "Font size"
                QQC2.ToolTip.visible: hovered
            }
            QQC2.ToolButton {
                activeFocusOnTab: false
                icon.name: "format-list-unordered"
                onClicked: docHandler.toggleBulletList()
                QQC2.ToolTip.text: "Bulleted list (Ctrl+Shift+8). Typing "
                                   + "\"- \" at the start of a line also starts one."
                QQC2.ToolTip.visible: hovered
            }
            QQC2.ToolButton {
                activeFocusOnTab: false
                icon.name: "format-list-ordered"
                onClicked: docHandler.toggleOrderedList()
                QQC2.ToolTip.text: "Numbered list (Ctrl+Shift+7). Typing "
                                   + "\"1. \" at the start of a line also starts one."
                QQC2.ToolTip.visible: hovered
            }
            QQC2.ToolButton {
                activeFocusOnTab: false
                icon.name: "insert-link"
                // Lit while the caret is in a link — including at its end,
                // where typing would still extend it.
                checkable: true
                checked: docHandler.inLink
                onClicked: linkDialog.openForCursor()
                QQC2.ToolTip.text: "Link (Ctrl+K): make the selection a link, or edit or "
                                   + "end the link under the cursor. A typed web address "
                                   + "becomes a link by itself."
                QQC2.ToolTip.visible: hovered
            }
            Item { Layout.fillWidth: true }
            QQC2.ToolButton {
                activeFocusOnTab: true
                icon.name: "mail-attachment"
                // Doubles as the drop indicator: files can be dropped anywhere
                // on the composer, and this is what says so while a drag is
                // held (see the DropArea at the end of this file).
                // Offered whenever the drop would attach something: always
                // outside the body, and inside it too for anything that cannot
                // be inlined. The only drag it stays quiet for is pictures over
                // the message, which go in rather than alongside.
                readonly property bool dropAttaches: fileDropArea.containsDrag
                    && (!fileDropArea.overBody || fileDropArea.hasAttachable)
                text: dropAttaches ? "Drop to attach" : "Attach"
                highlighted: dropAttaches
                onClicked: attachDialog.open()
                QQC2.ToolTip.text: "Attach a file (" +
                    (sheet.ui ? sheet.ui.shortcutAttach : "Ctrl+Shift+A") + ")"
                QQC2.ToolTip.visible: hovered
            }
        }

        // Attachment chips
        Flow {
            Layout.fillWidth: true
            visible: sheet.attachments.length > 0
            spacing: Kirigami.Units.smallSpacing
            Repeater {
                model: sheet.attachments
                delegate: QQC2.Button {
                    required property url modelData
                    required property int index
                    // Tabbable on purpose: the chips sit between Attach and the
                    // body, so attaching a file and then removing it again is
                    // all keyboard work. Space or Enter on a focused chip
                    // removes that attachment.
                    activeFocusOnTab: true
                    icon.name: "edit-delete-remove"
                    text: modelData.toString().split("/").pop()
                    onClicked: {
                        const copy = sheet.attachments
                        copy.splice(index, 1)
                        sheet.attachments = copy
                    }
                    QQC2.ToolTip.text: "Remove attachment"
                    QQC2.ToolTip.visible: hovered
                }
            }
        }

        // A deferred quote never enters the document (see appendQuote), so
        // this banner is what tells the user their content is not lost. As
        // UI rather than body text it cannot be edited away by accident and
        // is never part of what gets sent.
        Kirigami.InlineMessage {
            Layout.fillWidth: true
            visible: sheet.appendQuote.length > 0
            type: Kirigami.MessageType.Information
            text: "The original message is large - its full content will be included below your text automatically when you send."
            actions: [
                Kirigami.Action {
                    text: "Don't include"
                    icon.name: "edit-delete"
                    tooltip: "Send only your own text, without the original message"
                    onTriggered: sheet.clearAppendQuote()
                }
            ]
        }

        RowLayout {
            id: findBar
            Layout.fillWidth: true
            spacing: Kirigami.Units.smallSpacing
            visible: false

            QQC2.TextField {
                id: findField
                Layout.fillWidth: true
                Layout.maximumWidth: Kirigami.Units.gridUnit * 20
                placeholderText: "Find in message"
                // Search as you type, staying on the current match while it
                // still fits the longer term.
                onTextChanged: sheet.findRun(false, false)
                Keys.onReturnPressed: event => sheet.findRun(event.modifiers & Qt.ShiftModifier,
                                                             !(event.modifiers & Qt.ShiftModifier))
                Keys.onEnterPressed: event => sheet.findRun(event.modifiers & Qt.ShiftModifier,
                                                            !(event.modifiers & Qt.ShiftModifier))
                Keys.onEscapePressed: sheet.closeFind()
            }
            QQC2.Label {
                opacity: 0.8
                font.pointSize: Kirigami.Theme.smallFont.pointSize
                color: (findField.text.length > 0 && sheet.findMatches === 0)
                       ? Kirigami.Theme.negativeTextColor : Kirigami.Theme.textColor
                text: findField.text.length === 0 ? ""
                    : sheet.findMatches === 0 ? "No matches"
                    : sheet.findCurrent + " of " + sheet.findMatches
                      + (sheet.findMatches === 1 ? " match" : " matches")
            }
            QQC2.ToolButton {
                icon.name: "go-up"
                enabled: sheet.findMatches > 0
                onClicked: sheet.findRun(true, false)
                QQC2.ToolTip.text: "Previous match (Shift+F3)"
                QQC2.ToolTip.visible: hovered
            }
            QQC2.ToolButton {
                icon.name: "go-down"
                enabled: sheet.findMatches > 0
                onClicked: sheet.findRun(false, true)
                QQC2.ToolTip.text: "Next match (F3)"
                QQC2.ToolTip.visible: hovered
            }
            QQC2.ToolButton {
                id: findCase
                text: "Aa"
                checkable: true
                onToggled: sheet.findRun(false, false)
                QQC2.ToolTip.text: "Match case"
                QQC2.ToolTip.visible: hovered
            }
            QQC2.ToolButton {
                icon.name: "dialog-close"
                onClicked: sheet.closeFind()
                QQC2.ToolTip.text: "Close the find bar (Esc)."
                QQC2.ToolTip.visible: hovered
            }
        }

        QQC2.ScrollView {
            id: bodyScroll
            Layout.fillWidth: true
            Layout.fillHeight: true
            // A hard floor the splitter cannot drag away: the layout shrinks
            // the preview's preferred height before it touches this.
            Layout.minimumHeight: Kirigami.Units.gridUnit * 6
            clip: true
            // The editing area is a white View surface on the gray panel.
            Kirigami.Theme.colorSet: Kirigami.Theme.View
            Kirigami.Theme.inherit: false
            QQC2.TextArea {
                id: bodyEdit
                textFormat: TextEdit.RichText
                wrapMode: TextEdit.Wrap
                persistentSelection: true
                // White editing surface (View set) on the gray panel, like the
                // recipient/subject fields. Let the style draw its own text and
                // background under the View set — matching the TextFields above
                // — rather than hand-painting them.
                Kirigami.Theme.colorSet: Kirigami.Theme.View
                Kirigami.Theme.inherit: false

                // Formatting is keyboard-only work here — the toolbar is out of
                // the Tab chain (see below), so every button it holds has a
                // shortcut. Bold/italic are the standard ones; the list pair
                // follows what mail clients already use (Ctrl+Shift+8 / 7).
                Keys.onPressed: event => {
                    // Right after "End link": the first thing typed goes in
                    // through the handler, unlinked — the editor's own insert
                    // would extend the link. Characters and Enter only; a
                    // Backspace or an arrow is the editor's, and moving the
                    // caret disarms this by itself.
                    if (docHandler.linkEnded
                            && (event.modifiers & (Qt.ControlModifier | Qt.AltModifier)) === 0) {
                        if (event.key === Qt.Key_Return || event.key === Qt.Key_Enter) {
                            if (docHandler.insertAfterEndedLink("\n")) {
                                event.accepted = true
                                return
                            }
                        } else if (event.text.length > 0 && event.text.charCodeAt(0) >= 32
                                   && event.key !== Qt.Key_Delete) {
                            if (docHandler.insertAfterEndedLink(event.text)) {
                                event.accepted = true
                                return
                            }
                        }
                    }
                    if (event.modifiers & Qt.ControlModifier) {
                        if (event.key === Qt.Key_B) {
                            docHandler.bold = !docHandler.bold
                            event.accepted = true
                        } else if (event.key === Qt.Key_I) {
                            docHandler.italic = !docHandler.italic
                            event.accepted = true
                        } else if (event.key === Qt.Key_V
                                   && (event.modifiers & Qt.ShiftModifier)) {
                            // Paste without formatting. Accepted either way
                            // (an empty clipboard included) so the plain paste
                            // never falls through to the formatted one.
                            docHandler.pastePlainText()
                            event.accepted = true
                        } else if (event.key === Qt.Key_V) {
                            // A picture on the clipboard goes into the message
                            // where the cursor is — TextArea's own paste can
                            // only take text, which is what left "attach it"
                            // as the only way to send one. Anything else falls
                            // through to that paste untouched.
                            if (docHandler.pasteImage())
                                event.accepted = true
                        } else if (event.key === Qt.Key_K) {
                            linkDialog.openForCursor()
                            event.accepted = true
                        }
                        // The list pair is a Shortcut below rather than a key
                        // code here: Shift+8 is not Key_8 on every layout, and
                        // QKeySequence knows that where a raw key code does not.
                        return
                    }
                    // Writing a list before there is one is how people start
                    // one; make it the real thing rather than leaving them a
                    // line that only looks like it. A dash needs the space
                    // after it — "-" alone is still a dash — while a number is
                    // committed by its own "." or ")", which is already a
                    // marker and nothing else.
                    if (event.key === Qt.Key_Space) {
                        // A web address just typed becomes a link when the
                        // space after it says the word is complete.
                        if (docHandler.startBulletList()
                                || docHandler.autoLinkBeforeCursor(" "))
                            event.accepted = true
                    } else if (event.text === "." || event.text === ")") {
                        // event.text, not a key code: ")" is Shift+0 on some
                        // layouts and its own key on others.
                        if (docHandler.startOrderedList(event.text))
                            event.accepted = true
                    } else if (event.key === Qt.Key_Return
                               || event.key === Qt.Key_Enter) {
                        // Enter on an empty item ends the list: the first Enter
                        // made the empty item, this one leaves it behind. Enter
                        // after an address links it, like the space does.
                        if (docHandler.leaveEmptyListItem()
                                || ((event.modifiers & Qt.ShiftModifier) === 0
                                    && docHandler.autoLinkBeforeCursor("\n")))
                            event.accepted = true
                    } else if (event.key === Qt.Key_Tab) {
                        // In a list, Tab is a level rather than a character or
                        // a jump to the next field; outside one it stays the
                        // way out of the body.
                        if (docHandler.indentListItem())
                            event.accepted = true
                    } else if (event.key === Qt.Key_Backtab) {
                        if (docHandler.outdentListItem())
                            event.accepted = true
                    } else if (event.key === Qt.Key_Backspace) {
                        // At the start of an item there is no character to
                        // rub out, so Backspace steps back out of the level.
                        if (docHandler.outdentAtBlockStart())
                            event.accepted = true
                    } else if (event.key === Qt.Key_PageDown
                               || event.key === Qt.Key_PageUp) {
                        // TextArea ships no page-key bindings at all; move
                        // the caret a viewport (minus a strip of continuity)
                        // and let cursor-following do the scrolling. Shift
                        // extends the selection, as everywhere else.
                        const page = Math.max(bodyScroll.height - 40, 40)
                        const rect = bodyEdit.cursorRectangle
                        const targetY = event.key === Qt.Key_PageDown
                            ? rect.y + page : rect.y - page
                        const pos = bodyEdit.positionAt(
                            rect.x, Math.max(0, Math.min(targetY, bodyEdit.contentHeight - 1)))
                        if (event.modifiers & Qt.ShiftModifier)
                            bodyEdit.moveCursorSelection(pos, TextEdit.SelectCharacters)
                        else
                            bodyEdit.cursorPosition = pos
                        event.accepted = true
                    }
                }
            }
        }

        // Draggable divider between the editor and the quote preview, so the
        // user decides how much of each they want on screen.
        Item {
            visible: sheet.quotePreviewUrl.length > 0
            Layout.fillWidth: true
            implicitHeight: visible ? Kirigami.Units.smallSpacing * 2 : 0

            Rectangle {
                anchors.centerIn: parent
                width: Kirigami.Units.gridUnit * 3
                height: 3
                radius: 1.5
                color: splitterArea.pressed
                       ? Kirigami.Theme.highlightColor
                       : Qt.alpha(Kirigami.Theme.textColor, 0.4)
            }
            MouseArea {
                id: splitterArea
                anchors.fill: parent
                anchors.margins: -Kirigami.Units.smallSpacing // easier to grab
                cursorShape: Qt.SplitVCursor
                property real pressY: 0
                property real pressHeight: 0
                property real maxHeight: 0
                onPressed: mouse => {
                    pressY = mapToItem(sheet, 0, mouse.y).y
                    pressHeight = sheet.quotePreviewHeight
                    // Only the editor and the preview trade space — the rest
                    // of the column is fixed. The ceiling is therefore what
                    // the editor can give up above its floor, measured at
                    // press time; anything looser squeezes the button row
                    // out of the bottom of the sheet.
                    maxHeight = pressHeight
                        + Math.max(0, bodyScroll.height - Kirigami.Units.gridUnit * 6)
                }
                onPositionChanged: mouse => {
                    if (!pressed)
                        return
                    const dy = mapToItem(sheet, 0, mouse.y).y - pressY
                    // Dragging down grows the editor, shrinks the preview.
                    sheet.quotePreviewHeight = Math.max(
                        Kirigami.Units.gridUnit * 3,
                        Math.min(maxHeight, pressHeight - dy))
                }
                onReleased: {
                    // Remembered across composers, per kind — the next reply
                    // (or forward) opens with its divider where it was left.
                    if (!sheet.ui)
                        return
                    if (sheet.titleBase === "Forward")
                        sheet.ui.composeQuoteSplitForward = sheet.quotePreviewHeight
                    else
                        sheet.ui.composeQuoteSplitReply = sheet.quotePreviewHeight
                }
            }
        }

        // Read-only preview of a deferred quote, sitting where the quote will
        // sit in the sent message — below the user's text. Full HTML fidelity
        // for free: it is not the editor, so it renders through the viewer's
        // own sandboxed WebEngine pipeline (sanitized, CSP-enforced remote
        // policy, inline cid: images served from the composer's own slot) with
        // Chromium's async layout — no GUI cost no matter the size.
        Item {
            Layout.fillWidth: true
            Layout.preferredHeight: visible ? sheet.quotePreviewHeight : 0
            visible: sheet.quotePreviewUrl.length > 0
            clip: true

            // Stands in while the splitter drags — and behind the first paint.
            Rectangle {
                anchors.fill: parent
                color: Kirigami.Theme.backgroundColor
            }
            SandboxedWebView {
                anchors.fill: parent
                url: sheet.quotePreviewUrl.length > 0 ? sheet.quotePreviewUrl : "about:blank"
            }
        }

        // Discard on the left; a spacer pushes Send to the right, where it
        // occupies exactly half the row width (the primary action).
        // The row's opaque backing. A Rectangle *inside* the layout with
        // anchors.fill was undefined behaviour — a layout manages the geometry
        // of every visible child, and Qt says so once per pass — so the fill is
        // the parent now and the row is anchored inside it.
        //
        // Opaque, and above the preview in stacking order: the quote preview
        // renders out-of-process, and a mid-resize frame sized for the old
        // geometry must repaint over panel background, never over the
        // Send/Save buttons.
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: buttonRow.implicitHeight
                                    + Kirigami.Units.smallSpacing * 2
            z: 1
            color: sheet.panelColor

            RowLayout {
                id: buttonRow
                anchors.fill: parent
                anchors.margins: Kirigami.Units.smallSpacing
                spacing: Kirigami.Units.smallSpacing

                // Two equal-stretch halves rather than a width computed from
                // buttonRow.width — a child sized from its own layout's width is
                // a rearrange cycle ("Detected recursive rearrange"), and every
                // aborted pass re-lays the whole sheet out, body editor included.
                RowLayout {
                    Layout.fillWidth: true
                    Layout.preferredWidth: 1
                    spacing: 0

                    QQC2.Button {
                        id: saveDraftButton
                        // Discarding now lives on the window's close button, which
                        // closed without asking anyway — this slot is worth more
                        // as the action that keeps the message.
                        text: "Save as draft"
                        icon.name: "document-save"
                        enabled: Mail.hasDraftsFolder && !sheet.sending
                        QQC2.ToolTip.text: Mail.hasDraftsFolder
                            ? "Store this message in the Drafts folder"
                            : "No Drafts folder on this account"
                        QQC2.ToolTip.visible: hovered
                        onClicked: sheet.saveDraftNow()
                    }
                    Item { Layout.fillWidth: true } // spacer takes the remaining left space
                }

                // Right half: the Send button, or — while sending — a spinner and
                // "Sending…" label in its place (the button is hidden, not greyed).
                Item {
                    Layout.fillWidth: true
                    Layout.preferredWidth: 1
                    Layout.preferredHeight: sendButton.implicitHeight

                    QQC2.Button {
                        id: sendButton
                        anchors.fill: parent
                        visible: !sheet.sending
                        text: sheet.bulkMode
                            ? "Hold to send " + sheet.bulkList.length
                            : "Send"
                        icon.name: "document-send"
                        enabled: sheet.haveRecipient
                        // A click sends a normal message; in bulk mode a click
                        // does nothing, and only holding to the end of the
                        // line below sends — the same gesture as forward-as-
                        // attachment, stretched to compose/bulkHoldSecs so a
                        // mass mailing takes a deliberate few seconds.
                        onClicked: if (!sheet.bulkMode) sheet.doSend()
                        onPressedChanged: {
                            if (!sheet.bulkMode)
                                return
                            if (pressed)
                                bulkHoldTimer.restart()
                            else
                                bulkHoldTimer.stop()
                        }
                        Timer {
                            id: bulkHoldTimer
                            interval: sheet.bulkHoldMs
                            onTriggered: {
                                if (sendButton.pressed && sheet.bulkMode)
                                    sheet.doSend()
                            }
                        }
                        // The hold made visible: a line filling left to right
                        // over the configured seconds, so reaching the far edge
                        // and the send starting are the same moment. Releasing
                        // early snaps it away (only the grow is animated).
                        Rectangle {
                            visible: sheet.bulkMode
                            anchors.left: parent.left
                            anchors.bottom: parent.bottom
                            anchors.leftMargin: 3
                            anchors.bottomMargin: 2
                            height: 3
                            radius: 1
                            color: Kirigami.Theme.highlightColor
                            width: sendButton.pressed && sheet.bulkMode
                                   ? sendButton.width - 6 : 0
                            Behavior on width {
                                enabled: sendButton.pressed
                                NumberAnimation { duration: sheet.bulkHoldMs }
                            }
                        }
                        QQC2.ToolTip.text: sheet.bulkMode
                            ? "Hold for " + (sheet.bulkHoldMs / 1000) + " s to send one "
                              + "message to each address in the list"
                            : "Send (" + (sheet.ui ? sheet.ui.shortcutSend : "Ctrl+Return") + ")"
                        QQC2.ToolTip.visible: hovered
                    }

                    RowLayout {
                        anchors.centerIn: parent
                        visible: sheet.sending
                        spacing: Kirigami.Units.smallSpacing

                        // Plain blue arc spinner (same as the main window) — the
                        // desktop-style BusyIndicator draws a cogwheel.
                        Item {
                            id: sendSpinner
                            Layout.preferredWidth: Kirigami.Units.iconSizes.smallMedium
                            Layout.preferredHeight: Kirigami.Units.iconSizes.smallMedium

                            Canvas {
                                anchors.fill: parent
                                anchors.margins: 2
                                onPaint: {
                                    const ctx = getContext("2d")
                                    ctx.reset()
                                    const w = width / 2
                                    ctx.beginPath()
                                    ctx.arc(w, height / 2, w - 1.5, 0, Math.PI * 1.5)
                                    ctx.strokeStyle = Kirigami.Theme.highlightColor
                                    ctx.lineWidth = 3
                                    ctx.lineCap = "round"
                                    ctx.stroke()
                                }
                                RotationAnimator on rotation {
                                    running: sheet.sending
                                    from: 0
                                    to: 360
                                    duration: 900
                                    loops: Animation.Infinite
                                }
                            }
                        }
                        QQC2.Label { text: "Sending…" }
                    }
                }
            }
        }
    }

    // Files dropped anywhere on the composer become attachments. The key
    // filter is what keeps this out of the way of everything else that can be
    // dragged into a composer: only a uri-list drag is claimed here, so
    // dragging text (or a selection inside the body) still reaches the editor
    // underneath untouched.
    DropArea {
        id: fileDropArea
        anchors.fill: parent
        keys: ["text/uri-list"]

        // Local files only. A link dragged from a browser also arrives as a
        // uri-list, and an http URL is not something that can be attached —
        // rather than attaching a broken entry, leave such a drag unclaimed.
        function localFiles(drag) {
            const out = []
            if (!drag.hasUrls)
                return out
            // Compared as strings throughout: url is a value type, and two
            // url values for the same file are not necessarily the same object.
            const have = sheet.attachments.map(a => String(a))
            for (const u of drag.urls) {
                const s = String(u)
                if (s.startsWith("file:") && have.indexOf(s) < 0) {
                    have.push(s)
                    out.push(u)
                }
            }
            return out
        }

        /// True while the drag is over the body editor, where a picture goes
        /// into the message rather than beside it.
        property bool overBody: false

        /// Whether this drag carries anything that cannot go inline. Settled
        /// once when the drag arrives rather than per mouse move: the files do
        /// not change while it is held, and deciding costs a look at each one
        /// on disk. Together with overBody it is what the Attach button reads —
        /// a drag of anything but pictures attaches wherever it is dropped, and
        /// saying so only outside the body made the offer flicker on and off as
        /// the pointer crossed into the message.
        property bool hasAttachable: false

        /// Whether a point in this area is over the visible body. Tested
        /// against the scroll view, not the editor: a long message makes the
        /// editor taller than its viewport, so a drop on the toolbar below
        /// would otherwise still land "inside" the body.
        function onBody(x, y) {
            return bodyScroll.contains(mapToItem(bodyScroll, x, y))
        }

        onEntered: drag => {
            const files = localFiles(drag)
            if (files.length === 0) {
                drag.accepted = false
                return
            }
            hasAttachable = docHandler.hasNonImageFile(files)
            overBody = onBody(drag.x, drag.y)
        }

        onPositionChanged: drag => overBody = onBody(drag.x, drag.y)
        onExited: overBody = false

        onDropped: drop => {
            let files = localFiles(drop)
            overBody = false
            if (files.length === 0)
                return
            // Dropped on the message itself: pictures belong in it, where they
            // land at the point they were dropped rather than wherever the
            // cursor happened to be left. Whatever is not a picture comes back
            // to be attached, which is what a drop anywhere else does with
            // everything.
            if (onBody(drop.x, drop.y)) {
                const p = mapToItem(bodyEdit, drop.x, drop.y)
                bodyEdit.forceActiveFocus()
                bodyEdit.cursorPosition = bodyEdit.positionAt(p.x, p.y)
                files = docHandler.insertImageFiles(files)
            }
            for (const f of files)
                sheet.attachments.push(f)
            drop.acceptProposedAction()
        }

        // No overlay is drawn over the page while a drag is held: an
        // item painted across the whole window drops the render node of the
        // WebEngineView living in the same window (the message preview), which
        // then stays black. The feedback is the Attach button instead — it is
        // already in the layout, so showing it costs no new layer.
    }
}
