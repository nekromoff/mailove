// SPDX-FileCopyrightText: (c) 2026 Daniel Duris, dusoft@staznosti.sk
// SPDX-License-Identifier: LGPL-3.0-or-later

#include "mailclient.h"

#include <QUuid>

#include "advancedconfig.h"
#include "demomode.h"
#include "documenthandler.h"
#include "mimeutils.h"
#include "attachmentstore.h"
#include "oauthhelper.h"
#include "pgpengine.h"
#include "pgpmime.h"
#include "imapbackend.h"
#include "jmapbackend.h"
#include "spamheuristics.h"
#include "publicsuffixlist.h"

#include <QClipboard>
#include <QMimeData>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QCryptographicHash>
#include <QDesktopServices>
#include <QGuiApplication>
#include <QDir>
#include <QFile>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QStandardPaths>
#include <QLocale>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QSet>
#include <QSettings>
#include <QSqlQuery>
#include <QSqlDriver>
#include <QMutex>
#include <QMutexLocker>
#include <sqlite3.h>
#include <QLoggingCategory>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>
#include <QUrlQuery>
#include <utility>

#include <limits>

#include <kmime/content.h>
#include <kmime/headerparsing.h>
#include <kmime/message.h>
#include <kmime/types.h>
#include <kmime/util.h>

#include <qt6keychain/keychain.h>


#include <QMimeDatabase>

#include <QTextBlock>
#include <QTextCursor>
#include <QTextDocument>
#include <QTextDocumentFragment>
#include <QTextFrame>
#include <QTextImageFormat>
#include <QTextTable>

#include "viewersecurity.h"

#include <algorithm>

static QSettings appSettings()
{
    return AccountStore::settings();
}

/// The keyring "service" every entry of ours is filed under. The keys within
/// it are AccountStore's to name — see walletKeyFor()/oauthWalletKeyFor().
static const auto kWalletService = QStringLiteral("mailove");

// Background-sync pacing and the throttle backoff used to be duplicated here
// as well; both now live in SyncEngine, which is the only thing that ever read
// them, and their numbers come from the advanced-settings schema
// (kSchema in advancedconfig.cpp) rather than from a constant.

/// True when the IMAP error text carries a throttling response code such as
/// Gmail's [THROTTLED] or [TOO-MANY-SIMULTANEOUS-CONNECTIONS]. Case-folded so
/// server casing differences don't matter.
static bool isThrottleError(const QString &err)
{
    const QString e = err.toUpper();
    return e.contains(QStringLiteral("THROTTL"))
        || e.contains(QStringLiteral("TOO-MANY-SIMULTANEOUS-CONNECTIONS"))
        || e.contains(QStringLiteral("TOO MANY SIMULTANEOUS CONNECTIONS"));
}

/// True when \a authservId is exactly one of \a trustedDomains or a host under
/// one. Must not be a substring test: "contains" would accept an authserv-id
/// of "gmail.com.attacker.example", which any sender can stamp on their own
/// message, turning the SPF/DKIM badge into attacker-controlled text.
static bool authservIdTrusted(const QString &authservId, const QStringList &trustedDomains)
{
    for (const QString &domain : trustedDomains) {
        if (authservId == domain || authservId.endsWith(QLatin1Char('.') + domain))
            return true;
    }
    return false;
}

/// First Authentication-Results header stamped by our own receiving server
/// (senders can forge their own AR headers, so foreign authserv-ids are
/// ignored). Empty when the message carries no trusted verdict.
static QString trustedAuthResults(const KMime::Message *msg,
                                  const QStringList &trustedAuthDomains)
{
    if (trustedAuthDomains.isEmpty())
        return {}; // nobody to trust — show nothing rather than a forgery
    const auto arHeaders = msg->headersByType("Authentication-Results");
    for (const KMime::Headers::Base *ar : arHeaders) {
        const QString value = ar->asUnicodeString();
        // authserv-id is the first field, optionally followed by a version
        // number: "purelymail.com 1; spf=pass …".
        const QString authservId = SpamHeuristics::stripAuthCommentsAndQuotes(value)
                                       .section(QLatin1Char(';'), 0, 0)
                                       .simplified()
                                       .section(QLatin1Char(' '), 0, 0)
                                       .toLower();
        if (!authservIdTrusted(authservId, trustedAuthDomains))
            continue; // forged or foreign AR header — ignore
        return value; // first trusted header wins (newest — servers prepend)
    }
    return {};
}

/// Builds a list header from a backend delivery, including the sender-
/// authentication verdict our receiving server stamped into the message.
static MessageListModel::Header headerFromBackend(const MailBackend::HeaderInfo &info,
                                                  const QStringList &trustedAuthDomains)
{
    MessageListModel::Header h;
    h.uid = info.uid;
    // Whatever the backend calls this message, recorded so the cache keys it
    // the same way regardless of which protocol fetched it (Header::remoteId).
    h.remoteId = info.remoteId;
    // Already parsed by the backend — never re-parsed here.
    const KMime::Message *msg = info.message.get();
    // Through repairedHeaderText(), which answers with KMime's own decoding
    // for every honest header and re-reads the raw one only where an encoded
    // word lied about its charset — the "Vr??tenie" case, UTF-8 posted under a
    // us-ascii label. What is cached is what the list shows, so this is where
    // it has to happen.
    if (const auto *subject = msg->subject()) {
        h.subject = MimeUtils::repairedHeaderText(msg, "Subject",
                                                  subject->asUnicodeString());
    }
    if (const auto *from = msg->from())
        h.from = MimeUtils::repairedHeaderText(msg, "From", from->asUnicodeString());
    if (const auto *date = msg->date())
        h.date = date->dateTime();
    if (const auto *mid = msg->messageID(); mid && !mid->isEmpty())
        h.msgid = QString::fromLatin1(mid->identifier());
    h.seen = info.flags.contains(QStringLiteral("seen"));
    // $Forwarded, whoever set it: a forward made in another client is the same
    // fact about this message as one made here.
    h.forwarded = info.flags.contains(QStringLiteral("forwarded"));
    // Header-only heuristic: real attachments arrive as multipart/mixed.
    // Must inspect the raw head — KMime's parsed Content-Type reports
    // text/plain for a multipart message that has no body parts yet.
    h.attachKind = MailStore::headIndicatesAttachment(msg->head())
        ? MessageListModel::GenericAttachment
        : MessageListModel::NoAttachment;
    // Same trick for the lock glyph: the outer content type is in the head, so
    // the list knows an encrypted message without waiting for its body.
    h.crypto = PgpMime::storedKind(PgpMime::kindFromHead(msg->head()));
    h.authInfo = trustedAuthResults(msg, trustedAuthDomains);
    // Parsed by the same functions the spam scorer's context is built from, so
    // the "!" marker and the score can never disagree about the same header.
    // The marker does not grade: soft or hard, something failed to check out.
    if (SpamHeuristics::authResultsFailed(h.authInfo)
        || SpamHeuristics::authResultsSoftFailed(h.authInfo))
        h.suspicious = true;
    return h;
}

/// The authserv-id domains whose Authentication-Results headers we trust for a
/// given IMAP host. Providers rarely stamp the domain you connect to — Gmail is
/// reached at imap.gmail.com but stamps "mx.google.com" — so deriving the
/// registrable domain of the host alone would discard every genuine header and
/// leave only forged ones able to match.
static QStringList trustedAuthDomainsForHost(const QString &host)
{
    const QString h = host.toLower();
    struct Provider {
        const char *hostSuffix;
        const char *authDomains; // space-separated
    };
    static const Provider providers[] = {
        {"gmail.com", "mx.google.com google.com"},
        {"googlemail.com", "mx.google.com google.com"},
        {"google.com", "mx.google.com google.com"},
        {"outlook.com", "outlook.com protection.outlook.com"},
        {"office365.com", "outlook.com protection.outlook.com"},
        {"hotmail.com", "outlook.com protection.outlook.com"},
        {"live.com", "outlook.com protection.outlook.com"},
        {"yahoo.com", "yahoo.com"},
        {"fastmail.com", "messagingengine.com fastmail.com"},
        {"messagingengine.com", "messagingengine.com fastmail.com"},
        {"icloud.com", "icloud.com me.com"},
        {"me.com", "icloud.com me.com"},
        {"zoho.com", "zoho.com zohomail.com"},
        {"zohomail.com", "zoho.com zohomail.com"},
        {"proton.me", "proton.me protonmail.ch"},
        {"protonmail.ch", "proton.me protonmail.ch"},
        {"yandex.ru", "yandex.ru"},
        {"gmx.net", "gmx.net"},
        {"web.de", "web.de"},
        {"mail.ru", "mail.ru"},
    };
    for (const Provider &p : providers) {
        const QString suffix = QLatin1String(p.hostSuffix);
        if (h == suffix || h.endsWith(QLatin1Char('.') + suffix))
            return QString::fromLatin1(p.authDomains).split(QLatin1Char(' '), Qt::SkipEmptyParts);
    }
    // Unknown provider: the host itself and its registrable domain, which is
    // what a self-hosted or small-provider server stamps.
    QStringList out{h};
    const QStringList labels = h.split(QLatin1Char('.'), Qt::SkipEmptyParts);
    if (labels.size() >= 3)
        out.append(labels.mid(1).join(QLatin1Char('.')));
    return out;
}

QStringList MailClient::trustedAuthDomains() const
{
    // Trusting nobody is exactly the "off" behaviour: trustedAuthResults()
    // returns nothing for an empty list, so no verdict is read off a message,
    // none is stored on a header, and the list marker never appears.
    if (!m_authVerification)
        return {};
    return trustedAuthDomainsForHost(m_acct.host);
}

/// "1 message" / "42 messages". Qt only picks plural forms for %n when a
/// translator is installed — without one, "(s)"-style source strings leak
/// into the UI verbatim.
static QString countNoun(qint64 n, const char *singular, const char *plural)
{
    return QStringLiteral("%1 %2").arg(n).arg(
        QLatin1String(n == 1 ? singular : plural));
}

/// Opt-in diagnostics (Settings -> General -> "Log activity to console"). Off
/// by default so a normal run stays quiet; toggling needs no restart.
Q_LOGGING_CATEGORY(logTrace, "mailove.trace")
/// Where the unread pill's number comes from. Its own category, on by default,
/// for the reason the badge keeps being reported and keeps being unexplained:
/// there are four sources for that number — the cache recount, the server's
/// per-folder counts, the on-open verification and the zero-reconcile — and
/// which of them last wrote it decides where the bug is. It is a few lines per
/// folder open and none while nothing changes, and without them "INBOX says 10
/// and holds nothing" is unanswerable after the fact.
Q_LOGGING_CATEGORY(logUnread, "mailove.unread")
/// The status line, as the user saw it. Every crumb that reaches the top bar
/// is logged here once, so clicking the bar can open the activity log on the
/// very line it was announcing — and so a bug report's "it said X" can be
/// found in the file with the lines around it that explain X.
Q_LOGGING_CATEGORY(logStatus, "mailove.status")

namespace
{
/// Only the folders with a pill, and their numbers — a counts map has an entry
/// per folder and printing the zeroes buries the two lines that matter.
QString describeCounts(const QHash<QString, int> &counts)
{
    QStringList out;
    for (auto it = counts.constBegin(); it != counts.constEnd(); ++it) {
        if (it.value() > 0)
            out.append(it.key() + QLatin1Char('=') + QString::number(it.value()));
    }
    out.sort();
    return out.isEmpty() ? QStringLiteral("nothing unread") : out.join(QLatin1String(", "));
}
}


/// The journal's trail, exempt from quiet mode for the same reason
/// mailove.migrate is: what it records is a change the user made that the
/// server has not been told about yet. When one is rolled back, "why did that
/// message come back" has no answer anywhere else — the op is gone from the
/// queue by then, and the mail looks exactly as if nothing had happened.
/// A handful of lines per session, and none at all when nothing is queued.
///
/// Op ids, kinds and counts only. Never a folder name, a subject or an
/// address: what is being queued is the user's mail.
Q_LOGGING_CATEGORY(logJournal, "mailove.journal")

/// One line per spam verdict, exempt from quiet mode like mailove.unread and
/// for the same reason: "why was this not marked as spam" (or "why was it")
/// is unanswerable after the fact without a trail of which rules fired and
/// what they added up to. A line is written only when a message is actually
/// scored — on header fetch and again when a body arrives — so cached mail
/// costs nothing and the volume is bounded by new mail.
///
/// Sender organizational domain and rule ids with weights only, never a
/// subject or a full address: enough to recognise the message being asked
/// about, not enough to reconstruct the mail from the log.
Q_LOGGING_CATEGORY(logSpam, "mailove.spam")

/// Condense a verbose/multi-line error (often a raw server or KJob string)
/// into a terse status crumb: first line only, trailing punctuation trimmed,
/// and clipped so it never bloats the status line.
static QString shortenError(const QString &err)
{
    QString s = err.section(QLatin1Char('\n'), 0, 0).simplified();
    while (!s.isEmpty() && (s.endsWith(QLatin1Char('.')) || s.endsWith(QLatin1Char(':'))))
        s.chop(1);
    constexpr int kMaxLen = 60;
    if (s.size() > kMaxLen)
        s = s.left(kMaxLen - 1).trimmed() + QStringLiteral("…");
    return s;
}

/// The persisted `protocol` value as the enumerator it stands for. Anything
/// unrecognised is IMAP: that is what every account written before the key
/// existed means by its absence, and the safe reading of a value from a
/// newer version.
static MailBackend::Protocol protocolFromSetting(int value)
{
    return value == static_cast<int>(MailBackend::Protocol::Jmap)
        ? MailBackend::Protocol::Jmap
        : MailBackend::Protocol::Imap;
}

/// A backend speaking \a protocol. The only place either concrete class is
/// named — everything downstream holds a MailBackend and cannot tell which.
static MailBackend *makeBackend(MailBackend::Protocol protocol, QObject *parent)
{
    if (protocol == MailBackend::Protocol::Jmap)
        return new JmapBackend(parent);
    return new ImapBackend(parent);
}

/// Replaces the backend with one speaking \a protocol. Called before every
/// connect, so an account switch to the other protocol is simply the next
/// connect: nothing outside this function names a concrete backend, and
/// nothing that survives it (models, cache, selected folder) belongs to one.
void MailClient::setBackendProtocol(MailBackend::Protocol protocol)
{
    if (m_backend && m_backend->protocol() == protocol)
        return;
    if (m_backend) {
        m_backend->disconnectAccount();
        m_backend->deleteLater();
    }
    m_backend = makeBackend(protocol, this);
    connectBackend(m_backend);
}

void MailClient::connectBackend(MailBackend *backend)
{
    m_sync->setBackend(backend);
    // The protocol side reports what happened on the wire; deciding what it
    // means for the UI, the models and the cache stays here.
    connect(backend, &MailBackend::connectedChanged, this, [this](bool up) {
        Q_EMIT connectedChanged();
        if (!up)
            return;
        // Everything changed while the connection was down is pushed now,
        // before the header sync that would otherwise read the old state back
        // and undo it. This ordering is the whole reason the drain hangs off
        // this handler rather than off a timer.
        drainJournal();
        drainOutbox();
        resumeBulkBatch();
        // No "loading folders" crumb — the busy spinner shows the activity.
        listFolders();
    });
    connect(backend, &MailBackend::connectionLost, this,
            &MailClient::handleConnectionLost);
    connect(backend, &MailBackend::errorOccurred, this,
            [this](MailBackend::Error error, const QString &message) {
                setBusy(false);
                switch (error) {
                case MailBackend::Error::Auth:
                case MailBackend::Error::Connection:
                    // The backend has closed its connections; this clears the
                    // sync bookkeeping that went with them (backfill cursor,
                    // prefetch queue, body pool) so a reconnect starts clean.
                    teardownSession();
                    setStatus(error == MailBackend::Error::Auth ? tr("Login failed")
                                                                : tr("Connection failed"));
                    break;
                default:
                    // The background pass asked to open a folder and was
                    // refused. Nobody is looking at that folder, so this is not
                    // the user's problem to read about — but it *is* the pass's
                    // to survive: leaving m_backfillFolder set would re-issue
                    // the same doomed open forever and never reach the folders
                    // queued behind it.
                    if (m_sync->handleBackgroundOpenFailure(message))
                        return;
                    // The connection is healthy and one request was refused —
                    // tearing the session down here would turn a failed folder
                    // listing into a disconnect. The server's own words go to
                    // the dialog below, which is where the detail is of use.
                    setStatus(tr("Server refused the request"));
                    break;
                }
                Q_EMIT errorOccurred(message);
            });
    connect(backend, &MailBackend::foldersListed, this, &MailClient::applyFolderListing);
    connect(backend, &MailBackend::folderOpened, this, &MailClient::applyFolderOpened);
    connect(backend, &MailBackend::folderInvalidated, this,
            &MailClient::applyFolderInvalidated);
    connect(backend, &MailBackend::messagesVanished, this,
            &MailClient::applyMessagesVanished);
    connect(backend, &MailBackend::searchResults, this,
            [this](const QString &, const QStringList &ids) { m_pendingSearchIds = ids; });
    connect(backend, &MailBackend::bodyFetched, this,
            [this](const QString &folder, const QString &remoteId,
                   const std::shared_ptr<KMime::Message> &message) {
                // Before anything reads a body out of it: a base64 label on a
                // part that is not base64 is fixed here, once, for the viewer
                // and the scorer alike. The frozen wire bytes are unaffected.
                MimeUtils::repairTransferEncodings(message.get());
                // Never toLongLong(): a JMAP remote id is an opaque string and
                // parsing one yields 0, which would file every body on the
                // same cache row.
                storeFetchedBody(folder, m_backend->localKeyFor(remoteId), message);
            });
    // Headers stream in batches; the request's own callback says when a window
    // is complete, and that is where the buffer below is drained.
    connect(backend, &MailBackend::headersFetched, this,
            [this](const QString &folder, const QList<MailBackend::HeaderInfo> &infos) {
                QList<MessageListModel::Header> rows;
                appendScoredHeaders(rows, folder, infos, trustedAuthDomains());
                m_sync->addPendingHeaders(folder, rows);
            });
    // The background connection dropping mid-fetch is the server pushing back;
    // the backfill's own backoff is what answers it.
    connect(backend, &MailBackend::throttled, this, [this] {
        m_sync->handleThrottled();
    });
    // Push says only "something changed there" — what changed is then fetched
    // the ordinary way, which is what keeps IDLE and JMAP's EventSource
    // interchangeable.
    connect(backend, &MailBackend::folderChanged, this, [this](const QString &folder) {
        if (folder == m_selectedFolder)
            refreshCurrentFolder();
    });
    // Only a protocol whose push covers the whole account raises this, so this
    // is where a JMAP account's *other* folders get their counts between polls
    // — the thing IMAP IDLE, watching one selected mailbox, can never report.
    connect(backend, &MailBackend::accountChanged, this,
            &MailClient::scheduleAccountCountRefresh);
}

/// Defined with the viewer code below; the scheduler and the importer both
/// reuse it so every path indexes a message the same way.
static QString indexTextFor(KMime::Message *msg);

MailClient::MailClient(QObject *parent)
    : QObject(parent)
{
    // Before anything can queue a body write or ask about the cache.
    setUpMaintenance();

    // The wallet read is asynchronous, so a connect requested before the
    // secret lands is deferred with m_connectWhenReady and resumed here. Wired
    // before loadAccount() below, which is what starts that read.
    connect(&m_accounts, &AccountStore::secretsReady, this, [this] {
        if (!m_connectWhenReady)
            return;
        m_connectWhenReady = false;
        connectAccount();
    });
    connect(&m_accounts, &AccountStore::errorOccurred, this, &MailClient::errorOccurred);

    m_sync = new SyncEngine(m_store, m_messageModel, m_folderModel, this);
    m_sync->setBusyProvider([this] { return m_busy; });
    m_sync->setPendingOpsProvider([this](const QString &folder) {
        return folderHasPendingOps(folder);
    });
    m_sync->setBackfillExclusionProvider([this](const QString &folder) {
        // Trash history is rarely worth the pass it dominates on a large
        // account; deltas and opening the folder still sync it. Junk stays in
        // the pass — the spam sweep works from its cached dates.
        if (AdvancedConfig::b("sync/backfillTrash"))
            return false;
        const QString trash = trashFolderName();
        return !trash.isEmpty() && folder == trash;
    });
    m_sync->setArrivalFilter(
        [this](const QString &folder, QList<MessageListModel::Header> &rows) {
            autoFileSpamArrivals(folder, rows);
        });
    connect(m_sync, &SyncEngine::statusMessage, this, &MailClient::setStatus);
    connect(m_sync, &SyncEngine::errorOccurred, this, &MailClient::errorOccurred);
    connect(m_sync, &SyncEngine::busyRequested, this, &MailClient::setBusy);
    connect(m_sync, &SyncEngine::folderRefreshed, this, &MailClient::folderRefreshed);
    connect(m_sync, &SyncEngine::unreadRecountNeeded, this,
            &MailClient::scheduleUnreadRecount);

    m_presenter = new MessagePresenter(this);
    m_verifier = new MessageVerifier(m_store, m_presenter,
                                     [](KMime::Message *msg) { return indexTextFor(msg); },
                                     this);
    // The list marks a decryption revealed. Model only, never the store — what
    // was learned from plaintext does not go in the cache (doc/openpgp.md §4).
    connect(m_verifier, &MessageVerifier::cryptoMarkRefined, this,
            [this](const QString &folder, qint64 uid, int storedKind) {
        if (folder == m_selectedFolder)
            m_messageModel.setCrypto(uid, storedKind);
    });
    connect(m_verifier, &MessageVerifier::attachmentsDiscovered, this,
            [this](const QString &folder, qint64 uid) {
        if (folder == m_selectedFolder)
            m_messageModel.setAttachKind(uid, MessageListModel::GenericAttachment);
    });
    // How the verifier gets the server's copy when a cached body fails its
    // hash. The single retry is here because declining a bulk transfer is the
    // backend's answer, not the verdict's.
    m_verifier->setRefetchBody([this](const QString &folder, qint64 uid,
                                      MessageVerifier::BodyReady done) {
        return refetchBodyForVerification(folder, uid, false, std::move(done));
    });

    connect(m_presenter, &MessagePresenter::statusMessage, this, &MailClient::setStatus);
    connect(m_presenter, &MessagePresenter::errorOccurred, this, &MailClient::errorOccurred);
    connect(m_presenter, &MessagePresenter::previewTextChanged, this,
            [this](const QString &text) {
        m_textPreview = text;
        Q_EMIT textPreviewChanged();
    });

    // IMAP until the account settings say otherwise, which loadAccount() below
    // is what decides. A backend always exists, so nothing has to null-check it.
    setBackendProtocol(MailBackend::Protocol::Imap);

    // The reading pane's message context. Detached windows clone it; this one
    // lives as long as the client. The legacy Mail.* message properties
    // delegate to it, so its change signals feed theirs.
    m_reading = new MessageContext(this);
    connect(m_reading, &MessageContext::messageChanged,
            this, &MailClient::attachmentsChanged);
    connect(m_reading, &MessageContext::messageChanged,
            this, &MailClient::junkTextOnlyChanged);
    connect(m_reading, &MessageContext::remoteContentAllowedChanged,
            this, &MailClient::remoteContentAllowedChanged);

    // Before the verifier thread exists, so the list's networking belongs to
    // the GUI thread: alignment reads it from the verifier thread, and whoever
    // touches the singleton first decides where it lives.
    PublicSuffixList::instance().start();

    // DKIM verification lives on its own thread for its whole life (inside
    // MessageVerifier): the DNS round trip alone would stall the GUI for as
    // long as a resolver takes.
    qRegisterMetaType<DkimResult>();

    // One-time Message-ID backfill for rows cached before the column existed.
    // 100 rows a tick reads roughly 1.5 MB of message heads — well inside a
    // frame — and the timer stops itself the moment there is nothing left.
    m_msgidBackfillTimer.setInterval(2000);
    connect(&m_msgidBackfillTimer, &QTimer::timeout, this, [this] {
        // Not while the cache migrations run: this writes on the GUI thread's
        // connection, and the index re-key among them holds one write
        // transaction for minutes — a tick during it would sit on busy_timeout
        // with the event loop stopped, freezing the very modal that is
        // supposed to be showing progress.
        if (m_jobs->migrationRunning())
            return;
        if (m_store.backfillMessageIds(100) == 0) {
            m_msgidBackfillTimer.stop();
            qCDebug(logTrace, "message-id backfill complete");
        }
    });
    QTimer::singleShot(10000, this, [this] { m_msgidBackfillTimer.start(); });

    // Errors go into the status breadcrumb (short), not passive popups.
    connect(this, &MailClient::errorOccurred, this, [this](const QString &msg) {
        setStatus(shortenError(msg));
    });
    loadAccount();
    m_folderModel.setAccountKey(accountKey());
    // Before the store is read from anywhere, including the sort worker: the
    // cache marks what it finds in a junk folder, and only this class can say
    // which folders those are. Captures `this`, which outlives the store.
    MailStore::setJunkFolderTest([this](const QString &scopedFolder) {
        // Passed the whole key, not the leaf: the cache holds every account's
        // rows and the answer depends on whose they are. An imported archive's
        // "Junk" folder is a record of what some other mail system once
        // decided, not a verdict this client should be restating.
        if (isLocalAccountKey(scopedFolder.section(QChar(0x1f), 0, 0)))
            return false;
        return isJunkFolder(scopedFolder.section(QChar(0x1f), -1));
    });
    m_store.open();
    m_store.setAccountKey(accountKey());
    // Changes made in a previous session that never reached the server. The
    // counts are read now so the indicator is right from the first frame; the
    // drain waits for connectedChanged(), which is where it has to happen —
    // before the header sync reads the old state back.
    refreshJournalCounts();
    // Sends interrupted by a killed process are ambiguous — whether the
    // message left is unknowable — so they surface as failed rows saying so,
    // never as silent resends (doc/OUTBOX_ROADMAP.md).
    if (m_store.recoverStaleOutbox(
            accountKey(), tr("Interrupted while sending - it may already have been sent")))
        Q_EMIT errorOccurred(
            tr("A message was interrupted while sending. Check the Outbox."));
    refreshOutboxCount();
    // A bulk send cut short by a quit shows its numbers again from the rows;
    // its leg opens once the account is connected.
    resumeBulkBatch();
    // Before the first read of any folder: a row hidden by a change whose
    // journal entry never landed is mail the user can neither see nor get
    // back, and this is the only thing that looks for it.
    reconcileSoftDeletes();

    // Instant startup from cache: folders and INBOX appear before (and
    // without) any network connection.
    loadCachedFolderModel();
    setSelectedFolder(QStringLiteral("INBOX"));
    const auto cachedInbox = m_store.cachedHeaders(m_selectedFolder);
    updatePageAnchor(cachedInbox);
    if (!cachedInbox.isEmpty()) {
        m_messageModel.setHeaders(cachedInbox);
        // Real cache size from SQL — cachedInbox is one page (max 1000 rows).
        setStatus(tr("INBOX - %1 cached")
                      .arg(m_store.cachedHeaderCount(m_selectedFolder)));
    }


    // Fallback poll of the open folder for servers where IDLE push is not
    // running; a no-op whenever the IDLE job is alive.
    m_refreshMinutes = qBound(
        0, appSettings().value(QStringLiteral("ui/refreshMinutes"), 5).toInt(), 24 * 60);
    m_maxBodyMB =
        qBound(0, appSettings().value(QStringLiteral("ui/maxBodyMB"), 5).toInt(), 1024);
    m_spamRetentionDays = qBound(
        0, appSettings().value(QStringLiteral("ui/spamRetentionDays"), 30).toInt(), 3650);
    m_spamSkipTrash =
        appSettings().value(QStringLiteral("ui/spamSkipTrash"), true).toBool();
    m_authVerification =
        appSettings().value(QStringLiteral("ui/authVerification"), true).toBool();
    m_verifier->setAuthVerification(m_authVerification);
    setDebugLogging(appSettings().value(QStringLiteral("ui/debugLogging"), false).toBool());
    m_undoSend = appSettings().value(QStringLiteral("ui/undoSend"), false).toBool();
    m_outboxTimer.setSingleShot(true);
    connect(&m_outboxTimer, &QTimer::timeout, this, [this] { drainOutbox(); });
    connect(&m_pollTimer, &QTimer::timeout, this, [this] {
        if (connected() && !m_backend->pushActive())
            refreshCurrentFolder();
        // The open folder is covered by IDLE or the line above — but nothing
        // else on the open account is. IMAP IDLE watches the one selected
        // mailbox, and refreshAccountUnreadCounts() hangs off a signal only
        // JMAP raises, so without this the account being *read* is the one
        // whose other folders go stalest: a background account at least gets
        // the STATUS sweep in pollOtherAccounts() every tick.
        //
        // Skipped while something user-triggered is in flight: the sweep and
        // the pass both run on the background connection now, but a refresh
        // that just went out on the interactive one deserves the server's
        // attention first, and the interval has no deadline.
        if (connected() && !m_busy) {
            refreshAccountUnreadCounts(); // the pills, now
            // …and the mail behind them. The all-folders sync pass latches
            // itself done (once per connect), so re-arm it — mail arriving in
            // a folder nobody has open reaches the cache no other way. A pass
            // over folders that have not grown costs one open each and no
            // fetch: folderOpened() jumps straight to the body phase when the
            // cached header count already matches the server's.
            m_sync->restartFolderPass();
        }
        // Every other account has no connection at all, so this is the only
        // thing that ever moves their unread counts.
        pollOtherAccounts();
    });
    if (m_refreshMinutes > 0)
        m_pollTimer.start(m_refreshMinutes * 60 * 1000);

    // The open account syncs itself the moment it connects (listFolders, then
    // the all-folders pass). Every *other* account only ever moves on a poll
    // tick, so without this its unread counts are as old as the last session
    // until the first interval elapses. Launch is a refresh point of its own:
    // this runs even when the interval is disabled (refreshMinutes == 0), and
    // it starts at once rather than on a delay. Queued rather than called
    // directly only because the constructor has not returned yet; it is one
    // short-lived login at a time, on connections of its own, so it does not
    // queue behind the open account's first sync.
    QTimer::singleShot(0, this, [this] { pollOtherAccounts(); });

    m_dateFormat = appSettings()
                       .value(QStringLiteral("ui/dateFormat"), QStringLiteral("yyyy-MM-dd"))
                       .toString();
    m_messageModel.setDateFormat(m_dateFormat);
    // Demo mode moves the list's dates; the QML labels follow it on their own.
    m_messageModel.setDateShift(DemoMode::dateShiftSecs());
    connect(&DemoMode::instance(), &DemoMode::changed, this,
            [this] { m_messageModel.setDateShift(DemoMode::dateShiftSecs()); });

    m_jobs->startReindexTimer();

    // Every outstanding cache migration, on a worker behind the progress modal.
    // None of this used to be deferred: it ran inside MailStore::open() above,
    // which meant a launch that got slower the more mail was cached — a window
    // that did not appear for minutes, with nothing on screen to say why.
    //
    // Short delay rather than none so the window is up first: the modal has to
    // have something to be modal over, and the user should see their cached
    // mail behind it rather than a migration dialog alone on the desktop.
    QTimer::singleShot(500, this, [this] {
        // The static name test, not listsRecipients(): the To-column backfill
        // walks every account's folders, and the configured Sent/Drafts this
        // object knows about belong to the open account alone.
        //
        // No account key for a local archive: its key was born after the
        // multi-account migration and must not adopt another account's rows.
        m_jobs->startCacheMigrations(m_acct.local ? QString() : accountKey(),
                                     &MailClient::folderNameIsOutgoing,
                                     &MailClient::rawBodyHash,
                                     &MailClient::rawBodyParts);
    });

    // The two long background jobs wait for those to finish. Not politeness:
    // the search-index rebuild reads the very index the fts_rowid migration
    // replaces, and both would otherwise be fighting the migration worker for
    // the write lock during the one part of the run the user is watching.
    connect(m_jobs, &MaintenanceScheduler::cacheMigrationsFinished, this, [this] {
        // Old mail still has its attachments inside the message BLOBs; move
        // them out in the background.
        if (m_store.attachmentMigrationPending())
            QTimer::singleShot(8000, this, [this] { m_jobs->startAttachmentMigration(); });

        // Same idea for the search index built before diacritic folding.
        // Deferred further than the attachment migration so the two do not
        // fight over the write lock in the first seconds. Asked afresh, not
        // from the answer noted at open(): the fts_rowid migration that may
        // have just run replaces the whole index with one that already folds
        // diacritics, and the stale answer would copy it all again for
        // nothing.
        m_store.refreshFtsRebuildNeeded();
        if (m_store.ftsNeedsRebuild())
            QTimer::singleShot(15000, this, [this] { m_jobs->startIndexRebuild(); });
    });
}

/// Creates the cache-maintenance worker pool and wires what it reports back.
/// Split out of the constructor only because the wiring is a list of its own.
void MailClient::setUpMaintenance()
{
    m_jobs = new MaintenanceScheduler(
        m_store,
        [](KMime::Message *msg) { return indexTextFor(msg); },
        [this] {
            // Every account the pane can show a pill for, not just the open
            // one — one worker pass fills them all.
            QStringList keys;
            const QString open = accountKey();
            const int count = m_accounts.count();
            for (int i = 0; i < count; ++i) {
                bool local = false;
                const QString key = m_accounts.storedKeyAt(i, &local);
                if (key.isEmpty() || keys.contains(key))
                    continue;
                // An imported archive has no server, so nothing can change its
                // unread mail except the user acting on it — which they can
                // only do while it is the open account. Counted when it is,
                // skipped when it is not: recounting it on every poll, every
                // folder listing and every flag change made elsewhere was a
                // full scan of an archive that cannot have moved.
                if (local && key != open)
                    continue;
                keys.append(key);
            }
            return keys;
        },
        this);

    connect(m_jobs, &MaintenanceScheduler::statusMessage, this, &MailClient::setStatus);
    connect(m_jobs, &MaintenanceScheduler::errorOccurred, this, &MailClient::errorOccurred);
    connect(m_jobs, &MaintenanceScheduler::reclaimingChanged, this,
            &MailClient::reclaimingChanged);
    connect(m_jobs, &MaintenanceScheduler::indexRebuildChanged, this,
            &MailClient::indexRebuildChanged);
    connect(m_jobs, &MaintenanceScheduler::migrationChanged, this, [this] {
        Q_EMIT migrationChanged();
        if (m_jobs->migrationRunning())
            return;
        // A finished migration has changed rows the list is already showing.
        // Re-read them rather than leave the old values on screen until
        // something else happens to reload the folder.
        //
        // The folder list too, and unconditionally: the legacy adoption is one
        // of these migrations, and until it has run this account's cached mail
        // is under keys the sidebar cannot see — so what is on screen at this
        // moment may be not merely stale but empty.
        loadCachedFolderModel();
        if (!m_selectedFolder.isEmpty() && !m_searchActive)
            m_messageModel.setHeaders(m_store.cachedHeaders(m_selectedFolder));
    });
    connect(m_jobs, &MaintenanceScheduler::indexRebuildFinished, this, [this] {
        if (m_quitAfterIndex)
            Q_EMIT closeRequested();
    });
    // A vacuum holds the exclusive lock; background syncing must not queue
    // behind it, and must resume on its own afterwards.
    connect(m_jobs, &MaintenanceScheduler::syncPauseRequested, this, [this] {
        m_sync->setSyncPaused(true);
    });
    connect(m_jobs, &MaintenanceScheduler::syncResumeRequested, this, [this] {
        m_sync->setSyncPaused(false);
        m_sync->scheduleBackfill(2000);
        // The archive purge is restartable and was cancelled for the vacuum.
        if (!m_allMailFolder.isEmpty())
            m_jobs->startAllMailPurge(m_store.scopedKey(m_allMailFolder));
    });
    connect(m_jobs, &MaintenanceScheduler::folderOpsFinished, this,
            &MailClient::invalidateMissingBodies);
    connect(m_jobs, &MaintenanceScheduler::sortPageReady, this,
            [this](const QString &scopedFolder, int column, bool descending, bool append,
                   const QList<MessageListModel::Header> &rows) {
        // The worker slot is free either way — even when the page below turns
        // out to be stale, the next ask may go out.
        m_sortPageInFlight = false;
        // Sorting the folder takes long enough that the user can have clicked
        // another column, or another folder, before the page lands. Either
        // makes it a page of something that is no longer showing.
        if (column != m_sortColumn || descending != m_sortDescending || m_searchActive
            || scopedFolder != m_store.scopedKey(m_selectedFolder)
            || !m_sync->sortedBrowse())
            return;
        applySortPage(append, rows);
    });
    connect(m_jobs, &MaintenanceScheduler::unreadCountsReady, this,
            [this](const QHash<QString, QHash<QString, int>> &counts) {
        // The recount answers from the cache, and the cache's seen flags can
        // be stale: mail read on another device changes no folder size, so no
        // sync path ever re-reads the old flags (see clearUnseenIn). For the
        // open account the cache is still the freshest source there is — the
        // user's own mark-read must move the pill now, not at the next poll —
        // but a background account the server has already answered for keeps
        // the server's number, exactly as the comment on pollOtherAccounts()
        // promises. Replacing the whole map here was resurrecting stale
        // badges minutes after the server had said zero: the "unread" inbox
        // with nothing new in it.
        const QString open = accountKey();
        // What the pills said before this recount — the only place a folder
        // the cache knows nothing about has a number at all.
        const QHash<QString, int> previous = m_unreadByAccount.value(open);
        for (auto it = counts.constBegin(); it != counts.constEnd(); ++it) {
            if (it.key() == open || !m_serverCountedAccounts.contains(it.key()))
                m_unreadByAccount.insert(it.key(), it.value());
        }
        // Anything for an account that is no longer configured goes — the
        // wholesale replacement used to drop those for free, a merge has to do
        // it by hand.
        //
        // Against the configured accounts, not against `counts`: the recount
        // deliberately skips imported archives while they are not open (they
        // have no server and cannot change unseen), and reading their absence
        // from the results as "this account is gone" would take their pills
        // with it.
        QSet<QString> configured;
        const int accounts = m_accounts.count();
        for (int i = 0; i < accounts; ++i) {
            const QString key = m_accounts.storedKeyAt(i);
            if (!key.isEmpty())
                configured.insert(key);
        }
        for (auto it = m_unreadByAccount.begin(); it != m_unreadByAccount.end();) {
            if (configured.contains(it.key())) {
                ++it;
            } else {
                m_serverCountedAccounts.remove(it.key());
                it = m_unreadByAccount.erase(it);
            }
        }
        // A folder the cache has never held a row of cannot be counted from the
        // cache: its zero means "unknown", not "read". The server's number for
        // it — from the STATUS sweep — is the only figure there is, so it
        // survives the recount instead of being overwritten with a zero. This
        // is why a subfolder showed no pill until it was clicked: opening it
        // cached its rows, and only then could the recount see them.
        const QHash<QString, int> rows = m_store.cachedRowCounts(open);
        QHash<QString, int> shown = m_unreadByAccount.value(open);
        for (auto it = previous.constBegin(); it != previous.constEnd(); ++it) {
            if (it.value() > 0 && rows.value(it.key(), 0) == 0)
                shown.insert(it.key(), it.value());
        }
        m_unreadByAccount.insert(open, shown);
        noteUnreadChanged();
        qCInfo(logUnread) << "pills <- cache recount for" << open << ":"
                          << describeCounts(shown)
                          << (m_serverCountedAccounts.contains(open)
                                  ? "(account also has server counts)" : "");
        m_folderModel.setUnreadCounts(shown);
        ++m_cachedFolderRevision;
        Q_EMIT cachedFoldersChanged(); // repaints the other accounts' trees
    });
}

/// The delimiter a stored mailbox path is built with. Servers use one or the
/// other and never mix them within a path; imported archives always use '/'.
static QChar folderSeparatorOf(const QString &mailBox)
{
    return mailBox.contains(QLatin1Char('/')) ? QLatin1Char('/') : QLatin1Char('.');
}

/// Gmail hangs its default folders — Sent Mail, Drafts, Trash, Spam, Starred,
/// Important — off a "[Gmail]" mailbox that is \Noselect: a namespace marker,
/// not a folder. The user's labels are plain top-level mailboxes beside it.
/// "[Google Mail]" is the same thing under Google's UK/DE branding.
static bool isGmailNamespace(const QString &component)
{
    return component.compare(QLatin1String("[Gmail]"), Qt::CaseInsensitive) == 0
        || component.compare(QLatin1String("[Google Mail]"), Qt::CaseInsensitive) == 0;
}

/// Sort rank of one path component: the inbox above its siblings at every
/// level, and — at the root only — Gmail's namespace above the user's labels.
/// Its contents are the default folders every other account shows directly
/// under the inbox, and flattenGmailNamespace() below moves them there; the
/// rank is what keeps the group in that spot, rather than letting '[' decide
/// where it lands among the label names.
static int componentRank(const QString &component, int depth)
{
    if (component.compare(QLatin1String("inbox"), Qt::CaseInsensitive) == 0)
        return 0;
    if (depth == 0 && isGmailNamespace(component))
        return 1;
    return 2;
}

/// Depth-first order with parents directly above their children — the order
/// the sidebar's tree rendering depends on (a plain string sort could wedge
/// "Inbox-old" between "Inbox" and "Inbox/Work").
///
/// The inbox sorts above its siblings at every level, the same rule the
/// server's folder listing is sorted by. An archive has no special-use flags
/// to go on, so it is recognised by name — which is all Thunderbird's on-disk
/// layout, where these paths come from, ever had either.
static bool mailBoxPathLess(const QString &a, const QString &b, QChar sep)
{
    const QStringList pa = a.split(sep);
    const QStringList pb = b.split(sep);
    for (int i = 0; i < pa.size() && i < pb.size(); ++i) {
        const int ra = componentRank(pa.at(i), i);
        const int rb = componentRank(pb.at(i), i);
        if (ra != rb)
            return ra < rb;
        const int c = QString::compare(pa.at(i), pb.at(i), Qt::CaseInsensitive);
        if (c != 0)
            return c < 0;
    }
    return pa.size() < pb.size();
}

/// The delimiter a whole stored list is built with — see folderSeparatorOf().
static QChar separatorOfPaths(const QStringList &boxes)
{
    for (const QString &box : boxes) {
        if (box.contains(QLatin1Char('/')))
            return QLatin1Char('/');
    }
    return QLatin1Char('.');
}

static void sortMailBoxPaths(QStringList *boxes, QChar sep)
{
    std::sort(boxes->begin(), boxes->end(), [sep](const QString &a, const QString &b) {
        return mailBoxPathLess(a, b, sep);
    });
}

/// An archive's folder list in sidebar order. A connected account gets its
/// order from the server's LIST on every refresh; an archive has no server, so
/// the stored row order is all it has — and archives imported before a change
/// to the ordering rule keep whatever order they were written with. Sorting on
/// read repairs those without a re-import.
static QStringList sortedLocalFolders(const QStringList &boxes)
{
    QStringList sorted = boxes;
    sortMailBoxPaths(&sorted, separatorOfPaths(boxes));
    return sorted;
}

/// How every path in \a boxes draws in the tree: its indent depth, and the
/// part of the path that is its own name.
///
/// Both are read from the ancestors that are really in the list, not from the
/// separators in the string. An imported Thunderbird profile keeps its mail
/// under the server directory it came from ("mail.example.com/Inbox") without
/// that directory being a mailbox of its own, and a plain IMAP folder is
/// allowed a dot in its name ("phish.id") on a server whose delimiter is a
/// dot — counting separators indented both of those a step past the account
/// name they hang under, with nothing drawn at the step above.
struct PathRow {
    int level = 0;
    QString name;
};

/// \a knownSep is the delimiter the server reported, when there is one to ask;
/// a null QChar falls back to guessing it per path (all a cached list of some
/// other account has to go on).
static QList<PathRow> pathRows(const QStringList &boxes, QChar knownSep = {})
{
    const QSet<QString> known(boxes.cbegin(), boxes.cend());
    QList<PathRow> rows;
    rows.reserve(boxes.size());
    for (const QString &mailBox : boxes) {
        const QChar sep = knownSep.isNull() ? folderSeparatorOf(mailBox) : knownSep;
        const QStringList parts = mailBox.split(sep);
        PathRow row;
        int shown = 0; // characters covered by the deepest ancestor on screen
        QString prefix;
        for (int i = 0; i + 1 < parts.size(); ++i) {
            prefix += (i == 0 ? QString() : QString(sep)) + parts.at(i);
            if (known.contains(prefix)) {
                ++row.level;
                shown = int(prefix.size()) + 1; // + the separator after it
            }
        }
        row.name = mailBox.mid(shown);
        rows.append(row);
    }
    return rows;
}

/// Draws Gmail's namespace the way Gmail's own web UI and Thunderbird do:
/// the "[Gmail]" container row goes, and the default folders behind it move up
/// beside the inbox. Left literal, the sidebar showed one unopenable row with
/// Sent, Drafts and Trash indented under it — and collapsed, which is the
/// state it is usually in, the account's default folders were not on screen at
/// all. Labels are unaffected: they are top-level mailboxes already.
///
/// Presentation only. mailBox keeps the real IMAP path, which is what SELECT,
/// the message cache, the special-folder bookkeeping and every rename use.
static void flattenGmailNamespace(QList<FolderModel::Folder> *folders)
{
    // Whether the server listed the container itself is what decides the
    // indent: its presence is what put its children a step in (pathRows()
    // counts only the ancestors that are really mailboxes), and its absence is
    // what leaves the namespace sitting in their display names.
    int container = -1;
    for (int i = 0; i < folders->size(); ++i) {
        if (isGmailNamespace(folders->at(i).mailBox)) {
            container = i;
            break;
        }
    }

    for (int i = folders->size() - 1; i >= 0; --i) {
        if (i == container) {
            folders->removeAt(i);
            continue;
        }
        FolderModel::Folder &f = (*folders)[i];
        const int cut = f.mailBox.indexOf(folderSeparatorOf(f.mailBox));
        if (cut < 0 || !isGmailNamespace(f.mailBox.left(cut)))
            continue;
        if (container >= 0)
            f.level = qMax(0, f.level - 1);
        else if (f.displayName == f.mailBox)
            f.displayName = f.mailBox.mid(cut + 1);
    }
}

QList<FolderModel::Folder> MailClient::foldersFromPaths(const QStringList &paths)
{
    const QList<PathRow> rows = pathRows(paths);
    QList<FolderModel::Folder> folders;
    folders.reserve(paths.size());
    for (int i = 0; i < paths.size(); ++i) {
        FolderModel::Folder f;
        f.mailBox = paths.at(i);
        f.level = rows.at(i).level;
        f.displayName = rows.at(i).name;
        folders.append(f);
    }
    flattenGmailNamespace(&folders);
    return folders;
}

void MailClient::loadCachedFolderModel()
{
    QStringList boxes = m_store.cachedFolders(accountKey());
    if (m_acct.local) {
        const QStringList sorted = sortedLocalFolders(boxes);
        if (sorted != boxes) {
            m_store.storeFolders(accountKey(), sorted); // repair it once, not on every switch
            boxes = sorted;
        }
    }
    const QList<FolderModel::Folder> folders = foldersFromPaths(boxes);
    if (!folders.isEmpty())
        m_folderModel.setFolders(folders);
    // setFolders() cleared nothing, but the pills belong to this account —
    // hand over what the last pass found and ask for a fresh one.
    qCInfo(logUnread) << "pills <- remembered counts for" << accountKey() << ":"
                      << describeCounts(m_unreadByAccount.value(accountKey()));
    m_folderModel.setUnreadCounts(m_unreadByAccount.value(accountKey()));
    scheduleUnreadRecount();
}

void MailClient::setSpamRetentionDays(int days)
{
    days = qBound(0, days, 3650);
    if (m_spamRetentionDays == days)
        return;
    m_spamRetentionDays = days;
    appSettings().setValue(QStringLiteral("ui/spamRetentionDays"), days);
    // A shortened window should bite now, not at the next connection.
    m_spamSwept = false;
    Q_EMIT spamRetentionDaysChanged();
    if (connected())
        sweepOldSpam();
}

void MailClient::setSpamSkipTrash(bool skip)
{
    if (m_spamSkipTrash == skip)
        return;
    m_spamSkipTrash = skip;
    appSettings().setValue(QStringLiteral("ui/spamSkipTrash"), skip);
    Q_EMIT spamSkipTrashChanged();
}

bool MailClient::deleteIsPermanent() const
{
    return isTrashFolder() || (m_spamSkipTrash && isJunkFolder(m_selectedFolder));
}

void MailClient::setRefreshMinutes(int minutes)
{
    minutes = qBound(0, minutes, 24 * 60);
    if (m_refreshMinutes == minutes)
        return;
    m_refreshMinutes = minutes;
    appSettings().setValue(QStringLiteral("ui/refreshMinutes"), minutes);
    if (minutes > 0)
        m_pollTimer.start(minutes * 60 * 1000);
    else
        m_pollTimer.stop();
    Q_EMIT refreshMinutesChanged();
}

void MailClient::setDebugLogging(bool on)
{
    m_debugLogging = on;
    appSettings().setValue(QStringLiteral("ui/debugLogging"), on);
    applyLogFilterRules(on);
    Q_EMIT debugLoggingChanged();
}

namespace
{
/// Set by applyLogFilterRules(), read by the message handler in main.cpp.
/// A plain bool: written from main() before any thread exists and only ever
/// again from the GUI thread, read on whatever thread is logging.
bool g_consoleQuiet = true;
}

bool MailClient::consoleQuiet()
{
    return g_consoleQuiet;
}

void MailClient::applyLogFilterRules(bool on)
{
    // Rules, not a boolean check at each call site: disabled categories cost
    // nothing, and QT_LOGGING_RULES in the environment still wins for a
    // developer who wants the trace without touching the setting. Static, and
    // called at the top of main() as well: the PSL cache loads (and logs)
    // during construction, before the settings-driven call here could quiet
    // it.
    //
    // Quiet means quiet — for everyone. mailove's own categories were gated one
    // by one until the console showed it was a losing game: KIMAP warns about
    // sessions mailove itself closes and about keepalive lines no job owns, the
    // viewer's page chats through "js" (its CSP blocks arrive at *error*
    // severity, hence js.critical below), the PSL loader and wipe breadcrumbs
    // debug by default. So logging off blankets every category's debug and
    // info. Critical stays: something exceptional enough to be critical should
    // print even in quiet mode — except "js", where the severity is chosen by
    // the sender's HTML, not by anything being wrong with mailove. Logging on
    // lifts the blanket and turns the trace on.
    //
    // Warnings are the exception, and the reason is the log in Settings. A
    // rule that is off does not merely stop printing — the message is never
    // constructed, so nothing downstream can keep it either, and the log
    // someone opens after a failed sync would hold only whatever happened to
    // be critical. So warnings stay enabled in both modes and the message
    // handler decides whether the terminal sees them (consoleQuiet()). The
    // noise this readmits is bounded by the log's own 5000 lines, and it is
    // exactly the noise a bug report wants: what KIMAP said, in order.
    //
    // Two exemptions: mailove.migrate and mailove.maintenance. A cache migration runs once, on one
    // machine, holds the user in a modal for as long as it takes, and leaves
    // nothing behind to inspect afterwards — so "it hung on startup" is
    // undiagnosable without the trail, and asking the user to reproduce it with
    // logging on is asking for the one thing that cannot happen twice. It costs
    // a handful of lines per launch and none at all once the cache is current.
    // What the terminal shows. The categories themselves stay on (below), so
    // the in-memory log and the file keep receiving warnings whether or not
    // anyone asked for verbose output; this is the only thing that decides
    // whether they are also printed.
    g_consoleQuiet = !on;
    QLoggingCategory::setFilterRules(on ? QStringLiteral("mailove.trace.debug=true\n"
                                                         "mailove.psl.debug=true\n"
                                                         "mailove.wipe.debug=true\n"
                                                         "mailove.migrate.info=true\n"
                                                         "mailove.maintenance.info=true\n"
                                                         "mailove.unread.info=true\n"
                                                         "mailove.journal.info=true\n"
                                                         "mailove.spam.info=true\n"
                                                         "js.debug=true\n"
                                                         "js.info=true\n"
                                                         "js.warning=true\n"
                                                         "js.critical=true")
                                        : QStringLiteral("*.debug=false\n"
                                                         "*.info=false\n"
                                                         "mailove.migrate.info=true\n"
                                                         "mailove.migrate.warning=true\n"
                                                         "mailove.maintenance.info=true\n"
                                                         "mailove.unread.info=true\n"
                                                         "mailove.journal.info=true\n"
                                                         "mailove.journal.warning=true\n"
                                                         "mailove.spam.info=true\n"
                                                         "js.critical=false"));
}

void MailClient::setMaxBodyMB(int mb)
{
    mb = qBound(0, mb, 1024);
    if (m_maxBodyMB == mb)
        return;
    const bool raised = mb == 0 || mb > m_maxBodyMB;
    m_maxBodyMB = mb;
    appSettings().setValue(QStringLiteral("ui/maxBodyMB"), mb);
    if (raised) {
        // Messages refused under the old, smaller limit become eligible again.
        const int freed = m_store.unskipBodiesUpTo(qint64(mb) * 1024 * 1024);
        if (freed > 0) {
            invalidateMissingBodies();
            scheduleBackfill(1000);
        }
    }
    Q_EMIT maxBodyMBChanged();
}

void MailClient::setAuthVerification(bool on)
{
    if (m_authVerification == on)
        return;
    m_authVerification = on;
    m_verifier->setAuthVerification(on);
    appSettings().setValue(QStringLiteral("ui/authVerification"), on);

    // Take effect on what is already on screen rather than only on the next
    // message: switching this off is a privacy choice, and leaving a stale
    // verdict visible would misrepresent it as still being checked.
    if (m_reading) {
        m_reading->m_dkimStatus.clear();
        m_reading->m_dkimDetail.clear();
        m_reading->m_arcStatus.clear();
        m_reading->m_arcSealer.clear();
        m_reading->m_arcDetail.clear();
        m_reading->m_dkimTrusted = false;
        m_reading->m_dkimChecking = false;
        m_reading->m_authInfo.clear();
        Q_EMIT m_reading->dkimChanged();
        Q_EMIT m_reading->messageChanged();
        // Re-check the open message when switching back on; the header-derived
        // verdicts in the list heal on the next sync of each folder.
        if (on && m_reading->m_hasMessage)
            startDkimVerification(m_reading);
    }
    Q_EMIT authVerificationChanged();
}

void MailClient::setDateFormat(const QString &format)
{
    if (m_dateFormat == format || format.isEmpty())
        return;
    m_dateFormat = format;
    appSettings().setValue(QStringLiteral("ui/dateFormat"), format);
    m_messageModel.setDateFormat(format);
    Q_EMIT dateFormatChanged();
}

QVariantList MailClient::cachedFolderList(int index)
{
    bool local = false;
    const QString key = m_accounts.storedKeyAt(index, &local);
    if (key.isEmpty())
        return {};

    QVariantList out;
    const QSet<QString> collapsed = FolderModel::savedCollapsed(key);
    // The *other* trees' numbers. This is a second source of pills entirely —
    // the connected account draws from FolderModel::setUnreadCounts(), every
    // other account draws from here — and it is read straight out of
    // m_unreadByAccount, so a number the cache recount was not allowed to
    // overwrite (see the merge in the recount handler, which keeps the
    // server's figure for accounts in m_serverCountedAccounts) is shown
    // exactly as long as it sits in that map.
    const QHash<QString, int> unread = m_unreadByAccount.value(key);
    if (!unread.isEmpty()) {
        const QString shown = describeCounts(unread);
        // Rebuilt on every repaint of the pane; only worth a line when the
        // number it is about to draw has changed since the last one.
        if (m_lastCachedPills.value(key) != shown) {
            m_lastCachedPills.insert(key, shown);
            qCInfo(logUnread) << "pills <- remembered counts, cached tree of" << key << ":"
                              << shown
                              << (m_serverCountedAccounts.contains(key)
                                      ? "(the cache recount is not allowed to correct these)"
                                      : "(the cache recount may correct these)");
        }
    }
    QStringList boxes = m_store.cachedFolders(key);
    // Same repair as loadCachedFolderModel(), for an archive that is shown in
    // the pane but has not been switched to yet. Read-only here: the account
    // this is rendering is not the one the store is keyed to.
    if (local)
        boxes = sortedLocalFolders(boxes);
    // Rows of the WHOLE list up front: hasChildren must see the next row even
    // when a collapsed ancestor hides it from the output. Built the same way
    // the connected account's tree is — Gmail's namespace flattened included,
    // so an account draws the same whether or not it is the current one.
    const QList<FolderModel::Folder> rows = foldersFromPaths(boxes);

    // Which rows the collapse state hides, and — for the rows that stay — how
    // much unread is folded away underneath them. Same rule as
    // FolderModel::recomputeHiddenUnread(): a folded subfolder must not be
    // able to hide new mail from the parent that stands in for it.
    QList<bool> hidden(rows.size(), false);
    {
        int skip = -1;
        for (int i = 0; i < rows.size(); ++i) {
            const int level = rows.at(i).level;
            if (skip >= 0 && level > skip) {
                hidden[i] = true;
                continue;
            }
            skip = collapsed.contains(rows.at(i).mailBox) ? level : -1;
        }
    }
    QList<int> hiddenUnread(rows.size(), 0);
    for (int i = 0; i < rows.size(); ++i) {
        if (!hidden.at(i))
            continue;
        const int count = unread.value(rows.at(i).mailBox, 0);
        if (count == 0)
            continue;
        for (int j = i - 1, level = rows.at(i).level; j >= 0 && level > 0; --j) {
            if (rows.at(j).level < level) {
                level = rows.at(j).level;
                hiddenUnread[j] += count;
            }
        }
    }

    int skipDeeperThan = -1; // hide rows below a collapsed ancestor
    for (int i = 0; i < rows.size(); ++i) {
        const QString &mailBox = rows.at(i).mailBox;
        const int level = rows.at(i).level;
        if (skipDeeperThan >= 0 && level > skipDeeperThan)
            continue;
        const bool isCollapsed = collapsed.contains(mailBox);
        skipDeeperThan = isCollapsed ? level : -1;
        out.append(QVariantMap{
            {QStringLiteral("name"), rows.at(i).displayName},
            {QStringLiteral("mailBox"), mailBox},
            {QStringLiteral("level"), level},
            {QStringLiteral("hasChildren"),
             i + 1 < rows.size() && rows.at(i + 1).level > level},
            {QStringLiteral("expanded"), !isCollapsed},
            {QStringLiteral("unread"), unread.value(mailBox, 0)},
            {QStringLiteral("hiddenUnread"), hiddenUnread.at(i)},
        });
    }
    return out;
}

void MailClient::toggleCachedCollapsed(int index, const QString &mailBox)
{
    const QString key = m_accounts.storedKeyAt(index);
    if (key.isEmpty())
        return;
    FolderModel::toggleSavedCollapsed(key, mailBox);
    ++m_cachedFolderRevision;
    Q_EMIT cachedFoldersChanged();
}

void MailClient::openFolderInAccount(int index, const QString &mailBox)
{
    qCDebug(logTrace, "openFolderInAccount(%d, %s)  current=%d",
            index, qUtf8Printable(mailBox), currentAccount());
    if (index == currentAccount()) {
        openFolder(mailBox);
        return;
    }
    // The switch itself shows this folder's cache and opens it once the new
    // account's connection has listed its folders.
    switchAccountInternal(index, QString(), mailBox);
}

bool MailClient::hasAccount() const
{
    return m_acct.valid();
}

void MailClient::setSelectedFolder(const QString &folder)
{
    const bool changed = m_selectedFolder != folder;
    m_selectedFolder = folder;
    // The junk answer belongs to the folder being opened, so it is worked out
    // here — once, as the folder loads — rather than every time a menu asks.
    // Set from the new folder outright: a change must never leave the previous
    // folder's answer standing, so anything not known to be junk is not.
    m_selectedIsJunk = !folder.isEmpty() && isJunkFolderKey(folder);
    // A message left behind by a folder change was not read: its pending mark
    // goes with it.
    if (changed && m_markReadTimer)
        m_markReadTimer->stop();
    m_sync->setOpenFolder(folder);
    // The one place the open folder changes, so the one place that can say so.
    // Without this the properties bound to selectedFolderChanged — the "To"
    // column heading, the search scope, viewingDrafts — only refreshed when
    // something else happened to emit it later, which is why they changed a
    // moment after the folder did rather than with it. Emitted only on a real
    // change: the callers that already emit it do so after work this one has
    // no part in, and both firing on the same value is a re-evaluation for
    // nothing.
    if (changed) {
        Q_EMIT selectedFolderChanged();
        // incomingCount() is about the folder as much as about the journal, so
        // it goes stale on a folder change with nothing else to say so.
        Q_EMIT journalChanged();
    }
}

void MailClient::setSearchActive(bool active)
{
    m_searchActive = active;
    m_sync->setSearchActive(active);
}

void MailClient::loadAccount()
{
    m_accounts.migrate();
    loadAccountFields();

    // A local archive owns no secret — don't touch the keyring for it.
    if (m_acct.local) {
        m_accounts.markSecretReady();
        return;
    }

    // Pre-wallet builds kept the password base64-encoded in the config file.
    // Moving it into the wallet is what wipes it.
    QString legacy;
    if (m_accounts.takeLegacySecret(&legacy)) {
        m_accounts.setPassword(legacy);
        m_accounts.markSecretReady();
        m_accounts.writeSecretToWallet(m_acct);
        return;
    }
    m_accounts.readSecret(m_acct);
}

/// Reads the active account's config fields (no password) from the store.
void MailClient::loadAccountFields()
{
    m_acct = m_accounts.loadFields();
    // Imported archive mail is never verified: the DNS keys its signatures
    // were made against are long gone.
    m_verifier->setArchiveAccount(m_acct.local);
    // Per-account, and only the account's own LIST may set it. Carrying the
    // previous account's delimiter over meant every path split the wrong way —
    // a '.' server followed by an archive turned "mail.example.com/Inbox" into
    // a leaf of "com/Inbox", and a rename then wrote that to disk.
    m_folderSeparator = {};
}

QString MailClient::oauthWalletKey() const
{
    return AccountStore::oauthWalletKeyFor(m_acct.user, m_acct.host);
}

QStringList MailClient::accountNames() const
{
    return m_accounts.names();
}

QVariantMap MailClient::accountDetails(int index) const
{
    return m_accounts.details(index);
}

void MailClient::saveAccountDetails(int index, const QVariantMap &d)
{
    const AccountStore::SaveResult saved = m_accounts.saveDetails(index, d);

    // Reconnecting is the right answer to a changed server, a new password or
    // a different account — and the wrong one to a changed signature, which
    // used to cost a full teardown and dial (and, on Gmail, a connection out
    // of a small budget) for a settings write that no session depends on.
    // A save while nothing is connected still dials: that is how a failed
    // connection is retried.
    const bool needsSession = !saved.existed || saved.index != currentAccount()
        || !connected() || saved.sessionChanged
        || (saved.authType == 0 && !saved.password.isEmpty());
    if (needsSession) {
        switchAccountInternal(saved.index,
                              saved.authType == 0 ? saved.password : QString());
        return;
    }
    // Same session, new preferences: take the fields the composer reads from
    // the settings just written. Deliberately not loadAccountFields(), which
    // drops the OAuth tokens this still-live session is using.
    m_acct.displayName = saved.displayName;
    m_acct.organization = saved.organization;
    m_acct.signature = saved.signature;
    m_acct.htmlMail = saved.htmlMail;
    Q_EMIT accountChanged();
    Q_EMIT accountsChanged();
}

void MailClient::saveAccountPrefs(int index, const QVariantMap &d)
{
    const QVariantMap account = m_accounts.savePrefs(index, d);
    if (account.isEmpty())
        return; // unknown index, or nothing actually changed

    // The OpenPGP settings are read from QSettings at send time, so they are
    // already live; these four are cached and have to be told.
    if (index == currentAccount()) {
        m_acct.displayName = account.value(QStringLiteral("displayName")).toString();
        m_acct.organization = account.value(QStringLiteral("organization")).toString();
        m_acct.signature = account.value(QStringLiteral("signature")).toString();
        m_acct.htmlMail = account.value(QStringLiteral("htmlMail"), true).toBool();
        Q_EMIT accountChanged();
    }
    Q_EMIT accountsChanged();
}

void MailClient::removeAccount(int index)
{
    // Read before the removal, which is what makes the key unobtainable.
    const QString goingKey = m_accounts.storedKeyAt(index);
    const int left = m_accounts.remove(index);
    if (left < 0)
        return;
    // Queued changes name mail of an account that no longer exists, and there
    // is nothing left to roll them back onto — the cached rows go with the
    // account. Left behind they would be replayed against whichever account
    // reused the key, or sit in the failed list forever.
    if (!goingKey.isEmpty()) {
        if (m_bulkAccount == goingKey) {
            endBulkLeg(tr("the account was removed"));
            m_bulkBatch = 0;
            m_bulkAccount.clear();
            refreshBulkProgress();
        }
        m_store.dropAccountJournal(goingKey);
        m_store.dropAccountOutbox(goingKey);
        refreshJournalCounts();
        refreshOutboxCount();
    }

    if (left == 0) {
        teardownSession();
        m_folderModel.setFolders({});
        m_messageModel.clear();
        m_acct = AccountConfig();
        Q_EMIT accountChanged();
        Q_EMIT accountsChanged();
        return;
    }
    switchAccountInternal(qMin(currentAccount(), left - 1), QString());
}

void MailClient::moveAccount(int from, int to)
{
    if (!m_accounts.move(from, to))
        return;

    // Order is presentation only: nothing keyed on an account (wallet entry,
    // message cache) uses its position, so no session teardown is needed. The
    // stored current-account index does, though — it has to follow the account
    // it pointed at, or a reorder would silently switch accounts.
    int current = m_accounts.currentIndex();
    if (current == from)
        current = to;
    else if (from < current && current <= to)
        --current;
    else if (to <= current && current < from)
        ++current;
    m_accounts.setCurrentIndex(current);
    Q_EMIT accountsChanged();
}

// --- Thunderbird import ---------------------------------------------------

// The body-text extractor lives with the viewer code below; the importer
// reuses it so imported mail is searchable exactly like fetched mail.
static QString indexTextFor(KMime::Message *msg);

/// One mbox file found under the import root, and the mailbox it becomes.
struct MboxSource {
    QString filePath;
    QString mailBox;
};

/// True for a file that holds Thunderbird mbox mail. The ".msf" index next to
/// it is the strong signal; without one, accept a file that begins like an
/// mbox. Everything else Thunderbird keeps next to its mail — indexes, filter
/// rules, junk training data — is ruled out by suffix first.
static bool looksLikeMbox(const QFileInfo &info)
{
    static const QStringList kNoise = {
        QStringLiteral("msf"),    QStringLiteral("dat"),  QStringLiteral("html"),
        QStringLiteral("sqlite"), QStringLiteral("json")};
    if (!info.isFile() || kNoise.contains(info.suffix().toLower()))
        return false;
    if (QFileInfo::exists(info.filePath() + QLatin1String(".msf")))
        return true;
    QFile f(info.filePath());
    return f.open(QIODevice::ReadOnly) && f.read(5) == "From ";
}

/// Collects every mbox under \a dir, depth first. Thunderbird materialises
/// the folder hierarchy as "<name>" (the mail) plus "<name>.sbd/" (the
/// children), so stripping ".sbd" recovers the mailbox path.
static void collectMboxFiles(const QDir &dir, const QString &prefix, QList<MboxSource> *out)
{
    const auto entries =
        dir.entryInfoList(QDir::Files | QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);
    for (const QFileInfo &info : entries) {
        if (info.isDir()) {
            QString name = info.fileName();
            if (name.endsWith(QLatin1String(".sbd")))
                name.chop(4);
            if (name.isEmpty())
                continue;
            collectMboxFiles(QDir(info.filePath()),
                             prefix.isEmpty() ? name : prefix + QLatin1Char('/') + name, out);
        } else if (looksLikeMbox(info)) {
            out->append({info.filePath(), prefix.isEmpty()
                                              ? info.fileName()
                                              : prefix + QLatin1Char('/') + info.fileName()});
        }
    }
}

/// Depth-first order with parents directly above their children — the sidebar
/// derives the tree from row order, so "Inbox" must sit immediately before
/// "Inbox/Work". Imported paths are always built with '/'.
static void sortMailboxTree(QList<MboxSource> *sources)
{
    std::sort(sources->begin(), sources->end(), [](const MboxSource &a, const MboxSource &b) {
        return mailBoxPathLess(a.mailBox, b.mailBox, QLatin1Char('/'));
    });
}

/// True for a real mbox From_ separator. Starting with "From " is not enough:
/// Thunderbird does not always quote body paragraphs that begin with "From ",
/// so the line must also end the way every writer's From_ line does — in a
/// ctime-style timestamp ("Thu Jan 01 10:00:00 2015", sender optional).
static bool isMboxSeparator(const QByteArray &line)
{
    if (!line.startsWith("From "))
        return false;
    static const QRegularExpression kFromLine(QStringLiteral(
        "^From (?:\\S+ )?\\w{3} \\w{3} [ \\d]?\\d \\d{1,2}:\\d\\d(?::\\d\\d)? \\d{4}"));
    return kFromLine.match(QString::fromLatin1(line)).hasMatch();
}

/// Streams \a path message by message: the classic mbox rule, a From_ line
/// right after a blank line (or at file start) begins a new message.
/// Returns false when the callback asked to stop.
static bool forEachMboxMessage(const QString &path, const std::function<bool(QByteArray &&)> &fn)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly))
        return true; // unreadable: nothing to deliver, but not a stop
    QByteArray current;
    bool prevBlank = true;
    while (!f.atEnd()) {
        const QByteArray line = f.readLine();
        if (prevBlank && isMboxSeparator(line)) {
            if (!current.isEmpty() && !fn(std::move(current)))
                return false;
            current = QByteArray(); // the separator line is not part of the message
        } else {
            current += line;
        }
        prevBlank = line == "\n" || line == "\r\n";
    }
    if (!current.isEmpty() && !fn(std::move(current)))
        return false;
    return true;
}

void MailClient::importThunderbird(const QUrl &dir)
{
    if (m_importThread) {
        Q_EMIT errorOccurred(tr("An import is already running."));
        return;
    }
    const QString path = dir.isLocalFile() ? dir.toLocalFile() : dir.toString();
    if (!QFileInfo(path).isDir()) {
        Q_EMIT importFinished(false, tr("Not a folder: %1").arg(path));
        return;
    }

    // The account appears in the pane right away, named after the profile
    // folder; its folder list fills in when the worker finishes. It is an
    // ordinary account in every visible way — the "local" flag that keeps it
    // from ever connecting stays out of sight.
    QString name = QDir(path).dirName();
    if (name.endsWith(QLatin1String(".sbd")))
        name.chop(4);
    if (name.isEmpty())
        name = tr("Imported mail");
    const QList<QVariantMap> accounts = m_accounts.all();
    // A second import of the same profile gets its own account and its own
    // storage key — never silently merged into the first one's cache.
    QStringList takenNames, takenKeys;
    for (const QVariantMap &a : std::as_const(accounts)) {
        takenNames << a.value(QStringLiteral("user")).toString();
        takenKeys << a.value(QStringLiteral("cacheKey")).toString();
    }
    QString unique = name;
    for (int n = 2; takenNames.contains(unique)
                    || takenKeys.contains(QStringLiteral("import:") + unique);
         ++n)
        unique = name + QStringLiteral(" (%1)").arg(n);
    const QString storeKey = QStringLiteral("import:") + unique;

    QVariantMap account;
    account.insert(QStringLiteral("user"), unique);
    account.insert(QStringLiteral("local"), true);
    account.insert(QStringLiteral("cacheKey"), storeKey);
    m_accounts.append(account);
    Q_EMIT accountsChanged();

    setStatus(tr("Importing %1").arg(unique));
    const bool fts = m_store.ftsAvailable();
    m_importStop.storeRelaxed(0);
    m_importThread = QThread::create([this, path, storeKey, unique, fts] {
        QSqlDatabase db = MailStore::openWorkerConnection(QStringLiteral("mailstore-import"));
        QList<MboxSource> sources;
        if (db.isOpen()) {
            collectMboxFiles(QDir(path), QString(), &sources);
            sortMailboxTree(&sources);
        }
        QStringList folders;
        qint64 total = 0;
        bool stopped = false;
        for (const MboxSource &src : std::as_const(sources)) {
            if (m_importStop.loadRelaxed()) {
                stopped = true;
                break;
            }
            folders.append(src.mailBox);
            const QString scoped = storeKey + QChar(0x1f) + src.mailBox;
            // For the rare message without a Date header: the mbox's own
            // timestamp beats 1970 (and keeps the row out of ghost territory).
            const QDateTime fallbackDate = QFileInfo(src.filePath).lastModified();
            qint64 uid = 0;
            // An archive's Sent mailbox is mail that was sent, so its To/Cc
            // belong in the compose autocompletion exactly as a synced Sent
            // folder's do — recorded per message here, at import time, rather
            // than by a sweep over the folder afterwards.
            static const QStringList sentNames = {
                QStringLiteral("sent"), QStringLiteral("sent messages"),
                QStringLiteral("sent items"), QStringLiteral("sent mail")};
            const bool isSent =
                sentNames.contains(src.mailBox.section(QChar(u'/'), -1).toLower());
            QList<MessageListModel::Header> headers;
            QList<MailStore::BodyWrite> bodies;
            QList<MailStore::SentRecipient> recipients;
            auto flush = [&] {
                MailStore::storeHeadersOn(db, scoped, headers, fts);
                MailStore::writeBodiesOn(db, bodies);
                MailStore::addSentRecipientsOn(db, storeKey, scoped, recipients);
                headers.clear();
                bodies.clear();
                recipients.clear();
            };
            const bool completed = forEachMboxMessage(src.filePath, [&](QByteArray &&raw) {
                if (m_importStop.loadRelaxed())
                    return false;
                KMime::Message msg;
                msg.setContent(KMime::CRLFtoLF(raw));
                msg.parse();
                // Thunderbird's own flags travel inside the message: bit 0x1
                // is read, 0x8 is "deleted, not compacted yet" — not mail.
                const auto *status = msg.headerByType("X-Mozilla-Status");
                const uint flags =
                    status ? status->asUnicodeString().trimmed().toUInt(nullptr, 16) : 0;
                if (flags & 0x0008)
                    return true;
                MessageListModel::Header h;
                h.uid = ++uid;
                if (const auto *subject = std::as_const(msg).subject()) {
                    h.subject = MimeUtils::repairedHeaderText(
                        &msg, "Subject", subject->asUnicodeString());
                }
                if (const auto *from = std::as_const(msg).from()) {
                    h.from = MimeUtils::repairedHeaderText(&msg, "From",
                                                           from->asUnicodeString());
                }
                if (const auto *date = std::as_const(msg).date())
                    h.date = date->dateTime();
                if (!h.date.isValid())
                    h.date = fallbackDate;
                if (const auto *mid = std::as_const(msg).messageID(); mid && !mid->isEmpty())
                    h.msgid = QString::fromLatin1(mid->identifier());
                // Without Thunderbird flags everything counts as read — an
                // archive must not arrive as ten years of unread badges.
                h.seen = status ? (flags & 0x0001) : true;
                h.attachKind = MailStore::headIndicatesAttachment(msg.head())
                    ? MessageListModel::GenericAttachment
                    : MessageListModel::NoAttachment;
                h.crypto = PgpMime::storedKind(PgpMime::kindFromHead(msg.head()));
                // Deliberately no authInfo and no suspicious flag: imported
                // mail is never validated (SPF/DKIM verdicts from another
                // client's era would only produce noise).
                MailStore::BodyWrite w;
                w.scopedFolder = scoped;
                w.uid = h.uid;
                w.indexText = indexTextFor(&msg);
                w.parts = MimeUtils::stripAttachments(&msg);
                if (!w.parts.isEmpty()) {
                    msg.assemble();
                    w.raw = msg.encodedContent();
                } else {
                    w.raw = raw;
                }
                if (isSent) {
                    // Read before the parts are stripped above? No need: To/Cc
                    // are headers, and stripping only touches the body.
                    const auto note = [&](const auto *header) {
                        if (!header)
                            return;
                        const auto mailboxes = header->mailboxes();
                        for (const auto &mb : mailboxes) {
                            recipients.append({h.uid, QString::fromLatin1(mb.address()),
                                               mb.hasName() ? mb.name() : QString()});
                        }
                    };
                    note(std::as_const(msg).to());
                    note(std::as_const(msg).cc());
                }
                headers.append(h);
                bodies.append(std::move(w));
                ++total;
                if (headers.size() >= 50) {
                    flush();
                    QMetaObject::invokeMethod(
                        this,
                        [this, unique, total] {
                            setStatus(tr("Importing %1 - %2 messages").arg(unique).arg(total));
                        },
                        Qt::QueuedConnection);
                }
                return true;
            });
            flush();
            if (!completed) {
                stopped = true;
                break;
            }
        }
        if (db.isOpen())
            db.close();
        QSqlDatabase::removeDatabase(QStringLiteral("mailstore-import"));

        QMetaObject::invokeMethod(
            this,
            [this, storeKey, folders, total, unique, stopped] {
                if (folders.isEmpty()) {
                    // Nothing found: take the just-created account back out
                    // rather than leaving an empty shell in the pane.
                    m_accounts.removeByCacheKey(storeKey);
                    Q_EMIT accountsChanged();
                    setStatus({});
                    Q_EMIT importFinished(false, tr("No Thunderbird mail found in that folder."));
                    return;
                }
                m_store.storeFolders(storeKey, folders);
                ++m_cachedFolderRevision;
                Q_EMIT cachedFoldersChanged();
                Q_EMIT accountsChanged();
                // On a fresh install the pane is already "on" the imported
                // slot (currentAccount 0), but nothing ever loaded it — switch
                // for real so the archive appears without a restart.
                {
                    const int slot = m_accounts.indexOfCacheKey(storeKey);
                    if (slot >= 0 && slot == currentAccount())
                        switchAccountInternal(slot, QString(), folders.first());
                }
                if (stopped) {
                    setStatus(tr("Import interrupted"));
                    Q_EMIT importFinished(false,
                                          tr("Import of %1 was interrupted - what was already "
                                             "imported is browsable.")
                                              .arg(unique));
                    return;
                }
                setStatus(tr("Imported %1 - %2 in %3")
                              .arg(unique)
                              .arg(countNoun(total, "message", "messages"))
                              .arg(countNoun(folders.size(), "folder", "folders")));
                Q_EMIT importFinished(true,
                                      tr("Imported %1: %2 in %3.")
                                          .arg(unique)
                                          .arg(countNoun(total, "message", "messages"))
                                          .arg(countNoun(folders.size(), "folder", "folders")));
            },
            Qt::QueuedConnection);
    });
    connect(m_importThread, &QThread::finished, this, [this] {
        m_importThread->deleteLater();
        m_importThread = nullptr;
    });
    // Priority goes to start(); setPriority() before it only warns.
    m_importThread->start(QThread::LowPriority);
}

void MailClient::switchAccount(int index)
{
    switchAccountInternal(index, QString());
}

void MailClient::switchAccountInternal(int index, const QString &sessionPassword,
                                       const QString &targetFolder)
{
    qCDebug(logTrace, "switchAccountInternal(%d)  pendingWas=%s",
            index, qUtf8Printable(m_pendingFolder));
    // Phase timing, on the same terms as the startup phases: five timestamps,
    // and a line only when the switch was slow enough for the stall detector
    // in main() to have complained about it. A switch that freezes the window
    // for seconds is otherwise a warning with no subject — this says which
    // call it was rather than that one of them was.
    QElapsedTimer switchTimer;
    switchTimer.start();
    qint64 tTeardown = 0;
    qint64 tFolders = 0;
    qint64 tHeaders = 0;
    qint64 tSecret = 0;

    m_accounts.setCurrentIndex(index);

    // Set the destination before anything is torn down, so no observer ever
    // sees a blank selection: the sidebar highlight binds to it, and a moment
    // of "" made it fall back to row 0 — INBOX — mid-switch.
    setSelectedFolder(targetFolder.isEmpty() ? QStringLiteral("INBOX") : targetFolder);
    m_pendingFolder = targetFolder;
    Q_EMIT selectedFolderChanged();

    // Special-use folders belong to the account that advertised them. They are
    // re-detected by the next listFolders(), but until then a stale path would
    // point "Save as draft" (or the Sent copy) at the previous account's
    // mailbox — which the new connection may not even have.
    m_sentFolder.clear();
    m_draftsFolder.clear();
    m_allMailFolder.clear();
    Q_EMIT draftsFolderChanged();

    teardownSession();
    tTeardown = switchTimer.elapsed();
    m_folderModel.setFolders({});
    m_messageModel.clear();
    m_attachCounted.clear(); // uids belong to the account being left
    // And the reading pane with it — the same reason openFolder() does it, and
    // a stronger one: what is in the pane belongs to the account being left.
    // The list below auto-selects the switched-to account's top row, but its
    // body is often not cached and the session was just torn down, so the fetch
    // that follows bails out without presenting anything — leaving the previous
    // account's mail on screen under this account's selected row.
    m_reading->clear();
    setSearchActive(false);
    m_sync->resetFolderCursor();
    // The journal is per account and stays on disk; only the in-flight guard
    // belongs to the connection just torn down. A reply that arrives for the
    // old account after this is recognised as stale by its id.
    m_journalBusy = false;
    m_journalInFlight = 0;
    // Same for the outbox — with one difference: a row mid-send when the
    // connection was torn down is ambiguous the same way a crash is, so it
    // fails with the same note rather than being deferred into a resend.
    if (m_outboxInFlight)
        m_store.recordOutboxFailure(
            m_outboxInFlight,
            tr("Interrupted while sending - it may already have been sent"), 0, true);
    m_outboxBusy = false;
    m_outboxInFlight = 0;
    setUndoableSend(0, 0); // the row belongs to the account being left
    m_outboxTimer.stop();
    // The bulk leg is deliberately not touched: it has its own connection and
    // its own credentials, and the whole point is that the batch keeps going
    // while the user reads mail in another account.

    loadAccountFields();
    m_folderModel.setAccountKey(accountKey());
    m_store.setAccountKey(accountKey());
    // The switched-to account has its own queue, which may be neither empty
    // nor the same size as the one just left.
    refreshJournalCounts();
    refreshOutboxCount();
    // The switched-to account's sidebar and the target folder come straight
    // from cache; the network refresh merges into them once connected.
    loadCachedFolderModel();
    tFolders = switchTimer.elapsed();
    // Cached contents of the folder being opened — not INBOX's, which is what
    // made the message list show INBOX until the server's folder list arrived.
    const auto cached = m_store.cachedHeaders(m_selectedFolder);
    updatePageAnchor(cached);
    m_messageModel.setHeaders(cached);
    tHeaders = switchTimer.elapsed();
    if (m_acct.local) {
        // A local archive has no server and no secret — don't touch the
        // keyring, and never try to connect. The cache shown above is all
        // there is, and that is the point.
        m_accounts.setSessionSecret(QString());
    } else if (!sessionPassword.isEmpty()) {
        m_accounts.setSessionSecret(sessionPassword);
    } else {
        m_accounts.readSecret(m_acct);
    }

    tSecret = switchTimer.elapsed();
    if (switchTimer.elapsed() > 500) {
        qCWarning(logTrace,
                  "account switch took %lldms: teardown=%lld folders=%lld headers=%lld "
                  "secret=%lld rest=%lld",
                  switchTimer.elapsed(), tTeardown, tFolders - tTeardown,
                  tHeaders - tFolders, tSecret - tHeaders,
                  switchTimer.elapsed() - tSecret);
    }

    Q_EMIT accountChanged();
    Q_EMIT accountsChanged();

    if (m_acct.local) {
        setStatus(tr("%1 - %2 messages")
                      .arg(m_selectedFolder)
                      .arg(m_store.cachedHeaderCount(m_selectedFolder)));
        return;
    }
    if (!hasAccount())
        return;
    if (m_accounts.secretReady())
        connectAccount();
    else
        m_connectWhenReady = true;
}

/// The "<id>" tokens in \a raw, space-joined, at most the last \a max of them.
/// Everything that is not a bracketed id — line breaks above all — is dropped.
static QByteArray cleanMessageIds(const QString &raw, int max)
{
    static const QRegularExpression idRe(QStringLiteral("<[^<>\\s]+>"));
    QList<QByteArray> ids;
    for (auto it = idRe.globalMatch(raw); it.hasNext();) {
        const QByteArray id = it.next().captured(0).toLatin1();
        if (!ids.contains(id))
            ids.append(id);
    }
    // The oldest ancestors go first when a thread is longer than is worth
    // carrying; the recent ones are what a client threads by.
    while (ids.size() > max)
        ids.removeFirst();
    return ids.join(' ');
}

/// The threading headers \a msg carries, in the shape sendMail() takes them
/// back: what a reply to nothing in particular is reopened with.
static void threadHeadersOf(const KMime::Message *msg, QVariantMap *out)
{
    const auto *irt = msg->inReplyTo();
    const auto *refs = msg->references();
    out->insert(QStringLiteral("inReplyTo"),
                irt ? QString::fromLatin1(irt->as7BitString()) : QString());
    out->insert(QStringLiteral("references"),
                refs ? QString::fromLatin1(refs->as7BitString()) : QString());
}

/// The MIME construction shared by sendMail() and saveDraft(). \a strict is
/// what separates them: sending refuses a malformed recipient, while a draft
/// is saved from whatever is on screen — including an address halfway through
/// being typed — so it keeps the text as-is rather than throwing the draft away.
std::shared_ptr<KMime::Message> MailClient::composeMessage(
    const QString &to, const QString &cc, const QString &bcc, const QString &subject,
    const QString &html, const QList<QUrl> &attachments, bool strict,
    QStringList *toOut, QStringList *ccOut, QStringList *bccOut,
    const QString &inReplyTo, const QString &references)
{
    // Defense against header/SMTP-command injection: no CR/LF survives into a
    // header. Everything past that is KMime's RFC 5322 address parser rather
    // than a pattern of our own — it splits the list on the commas that
    // actually separate addresses, keeps "Display Name <addr>" together
    // (including a comma inside a quoted display name), and rejects what is
    // not an address at all. \a hdr is filled with what was typed, display
    // names and their encoding included; the returned bare addresses are what
    // the SMTP envelope and the PGP key lookup want, since neither has any use
    // for a display name.
    static const QRegularExpression crlfRe(QStringLiteral("[\\r\\n]"));
    auto msg = std::make_shared<KMime::Message>();
    auto parseAddresses = [this, strict, &msg](QString raw,
                                               KMime::Headers::Generics::AddressList *hdr,
                                               const char *headerName, bool *ok) -> QStringList {
        raw.remove(crlfRe);
        raw = raw.trimmed();
        *ok = true;
        QStringList out;
        if (raw.isEmpty())
            return out;
        // Two steps because they answer two questions. parseAddressList says
        // whether the whole list is well-formed — it returns false on a
        // half-typed "john" where the header parse would just quietly drop it,
        // which is the difference between refusing to send and sending to
        // fewer people than the user typed.
        const QByteArray bytes = raw.toUtf8();
        const char *cursor = bytes.constData();
        QList<KMime::Types::Address> parsed;
        if (!KMime::HeaderParsing::parseAddressList(cursor, cursor + bytes.size(), parsed)) {
            if (strict) {
                Q_EMIT sendFailed(tr("Invalid recipient address: %1").arg(raw));
                *ok = false;
                return {};
            }
            // A draft is saved from whatever is on screen, an address halfway
            // through being typed included. An address header will not hold
            // text that is not an address, so the draft keeps it as an
            // unstructured one — losing what the user typed is the one thing a
            // draft must not do.
            auto literal = std::make_unique<KMime::Headers::Generic>(headerName);
            literal->fromUnicodeString(raw);
            msg->setHeader(std::move(literal));
            return out;
        }
        // The header parse is the one that gets used, because unlike the raw
        // byte parse above it knows the text is UTF-8 and encodes a non-ASCII
        // display name accordingly instead of mangling it into latin1.
        hdr->fromUnicodeString(raw);
        for (const KMime::Types::Mailbox &mb : hdr->mailboxes()) {
            if (mb.hasAddress())
                out.append(QString::fromUtf8(mb.address()));
        }
        return out;
    };

    bool ok = false;
    const QStringList toList = parseAddresses(to, msg->to(), "To", &ok);
    if (!ok)
        return {};
    const QStringList ccList = parseAddresses(cc, msg->cc(), "Cc", &ok);
    if (!ok)
        return {};
    // Bcc never rides along on a message being sent — hiding those recipients
    // is the whole point, and the envelope is what carries them. A draft is
    // the opposite case: it is not being delivered, and a Bcc left out of the
    // header would be gone when the draft is reopened.
    KMime::Headers::Bcc envelopeOnlyBcc;
    const QStringList bccList = parseAddresses(
        bcc, strict ? &envelopeOnlyBcc : msg->bcc(), "Bcc", &ok);
    if (!ok)
        return {};
    if (toOut)
        *toOut = toList;
    if (ccOut)
        *ccOut = ccList;
    if (bccOut)
        *bccOut = bccList;
    QString cleanSubject = subject;
    cleanSubject.remove(crlfRe);

    // --- Build the MIME message ---
    const QString fromAddr = ownAddress();

    // Built as a Mailbox rather than a "Name <addr>" string so KMime does the
    // quoting and RFC 2047 encoding — a display name may hold a comma, a
    // quote, or non-ASCII, none of which survive naive concatenation.
    KMime::Types::Mailbox fromMailbox;
    fromMailbox.setAddress(fromAddr.toUtf8());
    if (!m_acct.displayName.isEmpty())
        fromMailbox.setName(m_acct.displayName);
    msg->from()->addAddress(fromMailbox);
    // Organization is optional, and an empty one is not a header worth
    // sending — recipients would see a blank field rather than nothing.
    if (!m_acct.organization.isEmpty()) {
        auto org = std::make_unique<KMime::Headers::Generic>("Organization");
        org->fromUnicodeString(m_acct.organization);
        msg->setHeader(std::move(org));
    }
    msg->subject()->fromUnicodeString(cleanSubject);
    msg->date()->setDateTime(QDateTime::currentDateTime());
    // The SMTP host when there is one, the sender's own domain otherwise: a
    // JMAP account has no SMTP host, and an empty domain here would generate a
    // Message-ID that no receiver can attribute to anything.
    const QString idDomain = !m_acct.smtpHost.isEmpty()
        ? m_acct.smtpHost
        : fromAddr.section(QLatin1Char('@'), 1);
    msg->messageID()->generate(idDomain.toUtf8());
    msg->userAgent()->fromUnicodeString(
        QStringLiteral("mailove/" MAILOVE_VERSION " (https://github.com/nekromoff/mailove)"));
    // What this answers. Only well-formed <id> tokens are written — the values
    // come back from the composer, and a header is no place for anything else.
    if (const QByteArray ids = cleanMessageIds(inReplyTo, 1); !ids.isEmpty())
        msg->inReplyTo()->from7BitString(ids);
    if (const QByteArray ids = cleanMessageIds(references, 30); !ids.isEmpty())
        msg->references()->from7BitString(ids);

    // Images pasted into the body are local files while the composer is open —
    // that is the only kind of reference a QTextDocument renders. They travel
    // as parts of their own, referenced by cid:, so this happens before the
    // body parts are built: the HTML that goes into the message is the
    // rewritten one.
    QString bodyHtml = html;
    // An image whose file is gone (a scratch file cleaned up under an open
    // composer, or a stray reference that slipped in) is dropped with a log
    // line rather than holding the whole message hostage.
    if (const int n = MimeUtils::dropFileImages(
            bodyHtml, [](const QString &path) { return !QFileInfo(path).isReadable(); })) {
        qCWarning(logTrace, "compose: dropped %d image(s) whose local file is unreadable", n);
    }
    const QList<MimeUtils::InlineImage> inlineImages =
        MimeUtils::takeInlineImages(bodyHtml, fromAddr.section(QLatin1Char('@'), 1));
    struct ImagePart {
        QByteArray data;
        QByteArray mimeType;
        QString name;
        QByteArray cid;
    };
    QList<ImagePart> imageParts;
    {
        QMimeDatabase mimeDb;
        for (const MimeUtils::InlineImage &image : inlineImages) {
            QFile file(image.path);
            if (!file.open(QIODevice::ReadOnly)) {
                // Only reachable if the scratch file went out from under the
                // composer; sending the message without it would deliver a
                // broken-image icon and no way to tell what was lost.
                Q_EMIT sendFailed(tr("Could not read the pasted image %1.").arg(image.path));
                return {};
            }
            imageParts.append({file.readAll(),
                               mimeDb.mimeTypeForFile(image.path).name().toUtf8(),
                               QFileInfo(file).fileName(), image.contentId});
        }
    }

    // Link targets kept — a recipient reading the text alternative must not
    // lose where "click here" pointed; toPlainText() would drop every href.
    QString plain = MimeUtils::plainTextWithLinks(bodyHtml);
    // The object-replacement characters are where the images sat: a stand-in
    // the layout needs and the plain-text alternative has no use for.
    plain.remove(QChar::ObjectReplacementCharacter);
    // What a recipient's text-mode client shows — same blank-line cap as
    // every text rendering of ours.
    plain = MimeUtils::condenseBlankLines(plain);

    auto makeTextPart = [&plain]() {
        auto part = std::make_unique<KMime::Content>();
        part->contentType()->setMimeType("text/plain");
        part->contentType()->setCharset("utf-8");
        part->contentTransferEncoding()->setEncoding(KMime::Headers::CEquPr);
        part->fromUnicodeString(plain);
        return part;
    };
    auto makeHtmlPart = [&bodyHtml]() {
        auto part = std::make_unique<KMime::Content>();
        part->contentType()->setMimeType("text/html");
        part->contentType()->setCharset("utf-8");
        part->contentTransferEncoding()->setEncoding(KMime::Headers::CEquPr);
        part->fromUnicodeString(bodyHtml);
        return part;
    };
    // \a referenced tells the two jobs an image part can have apart: one the
    // body points at by cid: (inline, shown where it was pasted), and one that
    // is simply along for the ride because a plain-text message cannot point
    // at anything.
    auto makeImagePart = [](const ImagePart &image, bool referenced) {
        auto part = std::make_unique<KMime::Content>();
        part->contentType()->setMimeType(image.mimeType);
        part->contentType()->setName(image.name);
        if (referenced) {
            part->contentID()->setIdentifier(image.cid);
            part->contentDisposition()->setDisposition(KMime::Headers::CDinline);
        } else {
            part->contentDisposition()->setDisposition(KMime::Headers::CDattachment);
        }
        part->contentDisposition()->setFilename(image.name);
        part->contentTransferEncoding()->setEncoding(KMime::Headers::CEbase64);
        part->setBody(image.data);
        return part;
    };
    // Both fill a node rather than returning one, because the same structure
    // is built at the top level and one level down, and only the caller knows
    // which. text + html: receiving clients pick their format.
    auto fillAlternative = [&](KMime::Content *into) {
        into->contentType()->setMimeType("multipart/alternative");
        into->contentType()->setBoundary(KMime::multiPartBoundary());
        into->appendContent(makeTextPart());
        into->appendContent(makeHtmlPart());
    };
    // multipart/related is what makes a cid: reference resolvable: the body and
    // the images it points at, in one part that says they belong together.
    auto fillRelated = [&](KMime::Content *into) {
        into->contentType()->setMimeType("multipart/related");
        into->contentType()->setBoundary(KMime::multiPartBoundary());
        // RFC 2387: which of the parts inside is the document. Without it a
        // client has to guess, and some guess the first image.
        into->contentType()->setParameter("type", QStringLiteral("multipart/alternative"));
        auto alternative = std::make_unique<KMime::Content>();
        fillAlternative(alternative.get());
        into->appendContent(std::move(alternative));
        for (const ImagePart &image : imageParts)
            into->appendContent(makeImagePart(image, true));
    };

    // Only an HTML body can reference an image; a plain-text account sends
    // what was pasted as attachments instead — which is also why such a
    // message has something to mix in even with nothing formally attached.
    const bool related = m_acct.htmlMail && !imageParts.isEmpty();
    const bool imagesAsAttachments = !m_acct.htmlMail && !imageParts.isEmpty();

    // The outer type says what the message actually is. A multipart/mixed
    // wrapper around nothing but the body is what makes mail clients (this one
    // included — see MailStore::headIndicatesAttachment) show a paperclip on a
    // message that carries no attachment, so it is only built when there is
    // something to mix in.
    const bool mixed = !attachments.isEmpty() || imagesAsAttachments;
    if (mixed) {
        msg->contentType()->setMimeType("multipart/mixed");
        msg->contentType()->setBoundary(KMime::multiPartBoundary());
        if (related) {
            auto body = std::make_unique<KMime::Content>();
            fillRelated(body.get());
            msg->appendContent(std::move(body));
        } else if (m_acct.htmlMail) {
            auto alternative = std::make_unique<KMime::Content>();
            fillAlternative(alternative.get());
            msg->appendContent(std::move(alternative));
        } else {
            msg->appendContent(makeTextPart());
            for (const ImagePart &image : imageParts)
                msg->appendContent(makeImagePart(image, false));
        }
    } else if (related) {
        // Nothing attached: the body and its images are the whole message, so
        // they sit at the top level instead of inside a wrapper.
        fillRelated(msg.get());
    } else if (m_acct.htmlMail) {
        fillAlternative(msg.get());
    } else {
        // Plain-text-only account, nothing attached: a plain text/plain
        // message, no multipart machinery at all.
        msg->contentType()->setMimeType("text/plain");
        msg->contentType()->setCharset("utf-8");
        msg->contentTransferEncoding()->setEncoding(KMime::Headers::CEquPr);
        msg->fromUnicodeString(plain);
    }

    {
        QMimeDatabase mimeDb;
        for (const QUrl &url : attachments) {
            QFile file(url.toLocalFile());
            if (!file.open(QIODevice::ReadOnly)) {
                Q_EMIT sendFailed(tr("Could not read attachment %1.").arg(url.toLocalFile()));
                return {};
            }
            const QString name = QFileInfo(file).fileName();
            auto part = std::make_unique<KMime::Content>();
            part->contentType()->setMimeType(
                mimeDb.mimeTypeForFile(url.toLocalFile()).name().toUtf8());
            part->contentType()->setName(name);
            part->contentDisposition()->setDisposition(KMime::Headers::CDattachment);
            part->contentDisposition()->setFilename(name);
            part->contentTransferEncoding()->setEncoding(KMime::Headers::CEbase64);
            part->setBody(file.readAll());
            msg->appendContent(std::move(part));
        }
    }
    msg->assemble();

    return msg;
}

QString MailClient::accountPgpKey() const
{
    QSettings s = appSettings();
    QString fp;
    const int count = s.beginReadArray(QStringLiteral("accounts"));
    if (currentAccount() >= 0 && currentAccount() < count) {
        s.setArrayIndex(currentAccount());
        fp = s.value(QStringLiteral("pgpKeyFp")).toString();
    }
    s.endArray();
    return fp;
}

/// One of the active account's boolean OpenPGP settings. Read from QSettings
/// rather than cached: they change in the settings page, which rewrites the
/// array wholesale, and a stale copy here would sign mail the user just told
/// mailove not to sign.
static bool accountPgpFlag(int index, const char *key, bool fallback)
{
    QSettings s = appSettings();
    bool value = fallback;
    const int count = s.beginReadArray(QStringLiteral("accounts"));
    if (index >= 0 && index < count) {
        s.setArrayIndex(index);
        value = s.value(QString::fromLatin1(key), fallback).toBool();
    }
    s.endArray();
    return value;
}

bool MailClient::accountPgpSignByDefault() const
{
    return accountPgpFlag(currentAccount(), "pgpSignByDefault", false);
}

bool MailClient::accountPgpEncryptByDefault() const
{
    return accountPgpFlag(currentAccount(), "pgpEncryptByDefault", false);
}

bool MailClient::accountPgpAutoWkd() const
{
    return accountPgpFlag(currentAccount(), "pgpAutoWkd", true);
}

void MailClient::applyOutgoingCrypto(const std::shared_ptr<KMime::Message> &msg,
                                     const QStringList &recipients, bool sign, bool encrypt,
                                     std::function<void(const QByteArray &)> done,
                                     std::function<void()> signCancelled)
{
    const QByteArray plain = msg->encodedContent(KMime::NewlineType::CRLF);
    if (!sign && !encrypt) {
        done(plain);
        return;
    }
    if (!m_pgp || !m_pgp->available()) {
        Q_EMIT sendFailed(m_pgp ? m_pgp->unavailableReason()
                                : tr("OpenPGP support is not available."));
        return;
    }
    const QString ownKey = accountPgpKey();
    if (ownKey.isEmpty()) {
        Q_EMIT sendFailed(tr("This account has no OpenPGP key. Choose one in "
                             "Settings before signing or encrypting."));
        return;
    }

    // Every recipient must have a key, and so must the sender — leaving the
    // sender out is how a Sent copy becomes unreadable to the person who sent
    // it (doc/openpgp.md §6).
    QStringList encryptTo;
    if (encrypt) {
        QStringList missing;
        const QVariantMap keys = m_pgp->encryptionKeysFor(recipients);
        for (auto it = keys.cbegin(); it != keys.cend(); ++it) {
            const QString fp = it.value().toString();
            if (fp.isEmpty())
                missing.append(it.key());
            else if (!encryptTo.contains(fp))
                encryptTo.append(fp);
        }
        if (!missing.isEmpty()) {
            // Never a silent downgrade: the compose window is expected to have
            // asked already, so reaching here means something changed under it.
            Q_EMIT sendFailed(tr("No OpenPGP key for %1. The message was not "
                                 "sent - encrypting to the others would leave "
                                 "them out, and sending in the clear is not "
                                 "something Mailove will do on its own.")
                                  .arg(missing.join(QStringLiteral(", "))));
            return;
        }
        if (!encryptTo.contains(ownKey))
            encryptTo.append(ownKey);
    }

    const PgpMime::OutgoingParts parts = PgpMime::splitForCrypto(plain);
    if (!parts.valid) {
        Q_EMIT sendFailed(tr("The message could not be prepared for encryption."));
        return;
    }

    // Encryption of an already-built body, shared by "encrypt only" and the
    // second half of "sign, then encrypt".
    auto encryptStep = [this, done, encryptTo](const PgpMime::OutgoingParts &p) {
        const quint64 job = m_pgp->encryptTo(p.contentPart, encryptTo);
        if (!job) {
            Q_EMIT sendFailed(tr("The message could not be encrypted."));
            return;
        }
        auto *conn = new QMetaObject::Connection;
        *conn = connect(m_pgp, &PgpEngine::encryptFinished, this,
                        [this, conn, job, p, done](quint64 id, const QByteArray &cipher,
                                                   const QString &error) {
                            if (id != job)
                                return;
                            disconnect(*conn);
                            delete conn;
                            if (!error.isEmpty() || cipher.isEmpty()) {
                                Q_EMIT sendFailed(
                                    error.isEmpty() ? tr("The message could not be "
                                                         "encrypted.")
                                                    : error);
                                return;
                            }
                            done(PgpMime::buildEncrypted(p, cipher));
                        });
    };

    if (!sign) {
        encryptStep(parts);
        return;
    }

    // Sign first, encrypt the resulting multipart/signed — the order RFC 3156
    // specifies, and the one that keeps the signature hidden from anyone who
    // cannot decrypt the message.
    const quint64 job = m_pgp->signDetached(parts.contentPart, ownKey);
    if (!job) {
        Q_EMIT sendFailed(tr("The message could not be signed."));
        return;
    }
    auto *conn = new QMetaObject::Connection;
    *conn = connect(m_pgp, &PgpEngine::signFinished, this,
                    [this, conn, job, plain, parts, encrypt, encryptStep, done,
                     signCancelled](quint64 id, const QByteArray &signature,
                                    const QString &micalg, const QString &error,
                                    bool cancelled) {
                        if (id != job)
                            return;
                        disconnect(*conn);
                        delete conn;
                        // A dismissed pinentry means "not this time", not "the
                        // send is broken" — the mail goes out unsigned rather
                        // than bouncing the user back into the same prompt.
                        // Encryption never needed the passphrase, so that half
                        // still happens when it was asked for.
                        if (cancelled) {
                            if (signCancelled)
                                signCancelled();
                            setStatus(encrypt
                                          ? tr("Signing cancelled - sending encrypted "
                                               "but unsigned")
                                          : tr("Signing cancelled - sending unsigned"));
                            if (encrypt)
                                encryptStep(parts);
                            else
                                done(plain);
                            return;
                        }
                        if (!error.isEmpty() || signature.isEmpty()) {
                            Q_EMIT sendFailed(error.isEmpty()
                                                  ? tr("The message could not be signed.")
                                                  : error);
                            return;
                        }
                        const QByteArray signedMsg =
                            PgpMime::buildSigned(parts, signature, micalg);
                        if (signedMsg.isEmpty()) {
                            Q_EMIT sendFailed(tr("The signed message could not be built."));
                            return;
                        }
                        if (!encrypt) {
                            done(signedMsg);
                            return;
                        }
                        const PgpMime::OutgoingParts signedParts =
                            PgpMime::splitForCrypto(signedMsg);
                        if (!signedParts.valid) {
                            Q_EMIT sendFailed(tr("The message could not be prepared "
                                                 "for encryption."));
                            return;
                        }
                        encryptStep(signedParts);
                    });
}

/// Splices a deferred quote into the outgoing HTML, just before </body> so
/// it lands inside the document like the inline path would have put it. The
/// remote strip deferred at open time runs here — one parse at the send or
/// save click instead of a freeze at the open.
static QString appendQuoteHtml(QString html, QString quote, bool strip)
{
    if (quote.isEmpty())
        return html;
    QElapsedTimer timer;
    timer.start();
    if (strip)
        quote = DocumentHandler::stripRemoteContent(quote);
    const QString block =
        QStringLiteral("<blockquote>") + quote + QStringLiteral("</blockquote>");
    const qsizetype at = html.lastIndexOf(QLatin1String("</body>"), -1, Qt::CaseInsensitive);
    if (at >= 0)
        html.insert(at, block);
    else
        html += block;
    qCDebug(logTrace, "appendQuoteHtml: %lldms, strip=%d, quote=%lld chars",
            timer.elapsed(), int(strip), static_cast<qint64>(quote.size()));
    return html;
}

void MailClient::sendMail(const QString &to, const QString &cc, const QString &bcc,
                          const QString &subject, const QString &html,
                          const QList<QUrl> &attachments, bool sign, bool encrypt,
                          const QString &appendQuote, bool appendStrip,
                          const QString &inReplyTo, const QString &references)
{
    const bool haveCredential = m_acct.authType != 0
        ? !m_accounts.accessToken().isEmpty()
        : !m_accounts.password().isEmpty();
    if (m_acct.user.isEmpty() || !haveCredential) {
        Q_EMIT sendFailed(tr("The account is not configured (check account settings)."));
        return;
    }
    // An SMTP host is what IMAP needs to send and JMAP has no use for at all —
    // it submits over its own API. Gating both on it would leave a correctly
    // configured JMAP account unable to send, so the check follows the protocol
    // rather than the settings page.
    if (!m_backend || (m_backend->protocol() == MailBackend::Protocol::Imap
                       && m_acct.smtpHost.isEmpty())) {
        Q_EMIT sendFailed(tr("SMTP is not configured (check account settings)."));
        return;
    }
    QStringList toList, ccList, bccList;
    auto msg = composeMessage(to, cc, bcc, subject,
                              appendQuoteHtml(html, appendQuote, appendStrip),
                              attachments, true, &toList, &ccList, &bccList,
                              inReplyTo, references);
    if (!msg)
        return;
    if (toList.isEmpty()) {
        Q_EMIT sendFailed(tr("No recipient given."));
        return;
    }
    const QString fromAddr = ownAddress();

    // Build -> (optional crypto) -> send. The crypto step is asynchronous —
    // gpg-agent may be putting a passphrase prompt on screen — so everything
    // that touches SMTP moves into the continuation (doc/openpgp.md §6).
    applyOutgoingCrypto(
        msg, toList + ccList + bccList, sign, encrypt,
        [this, toList, ccList, bccList, fromAddr, subject, encrypt, attachments,
         html](const QByteArray &wire) {
    // Everything the outbox would need to know about this message, whether or
    // not it ends up there.
    MailStore::OutboxMessage row;
    row.wire = wire;
    row.envelope = toList + ccList + bccList;
    row.sender = fromAddr;
    row.subject = subject;
    row.encrypted = encrypt;
    // Inline (pasted) images ride in the body HTML as cid: parts, so they
    // gate Edit exactly like an attached file does.
    row.hasAttachments = !attachments.isEmpty()
        || html.contains(QLatin1String("src=\"cid:"), Qt::CaseInsensitive)
        || html.contains(QLatin1String("src='cid:"), Qt::CaseInsensitive)
        || html.contains(QLatin1String("src=\"file:"), Qt::CaseInsensitive)
        || html.contains(QLatin1String("src='file:"), Qt::CaseInsensitive);

    // --- Online, no undo hold: straight to the wire ---
    // The Outbox never appears — not even for the second a queued row would
    // take to drain. The old synchronous contract holds here: the window
    // closes on success, a rejection keeps it open with the full error. The
    // queue steps in only if the connection turns out to be down after all —
    // that failure means the user was effectively offline, and offline mail
    // belongs in the Outbox, not in an error dialog.
    if (connected() && !m_undoSend) {
        setBusy(true);
        // SMTP dials and authenticates per message out of the token the
        // backend took when it connected. On a client left open past the
        // token's hour that copy is dead, and the send fails with an account
        // that otherwise looks entirely healthy — so renew before dialling.
        // A renewal that fails still sends: SMTP then reports Auth, and the
        // Auth branch below is exactly where that belongs.
        ensureAccessToken([this, wire, fromAddr, row](bool, const QString &) {
            if (!connected()) {
                // The renewal took long enough for the connection to go; the
                // outbox is where mail goes when there is nothing to send it over.
                if (m_store.enqueueOutbox(row) == 0) {
                    setBusy(false);
                    Q_EMIT sendFailed(tr("Not connected."));
                    return;
                }
                setBusy(false);
                Q_EMIT mailSent();
                setStatus(tr("Queued - will be sent when the connection is back"));
                refreshOutboxCount();
                armOutboxTimer();
                return;
            }
            m_backend->sendMessage(wire, fromAddr, row.envelope,
                                   [this, row](MailBackend::Error error, const QString &message) {
                setBusy(false);
                switch (error) {
                case MailBackend::Error::None:
                    for (const QString &addr : row.envelope)
                        m_store.addRecipient(addr);
                    Q_EMIT mailSent(); // compose window closes on this
                    // Whether a Sent copy has to be filed by hand is the
                    // protocol's business: IMAP needs an APPEND, JMAP files it as
                    // part of the submission.
                    if (!m_backend->sentCopyIsAutomatic()) {
                        appendToSentFolder(row.wire);
                    } else if (!m_sentFolder.isEmpty() && m_selectedFolder == m_sentFolder) {
                        // The server filed the copy, but nothing told the open
                        // folder about it; that is push's job, and push may not be
                        // established.
                        refreshCurrentFolder();
                    }
                    break;
                case MailBackend::Error::Auth:
                case MailBackend::Error::Connection:
                case MailBackend::Error::Throttled: {
                    // Transport, not the message's fault — the same cases the
                    // drain defers on. Queued rather than bounced back into the
                    // composer: connected() was answering for a session that was
                    // already gone.
                    MailStore::OutboxMessage queued = row;
                    if (error == MailBackend::Error::Throttled)
                        queued.nextTry = QDateTime::currentSecsSinceEpoch() + 15;
                    if (m_store.enqueueOutbox(queued) == 0) {
                        Q_EMIT sendFailed(message); // durability cannot be promised
                        return;
                    }
                    Q_EMIT mailSent();
                    setStatus(tr("Queued - will be sent when the connection is back"));
                    refreshOutboxCount();
                    armOutboxTimer();
                    break;
                }
                case MailBackend::Error::NotFound:
                case MailBackend::Error::Protocol:
                    // The server said no to this message. Keep the compose window
                    // open and show the full error there.
                    Q_EMIT sendFailed(message);
                    break;
                }
            });
        });
        return;
    }

    // --- Queue it ---
    // The wire bytes are persisted before the network is attempted: quit,
    // crash or a dead connection can no longer lose a pressed Send
    // (doc/OUTBOX_ROADMAP.md). The compose window closes on the INSERT.
    if (m_undoSend) {
        // The undo-send hold: the drain may not touch the row until the delay
        // has passed, so Cancel in the Outbox genuinely un-sends it.
        row.nextTry = QDateTime::currentSecsSinceEpoch()
            + qMax(1, AdvancedConfig::i("compose/undoSendDelaySecs"));
    }
    const qint64 id = m_store.enqueueOutbox(row);
    if (id == 0) {
        // The one non-transport failure left: the cache would not take the
        // row, so durability cannot be promised. Keep the window open.
        Q_EMIT sendFailed(tr("The message could not be queued for sending."));
        return;
    }
    Q_EMIT mailSent(); // compose window closes on this
    refreshOutboxCount();
    // Only the send just made is undoable, and only until its hold runs out
    // or the next send takes its place.
    setUndoableSend(m_undoSend ? id : 0, m_undoSend ? row.nextTry : 0);
    if (m_undoSend) {
        // No breadcrumb: the toolbar's Undo button is already on screen
        // counting the hold down, and saying it twice is noise.
        armOutboxTimer();
    } else {
        setStatus(tr("Queued - will be sent when the connection is back"));
    }
        });
}

QStringList MailClient::bulkAddresses(const QString &raw)
{
    // Anything that separates addresses in a pasted list: commas and
    // semicolons from spreadsheets, one per line from a text file, spaces
    // from a hand-typed row. Display names are not supported here — a bulk
    // list is bare addresses — which is what lets whitespace be a separator.
    static const QRegularExpression sep(QStringLiteral("[,;\\s]+"));
    QStringList out;
    QSet<QString> seen;
    const QStringList parts = raw.split(sep, Qt::SkipEmptyParts);
    for (const QString &part : parts) {
        const QString key = part.toLower();
        if (seen.contains(key))
            continue;
        seen.insert(key);
        out.append(part);
    }
    return out;
}

void MailClient::sendBulk(const QString &addresses, const QString &subject,
                          const QString &html, const QList<QUrl> &attachments,
                          bool sign, bool encrypt, const QString &appendQuote,
                          bool appendStrip)
{
    if (!AdvancedConfig::b("compose/bulkSend")) {
        Q_EMIT sendFailed(tr("Bulk sending is not enabled (compose/bulkSend in the "
                             "advanced settings)."));
        return;
    }
    const bool haveCredential = m_acct.authType != 0
        ? !m_accounts.accessToken().isEmpty()
        : !m_accounts.password().isEmpty();
    if (m_acct.user.isEmpty() || !haveCredential) {
        Q_EMIT sendFailed(tr("The account is not configured (check account settings)."));
        return;
    }
    if (!m_backend || (m_backend->protocol() == MailBackend::Protocol::Imap
                       && m_acct.smtpHost.isEmpty())) {
        Q_EMIT sendFailed(tr("SMTP is not configured (check account settings)."));
        return;
    }
    const QStringList list = bulkAddresses(addresses);
    if (list.isEmpty()) {
        Q_EMIT sendFailed(tr("No recipient given."));
        return;
    }
    if (m_bulkBatch != 0) {
        Q_EMIT sendFailed(tr("A bulk send is still in progress. Wait for it to finish "
                             "or cancel it first."));
        return;
    }

    // Every message is built up front, before a single one is queued: an
    // address that fails to parse, or a key that turns out to be missing, on
    // the 200th recipient must not leave 199 messages already on their way.
    // The body is assembled once — the quote, the strip, the embedded
    // images — and only the envelope differs per message.
    const QString body = appendQuoteHtml(html, appendQuote, appendStrip);
    const QString fromAddr = ownAddress();
    const bool hasAttachments = !attachments.isEmpty()
        || html.contains(QLatin1String("src=\"cid:"), Qt::CaseInsensitive)
        || html.contains(QLatin1String("src='cid:"), Qt::CaseInsensitive)
        || html.contains(QLatin1String("src=\"file:"), Qt::CaseInsensitive)
        || html.contains(QLatin1String("src='file:"), Qt::CaseInsensitive);

    // The crypto step is asynchronous (gpg-agent may prompt), so the messages
    // are built one after another through a continuation rather than a loop;
    // rows collects the finished wires until the last one lands.
    auto rows = std::make_shared<QList<MailStore::OutboxMessage>>();
    rows->reserve(list.size());
    // One dismissed passphrase prompt switches signing off for the whole
    // batch: the prompt was answered, and asking again per recipient would
    // be asking the same question a few hundred times.
    auto signOff = std::make_shared<bool>(false);
    // The step holds only a weak reference to itself: the strong one lives in
    // whatever is waiting to call it next (the crypto continuation, the
    // zero-length timer), so the chain owns itself exactly as long as it runs
    // and a failed step lets the whole thing go.
    auto step = std::make_shared<std::function<void(int)>>();
    std::weak_ptr<std::function<void(int)>> weakStep = step;
    *step = [this, list, subject, body, attachments, sign, encrypt, fromAddr,
             hasAttachments, rows, signOff, weakStep](int index) {
        if (index >= list.size()) {
            const qint64 batch = m_store.enqueueOutboxBatch(*rows);
            if (batch == 0) {
                Q_EMIT sendFailed(tr("The messages could not be queued for sending."));
                return;
            }
            qCInfo(logJournal) << "outbox: bulk batch" << batch << "queued with"
                               << rows->size() << "message(s)";
            Q_EMIT mailSent(); // compose window closes on this
            refreshOutboxCount();
            // A bulk send is never undoable as a whole; the hold on the
            // button was the moment to change one's mind, and the banner's
            // Cancel covers what has not gone out yet.
            setUndoableSend(0, 0);
            if (m_bulkBatch == 0) {
                m_bulkBatch = batch;
                m_bulkAccount = accountKey();
            }
            refreshBulkProgress();
            startBulkLeg();
            return;
        }
        const QString addr = list.at(index);
        QStringList toList, ccList, bccList;
        auto msg = composeMessage(addr, QString(), QString(), subject, body, attachments,
                                  true, &toList, &ccList, &bccList);
        if (!msg)
            return; // composeMessage emitted sendFailed; nothing was queued
        if (toList.isEmpty()) {
            Q_EMIT sendFailed(tr("Invalid recipient address: %1").arg(addr));
            return;
        }
        auto step = weakStep.lock();
        if (!step)
            return;
        applyOutgoingCrypto(msg, toList, sign && !*signOff, encrypt,
                            [this, toList, fromAddr, subject, encrypt, hasAttachments, rows,
                             step, index](const QByteArray &wire) {
            MailStore::OutboxMessage row;
            row.wire = wire;
            row.envelope = toList;
            row.sender = fromAddr;
            row.subject = subject;
            row.encrypted = encrypt;
            row.hasAttachments = hasAttachments;
            rows->append(row);
            // Off the stack, not recursively: without crypto the continuation
            // runs synchronously, and a thousand recipients would be a
            // thousand nested frames of MIME assembly.
            QTimer::singleShot(0, this, [step, index] { (*step)(index + 1); });
        }, [this, signOff] {
            *signOff = true;
            setStatus(tr("Signing cancelled - the bulk send goes out unsigned"));
        });
    };
    (*step)(0);
}

void MailClient::cancelBulk()
{
    if (m_bulkBatch == 0)
        return;
    const int dropped = m_store.dropOutboxBatch(m_bulkAccount, m_bulkBatch);
    qCInfo(logJournal) << "outbox: bulk batch" << m_bulkBatch << "cancelled," << dropped
                       << "message(s) dropped";
    setStatus(tr("Bulk send cancelled - %n message(s) not sent", nullptr, dropped));
    refreshOutboxCount();
    refreshBulkProgress();
    // The leg finds nothing left and closes itself — unless a row is on the
    // wire, in which case it does so once that one is answered.
    drainBulkLeg();
}

void MailClient::saveDraft(const QString &to, const QString &cc, const QString &bcc,
                           const QString &subject, const QString &html,
                           const QList<QUrl> &attachments, qint64 replacesUid,
                           bool sign, bool encrypt,
                           const QString &appendQuote, bool appendStrip,
                           const QString &inReplyTo, const QString &references)
{
    // Never signed: a signature over a half-written message would be a
    // statement the user has not made.
    Q_UNUSED(sign)
    storeDraft(to, cc, bcc, subject, html, attachments, replacesUid, encrypt, appendQuote,
               appendStrip, inReplyTo, references, QString());
}

void MailClient::stashDraft(const QString &to, const QString &cc, const QString &bcc,
                            const QString &subject, const QString &html,
                            const QList<QUrl> &attachments, qint64 replacesUid,
                            const QString &appendQuote, bool appendStrip,
                            const QString &inReplyTo, const QString &references,
                            const QString &journalId)
{
    // Never encrypting: the composer does not stash a message set to be
    // encrypted, whose draft would have to go through the key checks and
    // their dialogs.
    storeDraft(to, cc, bcc, subject, html, attachments, replacesUid, false, appendQuote,
               appendStrip, inReplyTo, references,
               journalId.isEmpty() ? QStringLiteral("-") : journalId);
}

void MailClient::storeDraft(const QString &to, const QString &cc, const QString &bcc,
                            const QString &subject, const QString &html,
                            const QList<QUrl> &attachments, qint64 replacesUid, bool encrypt,
                            const QString &appendQuote, bool appendStrip,
                            const QString &inReplyTo, const QString &references,
                            const QString &stashJournalId)
{
    const bool stash = !stashJournalId.isEmpty();
    // A stash that cannot happen is not an error the user asked about: its
    // journal entry stays, and is offered back on the next start.
    if (!connected()) {
        if (!stash)
            Q_EMIT sendFailed(tr("Cannot save a draft while offline."));
        return;
    }
    if (m_draftsFolder.isEmpty()) {
        if (!stash)
            Q_EMIT sendFailed(tr("No Drafts folder found on the server."));
        return;
    }
    // Bcc is a header here rather than an envelope field — a draft is not
    // being delivered, and dropping it would lose it when the draft is
    // reopened — which is what the non-strict composeMessage() does with it.
    // The deferred quote goes into the draft too — a draft missing the
    // content it promises to send would be silent data loss.
    auto msg = composeMessage(to, cc, bcc, subject,
                              appendQuoteHtml(html, appendQuote, appendStrip),
                              attachments, false, nullptr, nullptr, nullptr,
                              inReplyTo, references);
    if (!msg)
        return;

    // A draft of an encrypted message is encrypted to the sender's own key
    // before it goes anywhere: the Drafts folder is on the server, and a draft
    // left in the clear there defeats the point of encrypting the message it
    // becomes (doc/openpgp.md §6). Only the sender's key — the recipients are
    // still being decided, and one of them may not even be a recipient yet.
    const QString ownKey = accountPgpKey();
    const bool encryptDraft = encrypt && !ownKey.isEmpty();
    applyOutgoingCrypto(
        msg, {ownAddress()}, false, encryptDraft,
        [this, replacesUid, stash, stashJournalId](const QByteArray &wire) {
    // A stash is background work: the busy indicator would say the app is
    // doing something the user asked for.
    if (!stash)
        setBusy(true);
    // "draft" is what makes other clients treat it as editable rather than as
    // received mail; "seen" keeps it from showing up as unread.
    m_backend->storeMessage(m_draftsFolder, wire,
                            {QStringLiteral("draft"), QStringLiteral("seen")},
                            [this, replacesUid, stash, stashJournalId](
                                MailBackend::Error error, const QString &,
                                const QString &message) {
        if (!stash)
            setBusy(false);
        if (error != MailBackend::Error::None) {
            if (stash)
                setStatus(tr("Keeping the unsent message in Drafts failed: %1").arg(message));
            else
                Q_EMIT sendFailed(tr("Saving the draft failed: %1").arg(message));
            return;
        }
        setStatus(tr("Draft saved to %1").arg(m_draftsFolder));
        if (stash)
            m_composeJournal.remove(stashJournalId); // the server has it now
        else
            Q_EMIT draftSaved(); // the compose window closes on this
        // IMAP cannot replace a message in place, so re-saving is append-new
        // then delete-old. Both steps happen here, in that order, and the list
        // is refreshed once at the end — refreshing in between showed the old
        // and new copies side by side, and not refreshing at all left the new
        // one invisible until the next background sync.
        if (replacesUid > 0) {
            discardDraft(replacesUid); // refreshes once the expunge lands
        } else if (viewingDrafts()) {
            refreshCurrentFolder();
        }
    });
        });
}

QString MailClient::newComposeJournalId() const
{
    return QUuid::createUuid().toString(QUuid::WithoutBraces);
}

void MailClient::journalCompose(const QString &id, const QVariantMap &entry)
{
    QVariantMap stored = entry;
    stored.insert(QStringLiteral("account"), m_acct.accountKey());
    m_composeJournal.write(id, stored);
}

void MailClient::dropComposeJournal(const QString &id)
{
    m_composeJournal.remove(id);
}

QVariantList MailClient::composeJournal()
{
    // A write may still be queued; what is on disk is what gets offered.
    m_composeJournal.waitForDone();
    return m_composeJournal.entries(m_acct.accountKey());
}

void MailClient::appendToSentFolder(const QByteArray &rawMessage,
                                    const std::function<void()> &done)
{
    // \a done fires when the copy has been dealt with — filed, or given up on
    // for a reason that was reported. The outbox drain deletes its row from
    // there: a crash before that leaves a row marked "may already have been
    // sent" for the user, never a message sent and forgotten.
    if (!connected()) {
        setStatus(tr("Sent - not copied to the Sent folder (IMAP offline)"));
        if (done)
            done();
        return;
    }
    if (m_sentFolder.isEmpty()) {
        setStatus(tr("Sent - no Sent folder found on the server to copy into"));
        if (done)
            done();
        return;
    }
    m_backend->storeMessage(m_sentFolder, rawMessage, {QStringLiteral("seen")},
                            [this, done](MailBackend::Error error, const QString &,
                                         const QString &message) {
        // Success is silent — the closed compose window and the message showing
        // up in Sent are confirmation enough. Only a copy failure is logged.
        if (done)
            done();
        if (error != MailBackend::Error::None) {
            Q_EMIT errorOccurred(
                tr("Sent, but copying to %1 failed: %2").arg(m_sentFolder, message));
            return;
        }
        // "Showing up in Sent" is only automatic while push is delivering; with
        // the folder open in front of the user, ask for it rather than leaving
        // the copy invisible until the next sync.
        if (m_selectedFolder == m_sentFolder)
            refreshCurrentFolder();
    });
}

QString MailClient::ownAddress() const
{
    // What the account explicitly says it sends as, when it says so. The rest
    // is the pre-"email"-field fallback: it only ever guessed right when the
    // login happened to be the address, or the mail domain happened to match
    // the SMTP host's parent. Kept so accounts saved before the field existed
    // behave exactly as they did.
    if (!m_acct.email.isEmpty())
        return m_acct.email;
    return m_acct.user.contains(QLatin1Char('@'))
        ? m_acct.user
        : m_acct.user + QLatin1Char('@') + m_acct.smtpHost.section(QLatin1Char('.'), 1);
}

QString MailClient::signatureBlock() const
{
    // The signature editor hands us a full QTextDocument HTML page; splicing
    // <html>/<body> tags into another body string confuses the rich-text
    // parser, so cut the fragment out of the body element first.
    if (QTextDocumentFragment::fromHtml(m_acct.signature).toPlainText().trimmed().isEmpty())
        return {};
    QString fragment = m_acct.signature;
    static const QRegularExpression bodyRe(
        QStringLiteral("<body[^>]*>(.*)</body>"),
        QRegularExpression::DotMatchesEverythingOption
            | QRegularExpression::CaseInsensitiveOption);
    if (const auto m = bodyRe.match(fragment); m.hasMatch())
        fragment = m.captured(1);
    return fragment;
}

// Inner <body> content of an HTML mail, prepared for embedding into the
// compose editor: <style>/<script> blocks go (QTextDocument would render
// their text), and cid: images go (the editor cannot resolve them).
static QString quotableHtml(QString html)
{
    static const QRegularExpression bodyRe(
        QStringLiteral("<body[^>]*>(.*)</body>"),
        QRegularExpression::DotMatchesEverythingOption
            | QRegularExpression::CaseInsensitiveOption);
    if (const auto m = bodyRe.match(html); m.hasMatch())
        html = m.captured(1);
    static const QRegularExpression styleScriptRe(
        QStringLiteral("<(style|script)\\b[^>]*>.*?</\\1\\s*>"),
        QRegularExpression::DotMatchesEverythingOption
            | QRegularExpression::CaseInsensitiveOption);
    html.remove(styleScriptRe);
    static const QRegularExpression cidImgRe(
        QStringLiteral("<img\\b[^>]*\\bsrc\\s*=\\s*[\"']cid:[^>]*>"),
        QRegularExpression::CaseInsensitiveOption);
    html.remove(cidImgRe);
    return html;
}

// Chops a big HTML quote into structurally self-contained chunks the
// composer can insert one frame's budget at a time — see
// DocumentHandler::startQuoteStream. Cuts happen between top-level elements
// and after any table row: at a cut, every element still open (the
// newsletter's wrapper chain — centering table, row, cell, content table) is
// closed to finish the chunk and reopened, with its original attributes, at
// the head of the next, so each chunk parses standalone and the wrapper
// formatting carries across. When no safe cut exists the quote is one chunk.
static QStringList splitQuoteHtml(const QString &html, qsizetype budget)
{
    static const QRegularExpression tagRe(
        QStringLiteral("<(/?)([a-zA-Z][a-zA-Z0-9]*)((?:[^>\"']|\"[^\"]*\"|'[^']*')*)>"));
    // Elements that never close; treating them as opens would corrupt the
    // open-tag stack.
    static const QSet<QString> voidTags = {
        QStringLiteral("area"),  QStringLiteral("base"),  QStringLiteral("br"),
        QStringLiteral("col"),   QStringLiteral("embed"), QStringLiteral("hr"),
        QStringLiteral("img"),   QStringLiteral("input"), QStringLiteral("link"),
        QStringLiteral("meta"),  QStringLiteral("param"), QStringLiteral("source"),
        QStringLiteral("track"), QStringLiteral("wbr")};

    struct OpenTag { QString name; QString tag; };
    QList<OpenTag> stack;
    QStringList chunks;
    qsizetype chunkStart = 0;
    QString reopen; // open tags carried over from the previous chunk's cut

    auto emitChunk = [&](qsizetype end) {
        QString chunk = reopen + html.sliced(chunkStart, end - chunkStart);
        for (auto it = stack.crbegin(); it != stack.crend(); ++it)
            chunk += QStringLiteral("</") + it->name + QLatin1Char('>');
        chunks.append(chunk);
        chunkStart = end;
        reopen.clear();
        for (const OpenTag &open : std::as_const(stack))
            reopen += open.tag;
    };

    auto matches = tagRe.globalMatch(html);
    while (matches.hasNext()) {
        const auto match = matches.next();
        const QString name = match.captured(2).toLower();
        const bool closing = !match.captured(1).isEmpty();
        const bool selfClosing = match.captured(3).endsWith(QLatin1Char('/'));
        if (voidTags.contains(name) || selfClosing)
            continue;
        if (!closing) {
            stack.append({name, match.captured(0)});
            continue;
        }
        // Pop to the matching open, tolerating the misnesting real mail has.
        for (qsizetype i = stack.size() - 1; i >= 0; --i) {
            if (stack.at(i).name == name) {
                stack.remove(i, stack.size() - i);
                break;
            }
        }
        const qsizetype cut = match.capturedEnd();
        if (cut - chunkStart + reopen.size() < budget)
            continue;
        // Rows are the natural section boundary of table-built mail; between
        // top-level siblings (empty stack) anything may cut.
        if (name == QLatin1String("tr") || stack.isEmpty())
            emitChunk(cut);
    }
    if (chunkStart < html.size())
        chunks.append(reopen + html.sliced(chunkStart));
    return chunks;
}

namespace
{
/// cid → the part carrying it, for a whole MIME tree.
void indexContentIds(KMime::Content *node, QHash<QString, KMime::Content *> *out)
{
    if (const auto *cid = std::as_const(*node).contentID(); cid && !cid->identifier().isEmpty())
        out->insert(QString::fromLatin1(cid->identifier()), node);
    const auto children = node->contents();
    for (KMime::Content *child : children)
        indexContentIds(child, out);
}

/// Points a message's cid: images back at files the composer can render.
///
/// A pasted image in a saved draft — or an inline image in a message being
/// replied to or forwarded — is an ordinary cid: part, and the compose editor
/// cannot resolve a cid: — left alone they come back as empty boxes (or are
/// stripped by quotableHtml), and are gone for good on the next save or send.
/// Writing them back out gives the composer local-file references, which
/// composeMessage() turns into parts again on the way out.
QString restoreDraftImages(QString html, KMime::Content *root)
{
    static const QRegularExpression cidRe(
        QStringLiteral("(\\bsrc\\s*=\\s*)([\"'])cid:([^\"']+)\\2"),
        QRegularExpression::CaseInsensitiveOption);
    // file: images in a stored message are never ours — our own drafts are
    // saved with cid: parts — so they point into the sender's disk. Left in,
    // composeMessage() would try to embed that path from *this* machine:
    // a send failure when it is missing, a leaked local file when it exists.
    if (const int n = MimeUtils::dropFileImages(html, [](const QString &) { return true; }))
        qCInfo(logTrace, "quote: dropped %d foreign file: image reference(s)", n);
    if (!root || !html.contains(QLatin1String("cid:"), Qt::CaseInsensitive))
        return html;

    QHash<QString, KMime::Content *> parts;
    indexContentIds(root, &parts);
    if (parts.isEmpty())
        return html;

    // Same reasoning as MessagePresenter::openAttachment: a private 0700
    // directory with an unpredictable name, living as long as the process, so
    // a draft left open all afternoon still has its images.
    static QTemporaryDir tempDir(QDir::tempPath() + QStringLiteral("/mailove-draft-images-XXXXXX"));
    if (!tempDir.isValid())
        return html;

    QMimeDatabase mimeDb;
    QHash<QString, QString> written; // cid → file URL, for an image used twice
    QString out;
    out.reserve(html.size());
    qsizetype copied = 0;
    auto matches = cidRe.globalMatch(html);
    while (matches.hasNext()) {
        const auto match = matches.next();
        const QString cid = match.captured(3);
        QString url = written.value(cid);
        if (url.isEmpty()) {
            KMime::Content *part = parts.value(cid);
            if (!part)
                continue;
            const auto *ct = std::as_const(*part).contentType();
            const QByteArray mimeType = ct ? ct->mimeType() : QByteArray();
            // Images only. Anything else a cid: may point at (a stylesheet, a
            // part of a calendar invitation) is not something the editor
            // renders, and writing it out would gain nothing.
            if (!mimeType.startsWith("image/"))
                continue;
            const QString suffix =
                mimeDb.mimeTypeForName(QString::fromLatin1(mimeType)).preferredSuffix();
            const QString path = tempDir.filePath(
                QStringLiteral("draft-%1.%2")
                    .arg(written.size() + 1)
                    .arg(suffix.isEmpty() ? QStringLiteral("png") : suffix));
            QFile file(path);
            if (!file.open(QIODevice::WriteOnly))
                continue;
            file.write(part->decodedBody());
            file.close();
            url = QUrl::fromLocalFile(path).toString();
            written.insert(cid, url);
        }
        out += QStringView(html).sliced(copied, match.capturedStart() - copied);
        out += match.captured(1) + QLatin1Char('"') + url + QLatin1Char('"');
        copied = match.capturedEnd();
    }
    if (written.isEmpty())
        return html;
    out += QStringView(html).sliced(copied);
    return out;
}
} // namespace

/// The original message quoted for a reply or forward body — full HTML
/// fidelity either way, in one of two shapes:
///
/// Small quote: returned whole, remote content already stripped when not
/// allowed; the caller embeds it in the body and the composer lays it out in
/// one affordable pass.
///
/// Big quote (or one carrying remote images the user allowed): returns empty
/// and hands the prepared HTML back via \a appendQuote instead. It never
/// enters the editor — the composer shows a banner and the quote is appended
/// to the outgoing HTML at send/draft time (appendQuoteHtml), with
/// \a appendStrip saying whether the remote strip still has to run then.
/// doc/COMPOSER_ROADMAP.md records why the editor cannot afford these and
/// where this is headed.
QString MailClient::quotedBody(MessageContext *ctx, bool forward, QString *appendQuote,
                               bool *appendStrip, QStringList *chunks) const
{
    QElapsedTimer timer;
    timer.start();
    constexpr qsizetype maxInlineQuote = 64 * 1024;
    *appendStrip = false;

    // No HTML part — or the reader switched this message's view to plain
    // text, which the quote follows: quoting HTML the reader deliberately
    // chose not to look at would be quoting a message they did not read.
    // Plain text lays out for next to nothing, so it always goes inline.
    if (ctx->m_htmlBody.isEmpty() || ctx->m_quotePlain) {
        QString text = ctx->m_textBody.trimmed();
        if (text.isEmpty() && !ctx->m_htmlBody.isEmpty()) {
            // HTML-only message read as text: extract, capped like the
            // viewer's own text view, link targets kept.
            text = MimeUtils::plainTextWithLinks(ctx->m_htmlBody.left(500000)).trimmed();
        }
        text = MimeUtils::condenseBlankLines(text);
        const QString quoted = text.toHtmlEscaped()
            .replace(QLatin1Char('\n'), QLatin1String("<br>"));
        qCDebug(logTrace, "quotedBody: text quote%s, %lld chars",
                ctx->m_quotePlain ? " (viewer in text mode)" : "",
                static_cast<qint64>(quoted.size()));
        return quoted;
    }

    // cid: images become file: references the editor can render (and
    // composeMessage() re-embeds on send) — cheap, so done up front whole.
    QString html = restoreDraftImages(
        ctx->m_htmlBody, ctx->m_decrypted ? ctx->m_decrypted.get() : ctx->m_message.get());
    const qint64 restoreMs = timer.restart();
    html = quotableHtml(html);

    // Reply and forward part ways over remote images — a reply quotes for
    // context, a forward IS the content:
    //
    // Small reply quote: inline, remote references stripped no matter what
    // the viewer's remote toggle said. The strip is editor safety as much as
    // policy: an http: src reaching the editor is loaded by Qt Quick's
    // render thread, which blocks scene-graph sync for seconds and touches
    // the QML engine off-thread. Structure and text keep full fidelity.
    //
    // Small forward quote with remote images the user allowed: streamed into
    // the editor in chunks while the images download — each chunk rewritten
    // to local file: references before insertion
    // (DocumentHandler::resolveChunkImages), which composeMessage() embeds
    // as cid: parts on send. The recipient sees the pictures without
    // allowing remote content. With remote off, a forward strips like a
    // reply: the user declined this sender's remote content, and quoting is
    // not the moment to fetch it after all ("Forward as attachment" is the
    // full-fidelity route there).
    //
    // A big quote must not enter the editor at all (laying it out freezes
    // the GUI on open, and typing into a document sharing space with
    // hundreds of tables costs ~150ms a keystroke): it is stashed whole and
    // appended at send/draft time, with the composer showing a banner and a
    // plain-text preview meanwhile.
    const bool mayHoldRemoteImages =
        html.contains(QLatin1String("<img"), Qt::CaseInsensitive)
        && html.contains(QLatin1String("http"), Qt::CaseInsensitive);
    if (html.size() <= maxInlineQuote) {
        if (forward && ctx->m_remoteAllowed && mayHoldRemoteImages) {
            *chunks = splitQuoteHtml(html, 2 * 1024);
            qCDebug(logTrace,
                    "quotedBody: forward image stream, restoreImages=%lldms, "
                    "%lld chars -> %lld chunks",
                    restoreMs, static_cast<qint64>(html.size()),
                    static_cast<qint64>(chunks->size()));
            return QString();
        }
        if (!ctx->m_remoteAllowed || mayHoldRemoteImages)
            html = DocumentHandler::stripRemoteContent(html);
        qCDebug(logTrace,
                "quotedBody: inline quote, restoreImages=%lldms stripAndTotal=%lldms, %lld chars",
                restoreMs, timer.elapsed(), static_cast<qint64>(html.size()));
        return html;
    }

    *appendQuote = html;
    // Stripping a 400 KB quote parses it whole (~300ms) — deferred to the
    // send/save click rather than paid on the open.
    *appendStrip = !ctx->m_remoteAllowed;
    qCDebug(logTrace,
            "quotedBody: deferred quote, restoreImages=%lldms, %lld chars, strip=%d",
            restoreMs, static_cast<qint64>(html.size()), int(*appendStrip));
    return QString();
}

void MailClient::releaseQuotePreview(quint64 slot)
{
    m_presenter->releasePreviewSlot(slot);
}

void MailClient::clipboardSelectionToMarkdown(int)
{
    // Called right after a WebEngine Copy action is *triggered*. The
    // renderer writes the clipboard asynchronously, so the current content
    // is whatever was copied last — polling it raced the write and, when it
    // lost, converted stale content or left the plain copy (links gone).
    // Convert on the clipboard's next change instead: that change IS the
    // renderer's write landing, HTML flavour included.
    QClipboard *clipboard = QGuiApplication::clipboard();
    auto conn = std::make_shared<QMetaObject::Connection>();
    QElapsedTimer started;
    started.start();
    auto finish = [conn] { QObject::disconnect(*conn); };
    *conn = connect(clipboard, &QClipboard::dataChanged, this,
                    [this, clipboard, finish, started] {
        const QMimeData *mime = clipboard->mimeData();
        if (!mime || !mime->hasHtml())
            return; // an ownership-only change; the data write follows
        finish();
        const QString markdown = MimeUtils::htmlToMarkdown(mime->html());
        if (markdown.isEmpty())
            return; // leave the renderer's copy as it is
        // Our own setText fires dataChanged too — disconnected above.
        clipboard->setText(markdown);
        qCDebug(logTrace, "copy as markdown: %lld chars, %lldms after trigger",
                static_cast<qint64>(markdown.size()), started.elapsed());
    });
    // If the renderer's write never comes (nothing was selected after all),
    // stop listening — a later ordinary copy must not get converted.
    QTimer::singleShot(3000, this, finish);
}

bool MailClient::copyMessageAsMarkdown()
{
    MessageContext *ctx = m_reading;
    if (!ctx || !ctx->hasMessage())
        return false;
    // The HTML part through the viewer's own sanitizer — the same markup the
    // reader was shown, minus scripting hooks and embedded documents. Never
    // the raw part: what is copied should be what was read.
    QString markdown;
    if (!ctx->m_htmlBody.isEmpty()) {
        QElapsedTimer started;
        started.start();
        markdown = MimeUtils::htmlToMarkdown(sanitizeMessageHtml(ctx->m_htmlBody));
        // A click-time cost, unlike the open-time paths: ~300ms on a 400 KB
        // newsletter, paid only when the user asks for it.
        qCDebug(logTrace, "copy message as markdown: %lld chars of html -> %lld, %lldms",
                static_cast<qint64>(ctx->m_htmlBody.size()),
                static_cast<qint64>(markdown.size()), started.elapsed());
    } else {
        // Text-only mail is already the thing Markdown is trying to be.
        markdown = ctx->m_textBody.trimmed();
    }
    if (markdown.isEmpty()) {
        setStatus(tr("Nothing to copy"));
        return false;
    }
    QGuiApplication::clipboard()->setText(markdown);
    setStatus(tr("Message copied as Markdown"));
    return true;
}

QString MailClient::newMessageBody() const
{
    const QString sig = signatureBlock();
    return sig.isEmpty() ? QString() : QStringLiteral("<p><br></p>") + sig;
}

QString MailClient::loadHtmlFile(const QUrl &fileUrl)
{
    QFile file(fileUrl.toLocalFile());
    // A signature is a short snippet — reject anything that clearly isn't.
    constexpr qint64 maxSize = 1 * 1024 * 1024;
    if (!file.open(QIODevice::ReadOnly) || file.size() > maxSize) {
        Q_EMIT errorOccurred(file.size() > maxSize
                                 ? tr("%1 is too large for a signature (max 1 MB).")
                                       .arg(fileUrl.fileName())
                                 : tr("Could not read %1.").arg(fileUrl.toLocalFile()));
        return {};
    }
    return QString::fromUtf8(file.readAll());
}

/// The threading headers a response to \a msg carries (RFC 5322 §3.6.4):
/// In-Reply-To is the original's Message-ID; References is the original's
/// References — or, lacking those, its In-Reply-To — with that id appended.
/// Both empty when the original has no Message-ID to point at.
struct ThreadRef {
    QString inReplyTo;
    QString references;
};
static ThreadRef threadRefFor(const KMime::Message *msg)
{
    ThreadRef out;
    const auto *mid = msg->messageID();
    if (!mid || mid->isEmpty())
        return out;
    const QString id = QString::fromLatin1(mid->as7BitString());
    QString chain;
    if (const auto *refs = msg->references(); refs && !refs->isEmpty())
        chain = QString::fromLatin1(refs->as7BitString());
    else if (const auto *irt = msg->inReplyTo(); irt && !irt->isEmpty())
        chain = QString::fromLatin1(irt->as7BitString());
    out.inReplyTo = id;
    out.references = chain.isEmpty() ? id : chain + QLatin1Char(' ') + id;
    return out;
}

QVariantMap MailClient::replyData(bool replyAll)
{
    return replyDataFor(m_reading, replyAll);
}

QVariantMap MailClient::replyDataFor(MessageContext *ctx, bool replyAll)
{
    if (!ctx->m_message)
        return {};
    const KMime::Message *msg = ctx->m_message.get();

    // Bare addr-specs only — that is the shape sendMail() accepts back.
    auto addressesOf = [](const auto *header) {
        QStringList out;
        if (!header)
            return out;
        const auto mailboxes = header->mailboxes();
        for (const auto &mb : mailboxes) {
            const QString addr = QString::fromLatin1(mb.address());
            if (addr.contains(QLatin1Char('@')))
                out.append(addr);
        }
        return out;
    };

    // A message the user sent themselves (Sent folder, or their own message
    // in a thread): replying means following up with the original
    // recipients, not writing to oneself.
    const QStringList own = ownAddresses();
    auto isOwn = [&own](const QString &addr) {
        return own.contains(SpamHeuristics::normalizeAddress(addr));
    };
    const QStringList fromAddrs = addressesOf(msg->from());
    const bool fromSelf = !fromAddrs.isEmpty() && isOwn(fromAddrs.first());

    // Reply target: Reply-To when the sender set one, else From. For our own
    // message: its To (self-addressed mail keeps going to self).
    QStringList to;
    if (fromSelf) {
        to = addressesOf(msg->to());
        if (to.isEmpty())
            to = fromAddrs;
    } else {
        to = addressesOf(msg->replyTo());
        if (to.isEmpty())
            to = fromAddrs;
    }
    to.removeDuplicates();

    // Reply-all: everyone in the original To/Cc except us and the target.
    QStringList cc;
    if (replyAll) {
        QSet<QString> seen{ownAddress().toLower()};
        for (const QString &addr : std::as_const(to))
            seen.insert(addr.toLower());
        const QStringList others = addressesOf(msg->to()) + addressesOf(msg->cc());
        for (const QString &addr : others) {
            if (!seen.contains(addr.toLower()) && !isOwn(addr)) {
                seen.insert(addr.toLower());
                cc.append(addr);
            }
        }
    }

    QString subject = msg->subject() ? msg->subject()->asUnicodeString() : QString();
    subject = MimeUtils::replySubject(subject);

    // Quote the HTML part when there is one so the reply keeps the original's
    // formatting; the plain-text part is the fallback. A big quote never
    // enters the editor — it comes back via appendQuote and is appended to
    // the outgoing message on send; the composer shows a banner meanwhile.
    QString appendQuote;
    bool appendStrip = false;
    QStringList quoteChunks; // stays empty: replies never image-stream
    const QString quoted =
        quotedBody(ctx, /*forward=*/false, &appendQuote, &appendStrip, &quoteChunks);
    const QString fromDisplay = msg->from() ? msg->from()->asUnicodeString() : QString();
    QString date;
    if (msg->date()) {
        date = msg->date()->dateTime().toLocalTime().toString(
            m_dateFormat + QStringLiteral(" hh:mm"));
    }
    // Signature goes above the quoted original, right under the cursor line.
    // A deferred quote leaves only the attribution line in the document; the
    // quote itself is appended at send time.
    const QString body = QStringLiteral("<p><br></p>") + signatureBlock()
        + QStringLiteral("<p>")
        + tr("On %1, %2 wrote:").arg(date, fromDisplay).toHtmlEscaped()
        + QStringLiteral("</p>")
        + (appendQuote.isEmpty()
               ? QStringLiteral("<blockquote>") + quoted + QStringLiteral("</blockquote>")
               : QString());

    // Full-fidelity read-only preview of a deferred quote, rendered by the
    // viewer's own sandboxed pipeline into a slot the composer owns.
    quint64 previewSlot = 0;
    const QString previewUrl = appendQuote.isEmpty()
        ? QString() : m_presenter->composePreviewUrl(ctx, &previewSlot);

    const ThreadRef thread = threadRefFor(msg);

    return {{QStringLiteral("to"), to.join(QStringLiteral(", "))},
            {QStringLiteral("cc"), cc.join(QStringLiteral(", "))},
            {QStringLiteral("subject"), subject},
            {QStringLiteral("body"), body},
            {QStringLiteral("appendQuote"), appendQuote},
            {QStringLiteral("appendStrip"), appendStrip},
            {QStringLiteral("quotePreviewUrl"), previewUrl},
            {QStringLiteral("quotePreviewSlot"), previewSlot},
            // What this answers, handed back on Send (and on a draft save) so
            // the reply threads under its original at the other end.
            {QStringLiteral("inReplyTo"), thread.inReplyTo},
            {QStringLiteral("references"), thread.references},
            // What this is a forward OF, so the composer can hand it back on
            // Send and the original gets its $Forwarded mark. Carried through
            // the prefill rather than remembered here: several composers can
            // be open at once, each on a different message.
            {QStringLiteral("origFolder"), ctx->m_folder},
            {QStringLiteral("origUids"), QVariantList{ctx->m_uid}}};
}

/// The message as it stands, for reopening a draft in the composer. Unlike
/// replyData/forwardData nothing is quoted or prefixed — a draft is resumed,
/// not responded to.
QVariantMap MailClient::draftData()
{
    MessageContext *ctx = m_reading;
    if (!ctx->m_message)
        return {};
    const KMime::Message *msg = ctx->m_message.get();

    auto addressesOf = [](const auto *header) {
        QStringList out;
        if (!header)
            return out;
        const auto mailboxes = header->mailboxes();
        for (const auto &mb : mailboxes) {
            const QString addr = QString::fromLatin1(mb.address());
            if (addr.contains(QLatin1Char('@')))
                out.append(addr);
        }
        return out;
    };

    // The HTML part when the draft has one, so formatting survives a
    // save/reopen round trip — pasted images included, which is what
    // restoreDraftImages() is for; the plain part is the fallback.
    QString body = !ctx->m_htmlBody.isEmpty()
        ? restoreDraftImages(ctx->m_htmlBody,
                             ctx->m_decrypted ? ctx->m_decrypted.get() : ctx->m_message.get())
        : ctx->m_textBody.toHtmlEscaped().replace(QLatin1Char('\n'), QLatin1String("<br>"));

    // A draft that carries a deferred quote (or any other huge HTML) gets the
    // same protection the reply/forward paths have: assigned whole it would
    // freeze the composer for seconds, so it is split and streamed in instead
    // (DocumentHandler::startQuoteStream — which also resolves any remote
    // images to local files, keeping http: srcs away from the render thread).
    // It stays fully editable; on this size, editing is simply slower.
    QStringList bodyChunks;
    constexpr qsizetype maxInlineDraft = 64 * 1024;
    // src="http, not just <img + http anywhere: a small draft with a pasted
    // (file:) image and a web link in its text is not carrying remote images.
    const bool remoteImages =
        body.contains(QLatin1String("src=\"http"), Qt::CaseInsensitive)
        || body.contains(QLatin1String("src='http"), Qt::CaseInsensitive);
    if (body.size() > maxInlineDraft || remoteImages) {
        bodyChunks = splitQuoteHtml(body, 2 * 1024);
        qCDebug(logTrace, "draftData: streaming %lld chars in %lld chunks",
                static_cast<qint64>(body.size()), static_cast<qint64>(bodyChunks.size()));
        body.clear();
        setStatus(tr("⏳ Large draft - its content loads progressively."));
    }

    // A draft of a reply stays a reply across a save and a reopen.
    QVariantMap thread;
    threadHeadersOf(msg, &thread);

    return {{QStringLiteral("to"), addressesOf(msg->to()).join(QStringLiteral(", "))},
            {QStringLiteral("cc"), addressesOf(msg->cc()).join(QStringLiteral(", "))},
            {QStringLiteral("bcc"), addressesOf(msg->bcc()).join(QStringLiteral(", "))},
            {QStringLiteral("subject"),
             msg->subject() ? msg->subject()->asUnicodeString() : QString()},
            {QStringLiteral("body"), body},
            {QStringLiteral("bodyChunks"), bodyChunks},
            {QStringLiteral("inReplyTo"), thread.value(QStringLiteral("inReplyTo"))},
            {QStringLiteral("references"), thread.value(QStringLiteral("references"))},
            {QStringLiteral("uid"), ctx->m_uid}};
}

/// Removes the draft a composer was opened from, once its replacement has been
/// sent or re-saved — otherwise editing a draft would leave the old copy
/// beside the new one every time.
void MailClient::discardDraft(qint64 uid)
{
    if (uid <= 0 || m_draftsFolder.isEmpty() || !connected())
        return;
    // The backend's own name for it where the cache has one (a JMAP Email
    // id); an IMAP uid is its own name.
    const QString remoteId = m_store.remoteIdFor(m_draftsFolder, uid);
    m_backend->deleteMessages(m_draftsFolder,
                              {remoteId.isEmpty() ? QString::number(uid) : remoteId},
                              [this, uid](MailBackend::Error error, const QString &) {
        if (error != MailBackend::Error::None)
            return;
        // Drop it from the open list too, when Drafts is on screen.
        if (viewingDrafts()) {
            m_messageModel.removeByUids({uid});
            m_store.removeMessages(m_draftsFolder, {uid});
            // The replacement was APPENDed just before this; show it in the
            // same breath as the old row disappearing.
            refreshCurrentFolder();
        }
    });
}

QVariantMap MailClient::forwardData()
{
    return forwardDataFor(m_reading);
}

QVariantMap MailClient::forwardDataFor(MessageContext *ctx)
{
    if (!ctx->m_message)
        return {};
    const KMime::Message *msg = ctx->m_message.get();

    QString subject = msg->subject() ? msg->subject()->asUnicodeString() : QString();
    subject = MimeUtils::forwardSubject(subject);

    // Inline cid: images are rewritten to temp files first — quotableHtml()
    // drops any cid: image left over (the editor cannot resolve them), which
    // would silently forward the mail without its pictures. As with a reopened
    // draft, composeMessage() turns the file references back into inline parts
    // on the way out. Remote content follows the viewer's decision — see
    // stripRemoteContent.
    QString appendQuote;
    bool appendStrip = false;
    QStringList quoteChunks;
    const QString quoted =
        quotedBody(ctx, /*forward=*/true, &appendQuote, &appendStrip, &quoteChunks);
    const QString from = msg->from() ? msg->from()->asUnicodeString() : QString();
    const QString origTo = msg->to() ? msg->to()->asUnicodeString() : QString();
    const QString origSubject =
        msg->subject() ? msg->subject()->asUnicodeString() : QString();
    QString date;
    if (msg->date()) {
        date = msg->date()->dateTime().toLocalTime().toString(
            m_dateFormat + QStringLiteral(" hh:mm"));
    }

    QString header = tr("---------- Forwarded message ----------");
    header += QStringLiteral("<br>") + tr("From: %1").arg(from.toHtmlEscaped());
    header += QStringLiteral("<br>") + tr("Date: %1").arg(date.toHtmlEscaped());
    header += QStringLiteral("<br>") + tr("Subject: %1").arg(origSubject.toHtmlEscaped());
    header += QStringLiteral("<br>") + tr("To: %1").arg(origTo.toHtmlEscaped());

    // Signature goes above the forwarded block, right under the cursor line.
    // A deferred quote leaves only the forwarded-message header block in the
    // document (content appended at send time); an image-streamed quote
    // arrives as chunks after the header instead of an inline blockquote.
    const QString body = QStringLiteral("<p><br></p>") + signatureBlock()
        + QStringLiteral("<p>") + header + QStringLiteral("</p>")
        + (!quoted.isEmpty()
               ? QStringLiteral("<blockquote>") + quoted + QStringLiteral("</blockquote>")
               : QString());

    // The original's attachments, exported as temp files the composer can
    // list and composeMessage() can read back — a forward without them sends
    // a mail that talks about an attachment it does not carry.
    QElapsedTimer timer;
    timer.start();
    QVariantList attachmentUrls;
    const QList<QUrl> exported = m_presenter->exportAttachments(ctx);
    for (const QUrl &url : exported)
        attachmentUrls.append(url);
    qCDebug(logTrace, "forwardData: exportAttachments=%lldms (%lld files)",
            timer.elapsed(), static_cast<qint64>(exported.size()));

    // Full-fidelity read-only preview of a deferred quote, rendered by the
    // viewer's own sandboxed pipeline into a slot the composer owns.
    quint64 previewSlot = 0;
    const QString previewUrl = appendQuote.isEmpty()
        ? QString() : m_presenter->composePreviewUrl(ctx, &previewSlot);

    return {{QStringLiteral("to"), QString()},
            {QStringLiteral("cc"), QString()},
            {QStringLiteral("subject"), subject},
            {QStringLiteral("body"), body},
            {QStringLiteral("attachments"), attachmentUrls},
            {QStringLiteral("appendQuote"), appendQuote},
            {QStringLiteral("appendStrip"), appendStrip},
            {QStringLiteral("quoteChunks"), quoteChunks},
            // A deferred forward with remote content allowed: its images are
            // fetched while the user writes, so the send can embed them —
            // the recipient sees the pictures without allowing anything.
            {QStringLiteral("prefetchImages"),
             !appendQuote.isEmpty() && ctx->m_remoteAllowed
                 && (appendQuote.contains(QLatin1String("src=\"http"), Qt::CaseInsensitive)
                     || appendQuote.contains(QLatin1String("src='http"), Qt::CaseInsensitive))},
            {QStringLiteral("quotePreviewUrl"), previewUrl},
            {QStringLiteral("quotePreviewSlot"), previewSlot},
            // What this is a forward OF, so the composer can hand it back on
            // Send and the original gets its $Forwarded mark. Carried through
            // the prefill rather than remembered here: several composers can
            // be open at once, each on a different message.
            {QStringLiteral("origFolder"), ctx->m_folder},
            {QStringLiteral("origUids"), QVariantList{ctx->m_uid}}};
}

QVariantMap MailClient::forwardAsAttachmentData()
{
    return forwardAsAttachmentDataFor(m_reading);
}

QVariantMap MailClient::forwardAsAttachmentDataFor(MessageContext *ctx)
{
    if (!ctx->m_message)
        return {};
    const KMime::Message *msg = ctx->m_message.get();

    QString subject = msg->subject() ? msg->subject()->asUnicodeString() : QString();
    const QString origSubject = subject;
    subject = MimeUtils::forwardSubject(subject);

    // The message as it arrived, byte for byte — attachments, inline images,
    // headers and signatures intact and verifiable, which no inline forward
    // can fully match. A decrypted message forwards its decrypted form: the
    // ciphertext would be addressed to the wrong key to be of any use.
    const QByteArray &raw = ctx->m_decrypted && !ctx->m_decryptedRaw.isEmpty()
        ? ctx->m_decryptedRaw : ctx->m_raw;
    if (raw.isEmpty())
        return {};

    const QUrl attachment = writeForwardEml(raw, origSubject);
    if (attachment.isEmpty())
        return {};

    return {{QStringLiteral("to"), QString()},
            {QStringLiteral("cc"), QString()},
            {QStringLiteral("subject"), subject},
            {QStringLiteral("body"), QStringLiteral("<p><br></p>") + signatureBlock()},
            {QStringLiteral("attachments"),
             QVariantList{attachment}},
            {QStringLiteral("origFolder"), ctx->m_folder},
            {QStringLiteral("origUids"), QVariantList{ctx->m_uid}}};
}

QUrl MailClient::writeForwardEml(const QByteArray &raw, const QString &subject)
{
    // Same reasoning as every other composer temp file: private 0700
    // directory, process lifetime — it must survive until the send reads it.
    static QTemporaryDir tempDir(QDir::tempPath() + QStringLiteral("/mailove-forward-eml-XXXXXX"));
    if (!tempDir.isValid())
        return {};
    static int count = 0;
    QString base;
    for (const QChar &c : subject) {
        base.append(c.isLetterOrNumber() || c == QLatin1Char(' ') || c == QLatin1Char('-')
                        ? c : QLatin1Char('_'));
    }
    base = base.trimmed().left(60);
    if (base.isEmpty())
        base = QStringLiteral("forwarded message");
    const QString path =
        tempDir.filePath(QStringLiteral("%1-%2.eml").arg(++count).arg(base));
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly)) {
        Q_EMIT errorOccurred(tr("Could not write %1: %2").arg(path, file.errorString()));
        return {};
    }
    file.write(raw);
    file.close();
    qCDebug(logTrace, "forwardAsAttachment: %lld bytes -> %s",
            static_cast<qint64>(raw.size()), qUtf8Printable(path));
    return QUrl::fromLocalFile(path);
}

QVariantMap MailClient::forwardRowsAsAttachmentData(const QVariantList &rows)
{
    QVariantList attachments;
    // The messages that actually made it into the mail: a row skipped for
    // being uncached or encrypted is not forwarded and must not be marked.
    QVariantList origUids;
    QString firstSubject;
    int skippedUncached = 0;
    int skippedEncrypted = 0;
    for (const QVariant &r : rows) {
        const int row = r.toInt();
        const qint64 uid = m_messageModel.uidAt(row);
        if (uid < 0)
            continue;
        // The open message goes through the single-message path: it is the
        // only one whose decrypted form is in hand, and a forward of
        // ciphertext is addressed to the wrong key to be of use.
        if (m_reading->m_message && m_reading->m_uid == uid) {
            const QVariantMap one = forwardAsAttachmentDataFor(m_reading);
            if (one.isEmpty())
                continue;
            attachments.append(one.value(QStringLiteral("attachments")).toList());
            origUids.append(uid);
            if (firstSubject.isEmpty())
                firstSubject = m_reading->m_subject;
            continue;
        }
        // Everyone else comes from the cache, reassembled the way the read
        // path does it — the stored body is a stub whose attachment payloads
        // live in the file store.
        QByteArray raw = m_store.cachedBody(m_selectedFolder, uid);
        if (raw.isEmpty()) {
            ++skippedUncached;
            continue;
        }
        auto msg = std::make_shared<KMime::Message>();
        msg->setContent(KMime::CRLFtoLF(raw));
        msg->parse();
        MimeUtils::repairTransferEncodings(msg.get());
        const QList<MailStore::PartRef> parts = m_store.partsFor(m_selectedFolder, uid);
        if (!parts.isEmpty()) {
            if (!MimeUtils::restoreAttachments(msg.get(), parts)) {
                ++skippedUncached; // a payload has gone missing; the cache entry is incomplete
                continue;
            }
            raw = msg->encodedContent();
        }
        // Encrypted mail that is not the open one has no decrypted form here,
        // and attaching the ciphertext would forward something the recipient
        // cannot read. Skipped and counted rather than silently useless.
        if (PgpMime::classify(msg.get()).isEncrypted()) {
            ++skippedEncrypted;
            continue;
        }
        const QString subject = msg->subject() ? msg->subject()->asUnicodeString() : QString();
        const QUrl url = writeForwardEml(raw, subject);
        if (url.isEmpty())
            continue;
        attachments.append(url);
        origUids.append(uid);
        if (firstSubject.isEmpty())
            firstSubject = subject;
    }

    // Said plainly rather than by a greyed-out entry: the reader selected
    // these, and a forward silently carrying fewer than they picked is worse
    // than one that says which were left out and why.
    if (skippedUncached > 0 || skippedEncrypted > 0) {
        QStringList why;
        if (skippedUncached > 0)
            why << tr("%n not cached - open them first", nullptr, skippedUncached);
        if (skippedEncrypted > 0)
            why << tr("%n encrypted - forward those one at a time", nullptr, skippedEncrypted);
        Q_EMIT errorOccurred(tr("Attached %1 of %2: %3")
                                 .arg(attachments.size())
                                 .arg(rows.size())
                                 .arg(why.join(QStringLiteral(", "))));
    }
    if (attachments.isEmpty())
        return {};

    QString subject = firstSubject;
    subject = MimeUtils::forwardSubject(subject);
    if (attachments.size() > 1)
        subject = tr("Fwd: %n messages", nullptr, int(attachments.size()));
    return {{QStringLiteral("to"), QString()},
            {QStringLiteral("cc"), QString()},
            {QStringLiteral("subject"), subject},
            {QStringLiteral("body"), QStringLiteral("<p><br></p>") + signatureBlock()},
            {QStringLiteral("attachments"), attachments},
            {QStringLiteral("origFolder"), m_selectedFolder},
            {QStringLiteral("origUids"), origUids}};
}

QStringList MailClient::recipientSuggestions(const QString &prefix)
{
    return m_store.recipientCompletions(prefix);
}

QString MailClient::avatarSource(const QString &from) const
{
    if (!AdvancedConfig::b("avatars/enabled"))
        return {};
    // "Name <addr>" as often as not, and Gravatar keys on the address alone,
    // lowercased and trimmed.
    QString address = from.trimmed();
    const qsizetype open = address.lastIndexOf(u'<');
    const qsizetype close = address.lastIndexOf(u'>');
    if (open >= 0 && close > open)
        address = address.mid(open + 1, close - open - 1);
    address = address.trimmed().toLower();
    if (address.isEmpty() || !address.contains(u'@'))
        return {};
    const QString hash = QString::fromLatin1(
        QCryptographicHash::hash(address.toUtf8(), QCryptographicHash::Sha256).toHex());
    // Fetched at twice the size it is shown at: avatarSize() is a logical
    // pixel size, and a 40-logical-px image displayed on a HiDPI screen is
    // drawn from 80 device pixels. Gravatar serves any size for the same
    // request, so the doubling costs a few KB once per address per year.
    return QStringLiteral("image://gravatar/%1/%2").arg(avatarSize() * 2).arg(hash);
}

QList<QPair<QString, int>> MailClient::inboxUnreadByAccount() const
{
    QList<QPair<QString, int>> out;
    const QStringList names = m_accounts.names();
    for (int i = 0; i < names.size(); ++i) {
        const QString key = m_accounts.storedKeyAt(i);
        out.append({names.at(i),
                    m_unreadByAccount.value(key).value(QStringLiteral("INBOX"), 0)});
    }
    return out;
}

void MailClient::noteUnreadChanged()
{
    int total = 0;
    for (auto it = m_unreadByAccount.cbegin(); it != m_unreadByAccount.cend(); ++it)
        total += it.value().value(QStringLiteral("INBOX"), 0);
    if (total == m_inboxUnread)
        return;
    const int before = m_inboxUnread;
    m_inboxUnread = total;
    Q_EMIT inboxUnreadChanged();
    // The first count after start is the backlog, not news.
    if (before >= 0 && total > before)
        Q_EMIT newInboxMail(total - before);
}

int MailClient::cachedAvatarCount() const
{
    const QDir dir(QStandardPaths::writableLocation(QStandardPaths::CacheLocation)
                   + QLatin1String("/avatars"));
    return int(dir.entryList({QStringLiteral("*.png")}, QDir::Files).size());
}

int MailClient::clearAvatarCache()
{
    QDir dir(QStandardPaths::writableLocation(QStandardPaths::CacheLocation)
             + QLatin1String("/avatars"));
    if (!dir.exists())
        return 0;
    int removed = 0;
    const QStringList files = dir.entryList(QDir::Files | QDir::Hidden);
    for (const QString &f : files)
        removed += dir.remove(f) ? 1 : 0;
    return removed;
}

int MailClient::avatarSize() const
{
    return AdvancedConfig::i("avatars/sizePixels");
}

QStringList MailClient::trustedAuthMethods() const
{
    QStringList out;
    for (const char *m : {"spf", "dkim", "dmarc", "arc", "compauth", "auth"}) {
        if (SpamHeuristics::authMethodTrusted(QLatin1String(m)))
            out.append(QLatin1String(m));
    }
    return out;
}

QStringList MailClient::ownAddresses() const
{
    // Every configured account, not just the active one: mail to a second
    // address of the user's routinely lands in this mailbox through forwarding,
    // and reading that as "addressed to a stranger" would be wrong.
    //
    // Aliases the client does not know about are the reason the rule that reads
    // this is weighted at 8 and not more — the list is necessarily incomplete,
    // and Delivered-To covers the common case that it misses.
    QStringList out;
    const QString own = SpamHeuristics::normalizeAddress(ownAddress());
    if (!own.isEmpty())
        out.append(own);
    const QList<QVariantMap> all = m_accounts.all();
    for (const QVariantMap &a : all) {
        const QString addr =
            SpamHeuristics::normalizeAddress(a.value(QStringLiteral("email")).toString());
        if (!addr.isEmpty() && !out.contains(addr))
            out.append(addr);
    }
    return out;
}

QSet<QString> MailClient::referencedMessageIds(const QByteArray &head)
{
    // Read off the raw head rather than a parsed message: this runs for every
    // header the sync delivers, and the two fields are simple enough that
    // parsing the whole message to reach them would be the expensive way.
    static const QRegularExpression fieldRe(
        QStringLiteral("^(in-reply-to|references):(.*(?:\\r?\\n[ \\t].*)*)"),
        QRegularExpression::CaseInsensitiveOption | QRegularExpression::MultilineOption);
    static const QRegularExpression idRe(QStringLiteral("<([^<>\\s]+)>"));
    QSet<QString> out;
    const QString text = QString::fromUtf8(head);
    auto fields = fieldRe.globalMatch(text);
    while (fields.hasNext()) {
        auto ids = idRe.globalMatch(fields.next().captured(2));
        while (ids.hasNext())
            out.insert(ids.next().captured(1));
    }
    return out;
}

SpamHeuristics::Context
MailClient::spamContextFor(const QString &folder, const QString &fromValue,
                           const QByteArray &head,
                           const QSet<QString> &knownSenders,
                           const QHash<QString, MailStore::DomainHistory> &orgHistory,
                           const QHash<QString, QStringList> &msgIdSenders,
                           const QHash<QString, QHash<QString, bool>> &junkDomains,
                           const MailStore::SentTldProfile &tldProfile) const
{
    SpamHeuristics::Context ctx;
    ctx.inJunkFolder = isJunkFolderKey(folder);
    const QString fromAddr = SpamHeuristics::addressOf(fromValue);
    ctx.knownCorrespondent = knownSenders.contains(fromAddr);
    const auto hist = orgHistory.value(SpamHeuristics::organizationalDomainOf(fromAddr));
    ctx.seenFromOrg = hist.seen;
    ctx.daysKnownOrg = hist.days;
    ctx.familiarTlds = tldProfile.familiar;
    ctx.sentTldSample = tldProfile.sample;
    ctx.ownAddresses = ownAddresses();
    // Who wrote what this message claims to answer. An ancestor from the
    // user, or from anybody other than this sender, is a Message-ID a stranger
    // could not have known. An ancestor from this very sender is one they
    // could not have failed to know — and a thread made of nothing else is a
    // follow-up to their own unanswered mail, not a conversation.
    const QString fromOrg = SpamHeuristics::organizationalDomainOf(fromAddr);
    const bool orgIsOneSender = !fromOrg.isEmpty()
        && !SpamHeuristics::isFreemailDomain(fromOrg);
    bool ownMailOnly = false;
    const QSet<QString> refs = referencedMessageIds(head);
    for (const QString &id : refs) {
        const auto known = msgIdSenders.constFind(id);
        if (known == msgIdSenders.constEnd())
            continue;
        for (const QString &author : known.value()) {
            const QString addr = SpamHeuristics::addressOf(author);
            const bool sameSender = !fromAddr.isEmpty() && !ctx.ownAddresses.contains(addr)
                && (addr == fromAddr
                    || (orgIsOneSender
                        && SpamHeuristics::organizationalDomainOf(addr) == fromOrg));
            if (sameSender)
                ownMailOnly = true;
            else
                ctx.inReplyToKnown = true;
        }
    }
    ctx.followsOwnMailOnly = ownMailOnly && !ctx.inReplyToKnown;

    // Other addresses at this domain the user has junked. Not this one —
    // that is junk-sender's question — and not for a freemail domain.
    if (orgIsOneSender) {
        const QString self = SpamHeuristics::normalizeAddress(fromAddr);
        const QHash<QString, bool> junked = junkDomains.value(fromOrg);
        for (auto it = junked.constBegin(); it != junked.constEnd(); ++it) {
            if (it.key() == self)
                continue;
            ++ctx.junkDomainAddresses;
            if (it.value())
                ++ctx.junkDomainVerified;
        }
    }
    return ctx;
}

/// The mailove.spam line for one verdict: which rules fired (ids and signed
/// weights, never the evidence text — that can quote the message), the sum,
/// and what was decided about it. `pass` names which scoring pass produced
/// it, because the same message legitimately logs twice with two different
/// totals: the body rules cannot fire before the body exists.
static void logSpamVerdict(const char *pass, const QString &folder, qint64 uid,
                           const QString &fromAddr, const SpamHeuristics::Score &s)
{
    // The whole address, not only the domain the rules keyed on: a report is
    // read against the messages it is about, and those are found by sender.
    // The organizational domain still comes along when it is not simply the
    // address's own domain, because that is what the reputation rules looked
    // up and it is not always guessable from the address. Both halves are
    // masked by the viewer's redaction like every other address in the log.
    const QString org = SpamHeuristics::organizationalDomainOf(fromAddr);
    const QString domain = fromAddr.section(QLatin1Char('@'), -1);
    QString sender = fromAddr.isEmpty() ? QStringLiteral("(no address)") : fromAddr;
    if (!org.isEmpty() && org != domain)
        sender += QStringLiteral(" (") + org + QLatin1Char(')');
    if (s.exempt) {
        qCInfo(logSpam).noquote()
            << QStringLiteral("%1 %2 uid=%3 from=%4: exempt - %5")
                   .arg(QLatin1String(pass), folder.section(QChar(0x1f), -1),
                        QString::number(uid), sender, s.exemptReason);
        return;
    }
    QStringList rules;
    for (const SpamHeuristics::Hit &hit : s.hits) {
        rules.append(QStringLiteral("%1%2 %3")
                         .arg(hit.weight > 0 ? QStringLiteral("+") : QString())
                         .arg(hit.weight)
                         .arg(hit.id));
    }
    const QString verdict = s.verdict == SpamHeuristics::Verdict::Spam
        ? QStringLiteral("marked as spam")
        : s.verdict == SpamHeuristics::Verdict::Unsure
        ? QStringLiteral("unsure, not marked")
        : QStringLiteral("not marked");
    qCInfo(logSpam).noquote()
        << QStringLiteral("%1 %2 uid=%3 from=%4: %5 = %6 of %7 -> %8")
               .arg(QLatin1String(pass), folder.section(QChar(0x1f), -1),
                    QString::number(uid), sender,
                    rules.isEmpty() ? QStringLiteral("no rules fired")
                                    : rules.join(QLatin1String(", ")),
                    QString::number(s.total),
                    QString::number(SpamHeuristics::spamThreshold()), verdict);
}

void MailClient::scoreHeader(MessageListModel::Header &h, const QString &folder,
                             const QByteArray &head,
                             const QSet<QString> &knownSenders,
                             const QHash<QString, MailStore::DomainHistory> &orgHistory,
                             const QHash<QString, QStringList> &msgIdSenders,
                             const QHash<QString, QHash<QString, bool>> &junkDomains,
                             const QSet<QString> &userCleared,
                             const QSet<QString> &notSpamSenders,
                             const QHash<QString, bool> &junkSenders,
                             const MailStore::SentTldProfile &tldProfile)
{
    SpamHeuristics::Context ctx = spamContextFor(folder, h.from, head, knownSenders,
                                                 orgHistory, msgIdSenders, junkDomains,
                                                 tldProfile);
    // Either half is the user's own answer: this message by its Message-ID,
    // or this sender by an earlier rescue. The sender half is what survives
    // the move — confirmJournalOp() destroys the row the Message-ID was
    // recorded on as soon as the server agrees the message left the folder.
    ctx.userNotSpam = (!h.msgid.isEmpty() && userCleared.contains(h.msgid))
        || notSpamSenders.contains(SpamHeuristics::normalizeAddress(
               SpamHeuristics::addressOf(h.from)));
    ctx.authInfo = h.authInfo;
    // Re-derived rather than read off h.suspicious: the marker deliberately
    // does not grade (soft or hard, it shows), while the scorer must — only
    // an outright failure may revoke the known-correspondent exemption.
    ctx.authFailed = SpamHeuristics::authResultsFailed(h.authInfo);
    ctx.authSoftFailed = SpamHeuristics::authResultsSoftFailed(h.authInfo);
    ctx.authPassed = SpamHeuristics::authResultsPassed(h.authInfo);
    ctx.arcPassed = SpamHeuristics::authResultsArcPassed(h.authInfo);
    ctx.authSubmitted = SpamHeuristics::authResultsSubmitted(h.authInfo);
    ctx.crypto = h.crypto;
    if (const auto it = junkSenders.constFind(SpamHeuristics::normalizeAddress(
            SpamHeuristics::addressOf(h.from)));
        it != junkSenders.constEnd()) {
        ctx.junkSender = it.value() ? SpamHeuristics::Context::JunkSenderVerified
                                    : SpamHeuristics::Context::JunkSenderUnverified;
    }
    const SpamHeuristics::Score s = SpamHeuristics::score({head, {}, {}}, ctx);
    h.spamScore = s.total;
    // Recorded as the user's answer rather than as a header-stage guess that
    // happens to agree with it: this copy of the message now carries the
    // decision itself, so it keeps working once the rescued copy it was
    // matched against has been purged.
    h.spamState = ctx.userNotSpam ? MessageListModel::SpamUserCleared
        : s.exempt                ? MessageListModel::SpamExempt
                                  : MessageListModel::SpamFromHeaders;
    h.spamDetail = s.exempt ? s.exemptReason : s.explanation();
    logSpamVerdict("head", folder, h.uid, SpamHeuristics::addressOf(h.from), s);
}

/// The arrival watch's key: account and folder path together, because every
/// account has an "INBOX" and the same uid in two of them is two messages.
/// \a folder may be scoped or plain; only its path is used.
static QString spamWatchKey(const QString &account, const QString &folder)
{
    return account + QChar(0x1f) + folder.section(QChar(0x1f), -1);
}

void MailClient::rescoreWithBody(const QString &folder, qint64 uid, KMime::Message *msg)
{
    if (!msg || uid <= 0 || !scoresSpamIn(folder))
        return;
    // The user's own answer, and the exemption, outrank anything a re-score can
    // find. Only the model knows it for a listed message; for one in another
    // folder the store is asked instead, so a prefetch cannot resurrect a
    // cleared mark.
    const int state = folder == m_selectedFolder ? m_messageModel.spamStateOf(uid)
                                                 : m_store.spamStateOf(folder, uid);
    if (state >= MessageListModel::SpamExempt)
        return;

    SpamHeuristics::Message m;
    m.head = msg->head();
    MimeUtils::collectBodies(msg, &m.text, &m.html);
    MimeUtils::collectAttachments(msg, &m.attachmentNames);
    m.encryptedArchive = MimeUtils::hasEncryptedArchive(msg);

    const QString fromValue = msg->from() ? msg->from()->asUnicodeString() : QString();
    const QString fromAddr = SpamHeuristics::addressOf(fromValue);
    const QString org = SpamHeuristics::organizationalDomainOf(fromAddr);
    SpamHeuristics::Context ctx =
        spamContextFor(folder, fromValue, m.head, m_store.knownCorrespondents({fromAddr}),
                       m_store.senderDomainHistory(org.isEmpty() ? QSet<QString>()
                                                                 : QSet<QString>{org}),
                       m_store.messageIdSenders(referencedMessageIds(m.head)),
                       m_store.junkSendersByDomain(org.isEmpty() ? QSet<QString>()
                                                                 : QSet<QString>{org}),
                       m_store.sentTldProfile());
    // The authentication verdict is the one thing the body cannot improve on,
    // and re-deriving it here would need the trusted-domain list all over
    // again — so it is carried over from the header pass where there is one.
    const QString authInfo = trustedAuthResults(msg, trustedAuthDomains());
    ctx.authInfo = authInfo;
    ctx.authPassed = SpamHeuristics::authResultsPassed(authInfo);
    ctx.arcPassed = SpamHeuristics::authResultsArcPassed(authInfo);
    ctx.authSubmitted = SpamHeuristics::authResultsSubmitted(authInfo);
    if (SpamHeuristics::authResultsFailed(authInfo))
        ctx.authFailed = true;
    ctx.authSoftFailed = SpamHeuristics::authResultsSoftFailed(authInfo);
    ctx.crypto = PgpMime::storedKind(PgpMime::kindFromHead(m.head));

    // Learned from the user's own junk moves (and the one-time seed of what
    // already sat in their junk folders): the same text they already threw
    // away, arriving again. Never asked for mail already sitting in junk —
    // the junk-folder rule owns that fact, and a junked message would match
    // its own fingerprint.
    if (!isJunkFolderKey(folder)) {
        ctx.junkContentMatch =
            m_store.junkContentHashKnown(SpamHeuristics::contentHash(m.text));
        // And sentence by sentence, for the same template under other words.
        const QStringList parts = SpamHeuristics::contentParts(m.text);
        ctx.junkPartsTotal = int(parts.size());
        ctx.junkPartsMatched = m_store.junkContentPartsKnown(parts);
    }

    // A copy of a message the user rescued elsewhere — the same test the header
    // pass makes, repeated because a body scored from the prefetch may be the
    // first time this folder's copy is looked at at all.
    if (const auto *mid = std::as_const(*msg).messageID(); mid && !mid->isEmpty()) {
        const QString msgid = QString::fromLatin1(mid->identifier());
        ctx.userNotSpam = !m_store.userClearedMessageIds({msgid}).isEmpty();
    }
    if (!fromAddr.isEmpty() && !m_store.notSpamSenders({fromAddr}).isEmpty())
        ctx.userNotSpam = true;
    if (!fromAddr.isEmpty()) {
        const auto junk = m_store.junkSenders({fromAddr});
        if (!junk.isEmpty())
            ctx.junkSender = junk.constBegin().value()
                ? SpamHeuristics::Context::JunkSenderVerified
                : SpamHeuristics::Context::JunkSenderUnverified;
    }

    const SpamHeuristics::Score s = SpamHeuristics::score(m, ctx);
    logSpamVerdict("body", folder, uid, fromAddr, s);
    const int newState = ctx.userNotSpam ? MessageListModel::SpamUserCleared
        : s.exempt                       ? MessageListModel::SpamExempt
                                         : MessageListModel::SpamWithBody;
    const QString detail = s.exempt ? s.exemptReason : s.explanation();
    m_store.setSpamVerdict(folder, uid, s.total, newState, detail);
    if (folder == m_selectedFolder)
        m_messageModel.setSpamVerdict(uid, s.total, newState, detail);

    // The arrival watch: a new arrival that came in under the threshold at
    // the header stage and crossed it now that the body rules could run.
    // Spent by this first body verdict whichever way it goes — one look per
    // arrival. Arrivals only, on purpose: mail the user has lived with keeps
    // its badge and stays put however the backfill re-scores it, the same
    // rule the header pass follows for a first listing.
    //
    // Whichever path brought the body in — the prefetch, or the user opening
    // the message. The viewer's call sites used to be excused so the message
    // on screen stayed under the reader, but the open still spent the watch
    // entry, so an arrival opened before the prefetch reached it wore the
    // mark and stayed in the inbox for good. An arrival that scores spam is
    // filed, exactly as pressing "Mark as spam" on the open message removes
    // it from under the reader.
    const auto watch = m_spamWatchArrivals.find(spamWatchKey(accountKey(), folder));
    if (watch != m_spamWatchArrivals.end() && watch->remove(uid)) {
        if (watch->isEmpty())
            m_spamWatchArrivals.erase(watch);
        if (newState == MessageListModel::SpamWithBody
            && s.total >= SpamHeuristics::spamThreshold())
            autoFileSpamMessage(folder, uid);
    }
}

bool MailClient::listsRecipients(const QString &folder) const
{
    const QString path = folder.section(QChar(0x1f), -1);
    if (path.isEmpty())
        return false;
    // What the account configuration says first, when it says anything. Only
    // the open account has one, which is why the name test below is the part
    // that has to stand on its own.
    if (!m_sentFolder.isEmpty() && path == m_sentFolder)
        return true;
    if (!m_draftsFolder.isEmpty() && path == m_draftsFolder)
        return true;
    return folderNameIsOutgoing(path);
}

bool MailClient::folderNameIsOutgoing(const QString &folder)
{
    const QString path = folder.section(QChar(0x1f), -1);
    if (path.isEmpty())
        return false;
    // Then the names, for the accounts whose server declares no special-use
    // and for the folders it has no attribute for at all (Templates, Outbox).
    // Matched on the leaf so that "[Gmail]/Sent Mail" and "INBOX.Sent" both
    // answer, and case-insensitively because servers disagree about that too.
    static const QStringList names = {
        QStringLiteral("sent"),          QStringLiteral("sent mail"),
        QStringLiteral("sent items"),    QStringLiteral("sent messages"),
        QStringLiteral("drafts"),        QStringLiteral("draft"),
        QStringLiteral("outbox"),        QStringLiteral("templates"),
        // Localised names the major web UIs create.
        QStringLiteral("odoslané"),      QStringLiteral("odoslaná pošta"),
        QStringLiteral("koncepty"),      QStringLiteral("rozpracované"),
        QStringLiteral("odeslaná pošta"), QStringLiteral("gesendet"),
        QStringLiteral("entwürfe"),      QStringLiteral("envoyés"),
        QStringLiteral("brouillons"),    QStringLiteral("enviados"),
        QStringLiteral("borradores"),
    };
    // Deliberately not folderLeaf(): that splits on the delimiter the server
    // reported, and on an account switch there is not one yet. m_folderSeparator
    // is cleared per account, so the fallback guesses from the folder model —
    // which still holds the *previous* account's folders — and guessed '.' for
    // Gmail, leaving "[Gmail]/Sent Mail" unsplit and unmatched until LIST
    // landed. The column heading and the search scope then changed a moment
    // after the folder opened, which is exactly the flicker this avoids.
    //
    // Both delimiters, always: no server uses a third, and a folder that is a
    // leaf under one reading is a leaf under the other.
    const int cut = qMax(path.lastIndexOf(QLatin1Char('/')), path.lastIndexOf(QLatin1Char('.')));
    return names.contains(path.mid(cut + 1).trimmed().toLower());
}

bool MailClient::isLocalAccountKey(const QString &accountKey) const
{
    if (accountKey.isEmpty())
        return false;
    // The open account is answered without touching settings, which is the
    // case this is asked about a few hundred times per folder load.
    if (accountKey == this->accountKey())
        return m_acct.local;
    QSettings s = AccountStore::settings();
    const int count = s.value(QStringLiteral("accounts/size")).toInt();
    for (int i = 0; i < count; ++i) {
        bool local = false;
        if (AccountStore::storedKeyAt(s, i, &local) == accountKey)
            return local;
    }
    return false;
}

bool MailClient::isJunkFolderKey(const QString &folder) const
{
    return isJunkFolder(folder.section(QChar(0x1f), -1));
}

bool MailClient::scoresSpamIn(const QString &folder) const
{
    // Never for an imported archive. Two reasons, and the second is the one
    // that matters: there is nothing to do with a verdict — no server to move
    // junk to, and the retention sweep already refuses to touch an archive
    // because imported mail is the only copy there is — and, worse, the rules
    // would be wrong. Archived mail routinely arrives without Received, Date
    // or Message-ID once it has been through an mbox export, and those three
    // together come to 53, over the threshold, on mail that is merely old.
    // It also never carries a trusted Authentication-Results, so none of the
    // ham credit that would offset them is available either.
    if (m_acct.local)
        return false;
    // The folder key may be scoped ("account\x1fINBOX") or a plain path, and
    // IMAP spells the inbox case-insensitively by RFC 3501. Sub-folders of the
    // inbox ("INBOX/Archive") are somewhere mail was filed on purpose and are
    // deliberately not included.
    const QString path = folder.section(QChar(0x1f), -1);
    if (path.compare(QLatin1String("INBOX"), Qt::CaseInsensitive) == 0)
        return true;
    return isJunkFolder(path);
}

void MailClient::appendScoredHeaders(QList<MessageListModel::Header> &out,
                                     const QString &folder,
                                     const QList<MailBackend::HeaderInfo> &infos,
                                     const QStringList &authDomains)
{
    // Only where the list will show it: everywhere else this is a string per
    // message the cache would carry and nothing would read.
    const bool wantsRecipients = listsRecipients(folder);
    const auto withRecipients = [wantsRecipients](MessageListModel::Header h,
                                                  const MailBackend::HeaderInfo &info) {
        if (wantsRecipients && info.message && info.message->to())
            h.to = info.message->to()->asUnicodeString();
        return h;
    };

    if (!scoresSpamIn(folder)) {
        // Still becomes rows — just unscored ones, settled at SpamExempt so
        // nothing downstream reads the untouched zero as a verdict.
        for (const auto &info : infos) {
            if (!info.message || info.uid <= 0)
                continue;
            MessageListModel::Header h =
                withRecipients(headerFromBackend(info, authDomains), info);
            h.spamState = MessageListModel::SpamExempt;
            out.append(h);
        }
        return;
    }

    QList<MessageListModel::Header> batch;
    QList<QByteArray> heads;
    QSet<QString> senders;
    QSet<QString> orgs;
    QSet<QString> references;
    QSet<QString> msgids;
    for (const auto &info : infos) {
        if (!info.message || info.uid <= 0)
            continue;
        batch.append(withRecipients(headerFromBackend(info, authDomains), info));
        heads.append(info.message->head());
        const QString addr = SpamHeuristics::addressOf(batch.constLast().from);
        senders.insert(addr);
        if (const QString org = SpamHeuristics::organizationalDomainOf(addr); !org.isEmpty())
            orgs.insert(org);
        references += referencedMessageIds(heads.constLast());
        if (!batch.constLast().msgid.isEmpty())
            msgids.insert(batch.constLast().msgid);
    }
    if (batch.isEmpty())
        return;
    // One allowlist query for the whole FETCH batch rather than one per
    // message: this runs on the GUI thread between deliveries, and a few
    // hundred round trips there would be felt in the list. The domain history
    // and the ancestor lookup are batched for exactly the same reason.
    const QSet<QString> known = m_store.knownCorrespondents(senders);
    const auto orgHistory = m_store.senderDomainHistory(orgs);
    const auto msgIdSenders = m_store.messageIdSenders(references);
    const auto junkDomains = m_store.junkSendersByDomain(orgs);
    // Which of these the user has already rescued. Same batching, same reason:
    // a folder being listed for the first time delivers thousands of headers.
    const QSet<QString> userCleared = m_store.userClearedMessageIds(msgids);
    const QSet<QString> notSpam = m_store.notSpamSenders(senders);
    const QHash<QString, bool> junkSenders = m_store.junkSenders(senders);
    const auto tldProfile = m_store.sentTldProfile();
    for (qsizetype i = 0; i < batch.size(); ++i) {
        scoreHeader(batch[i], folder, heads.at(i), known, orgHistory, msgIdSenders,
                    junkDomains, userCleared, notSpam, junkSenders, tldProfile);
    }
    out += batch;
}

void MailClient::harvestRecipients(const KMime::Message *msg, const QString &folder,
                                   qint64 uid)
{
    auto add = [this, &folder, uid](const auto *header) {
        if (!header)
            return;
        const auto mailboxes = header->mailboxes();
        for (const auto &mb : mailboxes)
            m_store.addSentRecipient(folder, uid, QString::fromLatin1(mb.address()),
                                     mb.hasName() ? mb.name() : QString());
    };
    add(std::as_const(*msg).to());
    add(std::as_const(*msg).cc());
}

void MailClient::setBusy(bool busy)
{
    if (m_busy == busy)
        return;
    m_busy = busy;
    Q_EMIT busyChanged();
}

// Collapse key for the breadcrumb: statuses about the same subject replace
// each other in place instead of stacking. Folder statuses are formatted as
// "FOLDER — detail…", so the key is the part before the em-dash — every
// "INBOX — checking… / cached, refreshing… / N of M headers…" update becomes
// one INBOX crumb that updates in place. Statuses without an em-dash (errors,
// "Loaded from cache", "Message sent") each key on their own digit-stripped
// text, so distinct ones still accrue but repeats don't.
static QString statusStem(const QString &s)
{
    const int dash = s.indexOf(QStringLiteral(" - "));
    if (dash > 0)
        return s.left(dash).simplified();
    QString stem;
    stem.reserve(s.size());
    for (const QChar &c : s) {
        if (!c.isDigit())
            stem.append(c);
    }
    return stem.simplified();
}

void MailClient::setStatus(const QString &text)
{
    // Keep a short breadcrumb of recent statuses instead of overwriting, so the
    // user can see the recent history (e.g. "fetching older… · cached ·
    // connected"), newest first. Progress updates that only change their
    // numbers replace the head rather than piling up.
    // An empty status means "the transient op finished" — don't add or wipe
    // anything; the trail keeps showing the last real state (folder sync etc.).
    if (text.isEmpty())
        return;

    const int maxTrail = 6;
    // Collapse against the whole trail, not just its head. Two operations
    // reporting progress at once take turns at the head, so a head-only check
    // never matched and the trail filled with one alternating pair repeated
    // over and over — "Importing Mail — 43931 messages · Trash — caching 1
    // body · Importing Mail — 43581 messages · …". One crumb per subject is
    // what the collapse was always meant to give.
    int existing = -1;
    const QString stem = statusStem(text);
    for (int i = 0; i < m_statusTrail.size(); ++i) {
        if (statusStem(m_statusTrail.at(i)) == stem) {
            existing = i;
            break;
        }
    }
    if (existing >= 0) {
        if (m_statusTrail.at(existing) == text)
            return; // identical — nothing changed
        // A progress crumb ticking its numbers is one line per tick here;
        // the log's own repeat collapsing folds a run of them into a count.
        qCInfo(logStatus).noquote() << text;
        // Updated in place rather than moved to the front: with two operations
        // running, promoting every update would have them swapping positions
        // on each tick, which reads as flicker even though it is only ever two
        // crumbs. Their numbers change where they stand.
        m_statusTrail[existing] = text;
    } else {
        qCInfo(logStatus).noquote() << text;
        m_statusTrail.prepend(text);
        while (m_statusTrail.size() > maxTrail)
            m_statusTrail.removeLast();
    }

    const QString composed = m_statusTrail.join(QStringLiteral("  ·  "));
    if (m_statusText == composed)
        return;
    m_statusText = composed;
    Q_EMIT statusTextChanged();
}

void MailClient::copyToClipboard(const QString &text) const
{
    if (auto *cb = QGuiApplication::clipboard())
        cb->setText(text);
}

static QString imageSaveDir()
{
    const QString configured = AdvancedConfig::s("attachments/imageSaveDir").trimmed();
    if (configured.isEmpty())
        return QStandardPaths::writableLocation(QStandardPaths::DownloadLocation);
    // "~/Pictures" is how anyone types a folder into a config line.
    if (configured == QLatin1String("~") || configured.startsWith(QLatin1String("~/")))
        return QDir::homePath() + configured.mid(1);
    return configured;
}

QStringList MailClient::pageImages(const QUrl &pageUrl) const
{
    return m_viewerHandler ? m_viewerHandler->pageImages(pageUrl) : QStringList();
}

QUrl MailClient::imageSaveFolder() const
{
    return QUrl::fromLocalFile(imageSaveDir());
}

/// A file name for one saved image: the part's own name where the URL carries
/// one (a content-id is often "image001.png@01D…"), else image-<n>, with an
/// extension that matches what the bytes are.
static QString imageFileName(const QUrl &url, const QByteArray &mimeType, int n)
{
    QString name;
    if (url.scheme() != QLatin1String("data"))
        name = url.path().section(QLatin1Char('/'), -1).section(QLatin1Char('@'), 0, 0);
    static const QRegularExpression unsafe(QStringLiteral("[\\\\/:*?\"<>|\\x00-\\x1f]"));
    name.replace(unsafe, QStringLiteral("_"));
    name = name.trimmed();
    if (name.isEmpty() || name.startsWith(QLatin1Char('.')))
        name = QStringLiteral("image-%1").arg(n);
    if (QFileInfo(name).suffix().isEmpty()) {
        const QString ext =
            QMimeDatabase().mimeTypeForName(QString::fromLatin1(mimeType)).preferredSuffix();
        name += QLatin1Char('.') + (ext.isEmpty() ? QStringLiteral("png") : ext);
    }
    return name;
}

/// \a dir/\a name, or "name (2).ext"… when that is taken — same as attachments.
static QString freeFilePath(const QString &dir, const QString &name)
{
    const QFileInfo info(name);
    const QString suffix =
        info.completeSuffix().isEmpty() ? QString() : QLatin1Char('.') + info.completeSuffix();
    QString candidate = dir + QLatin1Char('/') + name;
    for (int i = 1; QFile::exists(candidate); ++i)
        candidate = QStringLiteral("%1/%2 (%3)%4").arg(dir, info.baseName()).arg(i).arg(suffix);
    return candidate;
}

void MailClient::saveImages(const QStringList &urls)
{
    const QString dir = imageSaveDir();
    if (!QDir().mkpath(dir)) {
        Q_EMIT errorOccurred(tr("Cannot create %1").arg(dir));
        return;
    }
    // Shared by the remote fetches below, which finish whenever they do; the
    // last one to finish reports the total.
    struct Progress {
        int saved = 0;
        int failed = 0;
        int pending = 0;
    };
    auto progress = std::make_shared<Progress>();
    auto write = [dir, progress](const QUrl &url, const QByteArray &mime,
                                 const QByteArray &data, int n) {
        QFile out(freeFilePath(dir, imageFileName(url, mime, n)));
        if (!data.isEmpty() && out.open(QIODevice::WriteOnly) && out.write(data) == data.size())
            ++progress->saved;
        else
            ++progress->failed;
    };
    auto report = [this, dir, progress] {
        if (progress->failed == 0)
            setStatus(tr("Saved %n image(s) to %1", "", progress->saved).arg(dir));
        else
            setStatus(tr("Saved %n image(s) to %1, %2 failed", "", progress->saved)
                          .arg(dir)
                          .arg(progress->failed));
    };

    int n = 0;
    QSet<QString> seen;
    for (const QString &s : urls) {
        if (seen.contains(s))
            continue;
        seen.insert(s);
        ++n;
        const QUrl url(s);
        QByteArray mime;
        QByteArray data;
        if (url.scheme() == QLatin1String("mailove")) {
            if (m_viewerHandler && m_viewerHandler->inlinePart(url, &mime, &data))
                write(url, mime, data, n);
            else
                ++progress->failed;
        } else if (url.scheme() == QLatin1String("data")) {
            // data:<mime>[;base64],<payload>
            const int comma = s.indexOf(QLatin1Char(','));
            const QString meta = s.mid(5, comma - 5);
            const QByteArray payload = s.mid(comma + 1).toLatin1();
            mime = meta.section(QLatin1Char(';'), 0, 0).toLatin1();
            data = meta.endsWith(QLatin1String(";base64"), Qt::CaseInsensitive)
                ? QByteArray::fromBase64(QByteArray::fromPercentEncoding(payload))
                : QByteArray::fromPercentEncoding(payload);
            if (comma > 5)
                write(url, mime, data, n);
            else
                ++progress->failed;
        } else if (url.scheme() == QLatin1String("http") || url.scheme() == QLatin1String("https")) {
            // Only ever handed images the page already shows, so a remote one
            // here is one the reader allowed for this message.
            if (!m_imageNam)
                m_imageNam = new QNetworkAccessManager(this);
            ++progress->pending;
            QNetworkReply *reply = m_imageNam->get(QNetworkRequest(url));
            connect(reply, &QNetworkReply::finished, this,
                    [reply, url, n, write, report, progress] {
                        reply->deleteLater();
                        if (reply->error() == QNetworkReply::NoError)
                            write(url,
                                  reply->header(QNetworkRequest::ContentTypeHeader)
                                      .toString().section(QLatin1Char(';'), 0, 0).toLatin1(),
                                  reply->readAll(), n);
                        else
                            ++progress->failed;
                        if (--progress->pending == 0)
                            report();
                    });
        } else {
            ++progress->failed;
        }
    }
    if (progress->pending == 0)
        report();
}

QString MailClient::aboutText() const
{
    // ABOUT.md is compiled into the binary as a Qt resource at build time.
    QFile f(QStringLiteral(":/ABOUT.md"));
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text))
        return {};
    return QString::fromUtf8(f.readAll());
}

/// Cached "how many bodies are still missing here". The underlying query is a
/// LEFT JOIN over the whole folder — 200 ms on a large one — and the backfill
/// asked for it on every 600 ms tick purely to word a status crumb. It is
/// recomputed on folder change and when new headers arrive, and counted down
/// locally as bodies land.
int MailClient::missingBodiesIn(const QString &folder)
{
    return m_sync->missingBodiesIn(folder);
}

void MailClient::noteBodyStored(const QString &folder)
{
    m_sync->noteBodyStored(folder);
}

void MailClient::invalidateMissingBodies()
{
    m_sync->invalidateMissingBodies();
}

QString MailClient::openFolderSyncStatus(const QString &folder)
{
    return m_sync->openFolderSyncStatus(folder);
}

void MailClient::teardownSession()
{
    m_spamSwept = false; // the next connection sweeps again
    m_sync->teardown();
    // Closes every connection and reports the state change. Because this is a
    // deliberate teardown the backend stays quiet about it beyond that — no
    // connectionLost(), so nothing here tries to dial again, and in particular
    // m_pendingFolder keeps whatever folder an account switch just chose.
    m_backend->disconnectAccount();
    // m_selectedFolder deliberately survives a teardown. connectAccount() tears
    // the session down as its first step, so clearing here wiped the folder an
    // account switch had just chosen — leaving every consumer (the sidebar
    // highlight, openCurrent()'s "already open?" guard, and the keep-current
    // fallback when the folder list arrives) comparing against an empty string.
    // Everything that acts on it is already guarded by connected(), and the
    // paths that really mean "nothing is open" clear it themselves.
}

void MailClient::refreshCurrentFolder()
{
    if (!connected() || m_selectedFolder.isEmpty() || m_busy)
        return;
    // Same round trip as opening the folder — it is what re-reads the size —
    // but the folder is already on screen, so the answer only tops up the
    // newest headers. The intent is what tells the two apart when the reply
    // arrives.
    m_sync->refreshSelectedFolder(m_selectedFolder);
}

void MailClient::acquireTokenAndConnect()
{
    acquireToken([this](bool ok, const QString &) {
        if (ok)
            connectAccount();
    });
}

void MailClient::ensureAccessToken(std::function<void(bool, const QString &)> done)
{
    // Password auth has nothing that expires, and a local archive never
    // authenticates against anything at all.
    if (m_acct.authType == 0 || m_acct.local) {
        done(true, QString());
        return;
    }
    // The common case, and deliberately synchronous: a send must not acquire
    // an async hop per message for a token that is in date.
    if (!m_accounts.accessToken().isEmpty()
        && m_accounts.accessTokenExpiry() > QDateTime::currentDateTimeUtc()) {
        done(true, QString());
        return;
    }
    acquireToken(std::move(done));
}

void MailClient::finishTokenWaiters(bool ok, const QString &error)
{
    // Taken by value first: a waiter is free to ask for another token, and
    // appending to the list being walked is how that becomes a crash.
    const auto waiters = m_tokenWaiters;
    m_tokenWaiters.clear();
    for (const auto &waiter : waiters)
        waiter(ok, error);
}

void MailClient::acquireToken(std::function<void(bool, const QString &)> done)
{
    if (done)
        m_tokenWaiters.append(std::move(done));
    // One acquisition answers every waiter parked on it. Without this a send
    // and a reconnect racing the same expiry would open two browser windows.
    if (m_tokenInFlight)
        return;
    m_tokenInFlight = true;
    if (!m_oauth) {
        m_oauth = new OAuthHelper(this);
        connect(m_oauth, &OAuthHelper::tokensReady, this,
                [this](const QString &accessToken, const QString &refreshToken,
                       const QDateTime &expiry) {
                    m_refreshInFlight = false;
                    m_accounts.setAccessToken(accessToken, expiry);
                    if (!refreshToken.isEmpty()
                        && refreshToken != m_accounts.refreshToken()) {
                        m_accounts.setRefreshToken(refreshToken);
                        auto *write = new QKeychain::WritePasswordJob(kWalletService, this);
                        write->setKey(oauthWalletKey());
                        write->setTextData(refreshToken);
                        write->start();
                    }
                    // A connected backend holds the credentials it was
                    // given when it dialled; without this its copy stays at
                    // the token that just expired, which is what the SMTP leg
                    // would go on presenting for every message.
                    if (m_backend)
                        m_backend->updateAccessToken(accessToken);
                    m_tokenInFlight = false;
                    // Whatever the spinner was for ends here. A waiter that
                    // goes on to connect turns it straight back on; one that
                    // only wanted a token to send with would otherwise leave
                    // it spinning over nothing.
                    setBusy(false);
                    finishTokenWaiters(true, QString());
                });
        connect(m_oauth, &OAuthHelper::authorizationUrlChanged, this,
                &MailClient::oauthSignInUrlChanged);
        connect(m_oauth, &OAuthHelper::failed, this, [this](const QString &message) {
            setBusy(false);
            // A dead refresh token would fail forever — drop it so the next
            // attempt goes through the browser again. Only when it was the
            // refresh that failed: an abandoned copied sign-in link says
            // nothing about the token, which may be perfectly good.
            if (std::exchange(m_refreshInFlight, false)
                && !m_accounts.refreshToken().isEmpty()) {
                m_accounts.setRefreshToken(QString());
                auto *del = new QKeychain::DeletePasswordJob(kWalletService, this);
                del->setKey(oauthWalletKey());
                del->start();
            }
            setStatus(tr("Sign-in failed"));
            m_tokenInFlight = false;
            finishTokenWaiters(false, message);
            Q_EMIT errorOccurred(message);
        });
    }
    const auto provider = OAuthHelper::Provider(m_acct.authType);

    setBusy(true);
    const auto start = [this, provider](const QString &id, const QString &secret) {
        const bool linkOnly = std::exchange(m_signInLinkOnly, false);
        if (!linkOnly && !m_accounts.refreshToken().isEmpty()) {
            setStatus(tr("Refreshing sign-in"));
            m_refreshInFlight = true;
            m_oauth->refresh(provider, id, secret, m_accounts.refreshToken());
            return;
        }
        // The address, so the provider offers this account and not whichever
        // one the browser happens to be signed in to.
        const QString hint = !m_acct.email.isEmpty() ? m_acct.email : m_acct.user;
        m_oauth->authorize(provider, id, secret, hint, !linkOnly);
        if (!linkOnly) {
            setStatus(tr("Sign in in your browser"));
        } else if (!m_oauth->authorizationUrl().isEmpty()) {
            if (QClipboard *clipboard = QGuiApplication::clipboard())
                clipboard->setText(m_oauth->authorizationUrl().toString(QUrl::FullyEncoded));
            setStatus(tr("Sign-in link copied - open it in the browser signed in to %1")
                          .arg(hint));
        }
    };

    resolveOAuthClient(m_acct.authType, m_acct.clientId, m_acct.clientSecret, start);
}

QString MailClient::oauthSignInUrl() const
{
    return m_oauth ? m_oauth->authorizationUrl().toString(QUrl::FullyEncoded) : QString();
}

void MailClient::copyOAuthSignInLink()
{
    if (m_acct.authType == 0 || m_acct.local)
        return;
    // A browser sign-in already waiting: hand out its link rather than start
    // another, which would invalidate the one the user may have open.
    const QString waiting = oauthSignInUrl();
    if (!waiting.isEmpty()) {
        if (QClipboard *clipboard = QGuiApplication::clipboard())
            clipboard->setText(waiting);
        setStatus(tr("Sign-in link copied"));
        return;
    }
    // A silent refresh in flight ends on its own, one way or the other.
    if (m_tokenInFlight) {
        setStatus(tr("Sign-in already in progress - try again in a moment"));
        return;
    }
    m_signInLinkOnly = true;
    acquireToken([this](bool ok, const QString &) {
        if (ok && !connected())
            connectAccount();
    });
}

void MailClient::resolveOAuthClient(
    int authType, const QString &ownId, const QString &ownSecret,
    const std::function<void(const QString &, const QString &)> &ready)
{
    // Built-in desktop-client IDs so sign-in needs no manual setup (same
    // publicly-documented installed-app credentials Thunderbird ships; a
    // clientId in the account config overrides them).
    // Three places, most specific first: this account's own pair, then the
    // advanced-settings pair (one registration for every account), then the
    // built-ins. An own registration is the reason either override exists —
    // Google's and Microsoft's quotas are per client id, not per user.
    //
    // Shared with the background poll on purpose: it used to pass the
    // account's own pair alone, which is empty for every account that signed
    // in with the defaults — so its refresh failed and the account was
    // silently never polled.
    const bool gmail = OAuthHelper::Provider(authType) == OAuthHelper::Gmail;
    QString clientId = ownId;
    QString clientSecret = ownSecret;
    if (clientId.isEmpty()) {
        clientId = AdvancedConfig::s(gmail ? "oauth/googleClientId" : "oauth/microsoftClientId");
        clientSecret.clear();
        if (!clientId.isEmpty()) {
            // advanced.conf holds the client id and a placeholder; the secret
            // itself is in the wallet, under the key AdvancedConfig named when
            // it put it there. Absent is normal — most installed-app
            // registrations have no secret — so a failed lookup carries on
            // without one.
            auto *read = new QKeychain::ReadPasswordJob(kWalletService, this);
            read->setKey(AdvancedConfig::walletKeyFor(
                gmail ? QStringLiteral("oauth/googleClientSecret")
                      : QStringLiteral("oauth/microsoftClientSecret")));
            connect(read, &QKeychain::Job::finished, this, [read, clientId, ready] {
                ready(clientId, read->error() ? QString() : read->textData());
            });
            read->start();
            return;
        }
    }
    if (clientId.isEmpty()) {
        if (gmail) {
            clientId = QStringLiteral(
                "406964657835-aq8lmia8j95dhl1a2bvharmfk3t1hgqj.apps.googleusercontent.com");
            clientSecret = QStringLiteral("kSmqreRr0qwBWJgbf5Y-PjSU");
        } else {
            clientId = QStringLiteral("9e5f94bc-e8a4-4e73-b8be-63364c29d753");
            clientSecret.clear();
        }
    }
    ready(clientId, clientSecret);
}

void MailClient::connectAccount()
{
    // A local archive never connects — silently, so nothing in the UI ever
    // hints that this account is anything other than a quiet one.
    if (m_acct.local)
        return;
    if (!hasAccount()) {
        Q_EMIT errorOccurred(tr("No account configured yet."));
        return;
    }
    if (!m_accounts.secretReady()) {
        // Wallet lookup still in flight — connect as soon as it lands.
        m_connectWhenReady = true;
        setStatus(tr("Waiting for wallet"));
        return;
    }
    if (m_acct.authType != 0) {
        // OAuth: make sure we hold a live access token first.
        if (m_accounts.accessToken().isEmpty()
            || m_accounts.accessTokenExpiry() <= QDateTime::currentDateTimeUtc()) {
            acquireTokenAndConnect();
            return;
        }
    } else if (m_accounts.password().isEmpty()) {
        Q_EMIT errorOccurred(m_acct.bearerAuth
                                 ? tr("No API token set for this account.")
                                 : tr("No password set for this account."));
        return;
    }

    // Deliberately do NOT clear the folder/message models here: the cached
    // view stays on screen until the fresh server data merges into it —
    // clearing caused seconds of blank panes on every (re)connect.
    teardownSession();

    setBusy(true);
    setStatus(tr("Connecting to %1:%2").arg(m_acct.host).arg(m_acct.port));
    // The account decides which protocol answers; teardownSession() above has
    // already closed whatever the previous one held.
    setBackendProtocol(protocolFromSetting(m_acct.protocol));
    // Everything from here is the backend's: the outcome comes back through
    // connectedChanged / connectionLost / errorOccurred, wired up in
    // connectBackend().
    m_backend->connectAccount(backendCredentials());
}

MailBackend::Credentials MailClient::backendCredentials() const
{
    MailBackend::Credentials c;
    c.host = m_acct.host;
    c.port = m_acct.port;
    c.security = m_acct.security;
    c.user = m_acct.user;
    c.password = m_accounts.password();
    c.accessToken = m_accounts.accessToken();
    // A token account keeps its secret in the same place a password lives (the
    // wallet, under the same key), and it is the header it goes into that
    // differs — so hand it over as the access token, which is what every
    // backend already reads for "put this in Authorization".
    if (m_acct.bearerAuth && m_acct.authType == 0
        && protocolFromSetting(m_acct.protocol) == MailBackend::Protocol::Jmap) {
        c.accessToken = m_accounts.password();
        c.password.clear();
    }
    c.authType = m_acct.authType;
    c.smtpHost = m_acct.smtpHost;
    c.smtpPort = m_acct.smtpPort;
    c.smtpSecurity = m_acct.smtpSecurity;
    return c;
}

void MailClient::handleConnectionLost()
{
    setBusy(false);
    m_pendingFolder = m_selectedFolder; // restore it after reconnect
    teardownSession();
    setStatus(tr("Reconnecting"));
    QTimer::singleShot(2000, this, [this] {
        if (!connected() && hasAccount())
            connectAccount();
    });
}

MailClient::~MailClient()
{
    // Shutdown joins the workers this object owns directly; the cache workers
    // are MaintenanceScheduler's, and its destructor joins those. If quitting
    // ever hangs, these say which join it is sitting in rather than leaving a
    // silent process behind.
    abandonLocalSearch(); // a search worker must not outlive the model it fills
    endBulkLeg(QString()); // marks a row on the wire interrupted, as recovery would
    qCDebug(logTrace, "shutdown: stopping DKIM verifier");
    delete m_verifier;
    m_verifier = nullptr;
    // The importer checks the stop flag per message, so this join is short; a
    // partial import stays browsable and a re-import gets its own account.
    qCDebug(logTrace, "shutdown: stopping import");
    m_importStop.storeRelaxed(1);
    if (m_importThread)
        m_importThread->wait();
    qCDebug(logTrace, "shutdown: stopping cache workers");
    delete m_jobs;
    m_jobs = nullptr;
    qCDebug(logTrace, "shutdown: workers joined");
}

bool MailClient::reclaiming() const
{
    return m_jobs->reclaiming();
}

bool MailClient::indexRebuilding() const
{
    return m_jobs->indexRebuilding();
}

int MailClient::indexRebuildPercent() const
{
    return m_jobs->indexRebuildPercent();
}

bool MailClient::migrationRunning() const
{
    return m_jobs->migrationRunning();
}

QString MailClient::migrationLabel() const
{
    return m_jobs->migrationLabel();
}

QString MailClient::migrationEta() const
{
    return m_jobs->migrationEta();
}

int MailClient::migrationStep() const
{
    return m_jobs->migrationStep();
}

int MailClient::migrationStepCount() const
{
    return m_jobs->migrationStepCount();
}

int MailClient::migrationPercent() const
{
    return m_jobs->migrationPercent();
}

bool MailClient::reclaimWorthwhile()
{
    return m_jobs->reclaimWorthwhile();
}

QString MailClient::cacheSizeText()
{
    return m_jobs->cacheSizeText();
}

void MailClient::reclaimDiskSpace()
{
    m_jobs->reclaimDiskSpace();
}

/// Name fallback for servers that do not advertise RFC 6154 \All. Gmail always
/// does, so this only catches an odd proxy — deliberately narrow, because a
/// false positive would hide a folder the user actually wants.
bool MailClient::isAllMailName(const QString &mailBox)
{
    return mailBox.compare(QLatin1String("[Gmail]/All Mail"), Qt::CaseInsensitive) == 0
        || mailBox.compare(QLatin1String("[Google Mail]/All Mail"), Qt::CaseInsensitive) == 0;
}

void MailClient::listFolders()
{
    m_backend->listFolders();
}

/// What a folder listing means to the application: which mailboxes exist, how
/// the tree is drawn, which of them are special, and which one to open. None of
/// it is protocol-specific, which is why only the LIST itself moved out.
void MailClient::applyFolderListing(const QList<MailBackend::FolderInfo> &listed,
                                    QChar separator)
{
    setBusy(false);
    // The delimiter every folder path is built with; needed to form destination
    // paths when a folder is reparented.
    if (!separator.isNull())
        m_folderSeparator = separator;

    // A listing is the whole truth about the account it describes, so the
    // special folders start empty: without this an account switch keeps the
    // previous account's Sent (or Trash, or Junk) whenever the new server
    // neither states a role nor has a folder whose name gives it away — and
    // mail would then be filed into a mailbox on another account entirely.
    m_sentFolder.clear();
    m_draftsFolder.clear();
    m_trashFolder.clear();
    m_junkFolder.clear();
    // The arrival watch is deliberately not among them: it is keyed by
    // account (see spamWatchKey), and clearing it here threw away what the
    // background poll had recorded for the very account now being opened.
    m_allMailFolder.clear();

    QList<FolderModel::Folder> folders;
    for (const auto &info : listed) {
        // A role the server stated outright — RFC 6154 special-use over IMAP,
        // the mandatory `role` property over JMAP. The name guesses further
        // down are only for servers that say nothing.
        switch (info.role) {
        case MailBackend::FolderRole::Sent:
            m_sentFolder = info.path;
            break;
        case MailBackend::FolderRole::Drafts:
            m_draftsFolder = info.path;
            break;
        case MailBackend::FolderRole::Trash:
            m_trashFolder = info.path;
            break;
        case MailBackend::FolderRole::Junk:
            m_junkFolder = info.path;
            break;
        default:
            break;
        }
        // Gmail's All Mail duplicates every message that is already in INBOX
        // and in each label, so caching it stores the same bytes two to four
        // times over. Skipping it here keeps it out of the folder list, out of
        // storeFolders() and out of the backfill queue in one go.
        if (info.role == MailBackend::FolderRole::All || isAllMailName(info.path)) {
            m_allMailFolder = info.path;
            continue;
        }
        FolderModel::Folder f;
        f.mailBox = info.path;
        f.selectable = info.selectable;
        // Level and display name are filled in once the whole list is in, by
        // pathRows() — they depend on which ancestors are really mailboxes,
        // which a single descriptor cannot say.
        folders.append(f);
    }

    // Only what the server stated — the name guesses further on are not
    // stored. Kept for readers that never open this account (the MCP server
    // decides Junk/Trash for every account). An empty listing is a failed one,
    // not a server that has no folders, and records nothing.
    if (!listed.isEmpty())
        AccountStore::setServerFolderRoles(accountKey(), m_trashFolder, m_junkFolder);

    // The roles above are what isJunkFolderKey() answers from, and this
    // listing is where they arrive — usually after a folder is already open.
    // Re-deciding here is what makes the cached answer right for an account
    // whose server names its junk folder rather than spelling it "Spam".
    {
        const bool wasJunk = m_selectedIsJunk;
        m_selectedIsJunk = !m_selectedFolder.isEmpty() && isJunkFolderKey(m_selectedFolder);
        if (wasJunk != m_selectedIsJunk)
            Q_EMIT selectedFolderChanged();
    }

    // The same order the rest of the app builds trees in: inbox first,
    // then depth first with every parent directly above its children.
    //
    // The old rule compared whole paths as strings, which put "INBOX-old"
    // between "INBOX" and "INBOX/Work" ('-' sorts below '/') — and the
    // sidebar reads the tree off row order, so the child was orphaned from
    // its parent and the parent lost its expander. It also matched the
    // inbox with startsWith(), so "INBOX-old" was hoisted to the top as if
    // it were the inbox itself.
    const QChar sep = folderSeparator();
    std::sort(folders.begin(), folders.end(),
              [sep](const FolderModel::Folder &a, const FolderModel::Folder &b) {
                  return mailBoxPathLess(a.mailBox, b.mailBox, sep);
              });
    // Indent and display name, once the whole set is known — see pathRows().
    {
        QStringList paths;
        paths.reserve(folders.size());
        for (const auto &f : std::as_const(folders))
            paths.append(f.mailBox);
        const QList<PathRow> rows = pathRows(paths, sep);
        for (int i = 0; i < folders.size(); ++i) {
            folders[i].level = rows.at(i).level;
            folders[i].displayName = rows.at(i).name;
        }
    }
    // Fallback when the server doesn't advertise \Sent special-use.
    if (m_sentFolder.isEmpty()) {
        static const QStringList sentNames = {
            QStringLiteral("sent"), QStringLiteral("sent messages"),
            QStringLiteral("sent items"), QStringLiteral("sent mail")};
        for (const auto &f : std::as_const(folders)) {
            if (sentNames.contains(f.displayName.toLower())) {
                m_sentFolder = f.mailBox;
                break;
            }
        }
    }
    // Fallback when the server doesn't advertise \\Drafts special-use.
    if (m_draftsFolder.isEmpty()) {
        static const QStringList draftNames = {
            QStringLiteral("drafts"), QStringLiteral("draft"),
            QStringLiteral("draft messages")};
        for (const auto &f : std::as_const(folders)) {
            if (draftNames.contains(f.displayName.toLower())) {
                m_draftsFolder = f.mailBox;
                break;
            }
        }
    }
    Q_EMIT draftsFolderChanged();
    // Everything the server listed, before the sidebar drops what it does not
    // draw: the cache is this account's record of which mailboxes exist, and
    // the tree is rebuilt from it (with the same flattening applied) whenever
    // the account is shown without being connected.
    QStringList names;
    names.reserve(folders.size());
    for (const auto &f : std::as_const(folders))
        names.append(f.mailBox);

    flattenGmailNamespace(&folders);
    m_folderModel.setFolders(folders);
    // A fresh folder list restarts the all-folders background sync pass.
    m_sync->restartFolderQueue();
    m_store.storeFolders(accountKey(), names);
    scheduleUnreadRecount(); // the tree just changed; so did which pills exist
    sweepOldSpam(); // needs junkFolderName(), which the listing just settled
    setStatus(countNoun(folders.size(), "folder", "folders"));
    // Drop whatever an earlier version cached for the now-excluded archive.
    // Detection repeats on every connect, so an interrupted purge simply
    // resumes next session instead of leaving rows stranded.
    if (!m_allMailFolder.isEmpty())
        m_jobs->startAllMailPurge(m_store.scopedKey(m_allMailFolder));
    QString target = m_pendingFolder;
    qCDebug(logTrace, "listFolders done: pending=%s selected=%s folders=%d",
            qUtf8Printable(m_pendingFolder), qUtf8Printable(m_selectedFolder),
            int(names.size()));
    m_pendingFolder.clear();
    if (target.isEmpty()) {
        // Whatever is already open wins. Listing folders is a background
        // step that also runs on every reconnect, and forcing INBOX here
        // yanked the user out of the folder they had just opened — the
        // account switch opens the clicked folder from cache first, and
        // this landed a moment later and overrode it.
        target = (!m_selectedFolder.isEmpty() && names.contains(m_selectedFolder))
            ? m_selectedFolder
            : QStringLiteral("INBOX");
    }
    if (!m_allMailFolder.isEmpty() && target == m_allMailFolder)
        target = QStringLiteral("INBOX"); // it is no longer in the list
    // The user is searching this folder right now. This reopen is a
    // background step (connect, reconnect), and openFolder() starts by
    // cancelling the search and refilling the list with fresh folder rows —
    // the GUI serves the user before any worker, so the results stay until
    // the user leaves them. Nothing is lost: the folder tree above is
    // already updated, and clearSearch() reopens the folder itself (which
    // also re-arms the refresh and the IDLE watch).
    if (m_searchActive && target == m_selectedFolder) {
        qCDebug(logTrace, "listFolders done: search active, not reopening %s",
                qUtf8Printable(target));
        return;
    }
    openFolder(target);
}

bool MailClient::isJunkFolder(const QString &mailBox) const
{
    // The server's own answer first: RFC 6154 \Junk over IMAP, the `junk` role
    // over JMAP. It settles *which* mailbox is the junk one — but not that no
    // other holds spam, so the name heuristic still runs. This drives the
    // hostile-content defaults (plain text, no remote content), where a miss
    // silently downgrades protection and a false positive costs one click,
    // which is why the guessing is generous and stays that way. The name list
    // itself lives in SpamHeuristics so the junk_hash1 backfill — which walks
    // every account's folders with no server to ask — applies the same test.
    if (!m_junkFolder.isEmpty() && mailBox == m_junkFolder)
        return true;
    return SpamHeuristics::folderNameLooksJunk(mailBox);
}

QString MailClient::trashFolderName() const
{
    // Stated by the server (\Trash / the `trash` role) if it said anything.
    if (!m_trashFolder.isEmpty())
        return m_trashFolder;

    static const QStringList trashNames = {
        QStringLiteral("trash"), QStringLiteral("deleted items"),
        QStringLiteral("deleted messages"), QStringLiteral("deleted"),
        QStringLiteral("bin")};
    const QStringList boxes = m_folderModel.allMailBoxes();
    for (const QString &mailBox : boxes) {
        const QChar sep = mailBox.contains(QLatin1Char('/')) ? QLatin1Char('/')
                                                             : QLatin1Char('.');
        if (trashNames.contains(mailBox.section(sep, -1).toLower()))
            return mailBox;
    }
    return {};
}

QString MailClient::junkFolderName() const
{
    if (!m_junkFolder.isEmpty())
        return m_junkFolder;
    const QStringList boxes = m_folderModel.allMailBoxes();
    for (const QString &mailBox : boxes) {
        if (isJunkFolder(mailBox))
            return mailBox;
    }
    return {};
}

QString MailClient::junkFolderNameIn(const QString &account)
{
    if (account == accountKey())
        return junkFolderName();
    // The cache keeps only the names of another account's folders, not the
    // roles its server declared — so this is the name test on its own, the
    // same one the junk_hash1 backfill applies for the same reason.
    const QStringList boxes = m_store.cachedFolders(account);
    for (const QString &mailBox : boxes) {
        if (SpamHeuristics::folderNameLooksJunk(mailBox))
            return mailBox;
    }
    return {};
}

bool MailClient::isTrashFolder() const
{
    return !m_selectedFolder.isEmpty() && m_selectedFolder == trashFolderName();
}

/// Hides the given rows of the open folder and records \a op for them. The
/// shared body of every "this mail leaves this folder" gesture: delete, move,
/// mark as spam, rescue from spam. Nothing waits for the network — the list
/// updates now and the server is told afterwards, and if it refuses, the
/// mail comes back (see retireJournalOp).
int MailClient::journalRemoval(const QVariantList &rows, const QString &kind,
                               const QString &target)
{
    MailStore::JournalOp op;
    for (const QVariant &v : rows) {
        const int row = v.toInt();
        const qint64 uid = m_messageModel.uidAt(row);
        if (uid <= 0)
            continue;
        op.uids.append(uid);
        op.remoteIds.append(remoteIdOfRow(row, uid));
    }
    if (op.uids.isEmpty())
        return 0;
    op.op = kind;
    op.folder = m_selectedFolder;
    op.target = target;

    // Hidden, not removed. The rows, their bodies and their attachments stay
    // until the server agrees they are gone — that copy is what a rollback
    // restores from, and destroying it here would make the transaction
    // one-way.
    m_store.softDeleteMessages(m_selectedFolder, op.uids);
    m_messageModel.removeByUids(op.uids);
    invalidateMissingBodies();
    scheduleUnreadRecount();
    const int count = op.uids.size();
    journalAppend(op);
    return count;
}

void MailClient::deleteMessages(const QVariantList &rows)
{
    // Spam skips the trash when the setting says so — filing junk under
    // "deleted" only means clearing it out twice.
    const bool permanent = deleteIsPermanent();
    const QString trash = trashFolderName();
    if (!permanent && trash.isEmpty()) {
        Q_EMIT errorOccurred(tr("No trash folder found on the server."));
        return;
    }
    const int count = permanent
        ? journalRemoval(rows, QStringLiteral("delete"), {})
        : journalRemoval(rows, QStringLiteral("move"), trash);
    if (count > 0) {
        setStatus(permanent ? tr("%n deleted permanently", "", count)
                            : tr("%n moved to trash", "", count));
    }
}

void MailClient::markAsNotSpam(const QVariantList &rows)
{
    // In the junk folder this *is* the manual move out, reached by a different
    // gesture — so it goes through the same path rather than a second copy of
    // it. moveMessagesTo() already treats leaving the junk folder as the
    // reversal it is: it allowlists the senders, moves the mail, drops the
    // cached rows and says so. A rescue that behaved differently depending on
    // which button triggered it would be a bug waiting to happen.
    if (isJunkFolderKey(m_selectedFolder)) {
        moveMessagesTo(rows, QStringLiteral("INBOX"));
        return;
    }

    // Outside the junk folder there is nothing to move: the message is already
    // where the user wants it and only the mark is wrong.
    int cleared = 0;
    for (const QVariant &v : rows) {
        const int row = v.toInt();
        const qint64 uid = m_messageModel.uidAt(row);
        if (uid < 0)
            continue;
        // Allowlist the sender, not just this message. A false positive means
        // the rule was wrong about the person; correcting only the one message
        // would let the next one from them be marked all over again.
        const QString sender = SpamHeuristics::addressOf(m_messageModel.fromAt(row));
        if (!sender.isEmpty()) {
            m_store.addRecipient(sender);
            // And on the list that an authentication failure cannot revoke.
            // Being a known correspondent is evidence; this is the answer.
            m_store.setNotSpamSender(sender, true);
            m_store.setJunkSender(sender, false);
            // Reaching the mail of theirs that is already marked, here and in
            // every other folder — see clearSpamVerdictsFrom().
            m_store.clearSpamVerdictsFrom(sender);
            m_messageModel.clearSpamFrom(sender);
        }
        m_messageModel.clearSpam(uid);
        m_store.setSpamVerdict(m_selectedFolder, uid, SpamHeuristics::UserNotSpamWeight,
                               MessageListModel::SpamUserCleared, QString());
        // "Not spam" also unlearns the fingerprint, exactly as a rescue from
        // the junk folder does — the two are the same statement.
        learnJunkContent(uid, false);
        ++cleared;
    }
    if (cleared > 0)
        setStatus(tr("Not spam - sender added to your known contacts"));
}

QString MailClient::rawBodyHash(const QByteArray &raw)
{
    if (raw.isEmpty())
        return {};
    KMime::Message msg;
    msg.setContent(KMime::CRLFtoLF(raw));
    msg.parse();
    MimeUtils::repairTransferEncodings(&msg);
    QString text;
    QString html;
    MimeUtils::collectBodies(&msg, &text, &html);
    return SpamHeuristics::contentHash(text);
}

QString MailClient::cachedBodyHash(qint64 uid)
{
    return rawBodyHash(m_store.cachedBody(m_selectedFolder, uid));
}

QStringList MailClient::rawBodyParts(const QByteArray &raw)
{
    if (raw.isEmpty())
        return {};
    KMime::Message msg;
    msg.setContent(KMime::CRLFtoLF(raw));
    msg.parse();
    MimeUtils::repairTransferEncodings(&msg);
    QString text;
    QString html;
    MimeUtils::collectBodies(&msg, &text, &html);
    return SpamHeuristics::contentParts(text);
}

void MailClient::learnJunkContent(qint64 uid, bool junk)
{
    if (uid <= 0)
        return;
    // One read of the cached body for both fingerprints: the whole text, and
    // the same text sentence by sentence.
    const QByteArray raw = m_store.cachedBody(m_selectedFolder, uid);
    if (raw.isEmpty())
        return; // junked unread, nothing cached: teaches nothing
    if (junk) {
        m_store.addJunkContentHash(rawBodyHash(raw));
        m_store.addJunkContentParts(rawBodyParts(raw));
    } else {
        m_store.removeJunkContentHash(rawBodyHash(raw));
        m_store.removeJunkContentParts(rawBodyParts(raw));
    }
}

void MailClient::learnJunkSenders(const QVariantList &rows)
{
    const QStringList own = ownAddresses();
    for (const QVariant &v : rows) {
        const int row = v.toInt();
        const QString sender = SpamHeuristics::addressOf(m_messageModel.fromAt(row));
        if (sender.isEmpty())
            continue;
        // Withdraws any standing "not spam" for the sender first. The two
        // gestures are the same statement in opposite directions, and an
        // override that could only ever be granted would turn one rescue into
        // a permanent blind spot — the user has to be able to change their
        // mind. (It would also shadow the junk-sender entry below, since
        // user-not-spam outranks every rule.)
        m_store.setNotSpamSender(sender, false);
        // Never the user's own address: the self-spoofing extortion mail is
        // the commonest thing junked from it, and listing it would junk the
        // user's own notes and CCs. The own-address rules handle forgeries.
        if (own.contains(sender))
            continue;
        // Faked or real: only a DMARC (or compauth) pass speaks for the From
        // domain itself. Without one the junked message may have been a
        // forgery, and the rule will spare the owner's verified mail.
        const QString authInfo = m_messageModel.authInfoAt(row);
        const bool verified = SpamHeuristics::authResultsFromVerified(authInfo)
            && !SpamHeuristics::authResultsFailed(authInfo);
        m_store.setJunkSender(sender, true, verified);
    }
}

void MailClient::markAsJunk(const QVariantList &rows)
{
    const QString junk = junkFolderName();
    if (junk.isEmpty()) {
        Q_EMIT errorOccurred(tr("No spam folder found on the server."));
        return;
    }
    if (m_selectedFolder == junk)
        return;
    learnJunkSenders(rows);
    // The other thing the gesture teaches, besides the sender: the content.
    // The same text arriving again under a fresh envelope is what the
    // junk-content-match rule scores, and this is where its corpus grows. From
    // the cached body, so a message junked unread (nothing cached) teaches
    // nothing.
    for (const QVariant &v : rows) {
        const qint64 uid = m_messageModel.uidAt(v.toInt());
        learnJunkContent(uid, true);
    }
    // The local verdict is not journalled: it is mailove's own opinion about
    // the message, has never been sent anywhere, and already worked offline.
    // Only the move is something the server has to be told about.
    const int count = journalRemoval(rows, QStringLiteral("move"), junk);
    if (count > 0)
        setStatus(tr("%n moved to spam", "", count));
}

/// Files newly arrived spam into the Junk folder (spam/autoMove). Called by
/// the sync engine on the delta paths only — "everything newer than the
/// cache" — so the first listing of a mailbox can never mass-move an inbox
/// the user has already lived with: that mail keeps the badge and stays put.
///
/// Spam rows are stored, hidden and journalled here, and removed from
/// \a rows so the caller neither stores them again nor shows them. Rows under
/// the threshold are remembered instead: the body prefetch may push them over
/// (the junk-content-match rule cannot fire before the body exists), and
/// rescoreWithBody() finishes the job for those via autoFileSpamMessage().
///
/// Deliberately not taught to the junk-content corpus: that records the
/// user's own verdicts, and a scorer feeding its own corpus would harden one
/// false positive into a permanent +50 against everything like it.
void MailClient::autoFileSpamArrivals(const QString &folder,
                                      QList<MessageListModel::Header> &rows)
{
    autoFileSpamArrivalsIn(accountKey(), folder, rows);
}

MailStore::JournalOp MailClient::autoFileSpamArrivalsIn(const QString &account,
                                                        const QString &folder,
                                                        QList<MessageListModel::Header> &rows)
{
    MailStore::JournalOp op;
    if (rows.isEmpty() || !AdvancedConfig::b("spam/autoMove"))
        return op;
    const bool open = account == accountKey();
    // The same folder test scoresSpamIn() makes, against the account the
    // rows belong to: the open account's `local` flag says nothing about a
    // background one, and its \Junk mailbox is not the other account's.
    const QString path = folder.section(QChar(0x1f), -1);
    if (isLocalAccountKey(account))
        return op;
    if (path.compare(QLatin1String("INBOX"), Qt::CaseInsensitive) != 0)
        return op;
    const QString junk = junkFolderNameIn(account);
    if (junk.isEmpty())
        return op;
    QList<MessageListModel::Header> kept;
    QList<MessageListModel::Header> spam;
    kept.reserve(rows.size());
    for (const MessageListModel::Header &h : std::as_const(rows)) {
        // The same confident-tail test as the badge; exempt and user-cleared
        // outrank any score, exactly as everywhere else.
        if (h.spamState < MessageListModel::SpamExempt
            && h.spamScore >= SpamHeuristics::spamThreshold()) {
            spam.append(h);
            op.uids.append(h.uid);
            op.remoteIds.append(h.remoteId.isEmpty() ? QString::number(h.uid)
                                                     : h.remoteId);
        } else {
            kept.append(h);
            // A background account's rows go in too, under that account's
            // key. The body prefetch only runs for the open account, so
            // theirs wait until the account is opened — but the poll stores
            // them as already known, so no listing of the opened account
            // ever calls them arrivals again, and without an entry here a
            // body verdict over the threshold marked them and left them in
            // the inbox for good.
            if (h.spamState < MessageListModel::SpamExempt)
                m_spamWatchArrivals[spamWatchKey(account, folder)].insert(h.uid);
        }
    }
    if (spam.isEmpty())
        return op;
    // Stored before being hidden: the soft-deleted row is what a rollback
    // restores from if the server refuses the move.
    m_store.storeHeadersIn(account, folder, spam);
    m_store.softDeleteMessagesIn(account, folder, op.uids);
    op.op = QStringLiteral("move");
    op.folder = folder;
    op.target = junk;
    op.account = account;
    for (const MessageListModel::Header &h : std::as_const(spam)) {
        qCInfo(logSpam).noquote()
            << QStringLiteral("auto %1 uid=%2 from=%3: %4 >= %5 -> moved to %6%7")
                   .arg(path, QString::number(h.uid),
                        SpamHeuristics::addressOf(h.from),
                        QString::number(h.spamScore),
                        QString::number(SpamHeuristics::spamThreshold()), junk,
                        open ? QString() : QStringLiteral(" (account %1)").arg(account));
    }
    rows = kept;
    if (open) {
        journalAppend(op);
        scheduleUnreadRecount();
        setStatus(tr("%n moved to spam", "", spam.size()));
        return op;
    }
    // Another account's journal is only drained when that account is the
    // open one, so the op is recorded under its key — the change survives a
    // crash and is replayed on the next connect either way — and handed back
    // for the poll to send now on the connection it already holds.
    op.id = m_store.appendJournalOp(op);
    if (op.id == 0) {
        qCWarning(logSpam) << "auto" << path << "for" << account
                           << ": the move could not be journalled; the rows stay hidden"
                              " until the next reconcile puts them back";
    }
    return op;
}

void MailClient::settleBackgroundSpamMove(const QString &account,
                                          const MailStore::JournalOp &op,
                                          MailBackend::Error error, const QString &message)
{
    // Success is the only reply acted on. Everything else — a refused move,
    // a missing mailbox, a dropped connection — is left to the account's own
    // drain when it is next opened, which has the retries, the rollback and
    // the failed-ops list; duplicating those here for a poll nobody is
    // watching would be a second journal.
    if (error != MailBackend::Error::None) {
        qCInfo(logSpam) << "auto" << op.folder << "for" << account
                        << ": move deferred to the account's next connect -" << message;
        return;
    }
    // The same finish confirmJournalOp() gives the open account's moves: the
    // provisional rows go for good, and the op with them.
    m_store.removeMessagesIn(account, op.folder, op.uids);
    if (op.id != 0)
        m_store.dropJournalOp(op.id);
    qCInfo(logSpam) << "auto" << op.folder << "for" << account << ":" << op.uids.size()
                    << "moved to" << op.target << "on the poll connection";
    ++m_cachedFolderRevision;
    Q_EMIT cachedFoldersChanged();
    // The poll counted this account's unread before the move, and that number
    // is pinned as the sidebar's until the next tick — which would promise
    // the very message that just left. The cache was reconciled with the
    // server moments ago on the same pass, so it is the better source now,
    // exactly as reconcileUnseenIn() decides after a correction of its own.
    m_serverCountedAccounts.remove(account);
    scheduleUnreadRecount();
}

void MailClient::autoFileSpamMessage(const QString &folder, qint64 uid)
{
    if (!AdvancedConfig::b("spam/autoMove") || uid <= 0)
        return;
    const QString junk = junkFolderName();
    if (junk.isEmpty() || isJunkFolderKey(folder))
        return;
    MailStore::JournalOp op;
    op.op = QStringLiteral("move");
    op.folder = folder;
    op.target = junk;
    op.uids.append(uid);
    const QString remoteId = m_store.remoteIdFor(folder, uid);
    op.remoteIds.append(remoteId.isEmpty() ? QString::number(uid) : remoteId);
    m_store.softDeleteMessages(folder, {uid});
    if (folder == m_selectedFolder)
        m_messageModel.removeByUids({uid});
    invalidateMissingBodies();
    scheduleUnreadRecount();
    qCInfo(logSpam).noquote()
        << QStringLiteral("auto %1 uid=%2: body score crossed the threshold -> moved to %3")
               .arg(folder.section(QChar(0x1f), -1), QString::number(uid), junk);
    journalAppend(op);
    setStatus(tr("%n moved to spam", "", 1));
}

void MailClient::moveMessagesTo(const QVariantList &rows, const QString &targetFolder)
{
    if (targetFolder.isEmpty() || targetFolder == m_selectedFolder)
        return;

    // Taking a message *out* of the junk folder is the same statement as
    // pressing "Not spam", made with a different gesture, and it has to be
    // recorded the same way. Without this the message keeps its old score, is
    // re-scored from scratch when it lands, and can be marked all over again in
    // its new folder — and the next message from that sender certainly will be.
    //
    // The sender is what gets remembered, not the message: a false positive
    // means the rules were wrong about a person, and correcting one message
    // would leave the next one from them to be marked again.
    //
    // Only a rescue counts. Moving junk on to the trash, or filing it in
    // another junk folder, is agreement with the verdict rather than a reversal
    // of it, and must not allowlist anybody.
    const bool rescuedFromJunk = isJunkFolderKey(m_selectedFolder)
        && !isJunkFolderKey(targetFolder)
        && targetFolder != trashFolderName();
    // The drag into the junk folder is the same statement markAsJunk() makes
    // with a button, and it teaches the same two things: the sender and the
    // content.
    if (isJunkFolderKey(targetFolder) && !isJunkFolderKey(m_selectedFolder)) {
        learnJunkSenders(rows);
        for (const QVariant &v : rows) {
            const qint64 uid = m_messageModel.uidAt(v.toInt());
            learnJunkContent(uid, true);
        }
    }
    QStringList rescuedSenders;
    if (rescuedFromJunk) {
        for (const QVariant &v : rows) {
            const int row = v.toInt();
            if (m_messageModel.uidAt(row) <= 0)
                continue;
            const QString sender = SpamHeuristics::addressOf(m_messageModel.fromAt(row));
            if (!sender.isEmpty())
                rescuedSenders.append(sender);
        }
    }

    // Recorded before the move rather than after it. The allowlisting is a
    // statement about a person, made by the user pressing the button — it is
    // not conditional on the server accepting the move, and a move that is
    // later rolled back does not make the sender spam again.
    for (const QString &sender : std::as_const(rescuedSenders)) {
        m_store.addRecipient(sender);
        m_store.setNotSpamSender(sender, true);
        m_store.setJunkSender(sender, false);
        // Their mail elsewhere, which is where the user will look next: the
        // copy being rescued is about to leave this folder, and the inbox it
        // lands in may already hold others of theirs wearing the mark.
        m_store.clearSpamVerdictsFrom(sender);
        m_messageModel.clearSpamFrom(sender);
    }

    // And about this message, which is the narrower and stronger half of it:
    // the sender allowlist yields to an authentication failure by design, so on
    // its own it would let the rescued message be marked all over again the
    // moment it landed in its new folder. Written onto the outgoing rows before
    // journalRemoval() soft-deletes them — they are the only copy that exists
    // until the server confirms the move, and their Message-ID is what
    // MailStore::userClearedMessageIds() matches the arriving copy against.
    if (rescuedFromJunk) {
        for (const QVariant &v : rows) {
            const int row = v.toInt();
            const qint64 uid = m_messageModel.uidAt(row);
            if (uid <= 0)
                continue;
            m_messageModel.clearSpam(uid);
            m_store.setSpamVerdict(m_selectedFolder, uid, SpamHeuristics::UserNotSpamWeight,
                                   MessageListModel::SpamUserCleared, QString());
            // And unlearned by content, or the identical copy arriving
            // tomorrow is marked all over again by the very fingerprint this
            // message taught on its way in.
            learnJunkContent(uid, false);
        }
    }

    const int count = journalRemoval(rows, QStringLiteral("move"), targetFolder);
    if (count <= 0)
        return;
    const QString where = folderLeaf(targetFolder);
    setStatus(rescuedSenders.isEmpty()
                  ? tr("%n moved to %1", "", count).arg(where)
                  : tr("%n moved to %1 - sender added to your known contacts",
                       "", count).arg(where));
}

QChar MailClient::folderSeparator() const
{
    // An archive is built by the importer, which always joins with '/'. Asking
    // it to guess is what let a previously-connected IMAP account's '.' leak in
    // and turn "mail.example.com/Inbox" into a leaf of "com/Inbox".
    if (m_acct.local)
        return QLatin1Char('/');
    if (!m_folderSeparator.isNull())
        return m_folderSeparator;
    // Before the first LIST lands, infer it the way the special-folder
    // lookups do: '/' when any path uses it, '.' otherwise.
    const QStringList boxes = m_folderModel.allMailBoxes();
    for (const QString &box : boxes) {
        if (box.contains(QLatin1Char('/')))
            return QLatin1Char('/');
    }
    return QLatin1Char('.');
}

QString MailClient::folderLeaf(const QString &mailBox) const
{
    return mailBox.section(folderSeparator(), -1);
}

QString MailClient::folderParent(const QString &mailBox) const
{
    const QChar sep = folderSeparator();
    const int cut = mailBox.lastIndexOf(sep);
    return cut < 0 ? QString() : mailBox.left(cut);
}

QString MailClient::folderDisplayParent(const QString &mailBox) const
{
    // Read from the ancestors that really are mailboxes, exactly as pathRows()
    // draws the tree. An imported archive keeps its mail under the server
    // directory it came from ("mail.example.com/Inbox") without that directory
    // being a mailbox, so the string prefix is not the parent on screen — and
    // a drop has to mean what the user sees.
    const QChar sep = folderSeparator(); // the account's real delimiter, not a guess
    const QStringList boxes = m_folderModel.allMailBoxes();
    const QSet<QString> known(boxes.cbegin(), boxes.cend());
    const QStringList parts = mailBox.split(sep);
    QString parent;
    QString prefix;
    for (int i = 0; i + 1 < parts.size(); ++i) {
        prefix += (i == 0 ? QString() : QString(sep)) + parts.at(i);
        if (known.contains(prefix))
            parent = prefix;
    }
    return parent;
}

QString MailClient::folderDisplayLeaf(const QString &mailBox) const
{
    const QString parent = folderDisplayParent(mailBox);
    return parent.isEmpty() ? mailBox : mailBox.mid(parent.size() + 1);
}

QString MailClient::freeChildPath(const QString &parent, const QString &leaf) const
{
    const QChar sep = folderSeparator();
    const QStringList boxes = m_folderModel.allMailBoxes();
    const auto pathOf = [&](const QString &name) {
        return parent.isEmpty() ? name : parent + sep + name;
    };
    QString candidate = pathOf(leaf);
    for (int n = 2; boxes.contains(candidate); ++n)
        candidate = pathOf(QStringLiteral("%1 (%2)").arg(leaf).arg(n));
    return candidate;
}

QStringList MailClient::folderSubtree(const QString &mailBox) const
{
    const QString prefix = mailBox + folderSeparator();
    QStringList out;
    const QStringList boxes = m_folderModel.allMailBoxes();
    for (const QString &box : boxes) {
        if (box == mailBox || box.startsWith(prefix))
            out.append(box);
    }
    // Deepest first: a server may refuse to DELETE a mailbox that still has
    // children, and never the other way round.
    std::sort(out.begin(), out.end(), [](const QString &a, const QString &b) {
        return a.size() > b.size();
    });
    return out;
}

bool MailClient::folderProtected(const QString &mailBox) const
{
    if (mailBox.isEmpty())
        return true;
    // A local archive is plain storage: no folder has server-side meaning, so
    // even INBOX, Trash or Sent may be renamed, moved or deleted.
    if (m_acct.local)
        return false;
    if (mailBox.compare(QLatin1String("INBOX"), Qt::CaseInsensitive) == 0)
        return true;
    // Drafts belongs here with the others: it is a RFC 6154 special-use
    // mailbox, and a server that requires one recreates it the moment it is
    // renamed away — which looks exactly like the move left a copy behind,
    // because the folder is now in both places.
    return mailBox == trashFolderName() || mailBox == junkFolderName()
        || mailBox == m_sentFolder || mailBox == m_draftsFolder
        || mailBox == m_allMailFolder;
}

bool MailClient::canMoveFolder(const QString &mailBox, const QString &newParent) const
{
    // Offline is not a reason to refuse: the move is made locally and queued,
    // exactly as a local archive's always was. What is still refused is a move
    // that could not be made at all — onto itself, into its own subtree, or
    // onto a path something else already occupies.
    if (mailBox.isEmpty() || mailBox == newParent)
        return false;
    if (folderProtected(mailBox))
        return false;
    const QChar sep = folderSeparator();
    if (folderDisplayParent(mailBox) == newParent)
        return false; // already sits there
    if (newParent.startsWith(mailBox + sep))
        return false; // a folder cannot become its own descendant
    const QStringList boxes = m_folderModel.allMailBoxes();
    if (!newParent.isEmpty() && !boxes.contains(newParent))
        return false;
    // Occupied destination: the server would reject the RENAME, and merging
    // two mailboxes is not something a drop should be able to mean.
    const QString leaf = folderDisplayLeaf(mailBox);
    return !boxes.contains(newParent.isEmpty() ? leaf : newParent + sep + leaf);
}

void MailClient::moveFolder(const QString &mailBox, const QString &newParent)
{
    // No connection check: the move is made in the cache and the tree now, and
    // the server is told when there is one (see renameFolderOnServer).
    if (!canMoveFolder(mailBox, newParent))
        return;
    const QChar sep = folderSeparator();
    const QString leaf = folderDisplayLeaf(mailBox);
    const QString dest = newParent.isEmpty() ? leaf : newParent + sep + leaf;
    renameFolderOnServer(mailBox, dest,
                         newParent.isEmpty()
                             ? tr("%1 moved to the top level").arg(leaf)
                             : tr("%1 moved into %2").arg(leaf, folderLeaf(newParent)));
}

QString MailClient::folderRenameBlockedReason(const QString &mailBox) const
{
    if (mailBox.isEmpty())
        return tr("No folder selected");
    if (m_acct.local)
        return {}; // plain storage: no folder here means anything to a server
    // Being offline no longer blocks it: the rename happens in the cache and
    // the tree, and reaches the server when there is one.
    // Named after the folder, so the menu says which one it is talking about.
    // RFC 3501 §6.3.5: renaming INBOX moves its messages out and leaves INBOX
    // in place, so it is not a rename at all. RFC 6154 special-use: a server
    // that requires one recreates it under the old name straight away.
    if (mailBox.compare(QLatin1String("INBOX"), Qt::CaseInsensitive) == 0)
        return tr("INBOX cannot be renamed (RFC 3501)");
    if (mailBox == m_sentFolder || mailBox == m_draftsFolder
        || mailBox == trashFolderName() || mailBox == junkFolderName()
        || mailBox == m_allMailFolder) {
        return tr("%1 cannot be renamed (RFC 6154)").arg(folderDisplayLeaf(mailBox));
    }
    return {};
}

void MailClient::renameFolder(const QString &mailBox, const QString &newName)
{
    const QString leaf = newName.trimmed();
    if (leaf.isEmpty() || !folderRenameBlockedReason(mailBox).isEmpty())
        return;
    const QChar sep = folderSeparator();
    if (leaf.contains(sep)) {
        // A separator in the name would reparent the folder, which is what
        // dragging it is for. Renaming only ever changes the last step.
        Q_EMIT errorOccurred(tr("A folder name cannot contain %1.").arg(sep));
        return;
    }
    if (leaf == folderDisplayLeaf(mailBox))
        return; // unchanged
    const QString parent = folderDisplayParent(mailBox);
    const QString dest = parent.isEmpty() ? leaf : parent + sep + leaf;
    if (m_folderModel.allMailBoxes().contains(dest)) {
        Q_EMIT errorOccurred(tr("A folder named %1 is already there.").arg(leaf));
        return;
    }
    renameFolderOnServer(mailBox, dest, tr("Renamed to %1").arg(leaf));
}

bool MailClient::folderDeleteIsPermanent(const QString &mailBox) const
{
    const QString trash = trashFolderName();
    if (trash.isEmpty())
        return true; // nowhere to move it to
    return mailBox == trash || mailBox.startsWith(trash + folderSeparator());
}

void MailClient::deleteFolder(const QString &mailBox)
{
    // Offline is fine here too: the folder leaves the tree now and the server
    // is told when there is a connection. Its mail is kept until then, which
    // is what an abandoned delete is undone from.
    if (mailBox.isEmpty() || folderProtected(mailBox))
        return;

    const QString leaf = folderLeaf(mailBox);
    if (!folderDeleteIsPermanent(mailBox)) {
        renameFolderOnServer(mailBox, freeChildPath(trashFolderName(), leaf),
                             tr("%1 moved to trash").arg(leaf));
        return;
    }

    if (m_acct.local) {
        // No server holds a copy: dropping the subtree from the folder list
        // and purging its cached mail IS the deletion — there is nothing to
        // journal and nothing to keep the mail for. The purge runs chunked on
        // the worker; the tree and the open folder update now.
        const QStringList doomed = folderSubtree(mailBox);
        dropFoldersFromTree(doomed);
        purgeCachedFolders(doomed);
        setStatus(tr("%1 deleted").arg(leaf));
        return;
    }

    // Already in the trash: this really removes it. The subtree goes deepest
    // first, one op per mailbox — a server may refuse to DELETE a mailbox that
    // still has children, and replay is serial, so queueing them in that order
    // is all the sequencing this needs. The chained-callback version this
    // replaces was doing by hand what the journal now does for every change.
    const QStringList doomed = folderSubtree(mailBox);
    if (doomed.isEmpty())
        return;

    // The tree loses them now. The cached mail stays until the server agrees,
    // which is what a rollback puts back — dropping the folder from the list
    // is the folder-sized equivalent of hiding a message row.
    dropFoldersFromTree(doomed);
    setStatus(tr("%1 deleted").arg(leaf));
    for (const QString &box : doomed) {
        MailStore::JournalOp op;
        op.op = QStringLiteral("folder_delete");
        op.folder = box;
        journalAppend(op);
    }
}

/// Takes \a folders out of the stored list and the sidebar, leaving their
/// cached mail alone. Both a provisional delete and the undo of one go through
/// here, which is why it does not purge: the mail is what makes the undo
/// possible.
void MailClient::dropFoldersFromTree(const QStringList &folders)
{
    QStringList remaining = m_store.cachedFolders(accountKey());
    for (const QString &box : folders)
        remaining.removeAll(box);
    m_store.storeFolders(accountKey(), remaining);
    m_folderModel.setFolders(foldersFromPaths(remaining));
    if (!folders.contains(m_selectedFolder))
        return;
    // Whatever was open inside the deleted subtree is gone; land on whatever
    // still exists — even INBOX may have been in there, for a local archive.
    if (remaining.contains(QStringLiteral("INBOX")))
        openFolder(QStringLiteral("INBOX"));
    else if (!remaining.isEmpty())
        openFolder(remaining.first());
    else {
        m_selectedFolder.clear();
        Q_EMIT selectedFolderChanged();
        m_messageModel.clear();
    }
}

/// Puts \a folders back in the stored list and the sidebar, in tree order —
/// undoing dropFoldersFromTree() when the server refused the delete.
void MailClient::restoreFoldersToTree(const QStringList &folders)
{
    QStringList boxes = m_store.cachedFolders(accountKey());
    for (const QString &box : folders) {
        if (!boxes.contains(box))
            boxes.append(box);
    }
    sortMailBoxPaths(&boxes, folderSeparator());
    m_store.storeFolders(accountKey(), boxes);
    m_folderModel.setFolders(foldersFromPaths(boxes));
}

void MailClient::renameFolderOnServer(const QString &from, const QString &to,
                                      const QString &doneStatus)
{
    setBusy(true);
    // The rename happens here and now, for a server account exactly as for a
    // local archive: the cache re-key *is* the rename, and the only difference
    // is that a server has still to be told about it. The mail did not change,
    // only the path it is filed under, so re-keying beats making the user sync
    // the whole folder again.
    //
    // The re-key runs on a worker (it rewrites body blobs) and the tree waits
    // for it: reopening a folder whose rows are still being re-keyed would show
    // it half empty.
    const bool local = m_acct.local;
    renameCachedFolder(from, to, [this, from, to, doneStatus, local] {
        renameFolderPaths(from, to);
        setBusy(false);
        setStatus(doneStatus);
        if (local)
            return; // no server holds a copy: the re-key was the whole job
        MailStore::JournalOp op;
        op.op = QStringLiteral("folder_rename");
        op.folder = from;
        op.target = to;
        journalAppend(op);
    });
}

/// Moves the folder list, the folder model and the open folder onto \a to
/// after the cached rows have been re-keyed. Both directions of a rename go
/// through this — making it, and undoing it.
void MailClient::renameFolderPaths(const QString &from, const QString &to)
{
    // The re-key rewrites each path in place but leaves the stored row order
    // alone, and the tree is drawn from that order — a folder moved under a
    // parent further down the list would render as an indented orphan.
    QStringList boxes = m_store.cachedFolders(accountKey());
    sortMailBoxPaths(&boxes, folderSeparator());
    m_store.storeFolders(accountKey(), boxes);
    m_folderModel.setFolders(foldersFromPaths(boxes));
    // RENAME takes the subtree with it, so the open folder may be sitting at a
    // path that no longer exists. Follow it to the new one.
    const QString prefix = from + folderSeparator();
    if (m_selectedFolder == from || m_selectedFolder.startsWith(prefix)) {
        setSelectedFolder(to + m_selectedFolder.mid(from.size()));
        Q_EMIT selectedFolderChanged();
        openFolder(m_selectedFolder);
    }
}

void MailClient::renameCachedFolder(const QString &from, const QString &to,
                                    std::function<void()> done)
{
    m_jobs->renameCachedFolder(accountKey(), from, to, folderSeparator(),
                               std::move(done));
}

void MailClient::pollOtherAccounts()
{
    if (m_accountPollBusy)
        return; // the previous round is still going; skip this tick
    const QList<QVariantMap> accounts = m_accounts.all();
    auto queue = std::make_shared<QList<QVariantMap>>();
    for (int i = 0; i < accounts.size(); ++i) {
        if (i == currentAccount())
            continue; // it has a live session and IDLE of its own
        const QVariantMap &a = accounts.at(i);
        if (a.value(QStringLiteral("local"), false).toBool())
            continue; // an archive has no server to ask
        if (a.value(QStringLiteral("host")).toString().isEmpty()
            || a.value(QStringLiteral("user")).toString().isEmpty())
            continue;
        queue->append(a);
    }
    if (queue->isEmpty())
        return;

    m_accountPollBusy = true;
    // One at a time. Firing every account at once would open as many
    // simultaneous logins as there are accounts, which is exactly what servers
    // that count connections per IP object to.
    auto step = std::make_shared<std::function<void()>>();
    *step = [this, queue, step] {
        if (queue->isEmpty()) {
            m_accountPollBusy = false;
            scheduleUnreadRecount(); // fold the new counts into the sidebar
            return;
        }
        const QVariantMap account = queue->takeFirst();
        // The round only moves — and m_accountPollBusy only clears — when this
        // account calls back. Every error path in pollAccount() does, but "no
        // reply at all" is not an error path: an account that simply never
        // answered parked the flag forever, and every later tick bailed out at
        // the top — one stalled account silently cost every account queued
        // behind it its polling for the rest of the session. The deadline is
        // on the account's slot in the round, not on its work: a completion
        // that arrives late still runs its own cleanup, and the guard here
        // just makes its advance the no-op instead of a double step.
        auto advanced = std::make_shared<bool>(false);
        const auto advance = [advanced, step] {
            if (*advanced)
                return;
            *advanced = true;
            (*step)();
        };
        constexpr int kAccountDeadlineMs = 2 * 60 * 1000;
        const QString who = account.value(QStringLiteral("user")).toString()
            + QLatin1Char('@') + account.value(QStringLiteral("host")).toString();
        QTimer::singleShot(kAccountDeadlineMs, this, [advanced, advance, who] {
            if (*advanced)
                return; // finished in time; nothing to rescue
            qCWarning(logUnread) << "background poll:" << who
                                 << "did not finish within its deadline - moving on";
            advance();
        });
        pollAccount(account, advance);
    };
    (*step)();
}

void MailClient::pollAccount(const QVariantMap &account, const std::function<void()> &done)
{
    const QString host = account.value(QStringLiteral("host")).toString();
    const QString user = account.value(QStringLiteral("user")).toString();
    const int port = account.value(QStringLiteral("port"), 993).toInt();
    const int security = account.value(QStringLiteral("security"), int(SslTls)).toInt();
    const int authType = account.value(QStringLiteral("authType"), 0).toInt();
    const bool bearerAuth = account.value(QStringLiteral("bearerAuth"), false).toBool();
    const MailBackend::Protocol protocol = protocolFromSetting(
        account.value(QStringLiteral("protocol"),
                      static_cast<int>(MailBackend::Protocol::Imap)).toInt());
    QString key = account.value(QStringLiteral("cacheKey")).toString();
    if (key.isEmpty())
        key = user + QLatin1Char('@') + host;

    // A backend instance is one account, so an account that is not the open one
    // gets a short-lived backend of its own. That also means a JMAP account
    // polls correctly without this code knowing anything about either protocol.
    auto connectWith = [this, host, port, security, user, authType, bearerAuth, protocol,
                        key, done]
                       (const QString &secret) {
        if (secret.isEmpty()) {
            done();
            return;
        }
        MailBackend::Credentials creds;
        creds.host = host;
        creds.port = port;
        creds.security = security;
        creds.user = user;
        creds.authType = authType;
        if (authType != 0 || (bearerAuth && protocol == MailBackend::Protocol::Jmap))
            creds.accessToken = secret;
        else
            creds.password = secret;

        MailBackend *backend = makeBackend(protocol, this);
        // done() must run exactly once however this ends — the queue of
        // accounts stops moving otherwise, and an unreachable server is the
        // normal case here, not an exceptional one.
        auto finished = std::make_shared<bool>(false);
        const auto finish = [backend, done, finished] {
            if (*finished)
                return;
            *finished = true;
            backend->disconnectAccount();
            backend->deleteLater();
            done();
        };
        connect(backend, &MailBackend::errorOccurred, this,
                [finish](MailBackend::Error, const QString &) { finish(); });
        connect(backend, &MailBackend::connectionLost, this, finish);
        connect(backend, &MailBackend::connectedChanged, this,
                [this, backend, key, host, finish](bool up) {
            if (!up)
                return;
            QStringList folders = m_store.cachedFolders(key);
            if (folders.isEmpty()) {
                // Never synced: INBOX is the one mailbox every server has.
                folders.append(QStringLiteral("INBOX"));
            }
            backend->folderUnreadCounts(folders, [this, backend, key, host, folders, finish](
                    MailBackend::Error, const QHash<QString, int> &counts, const QString &) {
                // Replace wholesale: a folder that has dropped to zero unread
                // must lose its pill, which merging would never do.
                qCInfo(logUnread) << "server counts <- background poll of" << key << ":"
                                  << describeCounts(counts);
                m_unreadByAccount.insert(key, counts);
                m_serverCountedAccounts.insert(key);
                noteUnreadChanged();
                reconcileSeenWithServer(key, folders, counts);
                // Where the count and the cache disagree by anything other
                // than zero, ask the server *which* mail it calls unread. A
                // count alone can only draw a badge — it names no rows, so the
                // pill showed the server's ten while the folder underneath it
                // showed the cache's none, and nothing could reconcile them.
                // This is the only path that can, and it is one command per
                // folder that actually disagrees.
                reconcileUnseenIds(backend, key, counts);
                ++m_cachedFolderRevision;
                Q_EMIT cachedFoldersChanged();
                // The counts are the news; this is the mail behind them. The
                // pill and the rows land in the same visit, so switching to
                // the account shows what the badge already promised instead of
                // having to sync it then.
                QStringList known = folders;
                for (auto it = counts.constBegin(); it != counts.constEnd(); ++it) {
                    if (!known.contains(it.key()))
                        known.append(it.key()); // a folder cached under another name
                }
                syncBackgroundFolders(backend, key, host, known, finish);
            });
        });
        backend->connectAccount(creds);
    };

    // OAuth accounts keep a refresh token rather than a password; renew it
    // silently, exactly as the foreground connection does.
    if (authType != 0) {
        auto *read = new QKeychain::ReadPasswordJob(kWalletService, this);
        // Must match oauthWalletKey(): the token is stored per user@host, not
        // under the cache key, which for an imported account differs.
        read->setKey(QStringLiteral("oauth-refresh:") + user + QLatin1Char('@') + host);
        connect(read, &QKeychain::Job::finished, this,
                [this, read, account, key, connectWith, done] {
            if (read->error() || read->textData().isEmpty()) {
                qCWarning(logUnread) << "background poll:" << key
                                     << "skipped - no stored sign-in to renew";
                done();
                return;
            }
            const QString refreshToken = read->textData();
            const int authType = account.value(QStringLiteral("authType"), 0).toInt();
            // The same client pair the foreground sign-in would use — the
            // token was issued to it, and no other can renew it.
            resolveOAuthClient(
                authType, account.value(QStringLiteral("clientId")).toString(),
                account.value(QStringLiteral("clientSecret")).toString(),
                [this, authType, refreshToken, key, connectWith,
                 done](const QString &clientId, const QString &clientSecret) {
                auto *oauth = new OAuthHelper(this);
                connect(oauth, &OAuthHelper::tokensReady, this,
                        [oauth, connectWith](const QString &accessToken, const QString &,
                                             const QDateTime &) {
                    oauth->deleteLater();
                    connectWith(accessToken);
                });
                connect(oauth, &OAuthHelper::failed, this,
                        [oauth, key, done](const QString &message) {
                    qCWarning(logUnread) << "background poll:" << key
                                         << "skipped - sign-in renewal failed:" << message;
                    oauth->deleteLater();
                    done();
                });
                // authType is the provider id (see the foreground path).
                oauth->refresh(OAuthHelper::Provider(authType), clientId, clientSecret,
                               refreshToken);
            });
        });
        read->start();
        return;
    }

    auto *read = new QKeychain::ReadPasswordJob(kWalletService, this);
    read->setKey(AccountStore::walletKeyFor(user, host));
    connect(read, &QKeychain::Job::finished, this, [read, key, connectWith, done] {
        if (read->error()) {
            qCWarning(logUnread) << "background poll:" << key
                                 << "skipped - the wallet gave no password:"
                                 << read->errorString();
            done();
            return;
        }
        connectWith(read->textData());
    });
    read->start();
}

/// \a folders with the inbox pulled to the front. Servers disagree on the
/// spelling ("INBOX" over IMAP, "Inbox" over JMAP) and the cache holds whichever
/// one this account reported, so match without case rather than assuming
/// either; an account with nothing cached yet gets the IMAP spelling, which is
/// the one mailbox every server has.
static QStringList inboxFirst(const QStringList &folders)
{
    QStringList ordered;
    ordered.reserve(folders.size() + 1);
    for (const QString &folder : folders) {
        if (folder.compare(QStringLiteral("INBOX"), Qt::CaseInsensitive) == 0)
            ordered.prepend(folder);
        else
            ordered.append(folder);
    }
    if (ordered.isEmpty()
        || ordered.constFirst().compare(QStringLiteral("INBOX"), Qt::CaseInsensitive) != 0) {
        ordered.prepend(QStringLiteral("INBOX"));
    }
    return ordered;
}

void MailClient::syncBackgroundFolders(MailBackend *backend, const QString &key,
                                       const QString &host, const QStringList &folders,
                                       const std::function<void()> &done)
{
    auto queue = std::make_shared<QStringList>(inboxFirst(folders));
    // Which folder the signals below belong to. A reply can arrive after this
    // pass has moved on, and the folder it names is the only way to tell.
    auto current = std::make_shared<QString>();
    // Headers arrive as a stream of batches and are collected here rather than
    // in SyncEngine: that engine holds the *open* account's cursors, and a
    // background account writing into them would corrupt the folder the user
    // is actually reading.
    auto rows = std::make_shared<QList<MessageListModel::Header>>();
    // A cache the server has voided (UIDVALIDITY changed) is not something a
    // background pass can put right: clearing a folder touches attachment
    // refcounts, the FTS rows and possibly the open list model, so it stays a
    // foreground job. Merging fresh uids into rows that no longer mean anything
    // would be worse than waiting, so that folder is skipped and left to the
    // next switch to this account.
    auto voided = std::make_shared<bool>(false);
    // Which step of the pass a deferred callback belongs to. The chain only
    // advances on replies, and a folder is not guaranteed to send one — so
    // every phase below arms a deadline, and this is how a deadline (or a
    // reply that outlived one) knows it is stale: next() bumps the counter,
    // and anything holding an older value stands down.
    auto gen = std::make_shared<quint64>(0);
    const QStringList authDomains =
        m_authVerification ? trustedAuthDomainsForHost(host) : QStringList();

    connect(backend, &MailBackend::headersFetched, this,
            [this, rows, current, authDomains](const QString &folder,
                                               const QList<MailBackend::HeaderInfo> &infos) {
                if (folder == *current)
                    appendScoredHeaders(*rows, folder, infos, authDomains);
            });
    connect(backend, &MailBackend::folderInvalidated, this,
            [voided, current](const QString &folder) {
                if (folder == *current)
                    *voided = true;
            });

    // One step per folder, in order. Strictly sequential: the folders of a
    // background account are worth keeping current, but not at the price of
    // firing a mailbox's worth of requests at a server nobody is waiting on.
    auto next = std::make_shared<std::function<void()>>();
    // Weak on purpose, twice over. Strong, the step would hold itself alive —
    // a cycle that leaks the pass's state on every poll, in a process that
    // runs for weeks. And a deadline that outlives the pass (the backend
    // errored out and was torn down, dropping the connections that own this
    // function) has nothing left to advance: failing the lock IS the answer.
    std::weak_ptr<std::function<void()>> weakNext = next;
    *next = [this, backend, key, queue, current, rows, voided, gen, weakNext, done] {
        const quint64 myGen = ++*gen; // retires the previous step's deadline
        if (queue->isEmpty()) {
            done();
            return;
        }
        rows->clear();
        *voided = false;
        *current = queue->takeFirst();
        backend->openFolder(*current, m_store.syncStateIn(key, *current));
        // A folder that never answers the open — deleted server-side
        // mid-sweep, or a failure that maps onto no signal — used to stop the
        // sweep dead: done() never ran, which wedged the account round above
        // this pass (see pollOtherAccounts). Skip the folder, keep the pass.
        constexpr int kOpenDeadlineMs = 60 * 1000;
        QTimer::singleShot(kOpenDeadlineMs, this, [gen, myGen, weakNext, current] {
            if (*gen != myGen)
                return; // the pass moved on; this deadline is stale
            const auto next = weakNext.lock();
            if (!next)
                return; // the pass itself is gone; nothing to advance
            qCWarning(logUnread) << "background sync:" << *current
                                 << "never answered the open - skipping it";
            (*next)();
        });
    };

    connect(backend, &MailBackend::folderOpened, this,
            [this, backend, key, current, rows, voided, gen, weakNext,
             next](const QString &folder,
                                                                   qint64 messageCount,
                                                                   const QString &syncToken) {
        if (folder != *current)
            return;
        // JMAP resumes its delta from this; the UPDATE is a no-op for a folder
        // with nothing cached yet, which then simply pages the newest headers
        // below instead of asking for a delta.
        m_store.setSyncStateIn(key, folder, syncToken);
        if (*voided || messageCount <= 0) {
            (*next)();
            return;
        }
        // The open answered, so its deadline is retired here — and replaced,
        // because the fetch below can go just as quiet. Kept as two separate
        // budgets rather than one: an open that took most of a shared budget
        // would leave a legitimate slow fetch to be shot mid-flight.
        const quint64 myGen = ++*gen;
        constexpr int kFetchDeadlineMs = 60 * 1000;
        // weakNext, not next: held strongly, this timer would keep the step
        // alive past the backend's death — a backend that errors out mid-fetch
        // is torn down without bumping gen, and sixty seconds later the
        // deadline would walk the step into openFolder() on freed memory. The
        // step's owners are the backend's own connections, so the lock failing
        // is precisely "the backend is gone".
        QTimer::singleShot(kFetchDeadlineMs, this, [gen, myGen, weakNext, folder] {
            if (*gen != myGen)
                return;
            const auto next = weakNext.lock();
            if (!next)
                return;
            qCWarning(logUnread) << "background sync:" << folder
                                 << "fetch never completed - skipping it";
            (*next)();
        });
        const qint64 maxUid = m_store.maxCachedUidIn(key, folder);
        const int cached = m_store.cachedHeaderCountIn(key, folder);
        // Only the delta below is "new arrivals". The first page of a folder
        // never synced is mail the user has lived with, and the same rule
        // that keeps the open account's first listing from mass-moving an
        // inbox applies here (see autoFileSpamArrivals).
        const bool delta = cached > 0 && maxUid > 0;
        const auto stored = [this, backend, key, folder, rows, gen, myGen, weakNext, next,
                             delta](MailBackend::Error error, const QString &) {
            // A fetch that outlived its deadline: the pass moved on, and rows
            // is already collecting the next folder's headers — storing it
            // under this folder's name would file mail in the wrong place.
            if (*gen != myGen)
                return;
            if (error == MailBackend::Error::None && !rows->isEmpty()) {
                // Spam among the arrivals is filed here, the one place a
                // background account's new mail passes through: the sync
                // engine's delta paths, where the open account's is filed,
                // never see these rows. Left to them, the message was scored
                // and stored as already known, so no later listing of the
                // account treated it as an arrival — it simply stayed put.
                MailStore::JournalOp filed;
                if (delta)
                    filed = autoFileSpamArrivalsIn(key, folder, *rows);
                if (!rows->isEmpty())
                    m_store.storeHeadersIn(key, folder, *rows);
                // Per folder rather than once at the end, so the inbox's new
                // mail reaches the sidebar before the rest of the pass runs.
                // The sidebar re-reads the cached tree on this; the message
                // list of an account that is not open has nothing to update.
                ++m_cachedFolderRevision;
                Q_EMIT cachedFoldersChanged();
                if (!filed.remoteIds.isEmpty()) {
                    // Sent on this poll's own connection, before the pass moves
                    // on: the account's journal is otherwise only replayed
                    // when it is opened, which could be days. The step's fetch
                    // deadline is still armed and covers this round trip too;
                    // a reply that outlives it still settles the cache (that
                    // is store-only work) but no longer advances the pass.
                    backend->moveMessages(
                        folder, filed.remoteIds, filed.target,
                        [this, key, filed, gen, myGen, weakNext](MailBackend::Error error,
                                                                 const QString &message) {
                            settleBackgroundSpamMove(key, filed, error, message);
                            if (*gen != myGen)
                                return;
                            if (const auto next = weakNext.lock())
                                (*next)();
                        });
                    return;
                }
            }
            // A folder the server refused is one folder's loss, not the pass's:
            // carry on rather than leaving everything behind it unsynced.
            (*next)();
        };
        if (delta) {
            // Only what arrived since — the whole point of polling cheaply.
            // A folder that has not changed costs one open and an empty answer.
            backend->fetchHeadersSince(folder, QString::number(maxUid), stored);
        } else {
            // Never synced: the newest page, same as opening it would give.
            // Not marked background — this backend is this poll's alone, so
            // there is no interactive work for it to queue in front of.
            backend->fetchHeaderWindow(folder, 0, 100, /*background=*/false, stored);
        }
    });

    // A folder that cannot even be opened reaches finish() through the
    // errorOccurred wiring pollAccount() put on this backend, which ends the
    // whole account's round. That is the pre-existing behaviour for a poll that
    // hits a bad reply, and the next tick starts it over.
    (*next)();
}

void MailClient::sweepOldSpam()
{
    // A local archive is an archive: imported mail is the only copy there is,
    // and quietly eating part of it is not something an import should do.
    qCDebug(logTrace, "spam sweep: days=%d local=%d swept=%d connected=%d",
            m_spamRetentionDays, int(m_acct.local), int(m_spamSwept), int(connected()));
    if (m_spamRetentionDays <= 0 || m_acct.local || m_spamSwept || !connected())
        return;
    const QString junk = junkFolderName();
    if (junk.isEmpty()) {
        qCWarning(logTrace, "spam sweep: no spam folder among %lld mailboxes",
                  qint64(m_folderModel.allMailBoxes().size()));
        return;
    }
    m_spamSwept = true;
    qCDebug(logTrace, "spam sweep: folder=%s older than %d days",
            qUtf8Printable(junk), m_spamRetentionDays);

    // Which messages are old is decided from the dates mailove already holds,
    // not from a server-side search.
    //
    // Both IMAP criteria were tried and both matched nothing. BEFORE is
    // INTERNALDATE — when this mailbox received the message — so a recently
    // synced account stamps every message as arriving now and none is ever
    // old. SENTBEFORE should have worked and did not, which leaves the
    // criterion unexplained; the cache needs no explanation, because it holds
    // the very dates the list shows. It is also the only formulation that
    // survives the move off IMAP: JMAP has its own query language, and the
    // sweep's rule is not a protocol matter.
    //
    // So what gets deleted is exactly what you can see is old, and a message
    // with no usable date (the 1970 rows) counts as old rather than being
    // allowed to sit in spam forever by saying nothing.
    //
    // Bounded by what has been synced: mail not yet in the cache is not
    // touched, and the next pass picks it up.
    const qint64 cutoff =
        QDateTime::currentDateTimeUtc().addDays(-m_spamRetentionDays).toSecsSinceEpoch();
    const QList<MailStore::AgedMessage> aged = m_store.messagesOlderThan(junk, cutoff);
    qCDebug(logTrace, "spam sweep: %lld cached messages older than %d days",
            qint64(aged.size()), m_spamRetentionDays);
    if (aged.isEmpty())
        return;

    QList<qint64> uids;
    QStringList remoteIds;
    uids.reserve(aged.size());
    remoteIds.reserve(aged.size());
    for (const MailStore::AgedMessage &m : aged) {
        uids.append(m.uid);
        remoteIds.append(m.remoteId);
    }

    // Cache rows go only once the server has confirmed, so a failure never
    // leaves mail on the server that mailove has forgotten.
    const auto settle = [this, junk, uids](const QString &crumb) {
        m_store.removeMessages(junk, uids);
        if (m_selectedFolder == junk)
            m_messageModel.removeByUids(uids);
        scheduleUnreadRecount();
        setStatus(crumb);
    };

    // Both of these used to run on a connection opened here just for the
    // sweep, because STORE and EXPUNGE act on whatever mailbox the connection
    // has selected and one that anything else can re-aim would expunge the
    // wrong folder. That is now handled where it belongs: ImapBackend
    // re-asserts the selection between the two, so no caller has to own a
    // connection to delete mail safely. What is left — wanting a connection
    // that is not queued behind the backfill — is a scheduling preference, and
    // scheduling is the backend's business, not this function's.
    const QString trash = trashFolderName();
    if (!m_spamSkipTrash && !trash.isEmpty()) {
        m_backend->moveMessages(junk, remoteIds, trash,
                                [uids, settle](MailBackend::Error error,
                                               const QString &message) {
            if (error != MailBackend::Error::None) {
                qCWarning(logTrace, "spam sweep: move failed: %s", qUtf8Printable(message));
                return;
            }
            settle(tr("Moved %1 from spam to trash")
                       .arg(countNoun(uids.size(), "old message", "old messages")));
        });
        return;
    }

    m_backend->deleteMessages(junk, remoteIds,
                              [uids, settle](MailBackend::Error error,
                                             const QString &message) {
        if (error != MailBackend::Error::None) {
            qCWarning(logTrace, "spam sweep: delete failed: %s", qUtf8Printable(message));
            return;
        }
        settle(tr("Deleted %1 from spam")
                   .arg(countNoun(uids.size(), "old message", "old messages")));
    });
}

/// Asks the server for this account's unread counts, debounced. A push can
/// arrive per message during a delivery run, and each one would otherwise cost
/// a round trip to be told much the same thing.
void MailClient::scheduleAccountCountRefresh()
{
    if (!m_accountCountDebounce.isSingleShot()) {
        m_accountCountDebounce.setSingleShot(true);
        // Longer than the unread debounce: this one leaves the machine, and
        // nothing is waiting on it — the pills are already right for the folder
        // being read, which folderChanged() refreshed.
        m_accountCountDebounce.setInterval(2000);
        connect(&m_accountCountDebounce, &QTimer::timeout, this,
                &MailClient::refreshAccountUnreadCounts);
    }
    m_accountCountDebounce.start();
}

void MailClient::refreshAccountUnreadCounts()
{
    if (!connected())
        return;
    const QString key = accountKey();
    QStringList folders = m_store.cachedFolders(key);
    if (folders.isEmpty())
        folders.append(QStringLiteral("INBOX"));
    // The folder on screen first, then the inbox: over IMAP this is one STATUS
    // per folder in list order, and the pill the user is looking at should
    // not wait for every label on the account to be counted before it.
    for (const QString &first : {QStringLiteral("INBOX"), m_selectedFolder}) {
        if (!first.isEmpty() && folders.removeOne(first))
            folders.prepend(first);
    }

    // One call for every folder at once over JMAP, where IMAP would need a
    // STATUS each — which is why this hangs off a signal only JMAP raises.
    m_backend->folderUnreadCounts(folders, [this, key, folders](MailBackend::Error error,
                                                                const QHash<QString, int> &counts,
                                                                const QString &) {
        if (error != MailBackend::Error::None)
            return; // best-effort: the poll timer and the backfill still run
        // Replace wholesale, as the other-accounts poll does: a folder that has
        // dropped to zero unread must lose its pill, which merging never does.
        qCInfo(logUnread) << "pills <- server counts for" << key << ":"
                          << describeCounts(counts);
        // A folder whose count moved since the last look has new (or newly
        // read) mail. The full sync pass is rate-limited now, so this is what
        // brings the mail behind a changed pill into the cache between passes
        // — a delta fetch for exactly the folders that moved, nothing else.
        if (key == accountKey()) {
            const QHash<QString, int> before = m_unreadByAccount.value(key);
            for (auto it = counts.constBegin(); it != counts.constEnd(); ++it) {
                if (it.value() > before.value(it.key(), 0))
                    m_sync->refreshFolderHeaders(it.key());
            }
        }
        m_unreadByAccount.insert(key, counts);
        m_serverCountedAccounts.insert(key);
        noteUnreadChanged();
        reconcileSeenWithServer(key, folders, counts);
        if (key == accountKey())
            m_folderModel.setUnreadCounts(counts);
        ++m_cachedFolderRevision;
        Q_EMIT cachedFoldersChanged();
    });
}

void MailClient::verifyCachedUnread(const QString &folder)
{
    // The badge is counted from the cache's `seen` flags, and those go stale in
    // exactly one way: mail read on another device. That changes no folder
    // size and produces no new uid, so no sync path ever re-reads the flag of a
    // message already cached — the row stays unread here forever, and the
    // sidebar promises mail that is not there. It is the "12 new messages,
    // nothing new inside" report, and it survived two previous attempts at a
    // fix because both of them healed the *other* folders: the open one was
    // deliberately skipped, and over IMAP the server-count path they hung off
    // never runs at all (only JMAP raises accountChanged).
    //
    // So ask the server directly, about exactly the rows in doubt. The set is
    // self-limiting — it is the unread mail, not the folder — and the answer is
    // definitive rather than inferred from a count. storeHeaders() takes the
    // server's `seen` verbatim now, so the fetch corrects the cache by landing.
    if (!connected() || folder.isEmpty() || !m_backend) {
        qCInfo(logUnread) << "verify" << folder << "skipped: not connected";
        return;
    }
    // Not while the folder still owes the server a flag change: the answer
    // would be the state from before our own push, and believing it would undo
    // what the user just did. Invariant 3.
    if (folderHasPendingOps(folder)) {
        qCInfo(logUnread) << "verify" << folder << "skipped: unsent changes outstanding";
        return;
    }
    const QList<MailStore::AgedMessage> unseen = m_store.unseenMessages(folder);
    if (unseen.isEmpty()) {
        qCInfo(logUnread) << "verify" << folder << "skipped: the cache calls nothing unread";
        return;
    }
    // A folder with more unread than this is not the folder anybody is
    // puzzled about, and re-reading thousands of headers to correct a badge
    // would cost more than the badge is worth.
    constexpr int kMaxVerify = 500;
    if (unseen.size() > kMaxVerify) {
        qCInfo(logUnread) << "verify" << folder << "skipped:" << unseen.size()
                          << "unread rows is past the" << kMaxVerify << "cap";
        return;
    }
    qCInfo(logUnread) << "verify" << folder << ": asking the server about"
                      << unseen.size() << "rows the cache calls unread";
    QStringList ids;
    ids.reserve(unseen.size());
    for (const MailStore::AgedMessage &m : unseen)
        ids.append(m.remoteId);
    verifyUnreadIds(folder, ids, false);
}

void MailClient::verifyUnreadIds(const QString &folder, const QStringList &ids, bool recheck)
{
    if (ids.isEmpty() || !connected() || !m_backend || folderHasPendingOps(folder))
        return;
    const int asked = ids.size();
    m_backend->fetchHeadersById(folder, ids,
                                [this, folder, ids, asked, recheck](MailBackend::Error error,
                                                                    const QString &) {
        // Drained whether or not it worked: left behind, these rows would be
        // handed to whatever asks for this folder's pending headers next.
        const QList<MessageListModel::Header> fetched = m_sync->takePendingHeaders(folder);
        if (error != MailBackend::Error::None) {
            qCWarning(logUnread) << "verify" << folder << "failed — error" << int(error)
                                 << "; the badge stands unchecked";
            return;
        }
        // The rows the server said nothing about. A fetch that succeeds and
        // leaves an id unanswered is the server saying the message is not in
        // this folder any more — over IMAP the only notice of a deletion made
        // elsewhere there will ever be, since nothing pushes one. This used
        // to be logged as "answered nothing" and left alone, which kept a
        // ghost: an unread row counted in the badge whose body could never be
        // loaded. The usual maker is Gmail, where moving a message to Spam or
        // Trash from one label removes it from every other label's folder.
        QSet<QString> answered;
        answered.reserve(fetched.size());
        for (const MessageListModel::Header &h : fetched)
            answered.insert(h.remoteId.isEmpty() ? QString::number(h.uid) : h.remoteId);
        QStringList missing;
        for (const QString &id : ids) {
            if (!id.isEmpty() && !answered.contains(id))
                missing.append(id);
        }
        if (!missing.isEmpty()) {
            if (!recheck) {
                // Asked twice before anything is removed. The pending-header
                // buffer is shared per folder, so an answer can be taken by
                // another reader in the same moment; a second question a few
                // seconds later, about just these, cannot be explained that way.
                qCInfo(logUnread) << "verify" << folder << ":" << missing.size() << "of"
                                  << asked << "unanswered - asking once more before"
                                  << "calling them gone";
                QTimer::singleShot(4000, this, [this, folder, missing, account = accountKey()] {
                    if (account == accountKey())
                        verifyUnreadIds(folder, missing, true);
                });
            } else if (!folderHasPendingOps(folder)) {
                qCInfo(logUnread) << "verify" << folder << ":" << missing.size()
                                  << "cached rows are no longer on the server - removed";
                m_sync->applyMessagesVanished(folder, missing);
                invalidateMissingBodies();
                scheduleUnreadRecount();
            }
        }
        if (fetched.isEmpty())
            return;
        // Straight to the cache. Not through the model: this is a background
        // correction of rows the user is not looking at, and appending to the
        // visible list would reorder it under them.
        m_store.storeHeaders(folder, fetched);
        // A row the server calls read is one of the stale ones this exists to
        // find; a row it still calls unread was right all along.
        int corrected = 0;
        QList<qint64> readElsewhere;
        for (const MessageListModel::Header &h : fetched) {
            if (!h.seen)
                continue;
            ++corrected;
            readElsewhere.append(h.uid);
            // The rows on screen have to agree with the cache we just wrote,
            // or the list shows bold mail the badge no longer counts.
            if (folder != m_selectedFolder)
                continue;
            const int row = m_messageModel.rowForUid(h.uid);
            if (row >= 0)
                m_messageModel.markSeen(row);
        }
        qCInfo(logUnread) << "verify" << folder << ":" << corrected << "of" << asked
                          << "had been read elsewhere," << (fetched.size() - corrected)
                          << "confirmed unread";
        if (corrected == 0)
            return;
        mirrorSeen(folder, readElsewhere, true);
        scheduleUnreadRecount();
    });
}

void MailClient::reconcileUnseenIds(MailBackend *backend, const QString &key,
                                    const QHash<QString, int> &counts)
{
    if (!backend)
        return;
    // What the cache believes, folder by folder, so only the folders that
    // actually disagree cost a round trip.
    const QHash<QString, int> cached = m_store.unreadCounts(key);
    for (auto it = counts.constBegin(); it != counts.constEnd(); ++it) {
        if (it.value() != cached.value(it.key(), 0))
            reconcileUnseenIn(backend, key, it.key());
    }
}

void MailClient::reconcileUnseenIn(MailBackend *backend, const QString &key,
                                   const QString &folder)
{
    if (!backend || folder.isEmpty())
        return;
    // Invariant 3: a folder still owing the server a flag change is asked
    // about after the change lands, not before — the answer would be the
    // state from before our own push.
    if (m_store.journalFolders(key).contains(folder))
        return;
    // Nothing cached for this folder means nothing to correct: applyUnseenSet
    // rewrites rows, it cannot invent them, so the round trip would buy an
    // answer nobody could act on. The pass caches the folder's headers on the
    // same visit, so the next one has something to ask about.
    if (m_store.cachedHeaderCount(folder) == 0)
        return;
    {
        const int local = m_store.unreadCounts(key).value(folder, 0);
        // Debug: this fires once per folder per pass, and is only interesting
        // beside an answer that changed something.
        qCDebug(logUnread) << "reconcile" << key << folder << ": cache says" << local
                           << "- asking the server which mail it calls unread";
        backend->fetchUnseenIds(folder, [this, key, folder, local](
                                            MailBackend::Error error, const QStringList &ids,
                                            const QString &message) {
            if (error != MailBackend::Error::None) {
                qCWarning(logUnread) << "reconcile" << key << folder << "failed:" << message;
                return;
            }
            const int changed = m_store.applyUnseenSet(key, folder, ids);
            // Only when something moved, or when nothing could: a folder that
            // already agrees with the server is the normal case and is not
            // worth a line. The second half is the one to keep — the server
            // naming mail the cache does not hold is exactly why a pill fed
            // from counts and one fed from rows can disagree by design.
            if (changed > 0 || ids.size() != local) {
                qCInfo(logUnread) << "reconcile" << key << folder << ": server listed"
                                  << ids.size() << "unread," << changed
                                  << "cached rows corrected (the cache had" << local << ")";
            }
            // The cache has just been made to agree with the server about
            // this folder, so it is the better source from here on: drop the
            // override that was keeping the poll's number in place, or the
            // corrected count would be computed and then thrown away.
            m_serverCountedAccounts.remove(key);
            if (changed == 0)
                return;
            scheduleUnreadRecount();
        });
    }
}

void MailClient::reconcileSeenWithServer(const QString &key, const QStringList &folders,
                                         const QHash<QString, int> &counts)
{
    // Only the zero case: the server saying "nothing unread here" pins every
    // cached row of that folder as read, while a partial disagreement cannot
    // be mapped to rows without fetching every flag. Zero is also the common
    // way flags go stale — the whole inbox read on the phone.
    //
    // A folder the server did not answer for is left alone — absent from
    // `counts` means unknown, not zero.
    //
    // The selected folder used to be skipped here too, on the grounds that
    // rewriting rows underneath an open list was not this path's business.
    // That made the open folder — which is INBOX almost all of the time — the
    // one folder never healed, so the badge everybody actually looks at was
    // the one that stayed wrong. It is included now, and the rows on screen
    // are corrected with it (see clearUnseenIn's caller below).
    //
    // The trade this used to make knowingly — clearing an unread mark the user
    // had made offline, because the server had not been told about it — is no
    // longer necessary: a folder with an unreplayed op is skipped outright.
    // The server saying "fully read" is a statement about a folder it has not
    // yet heard the truth about, and acting on it would undo the user's change
    // moments before the drain pushed it. Invariant 3, in the one place that
    // used to break it.
    const QSet<QString> queued = m_store.journalFolders(key);
    int cleared = 0;
    for (const QString &folder : folders) {
        if (counts.value(folder, -1) != 0)
            continue;
        if (queued.contains(folder))
            continue;
        const int gone = m_store.clearUnseenIn(key, folder);
        cleared += gone;
        // The list is showing this folder, so its rows have just been made to
        // disagree with the cache behind them.
        if (gone > 0 && key == accountKey() && folder == m_selectedFolder)
            m_messageModel.markAllSeen();
    }
    if (cleared > 0) {
        qCInfo(logUnread) << "reconcile" << key << ": cleared" << cleared
                          << "stale unread flags in folders the server calls fully read";
        scheduleUnreadRecount();
    }
}

void MailClient::scheduleUnreadRecount()
{
    m_jobs->scheduleUnreadRecount();
}

void MailClient::purgeCachedFolders(const QStringList &folders)
{
    QStringList keys;
    keys.reserve(folders.size());
    for (const QString &folder : folders)
        keys.append(m_store.scopedKey(folder));
    m_jobs->purgeCachedFolders(keys);
}

void MailClient::openFolder(const QString &mailBox)
{
    qCDebug(logTrace, "openFolder(%s)  selected=%s pending=%s",
            qUtf8Printable(mailBox), qUtf8Printable(m_selectedFolder),
            qUtf8Printable(m_pendingFolder));
    setSearchActive(false);
    m_sync->resetForFolderChange();
    // Whatever an account switch or a reconnect meant to reopen, this call
    // supersedes it. Leaving it set let listFolders() land a moment later and
    // yank the user back to the folder they had switched accounts with —
    // click a folder in account A, a non-INBOX folder in account B, then
    // INBOX, and INBOX opened and was immediately replaced by the second one.
    m_pendingFolder.clear();
    // Reopening the folder already on screen — which listFolders() does after
    // every reconnect — used to empty the list and refill it from cache. That
    // churn is what the view has to defend its selection against, and it buys
    // nothing: the rows are already the right ones and the network refresh
    // below merges into them either way. Only a real folder change rebuilds.
    const bool reopening = mailBox == m_selectedFolder && m_messageModel.rowCount() > 0;
    setSelectedFolder(mailBox);
    Q_EMIT selectedFolderChanged();

    QList<MessageListModel::Header> cached;
    if (!reopening) {
        m_messageModel.clear();
        // And the reading pane with it. A folder change deselects the row the
        // shown message came from, and in a folder with mail the next click
        // fills the pane again — but an empty folder has no next click, so the
        // previous folder's message sat there being read under the wrong
        // folder's name.
        m_reading->clear();
        // Show the cache instantly; the network refresh merges into it.
        cached = m_store.cachedHeaders(mailBox);
        updatePageAnchor(cached);
        if (!cached.isEmpty())
            m_messageModel.setHeaders(cached);
        // The new folder's window is newest-first like every other one, so a
        // list sorted by anything else restarts its paging from the folder's
        // real first page under that sort.
        requestSortSeed();
    }

    if (!connected()) {
        // Not cached.size(): that is one page (max 1000 rows), not the folder.
        // A local archive is not "offline" — the cache is the whole account.
        setStatus(m_acct.local ? tr("%1 - %2 messages")
                                .arg(mailBox)
                                .arg(m_store.cachedHeaderCount(mailBox))
                          : tr("%1 - offline, %2 cached")
                                .arg(mailBox)
                                .arg(m_store.cachedHeaderCount(mailBox)));
        return;
    }
    setBusy(true);
    // Reopening always means refreshing: the rows are already on screen.
    if (reopening || !cached.isEmpty())
        setStatus(tr("%1 refreshing").arg(mailBox));
    else
        setStatus(tr("Opening %1").arg(mailBox));

    // The folder's size and sync position come back on folderOpened(); what
    // the open makes of them is applySelectedFolderOpened(), which is where the
    // reply lands however long the round trip takes.
    m_sync->openSelectedFolder(mailBox);
}

void MailClient::scheduleBackfill(int delayMs)
{
    m_sync->scheduleBackfill(delayMs);
}

void MailClient::backoffBackfill()
{
    m_sync->backoffBackfill();
}

void MailClient::resetBackfillBackoff()
{
    m_sync->resetBackfillBackoff();
}

void MailClient::applySyncToken(const QString &folder, const QString &syncToken)
{
    m_sync->applySyncToken(folder, syncToken);
}

void MailClient::applyFolderInvalidated(const QString &folder)
{
    // Every uid in this folder has just been declared meaningless — an IMAP
    // mailbox regenerated under us, or a JMAP position the server can no
    // longer reason from. Queued changes name messages by exactly those ids,
    // so replaying one would address whatever now happens to hold the number.
    // They go, and they go before the cache is cleared: rolling them back
    // afterwards would be writing to rows that no longer exist.
    const QList<MailStore::JournalOp> void_ = m_store.journalOpsFor(accountKey(), folder);
    for (int i = void_.size() - 1; i >= 0; --i) {
        rollbackJournalOp(void_.at(i));
        m_store.dropJournalOp(void_.at(i).id);
    }
    if (!void_.isEmpty()) {
        qCWarning(logJournal) << void_.size() << "op(s) dropped: the folder's ids were reset";
        // Not the failed-changes list: nothing failed and nothing can be
        // retried, because there is no longer a message to retry it against.
        setStatus(tr("%n unsent change(s) were lost when the folder was reset", "",
                     void_.size()));
        refreshJournalCounts();
    }
    m_sync->applyFolderInvalidated(folder);
}

void MailClient::applyMessagesVanished(const QString &folder, const QStringList &remoteIds)
{
    m_sync->applyMessagesVanished(folder, remoteIds);
}

void MailClient::applyFolderOpened(const QString &folder, qint64 messageCount,
                                   const QString &syncToken)
{
    m_sync->applyFolderOpened(folder, messageCount, syncToken);
    // The folder is selected on the server right now, which is the cheapest
    // moment there will ever be to ask whether the mail we still call unread
    // really is.
    if (folder == m_selectedFolder) {
        verifyCachedUnread(folder);
        return;
    }
    // Every other folder of the open account, as the background pass walks
    // them. Without this they were nobody's job: the verification above only
    // ever ran for the folder on screen, and the id reconcile only ran for
    // accounts that are *not* open — so a folder of the current account could
    // only be corrected by opening it, which is exactly the "the badge did not
    // move until I clicked it" report. One UID SEARCH per folder per pass, on
    // the connection that already has it selected.
    reconcileUnseenIn(m_backend, accountKey(), folder);
}

void MailClient::updatePageAnchor(const QList<MessageListModel::Header> &page)
{
    m_sync->updatePageAnchor(page);
}

void MailClient::loadMoreMessages()
{
    QElapsedTimer timer;
    timer.start();
    // A sorted browse pages in its own order — the next keyset page under the
    // sort, appended at the end, exactly like the default walk but along a
    // different axis.
    if (m_sync->sortedBrowse())
        requestSortPage(/*append=*/true);
    else
        m_sync->loadMoreMessages();
    // Only calls that did something are interesting; the prefetch zone makes
    // many that no-op out on the in-flight or exhausted guards.
    const qint64 ms = timer.elapsed();
    if (ms > 0) {
        qCDebug(logTrace, "loadMoreMessages: %lld ms (%d rows shown)", ms,
                m_messageModel.rowCount());
    }
}

bool MailClient::loadAllCachedMessages()
{
    return m_sync->loadAllCachedMessages();
}

void MailClient::seedSortOrder(int column, bool descending)
{
    if (m_sortColumn == column && m_sortDescending == descending)
        return;
    m_sortColumn = column;
    m_sortDescending = descending;
    m_sync->setSortOrder(column, descending);
    m_sortAnchorValid = false;
    m_sortExhausted = false;
    if (!m_sync->sortedBrowse()) {
        // Back to the default: the sorted pages on screen are some other slice
        // of the folder — put the newest-first window back.
        m_sync->reloadWindow();
        return;
    }
    requestSortSeed();
}

bool MailClient::sortPagesInline() const
{
    return m_sortColumn == int(MessageListModel::SortColumn::Date);
}

void MailClient::requestSortSeed()
{
    // Newest-first by date is the order the page window is already in: its
    // first row is the folder's first row, so there is nothing to fetch.
    if (!m_sync->sortedBrowse() || m_selectedFolder.isEmpty() || m_searchActive)
        return;
    m_sortAnchorValid = false;
    m_sortExhausted = false;
    requestSortPage(/*append=*/false);
}

void MailClient::requestSortPage(bool append)
{
    if (append) {
        // No anchor yet means the first page is still on its way; the prefetch
        // zone will ask again once it is showing. Exhausted means the last
        // page came back empty — there is nothing further in the cache. In
        // flight means the answer to this exact ask is already coming.
        if (!m_sortAnchorValid || m_sortExhausted || m_sortPageInFlight)
            return;
    }
    const MessageListModel::Header *anchor = append ? &m_sortAnchor : nullptr;
    if (sortPagesInline()) {
        // Indexed: milliseconds, and having the rows before this returns is
        // what keeps a held PageDown from ever reaching a bottom edge — the
        // worker round trip (thread start, its own connection to the cache,
        // scheduling under a scroll-busy GUI) cost more than the query.
        applySortPage(append, m_store.sortedHeaders(m_selectedFolder, m_sortColumn,
                                                    m_sortDescending, 500, anchor));
        return;
    }
    m_sortPageInFlight = true;
    // 2000 rows, not 500: these pages sort the folder whatever the LIMIT, so
    // nearly all of a page's cost is per-page, not per-row — fewer, bigger
    // pages put the next boundary four times further away for almost nothing.
    m_jobs->startSortPage(m_store.scopedKey(m_selectedFolder), m_sortColumn, m_sortDescending,
                          anchor, 2000);
}

void MailClient::applySortPage(bool append, const QList<MessageListModel::Header> &rows)
{
    if (rows.isEmpty()) {
        // A follow-on page of nothing is the end of the cache; a first page of
        // nothing is an empty folder. Either way, stop asking.
        m_sortExhausted = true;
        return;
    }
    m_sortAnchor = rows.last();
    m_sortAnchorValid = true;
    m_sync->applySortedPage(rows, /*replace=*/!append);
}

void MailClient::searchMessages(const QString &query, int field)
{
    const QString trimmed = query.trimmed();
    if (trimmed.isEmpty()) {
        clearSearch();
        return;
    }
    // While results are shown, end-of-list scrolling must not page unrelated
    // cached folder rows into the result list.
    setSearchActive(true);

    // /pattern/ → client-side regex filter over the already-loaded list
    if (trimmed.size() > 2 && trimmed.startsWith(QLatin1Char('/')) && trimmed.endsWith(QLatin1Char('/'))) {
        const QRegularExpression re(trimmed.mid(1, trimmed.size() - 2),
                                    QRegularExpression::CaseInsensitiveOption);
        if (!re.isValid()) {
            Q_EMIT errorOccurred(tr("Invalid regular expression: %1").arg(re.errorString()));
            return;
        }
        m_messageModel.applyFilter(re);
        return;
    }

    if (m_selectedFolder.isEmpty()) {
        Q_EMIT errorOccurred(tr("Select a folder to search."));
        return;
    }

    // A previous query that found nothing left a regex filter on the model (see
    // the tail of localKeywordFilter) — and a filter hides every row the NEXT
    // query appends, so one fruitless search made the search box look broken
    // until the field was cleared. The filter belongs to the query that set it.
    m_messageModel.applyFilter(QRegularExpression());

    // Progress lives in the list itself (Mail.searching drives an overlay
    // there), not in the status breadcrumb. The previous results are NOT
    // cleared here: the search field re-fires on every keystroke, and a clear
    // per letter flashes the list blank. New hits merge into what is showing,
    // and rows the new query does not confirm are pruned when it completes.
    m_searchSeen.clear();
    m_searching = true;
    m_searchFound = 0;
    Q_EMIT searchingChanged();

    // 0 = from + subject, the default: body search drags in every newsletter
    // that ever mentioned the word. "Everything" (1) is the opt-in.
    const bool headersOnly = field == 0;

    // The cache is what there is to search, and the local index pass IS the
    // search — for every account, not just offline ones. It used to run only
    // after a server SEARCH and a re-fetch of the hits had both come back,
    // which on Gmail is seconds per keystroke with the answer sitting in the
    // index the whole time. Now it starts first; the server, where there is
    // one, tops it up with whatever the cache has not reached.
    const quint64 seq = localKeywordFilter(trimmed, headersOnly);

    // A local archive has no server to ask, and an offline account has none
    // it can reach.
    if (m_acct.local || !connected()) {
        m_searchServerPending = false;
        return;
    }

    m_searchServerPending = true;
    startServerSearch(trimmed, headersOnly, seq);
}

void MailClient::startServerSearch(const QString &query, bool headersOnly, quint64 seq)
{
    if (m_searchServerInFlight) {
        // Not queued behind the running one on the connection — on Gmail each
        // SEARCH is seconds, and five letters typed would be five of them in
        // a row, every answer but the last thrown away on arrival. The newest
        // query waits alone and goes out when the connection frees up.
        m_searchServerQueued = {true, query, headersOnly, seq};
        return;
    }
    m_searchServerInFlight = true;
    m_pendingSearchIds.clear();
    // In the user's own outgoing folders the header pass looks at To: every
    // message there is from them, so a From search is either the whole folder
    // or nothing, and the name a person types is the one they wrote to.
    const bool byRecipient = listsRecipients(m_selectedFolder);
    m_backend->search(m_selectedFolder, query, headersOnly, byRecipient,
                      [this, seq](MailBackend::Error error, const QString &message) {
        QStringList ids = m_pendingSearchIds;
        m_pendingSearchIds.clear();
        m_searchServerInFlight = false;
        if (m_searchServerQueued.set) {
            // Whatever waited is the query the user actually wants; this
            // answer is stale by definition and the seq check below says so.
            const QueuedServerSearch next = m_searchServerQueued;
            m_searchServerQueued = {};
            if (m_searchSeq.loadAcquire() == next.seq)
                startServerSearch(next.query, next.headersOnly, next.seq);
        }
        if (m_searchSeq.loadAcquire() != seq)
            return; // the user typed on; that query owns the list now
        if (error != MailBackend::Error::None) {
            // Some servers reject SEARCH variants, and a dropped connection
            // is no reason to lose the search: the local answer stands.
            qCDebug(logTrace, "server search skipped: %s", qUtf8Printable(message));
            finishServerSearch(seq);
            return;
        }
        // Newest 200 hits are plenty for a result list.
        if (ids.size() > 200)
            ids = ids.mid(ids.size() - 200);
        // Only what the local pass did not already deliver — many servers
        // (Gmail…) match whole words only, so this is mostly a subset of the
        // local hits; what is left is mail the cache has not reached, or body
        // matches in bodies never cached.
        QList<qint64> uids;
        uids.reserve(ids.size());
        for (const QString &id : std::as_const(ids)) {
            const qint64 uid = m_backend->localKeyFor(id);
            if (!m_searchSeen.contains(uid))
                uids.append(uid);
        }
        // Of those, what the cache holds is shown from the cache: a re-fetch
        // of headers already on disk was most of the old wait.
        const QList<MessageListModel::Header> cached =
            m_store.cachedHeadersByUids(m_selectedFolder, uids);
        if (!cached.isEmpty()) {
            m_sync->markFullySynced();
            m_messageModel.appendHeaders(cached);
            for (const auto &h : cached) {
                m_searchSeen.insert(h.uid);
                uids.removeOne(h.uid);
            }
            m_searchFound = int(m_searchSeen.size());
            Q_EMIT searchingChanged();
        }
        fetchHeadersByUids(uids, seq);
    });
}

void MailClient::finishServerSearch(quint64 seq)
{
    if (m_searchSeq.loadAcquire() != seq)
        return;
    m_searchServerPending = false;
    if (m_searchLocalDone)
        finishSearch();
}

void MailClient::finishSearch()
{
    setBusy(false);
    m_searching = false;
    pruneSearchResults();
    m_searchFound = m_messageModel.rowCount();
    Q_EMIT searchingChanged();
}

struct MailClient::SearchInterrupt {
    QMutex mutex;
    sqlite3 *handle = nullptr;
};

void MailClient::abandonLocalSearch()
{
    // The sequence bump is what every late answer checks against; the
    // interrupt is for the one thing that cannot check — the statement the
    // worker is inside right now. Typing the next letter, clearing the
    // field, switching scope or folder all land here, and none of them
    // should wait on a scan of the whole folder for a word already gone.
    m_searchSeq.fetchAndAddOrdered(1);
    if (!m_searchInterrupt)
        return;
    QMutexLocker lock(&m_searchInterrupt->mutex);
    if (m_searchInterrupt->handle)
        sqlite3_interrupt(m_searchInterrupt->handle);
}

quint64 MailClient::localKeywordFilter(const QString &keyword, bool headersOnly)
{
    // The substring pass walks the folder's whole date index, which on a large
    // mailbox is far past a frame's worth of work — so it runs on a worker and
    // hands rows over in batches. The list fills in while it goes rather than
    // staying frozen and then appearing all at once.
    const quint64 seq = m_searchSeq.fetchAndAddOrdered(1) + 1;
    const QString scopedFolder = m_store.scopedKey(m_selectedFolder);
    const bool fts = m_store.ftsAvailable();
    const QString connection = QStringLiteral("mailstore-search-%1").arg(seq);
    m_searchLocalDone = false;

    // Shared with the worker: what it has delivered so far, so the finish
    // handler can tell "no matches" from "matches already on screen" without
    // asking the model (which may hold server hits too).
    auto delivered = std::make_shared<QAtomicInt>(0);
    if (!m_searching) {
        m_searching = true;
        m_searchFound = 0;
        Q_EMIT searchingChanged();
    }

    const bool byRecipient = listsRecipients(m_selectedFolder);
    auto interrupt = std::make_shared<SearchInterrupt>();
    m_searchInterrupt = interrupt;
    auto *thread = QThread::create([this, seq, scopedFolder, keyword, fts, connection, delivered,
                                    headersOnly, byRecipient, interrupt] {
        // Scoped so the handle is gone before removeDatabase — a live handle
        // is "still in use" to Qt and the removal only warns.
        {
        QSqlDatabase db = MailStore::openWorkerConnection(connection);
        if (db.isOpen()) {
            // Registered for the GUI thread's abandonLocalSearch(): the
            // substring pass is one statement over the whole folder, and
            // only sqlite3_interrupt() stops a statement from outside.
            sqlite3 *handle = nullptr;
            const QVariant v = db.driver()->handle();
            if (v.isValid() && qstrcmp(v.typeName(), "sqlite3*") == 0)
                handle = *static_cast<sqlite3 *const *>(v.constData());
            bool wanted = true;
            {
                QMutexLocker lock(&interrupt->mutex);
                interrupt->handle = handle;
                // Abandoned between the start and this point: the interrupt
                // call found no handle yet, so honour it here instead.
                if (m_searchSeq.loadAcquire() != seq) {
                    interrupt->handle = nullptr;
                    wanted = false;
                }
            }
            if (!handle)
                qCDebug(logTrace, "search worker: no sqlite handle, scan not interruptible");
            if (wanted) {
                MailStore::searchOn(
                db, scopedFolder, keyword, fts,
                [this, seq, delivered](const QList<MessageListModel::Header> &batch) -> bool {
                    if (m_searchSeq.loadAcquire() != seq)
                        return false; // nobody is waiting for this any more
                    if (batch.isEmpty())
                        return true; // only asking whether to go on
                    delivered->fetchAndAddOrdered(batch.size());
                    // Queued, never blocking: both passes are capped at 200
                    // rows, so this is a handful of posts and there is nothing
                    // to throttle — while a worker blocking on the GUI thread
                    // would be a deadlock waiting for a shutdown to happen.
                    // Append-only: the list was cleared once when the search
                    // started, and every batch after that inserts sorted rows
                    // in place. Never a reset mid-search — a reset blanks the
                    // view for a frame and reads as flashing.
                    QMetaObject::invokeMethod(
                        this,
                        [this, seq, batch] {
                            if (m_searchSeq.loadAcquire() != seq)
                                return;
                            // results are not a page of the folder
                            m_sync->markFullySynced();
                            m_messageModel.appendHeaders(batch);
                            for (const auto &h : batch)
                                m_searchSeen.insert(h.uid);
                            m_searchFound = int(m_searchSeen.size());
                            Q_EMIT searchingChanged();
                        },
                        Qt::QueuedConnection);
                    return m_searchSeq.loadAcquire() == seq;
                },
                headersOnly, byRecipient);
            }
            {
                // Withdrawn before close: an interrupt on a closed handle is
                // undefined, and the GUI thread may be about to call one.
                QMutexLocker lock(&interrupt->mutex);
                interrupt->handle = nullptr;
            }
            db.close();
        }
        }
        QSqlDatabase::removeDatabase(connection);
    });
    connect(thread, &QThread::finished, this,
            [this, thread, seq, keyword, delivered] {
                thread->deleteLater();
                if (m_searchSeq.loadAcquire() != seq)
                    return; // superseded; whoever replaced us owns the status line
                m_searchLocalDone = true;
                // The server's answer is still coming, but the cache's answer
                // is complete: the list settles on it now. Holding the prune
                // for the server made every search over cached mail wait on
                // it — and the server half runs on the background connection,
                // queued behind whatever header window the sync is fetching.
                // Its hits, when they come, are appended to the settled list;
                // the overlay stays until then.
                if (m_searchServerPending) {
                    pruneSearchResults();
                    return;
                }
                finishSearch();
                if (delivered->loadAcquire() > 0)
                    return;
                // Nothing in the index: fall back to filtering what is loaded.
                const QRegularExpression re(QRegularExpression::escape(keyword),
                                            QRegularExpression::CaseInsensitiveOption);
                m_messageModel.applyFilter(re);
            });
    // Below the UI's own work: typing the next letter must not wait for this.
    thread->start(QThread::LowPriority);
    return seq;
}

/// Drops rows the just-finished search did not deliver. Runs only at
/// completion: mid-search the old rows are still being confirmed one batch at
/// a time, and pruning early would re-introduce the per-keystroke blanking
/// this exists to avoid.
void MailClient::pruneSearchResults()
{
    if (!m_searchActive)
        return;
    QList<qint64> stale;
    const QList<qint64> uids = m_messageModel.allUids();
    for (qint64 uid : uids) {
        if (!m_searchSeen.contains(uid))
            stale.append(uid);
    }
    if (!stale.isEmpty())
        m_messageModel.removeByUids(stale);
}

void MailClient::clearSearch()
{
    setSearchActive(false);
    abandonLocalSearch(); // its rows would land in the folder we are restoring
    m_searchServerPending = false; // a late server answer is ignored by seq
    if (m_searching) {
        m_searching = false;
        Q_EMIT searchingChanged();
    }
    m_messageModel.applyFilter(QRegularExpression());
    if (m_selectedFolder.isEmpty())
        return;
    // The rows on screen are search hits, not the folder, and openFolder()
    // treats a folder that still has rows as a reopen and leaves them standing.
    // Online or not, drop them so it refills from the cache. Online used to
    // skip this on the theory that the server refresh replaces them — it only
    // merges one cached page into the hits, and with the page anchor still
    // wherever the search left it, the rest of the folder trickled back
    // through backfill. Offline, nothing replaced them at all.
    m_messageModel.clear();
    openFolder(m_selectedFolder);
}

void MailClient::fetchHeadersByUids(const QList<qint64> &uids, quint64 seq)
{
    if (uids.isEmpty()) {
        finishServerSearch(seq);
        return;
    }
    const QString folder = m_selectedFolder;
    QStringList ids;
    ids.reserve(uids.size());
    for (qint64 uid : uids)
        ids.append(QString::number(uid));

    m_backend->fetchHeadersById(folder, ids,
            [this, folder, seq, uids](MailBackend::Error error, const QString &message) {
        // The folder's buffer is shared: a header window of the same folder
        // streaming meanwhile puts its rows there too, and a window may have
        // taken (and cached) these. So: only the uids asked for, and whatever
        // of them is not in the buffer is read back from the cache.
        const QSet<qint64> asked(uids.cbegin(), uids.cend());
        QList<MessageListModel::Header> fetched;
        QSet<qint64> got;
        for (const auto &h : m_sync->takePendingHeaders(folder)) {
            if (asked.contains(h.uid) && !got.contains(h.uid)) {
                fetched.append(h);
                got.insert(h.uid);
            }
        }
        if (m_searchSeq.loadAcquire() != seq)
            return;
        if (got.size() < asked.size()) {
            QList<qint64> missing;
            for (qint64 uid : uids) {
                if (!got.contains(uid))
                    missing.append(uid);
            }
            fetched += m_store.cachedHeadersByUids(folder, missing);
        }
        if (error != MailBackend::Error::None) {
            // The local hits are already showing; the top-up is what failed.
            qCDebug(logTrace, "search top-up fetch failed: %s", qUtf8Printable(message));
            finishServerSearch(seq);
            return;
        }
        // disable load-more while showing results
        m_sync->markFullySynced();
        // Append, not set: a reset would blank the rows already showing.
        m_messageModel.appendHeaders(fetched);
        for (const auto &h : fetched)
            m_searchSeen.insert(h.uid);
        m_searchFound = int(m_searchSeen.size());
        Q_EMIT searchingChanged();
        finishServerSearch(seq);
    });
}

/// Splits a parsed message's attachments into ordinary files and .ics
/// invitations, and names the AttachKind that pair means. One place, because
/// the body pass and the tooltip's hover-heal must never disagree about the
/// same message.
static int classifyAttachments(KMime::Message *msg, int *files, int *calendars)
{
    // The same list the reading pane shows, nameless invitation parts
    // included (MimeUtils::attachmentParts).
    const auto parts = MimeUtils::attachmentParts(msg);
    int ics = 0;
    for (KMime::Content *part : parts) {
        if (MimeUtils::isCalendarPart(part))
            ++ics;
    }
    const int other = int(parts.size()) - ics;
    if (files)
        *files = other;
    if (calendars)
        *calendars = ics;
    if (parts.isEmpty())
        return MessageListModel::ConfirmedNoAttachment;
    if (ics == 0)
        return MessageListModel::GenericAttachment;
    if (other == 0)
        return MessageListModel::CalendarAttachment;
    // An invitation with the agenda attached: both, not one standing in for
    // the other.
    return MessageListModel::CalendarAndOther;
}

/// Fills in the attachment count for a listed row whose body is already
/// cached but was cached before the count was recorded — the tooltip asks for
/// it on hover, so nothing sweeps the cache to backfill it. One indexed body
/// read and a parse of a stub whose payloads live in the file store; the answer
/// is written back, so a row is only ever counted once. Rows with no cached
/// body have no number to give: the count stays 0 and the tooltip says so.
void MailClient::ensureAttachmentCount(int row)
{
    const qint64 uid = m_messageModel.uidAt(row);
    if (uid < 0)
        return;
    // At most one attempt per message per session. Without this a row whose
    // body is not cached — or is cached and turns out to hold nothing — was
    // re-read and re-parsed on every single hover, and the bodies that reach
    // here are by definition the ones with attachments in them.
    QSet<qint64> &counted = m_attachCounted[m_selectedFolder];
    if (counted.contains(uid))
        return;
    counted.insert(uid);
    const QByteArray raw = m_store.cachedBody(m_selectedFolder, uid);
    if (raw.isEmpty())
        return;
    KMime::Message msg;
    msg.setContent(KMime::CRLFtoLF(raw));
    msg.parse();
    // The same classification refineAttachKind() makes, so the two can never
    // disagree about the same message: the stub keeps the attachment parts,
    // only their payloads were moved out.
    int files = 0;
    int calendars = 0;
    const int kind = classifyAttachments(&msg, &files, &calendars);
    if (files + calendars <= 0) {
        // The head promised attachments and the body has none — the case
        // ConfirmedNoAttachment exists for. Recording it drops the paperclip
        // this row should never have had, which is also what stops the row
        // from asking again.
        m_store.setAttachKind(m_selectedFolder, uid, kind);
        m_messageModel.setAttachKind(uid, kind);
        return;
    }
    m_store.setAttachCounts(m_selectedFolder, uid, files, calendars);
    m_messageModel.setAttachCounts(uid, files, calendars);
    // The kind too: a body cached before CalendarAndOther existed is recorded
    // as a plain attachment set and would show one glyph where it has two.
    m_store.setAttachKind(m_selectedFolder, uid, kind);
    m_messageModel.setAttachKind(uid, kind);
}

// --- emoji reactions ----------------------------------------------------------

/// What \a msg reacts with and to, in any of the three shapes in the wild:
/// the two real formats (MimeUtils::reactionOf), and Outlook's notification —
/// an ordinary HTML mail whose only statement is a reaction picture. Exchange
/// keeps its reactions to itself and mails this instead, so it is the one way
/// a reaction from Outlook ever reaches another client.
///
/// A notification is tied to the message it names in In-Reply-To when it
/// names exactly one. Without that it is still marked as a reaction in the
/// list and the viewer; it just cannot be shown on its original, and the
/// target is then a key of its own that no message answers to.
static MimeUtils::Reaction reactionCarriedBy(KMime::Message *msg)
{
    MimeUtils::Reaction r = MimeUtils::reactionOf(msg);
    if (r.valid() || !msg)
        return r;
    KMime::Content *htmlPart = msg->mainBodyPart("text/html");
    if (!htmlPart)
        htmlPart = MimeUtils::findPartByType(msg, "text/html");
    if (!htmlPart)
        return r;
    const QStringList emoji = reactionImageEmoji(htmlPart->decodedText());
    if (emoji.isEmpty())
        return r;
    const auto *irt = std::as_const(*msg).inReplyTo();
    const QList<QByteArray> ids =
        cleanMessageIds(irt ? QString::fromLatin1(irt->as7BitString()) : QString(), 2)
            .split(' ');
    if (ids.size() == 1 && ids.first().size() > 2) {
        r.targetId = QString::fromLatin1(ids.first().mid(1, ids.first().size() - 2));
    } else if (const auto *mid = std::as_const(*msg).messageID(); mid && !mid->isEmpty()) {
        r.targetId = QStringLiteral("notice:") + QString::fromLatin1(mid->identifier());
    } else {
        return r;
    }
    r.emoji = {emoji.first()};
    return r;
}

QString MailClient::reactionEmojiOf(qint64 uid)
{
    if (m_reactionMailFolder != m_selectedFolder) {
        m_reactionMailFolder = m_selectedFolder;
        m_reactionMail = m_store.reactionMailIn(m_selectedFolder);
    }
    return m_reactionMail.value(uid);
}

void MailClient::noteReaction(const QString &folder, qint64 uid, KMime::Message *msg)
{
    if (!msg || uid <= 0 || m_acct.local)
        return;
    // Not from junk, and not from mail the scorer marked: a reaction is shown
    // on *another* message, the one it claims to answer, so counting spam
    // would let a stranger decorate the user's real correspondence.
    if (isJunkFolderKey(folder) || (!m_draftsFolder.isEmpty() && folder == m_draftsFolder))
        return;
    const MimeUtils::Reaction r = reactionCarriedBy(msg);
    if (!r.valid())
        return;
    const int state = m_store.spamStateOf(folder, uid);
    if (state != MessageListModel::SpamNotScored && state < MessageListModel::SpamExempt
        && m_store.spamScoreOf(folder, uid) >= SpamHeuristics::spamThreshold()) {
        m_store.removeReactionsFrom(folder, uid);
        return;
    }
    const auto *from = std::as_const(*msg).from();
    if (!from || from->mailboxes().isEmpty())
        return;
    const KMime::Types::Mailbox who = from->mailboxes().first();
    const auto *date = std::as_const(*msg).date();
    m_store.addReaction(r.targetId, QString::fromLatin1(who.address()), who.name(), r.emoji,
                        date ? date->dateTime().toSecsSinceEpoch()
                             : QDateTime::currentSecsSinceEpoch(),
                        folder, uid);
    if (folder == m_reactionMailFolder)
        m_reactionMail.insert(uid, r.emoji.join(QString()));
    ++m_reactionRevision;
    Q_EMIT reactionsChanged();
    // The message it answers may be the one on screen.
    if (m_reading && m_reading->m_hasMessage)
        fillReactionsFor(m_reading);
}

QString MailClient::reactBlockedReasonFor(const KMime::Message *msg, const QString &folder,
                                          bool isReaction)
{
    if (!msg)
        return tr("No message is open.");
    if (m_acct.local)
        return tr("This is a local archive - there is nobody to send a reaction to.");
    if (isJunkFolderKey(folder))
        return tr("Reactions are not sent to mail in the spam folder.");
    if (!m_draftsFolder.isEmpty() && folder == m_draftsFolder)
        return tr("A draft cannot be reacted to.");
    const auto *mid = msg->messageID();
    if (!mid || mid->isEmpty())
        return tr("This message has no Message-ID, so a reaction could not be tied to it.");
    if (isReaction)
        return tr("This is itself a reaction - react to the message it answers.");
    // Gmail's own limits, applied by the sender so the reaction is not sent
    // only to be shown as a stray one-emoji mail at the other end.
    if (msg->hasHeader("List-Id") || msg->hasHeader("List-Unsubscribe"))
        return tr("Reactions are not sent to mailing lists.");
    if (const auto *prec = msg->headerByType("Precedence")) {
        const QString p = prec->asUnicodeString().trimmed().toLower();
        if (p == QLatin1String("bulk") || p == QLatin1String("list")
            || p == QLatin1String("junk"))
            return tr("Reactions are not sent to bulk mail.");
    }
    QStringList direct;
    for (const auto *h : {static_cast<const KMime::Headers::Generics::AddressList *>(msg->to()),
                          static_cast<const KMime::Headers::Generics::AddressList *>(msg->cc())}) {
        if (!h)
            continue;
        const auto boxes = h->mailboxes();
        for (const auto &mb : boxes)
            direct.append(SpamHeuristics::normalizeAddress(QString::fromLatin1(mb.address())));
    }
    if (direct.size() > 20)
        return tr("This message has more than 20 recipients - too many for a reaction.");
    const QStringList own = ownAddresses();
    bool addressed = false;
    for (const QString &a : std::as_const(direct))
        addressed = addressed || own.contains(a);
    if (const auto *from = msg->from(); !addressed && from) {
        const auto boxes = from->mailboxes();
        for (const auto &mb : boxes)
            addressed = addressed
                || own.contains(SpamHeuristics::normalizeAddress(
                       QString::fromLatin1(mb.address())));
    }
    if (!addressed)
        return tr("You are not among this message's To or Cc recipients, so a reaction "
                  "would not be accepted.");
    int mine = 0;
    const auto rows = m_store.reactionsTo(QString::fromLatin1(mid->identifier()));
    for (const auto &row : rows)
        mine += own.contains(SpamHeuristics::normalizeAddress(row.sender)) ? 1 : 0;
    if (mine >= 20)
        return tr("You have already reacted to this message 20 times.");
    return {};
}

void MailClient::fillReactionsFor(MessageContext *ctx)
{
    if (!ctx)
        return;
    ctx->m_reactions.clear();
    ctx->m_reactionEmoji.clear();
    ctx->m_reactionTarget.clear();
    ctx->m_reactBlocked.clear();
    KMime::Message *msg = ctx->m_message.get();
    if (!msg || !ctx->m_hasMessage) {
        Q_EMIT ctx->reactionsChanged();
        return;
    }
    const QString folder = ctx->m_folder.isEmpty() ? m_selectedFolder : ctx->m_folder;

    // The card: this message is a reaction to another one.
    const MimeUtils::Reaction own = reactionCarriedBy(msg);
    if (own.valid() && !isJunkFolderKey(folder)) {
        ctx->m_reactionEmoji = own.emoji.join(QLatin1Char(' '));
        ctx->m_reactionTarget = m_store.subjectOfMessageId(own.targetId);
    }

    // The chips: what others (and the user) answered this message with.
    if (const auto *mid = std::as_const(*msg).messageID(); mid && !mid->isEmpty()) {
        const QStringList mineAddrs = ownAddresses();
        const auto rows = m_store.reactionsTo(QString::fromLatin1(mid->identifier()));
        QStringList order;
        QHash<QString, QStringList> who;
        QSet<QString> mine;
        for (const auto &row : rows) {
            if (!who.contains(row.emoji))
                order.append(row.emoji);
            const bool isMine =
                mineAddrs.contains(SpamHeuristics::normalizeAddress(row.sender));
            if (isMine)
                mine.insert(row.emoji);
            who[row.emoji].append(isMine ? tr("You")
                                  : row.name.isEmpty() ? row.sender : row.name);
        }
        for (const QString &emoji : std::as_const(order)) {
            ctx->m_reactions.append(QVariantMap{
                {QStringLiteral("emoji"), emoji},
                {QStringLiteral("count"), who.value(emoji).size()},
                {QStringLiteral("who"), who.value(emoji).join(QStringLiteral(", "))},
                {QStringLiteral("mine"), mine.contains(emoji)}});
        }
    }
    ctx->m_reactBlocked = reactBlockedReasonFor(msg, folder, own.valid());
    Q_EMIT ctx->reactionsChanged();
}

void MailClient::sendReactionFor(MessageContext *ctx, const QString &emojiIn)
{
    const QString emoji = emojiIn.trimmed();
    if (!ctx || !ctx->m_message || !ctx->m_hasMessage)
        return;
    if (!MimeUtils::isSingleEmoji(emoji)) {
        setStatus(tr("A reaction is a single emoji."));
        return;
    }
    const KMime::Message *msg = ctx->m_message.get();
    const QString folder = ctx->m_folder.isEmpty() ? m_selectedFolder : ctx->m_folder;
    const QString blocked =
        reactBlockedReasonFor(msg, folder, reactionCarriedBy(ctx->m_message.get()).valid());
    if (!blocked.isEmpty()) {
        setStatus(blocked);
        return;
    }
    const bool haveCredential = m_acct.authType != 0
        ? !m_accounts.accessToken().isEmpty()
        : !m_accounts.password().isEmpty();
    if (m_acct.user.isEmpty() || !haveCredential || !m_backend
        || (m_backend->protocol() == MailBackend::Protocol::Imap && m_acct.smtpHost.isEmpty())) {
        setStatus(tr("Sending is not configured for this account."));
        return;
    }
    const QString targetId = QString::fromLatin1(msg->messageID()->identifier());
    const QStringList own = ownAddresses();
    const QString me = ownAddress();
    for (const auto &row : m_store.reactionsTo(targetId)) {
        if (row.emoji == emoji && own.contains(SpamHeuristics::normalizeAddress(row.sender))) {
            setStatus(tr("You already reacted with %1").arg(emoji));
            return;
        }
    }

    // Everyone a reply-all would reach: a reaction is shown to the whole
    // conversation at the other end, and Gmail only accepts one from somebody
    // it can see among the recipients.
    auto addressesOf = [](const auto *h) {
        QStringList out;
        if (!h)
            return out;
        const auto boxes = h->mailboxes();
        for (const auto &mb : boxes) {
            const QString addr = QString::fromLatin1(mb.address());
            if (addr.contains(QLatin1Char('@')))
                out.append(addr);
        }
        return out;
    };
    auto isOwn = [&own](const QString &addr) {
        return own.contains(SpamHeuristics::normalizeAddress(addr));
    };
    const QStringList fromAddrs = addressesOf(msg->from());
    const bool fromSelf = !fromAddrs.isEmpty() && isOwn(fromAddrs.first());
    QStringList to = fromSelf ? addressesOf(msg->to()) : addressesOf(msg->replyTo());
    if (to.isEmpty())
        to = fromAddrs;
    to.removeDuplicates();
    QStringList cc;
    {
        QSet<QString> seen;
        for (const QString &addr : std::as_const(to))
            seen.insert(addr.toLower());
        const QStringList others = addressesOf(msg->to()) + addressesOf(msg->cc());
        for (const QString &addr : others) {
            if (!seen.contains(addr.toLower()) && !isOwn(addr)) {
                seen.insert(addr.toLower());
                cc.append(addr);
            }
        }
    }
    if (to.isEmpty()) {
        setStatus(tr("This message names nobody to send a reaction to."));
        return;
    }

    const QString subject =
        MimeUtils::replySubject(msg->subject() ? msg->subject()->asUnicodeString() : QString());
    const ThreadRef thread = threadRefFor(msg);
    QStringList toList, ccList, bccList;
    // Built by the composer's own path for its headers — From, Date, a fresh
    // Message-ID, the threading pair, address encoding — and then given the
    // reaction body in place of the placeholder one.
    auto reply = composeMessage(to.join(QStringLiteral(", ")), cc.join(QStringLiteral(", ")),
                                QString(), subject, QStringLiteral("<p>%1</p>").arg(emoji), {},
                                true, &toList, &ccList, &bccList, thread.inReplyTo,
                                thread.references);
    if (!reply || toList.isEmpty()) {
        setStatus(tr("The reaction could not be addressed."));
        return;
    }
    const QString signedAs = m_acct.displayName.isEmpty() ? me : m_acct.displayName;
    MailStore::OutboxMessage row;
    row.wire = MimeUtils::reactionWire(reply->head(), emoji,
                                       tr("%1 reacted via Mailove").arg(signedAs));
    if (row.wire.isEmpty()) {
        setStatus(tr("The reaction could not be built."));
        return;
    }
    row.envelope = toList + ccList;
    row.sender = me;
    row.subject = emoji + QLatin1Char(' ') + subject;
    // Never signed or encrypted: both wrap the body in a part of their own,
    // and a reaction part that is not at the top of the message is, by both
    // conventions, not a reaction. Gating Edit the way an attachment does —
    // the composer would rebuild it as an ordinary one-emoji mail.
    row.hasAttachments = true;
    // The undo hold applies exactly as it does to a message: a reaction is
    // one key press, which is the easiest thing in the client to do by
    // accident.
    if (m_undoSend) {
        row.nextTry = QDateTime::currentSecsSinceEpoch()
            + qMax(1, AdvancedConfig::i("compose/undoSendDelaySecs"));
    }
    const qint64 id = m_store.enqueueOutbox(row);
    if (id == 0) {
        setStatus(tr("The reaction could not be queued for sending."));
        return;
    }
    // Shown at once on the message it answers; the Sent copy, when its body
    // is seen, lands on the same row.
    m_store.addReaction(targetId, me, m_acct.displayName, {emoji},
                        QDateTime::currentSecsSinceEpoch(), QString(), 0);
    ++m_reactionRevision;
    Q_EMIT reactionsChanged();
    fillReactionsFor(ctx);
    if (ctx != m_reading && m_reading && m_reading->m_hasMessage)
        fillReactionsFor(m_reading);

    refreshOutboxCount();
    setUndoableSend(m_undoSend ? id : 0, m_undoSend ? row.nextTry : 0);
    if (m_undoSend) {
        armOutboxTimer();
    } else if (connected()) {
        setStatus(tr("Reacted with %1").arg(emoji));
        drainOutbox();
    } else {
        setStatus(tr("Reaction queued - will be sent when the connection is back"));
        armOutboxTimer();
    }
}

void MailClient::refineAttachKind(const QString &folder, qint64 uid, KMime::Message *msg)
{
    if (uid < 0)
        return;
    // The head can only say "multipart/mixed", which is a guess: plenty of
    // messages — the ones Mailove itself sent before it stopped wrapping a bare
    // body in a mixed part — declare it and carry no attachment at all. The
    // body settles it, and the answer here is exactly the list the reading
    // pane shows (collectAttachments walks the same parts).
    // The counts and the kind come from one pass: a set of .ics invites gets
    // the calendar glyph, a set with both gets both glyphs, and the tooltip
    // gets an exact number for each.
    int files = 0;
    int calendars = 0;
    const int kind = classifyAttachments(msg, &files, &calendars);
    m_store.setAttachCounts(folder, uid, files, calendars);
    m_store.setAttachKind(folder, uid, kind);
    if (folder == m_selectedFolder) {
        m_messageModel.setAttachCounts(uid, files, calendars);
        m_messageModel.setAttachKind(uid, kind);
    }
}

/// Corrects the list's OpenPGP mark once the body is here. The head can only
/// show the outer content type: inline PGP is invisible to it, and so is a
/// message whose declared type promised a structure it does not have.
void MailClient::refineCrypto(const QString &folder, qint64 uid, KMime::Message *msg)
{
    if (uid < 0)
        return;
    const int kind = PgpMime::storedKind(PgpMime::classify(msg).kind);
    if (kind == PgpMime::storedKind(PgpMime::kindFromHead(msg->head())))
        return; // the head already had it right, which is the common case
    m_store.setCrypto(folder, uid, kind);
    if (folder == m_selectedFolder)
        m_messageModel.setCrypto(uid, kind);
}

QString MailClient::htmlViewUrl()
{
    return htmlViewUrlFor(m_reading);
}

QString MailClient::htmlViewUrlFor(MessageContext *ctx)
{
    return m_presenter->htmlViewUrl(ctx);
}

QString MailClient::textViewUrl()
{
    return textViewUrlFor(m_reading);
}

QString MailClient::textViewUrlFor(MessageContext *ctx)
{
    return m_presenter->textViewUrl(ctx);
}

QString MailClient::sourceViewUrl()
{
    return sourceViewUrlFor(m_reading);
}

QString MailClient::sourceViewUrlFor(MessageContext *ctx)
{
    return m_presenter->sourceViewUrl(ctx);
}

void MailClient::saveAttachment(int index, const QUrl &fileUrl)
{
    saveAttachmentFor(m_reading, index, fileUrl);
}

void MailClient::saveAttachmentFor(MessageContext *ctx, int index, const QUrl &fileUrl)
{
    m_presenter->saveAttachment(ctx, index, fileUrl);
}

bool MailClient::attachmentRisky(int index) const
{
    return attachmentRiskyFor(m_reading, index);
}

bool MailClient::attachmentRiskyFor(const MessageContext *ctx, int index) const
{
    return m_presenter->attachmentRisky(ctx, index);
}

void MailClient::openAttachment(int index)
{
    openAttachmentFor(m_reading, index);
}

void MailClient::openAttachmentFor(MessageContext *ctx, int index)
{
    m_presenter->openAttachment(ctx, index);
}

void MailClient::saveAttachmentToDownloads(int index)
{
    saveAttachmentToDownloadsFor(m_reading, index);
}

void MailClient::saveAttachmentToDownloadsFor(MessageContext *ctx, int index)
{
    m_presenter->saveAttachmentToDownloads(ctx, index);
}

void MailClient::markMessageColor(const QVariantList &rows, int color)
{
    if (color < 0 || color > 5)
        return;
    for (const QVariant &v : rows) {
        const int row = v.toInt();
        const qint64 uid = m_messageModel.uidAt(row);
        if (uid < 0)
            continue;
        const int newColor = m_messageModel.colorLabelAt(row) == color ? 0 : color;
        m_messageModel.setColorLabel(uid, newColor);
        m_store.setColorLabel(m_selectedFolder, uid, newColor);
    }
}

void MailClient::filterByColor(int color)
{
    m_messageModel.setColorFilter(color);
    if (color <= 0)
        return;
    // The loaded page holds only the newest rows — pull every cached mark of
    // this color from disk so older marks show as well (indexed query).
    m_messageModel.appendHeaders(m_store.headersByColor(m_selectedFolder, color));
}

/// Shared body of the two below: applies the mark to the model and the cache,
/// then records one op for whatever actually changed. The rows already in the
/// wanted state are skipped, which is not just an optimisation — the journal's
/// rollback is derived from the op rather than stored, and that only holds
/// while an op describes a change that really happened.
void MailClient::markMessagesSeen(const QVariantList &rows, bool seen)
{
    MailStore::JournalOp op;
    for (const QVariant &v : rows) {
        const int row = v.toInt();
        const qint64 uid = m_messageModel.uidAt(row);
        if (uid < 0 || m_messageModel.seenAt(row) == seen)
            continue; // already in the wanted state: nothing to record
        if (seen) {
            m_messageModel.markSeen(row);
            m_store.setSeen(m_selectedFolder, uid);
        } else {
            m_messageModel.markUnseen(row);
            m_store.setUnseen(m_selectedFolder, uid);
        }
        op.uids.append(uid);
        op.remoteIds.append(remoteIdOfRow(row, uid));
    }
    if (op.uids.isEmpty())
        return;
    mirrorSeen(m_selectedFolder, op.uids, seen);
    scheduleUnreadRecount();

    // Nothing here reopens the message. Marking the open one unread leaves it
    // on screen and leaves it unread — the ordinary rule then applies again,
    // and it is only marked read the next time it is actually opened.
    op.op = QStringLiteral("flag");
    op.folder = m_selectedFolder;
    (seen ? op.flagsAdd : op.flagsDel).append(QStringLiteral("seen"));
    journalAppend(op);
}

/// The composer calls this when a forward is sent, naming the message it was
/// made from — the folder and uids the prefill carried, not a row, because the
/// list may have moved on (or be showing another folder entirely) by the time
/// the user presses Send.
///
/// The mark is recorded when Send is pressed rather than when the outbox
/// actually drains: the outbox row carries the wire bytes and not what they
/// were forwarded from, and holding the mark back would leave a message the
/// user has demonstrably forwarded unmarked for as long as the queue is stuck.
void MailClient::markForwarded(const QString &folder, const QVariantList &uids)
{
    if (folder.isEmpty() || uids.isEmpty())
        return;
    MailStore::JournalOp op;
    for (const QVariant &v : uids) {
        const qint64 uid = v.toLongLong();
        // Already marked: nothing changed, so nothing is recorded. The
        // journal's rollback is derived from the op rather than stored, and
        // that only holds while an op describes a change that really happened.
        if (uid < 0 || m_store.isForwarded(folder, uid))
            continue;
        applyForwardedLocally(folder, {uid}, true);
        op.uids.append(uid);
        op.remoteIds.append(m_store.remoteIdFor(folder, uid));
    }
    if (op.uids.isEmpty())
        return;
    op.op = QStringLiteral("flag");
    op.folder = folder;
    op.flagsAdd.append(QStringLiteral("forwarded"));
    journalAppend(op);
}

void MailClient::markMessagesUnread(const QVariantList &rows)
{
    markMessagesSeen(rows, false);
}

void MailClient::markMessagesRead(const QVariantList &rows)
{
    markMessagesSeen(rows, true);
}

bool MailClient::folderHasUnread(const QString &mailBox)
{
    // The sidebar's own figure, already in memory — asking the cache here
    // would put a query on the GUI thread just to decide whether a menu entry
    // is greyed out.
    return m_unreadByAccount.value(accountKey()).value(mailBox) > 0;
}

void MailClient::markFolderRead(const QString &mailBox)
{
    if (mailBox.isEmpty())
        return;

    // The cached messages are the whole scope: a folder still backfilling has
    // unread mail we have never seen a header for, and there is no id to name
    // it by. Those are marked read the next time this is asked, once they are
    // cached — which is also what the pill counts, so the two agree.
    //
    // The server is told about the messages that were unread before the cache
    // is updated, so the two cannot disagree about which ones those were.
    const QList<MailStore::AgedMessage> unseen = m_store.unseenMessages(mailBox);
    m_store.setFolderSeen(mailBox);
    if (mailBox == m_selectedFolder)
        m_messageModel.markAllSeen();
    scheduleUnreadRecount();

    if (unseen.isEmpty())
        return;
    MailStore::JournalOp op;
    op.op = QStringLiteral("flag");
    op.folder = mailBox;
    op.flagsAdd.append(QStringLiteral("seen"));
    op.remoteIds.reserve(unseen.size());
    op.uids.reserve(unseen.size());
    for (const MailStore::AgedMessage &m : unseen) {
        op.remoteIds.append(m.remoteId);
        op.uids.append(m.uid);
    }
    journalAppend(op);
}

// --- the journal ------------------------------------------------------------
//
// The write path. Every mutation above changes the cache and the model and
// then records an op here; nothing calls the backend directly, and replay is
// the only thing that does. See doc/OFFLINE_FIRST_ROADMAP.md — the three
// invariants that hold this together are stated there once, and the code
// points at them rather than re-arguing each one.
//
// Why route *everything* through it, rather than only the offline case: a path
// exercised only when the network is down is a path nobody tests. Sending the
// ordinary online change through the same queue means its bugs show up on the
// first day rather than on somebody's train journey.

namespace
{
/// Attempts before an op is given up on. Three, because the failures worth
/// retrying (a momentary NO, a mailbox briefly locked) clear within seconds,
/// and the ones that are not going to clear should reach the user quickly.
constexpr int kJournalMaxTries = 3;
/// How long an unsent change is worth keeping. A move queued a week ago is
/// addressing a mailbox that has changed underneath it — better abandoned
/// (and rolled back, visibly) than replayed against a world it no longer
/// describes.
constexpr int kJournalMaxAgeDays = 7;
/// Pause before retrying after the server asked us to slow down.
constexpr int kJournalThrottleMs = 30000;
/// Pause before retrying an op the server refused. Long enough that three
/// attempts are three genuine chances rather than one in triplicate, short
/// enough that a real failure reaches the user while they still remember
/// making the change.
constexpr int kJournalRetryMs = 5000;
} // namespace

QString MailClient::remoteIdOfRow(int row, qint64 uid) const
{
    // The backend's own name where the model has one, the uid otherwise —
    // which is what an IMAP row cached before the remote_id column existed
    // means implicitly, and what an IMAP backend expects anyway.
    const QString id = m_messageModel.remoteIdAt(row);
    return id.isEmpty() ? QString::number(uid) : id;
}

void MailClient::journalAppend(MailStore::JournalOp op)
{
    op.account = accountKey();
    const qint64 id = m_store.appendJournalOp(op);
    if (id == 0) {
        // The cache write is already done and the user can see it. Nothing can
        // put that back except telling them it will not reach the server.
        Q_EMIT errorOccurred(tr("This change could not be recorded and may be "
                                "lost the next time the folder syncs."));
        return;
    }
    qCInfo(logJournal).nospace() << "op " << id << " queued: " << op.op << ", "
                                 << op.remoteIds.size() << " message(s)";
    refreshJournalCounts();
    drainJournal();
}

void MailClient::drainJournal()
{
    if (m_journalBusy || !m_backend || !connected())
        return;
    expireJournalOps();
    const QList<MailStore::JournalOp> ops = m_store.journalOps(accountKey());
    if (ops.isEmpty()) {
        // Drained. Whatever the sync skipped while these were outstanding is
        // now safe to read from the server, so it is asked for again rather
        // than left waiting for the next connect.
        if (m_journalPending > 0) {
            m_sync->restartFolderPass();
            if (!m_selectedFolder.isEmpty())
                m_sync->refreshSelectedFolder(m_selectedFolder);
        }
        refreshJournalCounts();
        return;
    }
    // Strictly one at a time, in id order. Not a throughput problem — these
    // are a handful of small commands — and ordering is the entire point: two
    // in flight at once can be answered out of order, and the second op's
    // effect can then be undone by the first op's rollback.
    const MailStore::JournalOp &next = ops.first();
    m_journalBusy = true;
    m_journalInFlight = next.id;
    sendJournalOp(next);
}

void MailClient::sendJournalOp(const MailStore::JournalOp &op)
{
    const auto done = [this, op](MailBackend::Error error, const QString &message) {
        finishJournalOp(op, error, message);
    };
    if (op.op == QLatin1String("flag")) {
        m_backend->setFlags(op.folder, op.remoteIds, op.flagsAdd, op.flagsDel, done);
        return;
    }
    if (op.op == QLatin1String("move")) {
        m_backend->moveMessages(op.folder, op.remoteIds, op.target, done);
        return;
    }
    if (op.op == QLatin1String("delete")) {
        m_backend->deleteMessages(op.folder, op.remoteIds, done);
        return;
    }
    if (op.op == QLatin1String("folder_rename")) {
        m_backend->renameFolder(op.folder, op.target, done);
        return;
    }
    if (op.op == QLatin1String("folder_delete")) {
        m_backend->deleteFolder(op.folder, done);
        return;
    }
    // A cache written by a newer version, opened by an older one. Dropping it
    // is the only option that terminates: it cannot be sent and it cannot be
    // rolled back by a version that does not know what it did.
    qCWarning(logJournal) << "op" << op.id << "has unknown kind" << op.op << "- dropped";
    m_store.dropJournalOp(op.id);
    m_journalBusy = false;
    m_journalInFlight = 0;
    refreshJournalCounts();
    drainJournal();
}

void MailClient::finishJournalOp(const MailStore::JournalOp &op, MailBackend::Error error,
                                 const QString &message)
{
    // An account switch clears the guard while a request is still outstanding;
    // its reply names an op that is no longer this account's business.
    if (m_journalInFlight != op.id)
        return;
    m_journalBusy = false;
    m_journalInFlight = 0;

    switch (error) {
    case MailBackend::Error::None:
        confirmJournalOp(op);
        m_store.dropJournalOp(op.id);
        qCInfo(logJournal) << "op" << op.id << op.op << "confirmed";
        break;
    case MailBackend::Error::NotFound:
        // The message or mailbox is already gone. That is the intent being
        // satisfied by somebody else, not a failure: retire it silently and
        // let the next sync remove whatever row is left behind. Rolling it
        // back would restore mail the user deleted.
        qCInfo(logJournal) << "op" << op.id << op.op << "already applied elsewhere";
        m_store.dropJournalOp(op.id);
        break;
    case MailBackend::Error::Auth:
    case MailBackend::Error::Connection:
        // Nothing to do with this op — the session is down. Leave it queued
        // without spending a try, and let connectedChanged() restart the
        // drain. Counting these would burn an op's three chances on a flaky
        // train connection and roll back a change the user made correctly.
        qCInfo(logJournal) << "op" << op.id << "deferred: connection down";
        refreshJournalCounts();
        return;
    case MailBackend::Error::Throttled:
        // Also not the op's fault, but here the connection is fine and nothing
        // else will wake the drain — so it re-arms itself.
        qCInfo(logJournal) << "op" << op.id << "throttled, retrying shortly";
        QTimer::singleShot(kJournalThrottleMs, this, [this] { drainJournal(); });
        refreshJournalCounts();
        return;
    case MailBackend::Error::Protocol:
        m_store.recordJournalFailure(op.id, message);
        qCWarning(logJournal).nospace()
            << "op " << op.id << " " << op.op << " failed (try " << (op.tries + 1) << " of "
            << kJournalMaxTries << ")";
        if (op.tries + 1 < kJournalMaxTries) {
            // Wait before trying again. The op is still first in the queue, so
            // draining now would re-send it immediately — three attempts and a
            // rolled-back change inside a few milliseconds, which is neither a
            // real retry nor kind to a server that has just said no.
            QTimer::singleShot(kJournalRetryMs, this, [this] { drainJournal(); });
            refreshJournalCounts();
            return;
        }
        retireJournalOp(op, message);
        break;
    }
    refreshJournalCounts();
    drainJournal();
}

// --- the outbox drain --------------------------------------------------------
//
// The journal above pushes changes; this pushes mail. Same shape on purpose —
// strictly serial, id order, an in-flight guard that survives account
// switches — but its own queue, because an outbox row is not a change to
// existing mail and shares none of the journal's rollback machinery.

namespace
{
/// Backoff for a transient send failure: 15 s doubling per attempt, capped at
/// ten minutes. A permanent rejection never comes back here at all.
qint64 outboxBackoffSecs(int attempts)
{
    qint64 secs = 15;
    for (int i = 0; i < attempts && secs < 600; ++i)
        secs *= 2;
    return qMin<qint64>(secs, 600);
}
} // namespace

void MailClient::drainOutbox()
{
    // The hold is over the moment the row becomes drainable, whether or not
    // the connection lets it go out — so the Undo button and the shortcut
    // stop offering something they can no longer deliver.
    if (m_undoDeadline > 0 && m_undoDeadline <= QDateTime::currentSecsSinceEpoch())
        setUndoableSend(0, 0);
    if (m_outboxBusy || !m_backend || !connected())
        return;
    const auto msg =
        m_store.nextOutboxMessage(accountKey(), QDateTime::currentSecsSinceEpoch());
    if (msg.id == 0) {
        // Nothing due now. Something may be due later — an undo-send hold or
        // a backoff — and nothing else would wake the drain for it.
        armOutboxTimer();
        return;
    }
    m_outboxBusy = true;
    m_outboxInFlight = msg.id;
    m_store.markOutboxSending(msg.id);
    Q_EMIT outboxChanged(); // the list shows "sending"
    qCInfo(logJournal) << "outbox: sending row" << msg.id << "to" << msg.envelope.size()
                       << "recipient(s)";
    // Same reason as the direct send: SMTP authenticates per message, and a
    // row that has been backing off for an hour is precisely the one whose
    // token has expired underneath it.
    ensureAccessToken([this, msg](bool ok, const QString &error) {
        if (m_outboxInFlight != msg.id)
            return; // the account was switched under it; the row stays Sending
                    // and startup recovery or the switch-back deals with it
        if (!ok || !m_backend || !connected()) {
            // Nothing to send with. Auth, so the row backs off and comes
            // round again rather than being bounced as a rejection.
            m_outboxBusy = false;
            m_outboxInFlight = 0;
            finishOutboxSend(msg, MailBackend::Error::Auth,
                             ok ? tr("Not connected.") : error);
            return;
        }
        m_backend->sendMessage(msg.wire, msg.sender, msg.envelope,
                               [this, msg](MailBackend::Error error, const QString &message) {
            if (m_outboxInFlight != msg.id)
                return; // as above
            m_outboxBusy = false;
            m_outboxInFlight = 0;
            finishOutboxSend(msg, error, message);
        });
    });
}

void MailClient::finishOutboxSend(const MailStore::OutboxMessage &msg,
                                  MailBackend::Error error, const QString &message)
{
    switch (error) {
    case MailBackend::Error::None: {
        for (const QString &addr : msg.envelope)
            m_store.addRecipient(addr);
        qCInfo(logJournal) << "outbox: row" << msg.id << "sent";
        // The row outlives the send by exactly as long as the Sent copy takes:
        // deleted only once the copy is filed (or the protocol files it
        // itself). A crash in between leaves a "may already have been sent"
        // row, never a message sent and forgotten.
        if (!m_backend->sentCopyIsAutomatic()) {
            appendToSentFolder(msg.wire, [this, id = msg.id] {
                m_store.dropOutboxMessage(id);
                refreshOutboxCount();
                drainOutbox();
            });
            return;
        }
        m_store.dropOutboxMessage(msg.id);
        if (!m_sentFolder.isEmpty() && m_selectedFolder == m_sentFolder) {
            // The server filed the copy, but nothing told the list about it:
            // that is push's job, and a server without it leaves the folder
            // the user is looking at missing the message they just sent.
            refreshCurrentFolder();
        }
        break;
    }
    case MailBackend::Error::Auth:
    case MailBackend::Error::Connection:
        // Nothing to do with this message — the session is down. Back to the
        // queue without spending an attempt; connectedChanged() restarts the
        // drain.
        qCInfo(logJournal) << "outbox: row" << msg.id << "deferred: connection down";
        m_store.deferOutboxMessage(msg.id);
        refreshOutboxCount();
        return;
    case MailBackend::Error::Throttled: {
        // The connection is fine and the server wants patience: transient,
        // costs an attempt, and the row waits out a growing backoff.
        const qint64 wait = outboxBackoffSecs(msg.attempts);
        qCInfo(logJournal) << "outbox: row" << msg.id << "throttled, retrying in" << wait
                           << "s";
        m_store.recordOutboxFailure(msg.id, message,
                                    QDateTime::currentSecsSinceEpoch() + wait, false);
        break;
    }
    case MailBackend::Error::NotFound:
    case MailBackend::Error::Protocol:
        // The server looked at the request and said no — a bad address, a
        // policy rejection. Retrying would hammer it with the same answer, so
        // the row fails outright and waits for the user (doc/OUTBOX_ROADMAP.md:
        // permanent and transient must not be treated alike).
        qCWarning(logJournal) << "outbox: row" << msg.id << "rejected:" << message;
        m_store.recordOutboxFailure(msg.id, message, 0, true);
        Q_EMIT errorOccurred(tr("Sending \"%1\" failed: %2")
                                 .arg(msg.subject.isEmpty() ? tr("(no subject)") : msg.subject,
                                      message));
        break;
    }
    refreshOutboxCount();
    drainOutbox();
}

// --- the bulk leg -------------------------------------------------------------

void MailClient::refreshBulkProgress()
{
    if (m_bulkBatch == 0) {
        if (m_bulkTotal != 0 || !m_bulkCurrent.isEmpty()) {
            m_bulkTotal = m_bulkDone = m_bulkFailed = 0;
            m_bulkCurrent.clear();
            Q_EMIT bulkProgressChanged();
        }
        return;
    }
    const auto p = m_store.outboxBatchProgress(m_bulkAccount, m_bulkBatch);
    m_bulkTotal = p.total;
    m_bulkFailed = p.failed;
    m_bulkDone = qMax(0, p.total - p.remaining - p.failed);
    if (p.remaining == 0) {
        // Nothing of it left to send: the batch is over. Said once, in the
        // status line, with the failures pointed at the Outbox where they
        // wait for the user.
        qCInfo(logJournal) << "outbox: bulk batch" << m_bulkBatch << "finished:" << m_bulkDone
                           << "sent," << m_bulkFailed << "failed";
        if (p.total > 0) {
            setStatus(m_bulkFailed == 0
                          ? tr("Bulk send finished - %n message(s) sent", nullptr, m_bulkDone)
                          : tr("Bulk send finished - %1 sent, %2 failed (see the Outbox)")
                                .arg(m_bulkDone)
                                .arg(m_bulkFailed));
        }
        m_bulkBatch = 0;
        m_bulkAccount.clear();
        m_bulkTotal = m_bulkDone = m_bulkFailed = 0;
        m_bulkCurrent.clear();
        Q_EMIT bulkProgressChanged();
        return;
    }
    Q_EMIT bulkProgressChanged();
}

void MailClient::resumeBulkBatch()
{
    if (m_bulkLeg)
        return; // one leg at a time; the next batch follows when it ends
    if (m_bulkBatch == 0) {
        const qint64 batch = m_store.activeOutboxBatch(accountKey());
        if (batch == 0)
            return;
        m_bulkBatch = batch;
        m_bulkAccount = accountKey();
        qCInfo(logJournal) << "outbox: resuming bulk batch" << batch;
    }
    refreshBulkProgress();
    startBulkLeg();
}

void MailClient::startBulkLeg()
{
    if (m_bulkLeg || m_bulkBatch == 0 || !m_backend)
        return;
    if (m_bulkAccount != accountKey() || !connected()) {
        // The leg is credentialed from the open account, so a batch of
        // another one — or of this one while it is offline — waits. The
        // banner keeps showing it as waiting; resumeBulkBatch() runs on the
        // next connection.
        return;
    }
    // The token first, for the same reason the foreground send renews before
    // dialling: SMTP authenticates per message out of the copy it is given.
    ensureAccessToken([this, batch = m_bulkBatch](bool, const QString &) {
        if (m_bulkLeg || m_bulkBatch != batch || m_bulkAccount != accountKey() || !m_backend)
            return;
        auto leg = std::make_unique<BulkLeg>();
        leg->backend = makeBackend(protocolFromSetting(m_acct.protocol), this);
        leg->sentFolder = m_sentFolder;
        MailBackend *backend = leg->backend;
        m_bulkLeg = std::move(leg);
        qCInfo(logJournal) << "outbox: bulk leg opening for batch" << batch;
        connect(backend, &MailBackend::connectedChanged, this, [this, backend](bool up) {
            if (!m_bulkLeg || m_bulkLeg->backend != backend)
                return;
            if (up) {
                m_bulkLeg->connected = true;
                drainBulkLeg();
            } else if (m_bulkLeg->connected) {
                endBulkLeg(tr("the connection was lost"));
            }
        });
        connect(backend, &MailBackend::connectionLost, this, [this, backend] {
            if (m_bulkLeg && m_bulkLeg->backend == backend)
                endBulkLeg(tr("the connection was lost"));
        });
        connect(backend, &MailBackend::errorOccurred, this,
                [this, backend](MailBackend::Error, const QString &message) {
            if (m_bulkLeg && m_bulkLeg->backend == backend)
                endBulkLeg(message);
        });
        backend->connectAccount(backendCredentials());
    });
}

void MailClient::drainBulkLeg()
{
    if (!m_bulkLeg || m_bulkLeg->busy || !m_bulkLeg->connected)
        return;
    if (m_bulkBatch == 0) {
        endBulkLeg(QString()); // cancelled away, or finished
        return;
    }
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    const auto msg = m_store.nextOutboxBatchMessage(m_bulkAccount, m_bulkBatch, now);
    if (msg.id == 0) {
        // Nothing due now. Either a throttled row is waiting out its backoff
        // — wait with it — or the batch is over.
        const auto later = m_store.nextOutboxBatchMessage(
            m_bulkAccount, m_bulkBatch, std::numeric_limits<qint64>::max());
        if (later.id == 0) {
            refreshBulkProgress(); // announces the end, when it is one
            endBulkLeg(QString());
            return;
        }
        const qint64 wait = qBound<qint64>(qint64(1), later.nextTry - now + 1, qint64(3600));
        QTimer::singleShot(int(wait) * 1000, this, [this] { drainBulkLeg(); });
        return;
    }
    m_bulkLeg->busy = true;
    m_bulkLeg->inFlight = msg.id;
    m_store.markOutboxSending(msg.id);
    Q_EMIT outboxChanged();
    // The banner names the address on the wire; the counts follow from the
    // rows, but "which one right now" only the drain knows.
    m_bulkCurrent = msg.envelope.value(0);
    refreshBulkProgress();
    qCInfo(logJournal) << "outbox: bulk row" << msg.id << "sending";
    MailBackend *backend = m_bulkLeg->backend;
    backend->sendMessage(msg.wire, msg.sender, msg.envelope,
                         [this, backend, msg](MailBackend::Error error, const QString &message) {
        if (!m_bulkLeg || m_bulkLeg->backend != backend || m_bulkLeg->inFlight != msg.id)
            return; // the leg was ended under it; the row was dealt with then
        m_bulkLeg->busy = false;
        m_bulkLeg->inFlight = 0;
        finishBulkSend(msg, error, message);
    });
}

void MailClient::finishBulkSend(const MailStore::OutboxMessage &msg, MailBackend::Error error,
                                const QString &message)
{
    // The step to the next row: compose/bulkDelayMs later, so a mass mailing
    // does not hit the server as fast as it will take it.
    const auto next = [this] {
        refreshOutboxCount();
        refreshBulkProgress();
        const int delay = AdvancedConfig::i("compose/bulkDelayMs");
        if (delay <= 0)
            drainBulkLeg();
        else
            QTimer::singleShot(delay, this, [this] { drainBulkLeg(); });
    };
    switch (error) {
    case MailBackend::Error::None: {
        for (const QString &addr : msg.envelope)
            m_store.addRecipient(addr, QString(), m_bulkAccount);
        qCInfo(logJournal) << "outbox: bulk row" << msg.id << "sent";
        m_bulkLegRetries = 0; // the connection is evidently good
        // A bulk send may keep its hundreds of copies out of Sent
        // (compose/bulkSentCopy). Same rule as the foreground: the row
        // outlives the send by exactly as long as the copy takes.
        MailBackend *backend = m_bulkLeg ? m_bulkLeg->backend : nullptr;
        const bool fileCopy = backend && !backend->sentCopyIsAutomatic()
            && AdvancedConfig::b("compose/bulkSentCopy") && !m_bulkLeg->sentFolder.isEmpty();
        if (fileCopy) {
            const QString folder = m_bulkLeg->sentFolder;
            backend->storeMessage(folder, msg.wire, {QStringLiteral("seen")},
                                  [this, backend, id = msg.id, folder, next](
                                      MailBackend::Error err, const QString &, const QString &why) {
                m_store.dropOutboxMessage(id);
                if (err != MailBackend::Error::None)
                    qCWarning(logJournal) << "outbox: bulk row" << id
                                          << "sent, but the Sent copy failed:" << why;
                else if (m_bulkLeg && m_bulkLeg->backend == backend
                         && m_bulkAccount == accountKey() && m_selectedFolder == folder)
                    refreshCurrentFolder(); // the user is looking at Sent
                next();
            });
            return;
        }
        m_store.dropOutboxMessage(msg.id);
        break;
    }
    case MailBackend::Error::Auth:
        // Most often an OAuth token that expired during a long batch. Renew
        // it if this is still the open account, and go on; otherwise the
        // batch waits for the account to be opened again.
        m_store.deferOutboxMessage(msg.id);
        if (m_bulkAccount == accountKey() && m_acct.authType != 0) {
            qCInfo(logJournal) << "outbox: bulk row" << msg.id << "refused login; renewing";
            acquireToken([this, message](bool ok, const QString &error) {
                if (!m_bulkLeg)
                    return;
                if (!ok) {
                    endBulkLeg(error.isEmpty() ? message : error);
                    return;
                }
                m_bulkLeg->backend->updateAccessToken(m_accounts.accessToken());
                drainBulkLeg();
            });
            return;
        }
        endBulkLeg(message);
        return;
    case MailBackend::Error::Connection:
        m_store.deferOutboxMessage(msg.id);
        endBulkLeg(message);
        return;
    case MailBackend::Error::Throttled: {
        const qint64 wait = outboxBackoffSecs(msg.attempts);
        qCInfo(logJournal) << "outbox: bulk row" << msg.id << "throttled, retrying in" << wait
                           << "s";
        m_store.recordOutboxFailure(msg.id, message,
                                    QDateTime::currentSecsSinceEpoch() + wait, false);
        break;
    }
    case MailBackend::Error::NotFound:
    case MailBackend::Error::Protocol:
        // One rejection in a batch of hundreds is a count in the banner and
        // a failed row in the Outbox, not a dialog per address.
        qCWarning(logJournal) << "outbox: bulk row" << msg.id << "rejected:" << message;
        m_store.recordOutboxFailure(msg.id, message, 0, true);
        break;
    }
    next();
}

void MailClient::endBulkLeg(const QString &reason)
{
    if (!m_bulkLeg)
        return;
    if (m_bulkLeg->inFlight) {
        // Whether the message left is unknowable — the same ambiguity as a
        // crash mid-send, and the same answer: a failed row saying so, never
        // a silent resend.
        m_store.recordOutboxFailure(
            m_bulkLeg->inFlight,
            tr("Interrupted while sending - it may already have been sent"), 0, true);
    }
    MailBackend *backend = m_bulkLeg->backend;
    m_bulkLeg.reset();
    backend->disconnect(this);
    backend->disconnectAccount();
    backend->deleteLater();
    m_bulkCurrent.clear();
    refreshOutboxCount();
    refreshBulkProgress();
    if (m_bulkBatch == 0 || reason.isEmpty()) {
        qCInfo(logJournal) << "outbox: bulk leg closed";
        m_bulkLegRetries = 0;
        return;
    }
    // The batch is not done and the leg died on it. Nothing else will wake
    // it — the foreground connection is typically still up, so its
    // connectedChanged() never fires — so the leg reopens itself, after a
    // wait that grows with each failure in a row: a server that dropped the
    // connection once is asked again in seconds, one that keeps doing it in
    // minutes. Reset by the next successful send.
    const int wait = qMin(300, 5 << qMin(m_bulkLegRetries, 6));
    ++m_bulkLegRetries;
    qCInfo(logJournal) << "outbox: bulk leg closed:" << reason << "— batch" << m_bulkBatch
                       << "reopens in" << wait << "s";
    setStatus(tr("Bulk send: %1 - reconnecting in %2 s").arg(reason).arg(wait));
    QTimer::singleShot(wait * 1000, this, [this] { resumeBulkBatch(); });
}

void MailClient::refreshOutboxCount()
{
    const int count = m_store.outboxCount(accountKey());
    if (count != m_outboxCount) {
        m_outboxCount = count;
        qCInfo(logJournal) << "outbox:" << count << "message(s) queued";
    }
    // Emitted unconditionally: state and error columns change without the
    // count moving, and the list reads off this signal.
    Q_EMIT outboxChanged();
}

void MailClient::armOutboxTimer()
{
    const qint64 next = m_store.outboxNextTry(accountKey());
    if (next <= 0) {
        m_outboxTimer.stop();
        return;
    }
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    // +1: fire just past the boundary, not just before it.
    m_outboxTimer.start(int(qBound<qint64>(qint64(1), next - now + 1, qint64(3600))) * 1000);
}

QVariantList MailClient::outboxList() const
{
    QVariantList out;
    const auto rows = m_store.outboxMessages(accountKey());
    for (const auto &row : rows) {
        out.append(QVariantMap{
            {QStringLiteral("id"), row.id},
            {QStringLiteral("subject"),
             row.subject.isEmpty() ? tr("(no subject)") : row.subject},
            {QStringLiteral("to"), row.envelope.join(QStringLiteral(", "))},
            {QStringLiteral("created"), QDateTime::fromSecsSinceEpoch(row.created)},
            {QStringLiteral("state"), row.state},
            {QStringLiteral("error"), row.lastError},
            {QStringLiteral("editable"), !row.encrypted && !row.hasAttachments},
            {QStringLiteral("holdUntil"),
             row.state == MailStore::Queued && row.nextTry > 0 ? row.nextTry : 0},
            {QStringLiteral("bulk"), row.batch != 0},
        });
    }
    return out;
}

bool MailClient::cancelOutboxMessage(qint64 id)
{
    if (id == m_outboxInFlight || (m_bulkLeg && m_bulkLeg->inFlight == id))
        return false; // already on the wire; too late to un-send
    m_store.dropOutboxMessage(id);
    refreshOutboxCount();
    refreshBulkProgress(); // a batch row: the banner's counts move
    return true;
}

void MailClient::retryOutboxMessage(qint64 id)
{
    m_store.reviveOutboxMessage(id);
    refreshOutboxCount();
    // A revived batch row re-opens its batch, which has its own drain.
    refreshBulkProgress();
    resumeBulkBatch();
    drainBulkLeg();
    drainOutbox();
}

QVariantMap MailClient::outboxEditData(qint64 id)
{
    const auto row = m_store.outboxMessage(id);
    if (row.id == 0 || row.encrypted || row.hasAttachments)
        return {}; // gone, or ciphertext, or carrying parts an edit would drop
    auto msg = std::make_shared<KMime::Message>();
    msg->setContent(KMime::CRLFtoLF(row.wire));
    msg->parse();
    MimeUtils::repairTransferEncodings(msg.get());
    auto addressesOf = [](const auto *header) {
        QStringList out;
        if (!header)
            return out;
        const auto mailboxes = header->mailboxes();
        for (const auto &mb : mailboxes) {
            const QString addr = QString::fromLatin1(mb.address());
            if (addr.contains(QLatin1Char('@')))
                out.append(addr);
        }
        return out;
    };
    // Bcc is reconstructed from the envelope: it was deliberately kept out of
    // the headers when the message was built, and the envelope is the one
    // place it survives.
    const QStringList visible = addressesOf(msg->to()) + addressesOf(msg->cc());
    QStringList bcc;
    for (const QString &addr : row.envelope) {
        if (!visible.contains(addr, Qt::CaseInsensitive))
            bcc.append(addr);
    }
    KMime::Content *htmlPart = msg->mainBodyPart("text/html");
    if (!htmlPart)
        htmlPart = MimeUtils::findPartByType(msg.get(), "text/html");
    QString body;
    if (htmlPart) {
        body = htmlPart->decodedText();
    } else {
        KMime::Content *textPart = msg->mainBodyPart("text/plain");
        if (!textPart)
            textPart = MimeUtils::findPartByType(msg.get(), "text/plain");
        if (textPart)
            body = textPart->decodedText().toHtmlEscaped().replace(
                QLatin1Char('\n'), QLatin1String("<br>"));
    }
    QVariantMap thread;
    threadHeadersOf(msg.get(), &thread);
    return {{QStringLiteral("id"), row.id},
            {QStringLiteral("to"), addressesOf(msg->to()).join(QStringLiteral(", "))},
            {QStringLiteral("cc"), addressesOf(msg->cc()).join(QStringLiteral(", "))},
            {QStringLiteral("bcc"), bcc.join(QStringLiteral(", "))},
            {QStringLiteral("subject"),
             msg->subject() ? msg->subject()->asUnicodeString() : QString()},
            {QStringLiteral("inReplyTo"), thread.value(QStringLiteral("inReplyTo"))},
            {QStringLiteral("references"), thread.value(QStringLiteral("references"))},
            {QStringLiteral("body"), body}};
}

void MailClient::setUndoableSend(qint64 id, qint64 deadline)
{
    if (m_lastHeldSend == id && m_undoDeadline == deadline)
        return;
    m_lastHeldSend = id;
    m_undoDeadline = deadline;
    Q_EMIT undoSendDeadlineChanged();
}

int MailClient::undoSendDelaySecs() const
{
    return qMax(1, AdvancedConfig::i("compose/undoSendDelaySecs"));
}

QVariantMap MailClient::undoLastSend()
{
    // Directly after Send or not at all: the key acts on the one remembered
    // row, never on whatever else the Outbox holds — older queued mail is
    // cancelled from the Outbox list, deliberately, not by a window-wide key.
    const qint64 id = m_lastHeldSend;
    setUndoableSend(0, 0); // one press consumes it either way
    if (id == 0)
        return {};
    const auto row = m_store.outboxMessage(id);
    if (row.id == 0 || row.state != MailStore::Queued
        || row.nextTry <= QDateTime::currentSecsSinceEpoch())
        return {}; // gone, sending, or the hold ran out — too late to undo
    if (!row.encrypted && !row.hasAttachments) {
        QVariantMap data = outboxEditData(id);
        if (!data.isEmpty()) {
            m_store.dropOutboxMessage(id);
            refreshOutboxCount();
            data.insert(QStringLiteral("mode"), QStringLiteral("reopen"));
            return data;
        }
    }
    m_store.recordOutboxFailure(
        id, tr("Send undone - use Retry now to send it after all"), 0, true);
    refreshOutboxCount();
    return {{QStringLiteral("mode"), QStringLiteral("kept")}};
}

void MailClient::setUndoSend(bool on)
{
    if (m_undoSend == on)
        return;
    m_undoSend = on;
    appSettings().setValue(QStringLiteral("ui/undoSend"), on);
    Q_EMIT undoSendChanged();
}

void MailClient::confirmJournalOp(const MailStore::JournalOp &op)
{
    // A flag op has nothing to finish: the cache already says what the server
    // now also says.
    if (op.op == QLatin1String("move") || op.op == QLatin1String("delete")) {
        // Now, and only now, is the mail really gone from here — header, body,
        // attachments and search rows with it. Everything up to this point was
        // provisional, which is what made the rollback possible.
        m_store.removeMessages(op.folder, op.uids);
        if (op.op == QLatin1String("move")) {
            // A move renames the message: it is filed under a new id at the
            // destination. Later ops naming the old one are addressing
            // something that no longer exists.
            //
            // MailBackend::moveMessages reports success without saying what
            // the message is now called — the answer exists on the wire
            // (UIDPLUS COPYUID) but not in this interface, so every dependent
            // op falls into the "cannot be named" case. That is the honest
            // outcome rather than a guess, and it is visible: the ops are
            // retired into the failed list with a reason, not dropped.
            const QList<MailStore::JournalOp> unnameable = m_store.rewriteJournalIds(
                accountKey(), op.id, op.folder, op.target, op.remoteIds, {});
            for (const MailStore::JournalOp &lost : unnameable) {
                retireJournalOp(lost,
                                tr("the message was moved before this could be applied"));
            }
        }
        return;
    }
    if (op.op == QLatin1String("folder_delete")) {
        // The mailbox is gone from the server, so the cached mail behind it is
        // the last copy of something the user asked to destroy. Chunked on the
        // worker — a folder's bodies are the slowest thing in the cache to
        // release.
        purgeCachedFolders({op.folder});
        return;
    }
    if (op.op == QLatin1String("folder_rename")) {
        // The cache was re-keyed when the user asked; the server has now
        // caught up. Re-listing is how the tree learns the server's own idea
        // of the new hierarchy — separators, sort order, and any mailbox it
        // created or refused to move along the way.
        listFolders();
        return;
    }
}

void MailClient::retireJournalOp(const MailStore::JournalOp &op, const QString &error)
{
    // The failed op does not come back alone. Every later op naming the same
    // messages describes a world where this one succeeded, so undoing this one
    // on its own would leave those describing a state that no longer exists —
    // and their own undo, applied afterwards, would restore something older
    // still. They go together, newest first.
    // Only message ops have dependents. A folder op that is undone puts the
    // folder back where it was, and the changes queued against it since are
    // still perfectly good changes — they only need re-pointing at the path
    // the folder turns out to still have, which rollbackJournalOp() does.
    QList<MailStore::JournalOp> chain{op};
    const QSet<QString> touched(op.remoteIds.cbegin(), op.remoteIds.cend());
    if (!touched.isEmpty()) {
        const QList<MailStore::JournalOp> live = m_store.journalOps(accountKey());
        for (const MailStore::JournalOp &later : live) {
            if (later.id <= op.id || later.folder != op.folder)
                continue;
            if (std::any_of(later.remoteIds.cbegin(), later.remoteIds.cend(),
                            [&touched](const QString &id) { return touched.contains(id); }))
                chain.append(later);
        }
    }
    for (int i = chain.size() - 1; i >= 0; --i) {
        rollbackJournalOp(chain.at(i));
        // The same reason on every row of the chain: what stopped them all was
        // this failure, and each op's own last error (if it has one) would
        // tell the reader less than that.
        m_store.retireJournalOp(chain.at(i).id, error);
    }
    qCWarning(logJournal).nospace() << "op " << op.id << " retired with "
                                    << (chain.size() - 1) << " dependent(s), rolled back";
    reportFailedChanges();
}

void MailClient::applySeenLocally(const QString &folder, const QList<qint64> &uids, bool seen)
{
    for (qint64 uid : uids) {
        if (seen)
            m_store.setSeen(folder, uid);
        else
            m_store.setUnseen(folder, uid);
        if (folder != m_selectedFolder)
            continue;
        const int row = m_messageModel.rowForUid(uid);
        if (row < 0)
            continue;
        if (seen)
            m_messageModel.markSeen(row);
        else
            m_messageModel.markUnseen(row);
    }
    // A rollback or replay is a read-state change like any other; the label
    // copies follow it either way.
    mirrorSeen(folder, uids, seen);
    scheduleUnreadRecount();
}

bool MailClient::sharedFlagKey(MailStore::CopyKey *by) const
{
    if (!m_backend)
        return false;
    // JMAP: an Email has mailboxIds, plural, and one keyword set; the local
    // key is hashed from the Email id, so the copies share a uid.
    if (m_backend->protocol() == MailBackend::Protocol::Jmap) {
        *by = MailStore::CopyKey::Uid;
        return true;
    }
    // Gmail over IMAP: a label is a mailbox and \Seen belongs to the message,
    // so reading it in INBOX reads it under [Gmail]/Important too. Recognised
    // by its All Mail living under the [Gmail] namespace — not by "has an
    // \All folder", which a Dovecot virtual mailbox also advertises over real
    // folders whose copies are independent messages. Exchange / Microsoft 365
    // folders are plain folders and never get here.
    if (m_allMailFolder.isEmpty())
        return false;
    const QChar sep = m_folderSeparator.isNull() ? QLatin1Char('/') : m_folderSeparator;
    if (!isGmailNamespace(m_allMailFolder.section(sep, 0, 0)))
        return false;
    *by = MailStore::CopyKey::MessageId;
    return true;
}

void MailClient::mirrorSeen(const QString &folder, const QList<qint64> &uids, bool seen)
{
    MailStore::CopyKey by;
    if (uids.isEmpty() || !sharedFlagKey(&by))
        return;
    // Not journalled: the server already holds one flag for all of them, and a
    // second STORE per label would only be the same change sent again.
    const QList<QPair<QString, qint64>> copies = m_store.sharedCopies(folder, uids, by);
    for (const auto &copy : copies) {
        if (seen)
            m_store.setSeen(copy.first, copy.second);
        else
            m_store.setUnseen(copy.first, copy.second);
        if (copy.first != m_selectedFolder)
            continue;
        const int row = m_messageModel.rowForUid(copy.second);
        if (row < 0)
            continue;
        if (seen)
            m_messageModel.markSeen(row);
        else
            m_messageModel.markUnseen(row);
    }
    if (!copies.isEmpty())
        qCInfo(logUnread) << "mirrored" << (seen ? "read" : "unread") << "to"
                          << copies.size() << "label cop(ies) of" << uids.size()
                          << "message(s) in" << folder;
}

void MailClient::applyForwardedLocally(const QString &folder, const QList<qint64> &uids,
                                       bool forwarded)
{
    for (qint64 uid : uids) {
        m_store.setForwarded(folder, uid, forwarded);
        if (folder == m_selectedFolder)
            m_messageModel.setForwarded(uid, forwarded);
    }
}

void MailClient::rollbackJournalOp(const MailStore::JournalOp &op)
{
    if (op.op == QLatin1String("flag")) {
        // The complement. An op that set \Seen is undone by clearing it, and
        // the other way round — which is exact only because the op was
        // recorded for messages that really did change state.
        //
        // A flag op names exactly one flag, and $Forwarded ops are their own
        // kind: routing them through the \Seen path would read "no seen in
        // flagsDel" as "mark these unread" and undo something nobody touched.
        if (op.flagsAdd.contains(QLatin1String("forwarded"))) {
            applyForwardedLocally(op.folder, op.uids, false);
            return;
        }
        applySeenLocally(op.folder, op.uids, op.flagsDel.contains(QLatin1String("seen")));
        return;
    }
    if (op.op == QLatin1String("move") || op.op == QLatin1String("delete")) {
        // The mail comes back, whole: nothing was destroyed, only hidden.
        restoreHidden(op.folder, op.uids);
        return;
    }
    if (op.op == QLatin1String("folder_delete")) {
        // The folder returns with everything in it — the mail was never
        // purged, which is the whole reason the tree entry alone was dropped.
        restoreFoldersToTree({op.folder});
        return;
    }
    if (op.op == QLatin1String("folder_rename")) {
        // Re-key it back. Asynchronous, like the rename itself, and the tree
        // follows when the worker is done.
        const QString from = op.target;
        const QString to = op.folder;
        renameCachedFolder(from, to, [this, from, to] { renameFolderPaths(from, to); });
        // Changes queued against the new path since are still changes the user
        // wants; they simply belong to a folder that turns out to have kept
        // its old name. Rewriting beats retiring them — nothing about them
        // failed.
        m_store.rewriteJournalFolder(accountKey(), op.id, from, to, folderSeparator());
        return;
    }
}

void MailClient::reapplyJournalOp(const MailStore::JournalOp &op)
{
    if (op.op == QLatin1String("flag")) {
        if (op.flagsAdd.contains(QLatin1String("forwarded"))) {
            applyForwardedLocally(op.folder, op.uids, true);
            return;
        }
        applySeenLocally(op.folder, op.uids, op.flagsAdd.contains(QLatin1String("seen")));
        return;
    }
    if (op.op == QLatin1String("move") || op.op == QLatin1String("delete")) {
        m_store.softDeleteMessages(op.folder, op.uids);
        if (op.folder == m_selectedFolder)
            m_messageModel.removeByUids(op.uids);
        scheduleUnreadRecount();
        return;
    }
    if (op.op == QLatin1String("folder_delete")) {
        dropFoldersFromTree({op.folder});
        return;
    }
    if (op.op == QLatin1String("folder_rename")) {
        const QString from = op.folder;
        const QString to = op.target;
        renameCachedFolder(from, to, [this, from, to] { renameFolderPaths(from, to); });
        return;
    }
}

void MailClient::restoreHidden(const QString &folder, const QList<qint64> &uids)
{
    m_store.restoreSoftDeleted(folder, uids);
    invalidateMissingBodies();
    scheduleUnreadRecount();
    // Reloading the window rather than re-inserting the rows by hand: they
    // have to land back in sort order, and the cache is what decides that.
    if (folder == m_selectedFolder)
        m_sync->reloadWindow();
}

void MailClient::reconcileSoftDeletes()
{
    const QHash<QString, QList<qint64>> hidden = m_store.softDeletedIn(accountKey());
    if (hidden.isEmpty())
        return;
    // Which of them a live op still justifies. Retired ops do not count: the
    // rollback that retiring them ran has already put their rows back, so
    // anything still hidden under one is a row that write failed to reach.
    QHash<QString, QSet<qint64>> justified;
    const QList<MailStore::JournalOp> live = m_store.journalOps(accountKey());
    for (const MailStore::JournalOp &op : live) {
        if (op.op != QLatin1String("move") && op.op != QLatin1String("delete"))
            continue;
        QSet<qint64> &set = justified[op.folder];
        for (qint64 uid : op.uids)
            set.insert(uid);
    }
    int restored = 0;
    for (auto it = hidden.cbegin(); it != hidden.cend(); ++it) {
        const QSet<qint64> &keep = justified[it.key()];
        QList<qint64> orphans;
        for (qint64 uid : it.value()) {
            if (!keep.contains(uid))
                orphans.append(uid);
        }
        if (orphans.isEmpty())
            continue;
        restored += orphans.size();
        m_store.restoreSoftDeleted(it.key(), orphans);
    }
    if (restored > 0) {
        qCWarning(logJournal) << "restored" << restored
                              << "hidden row(s) with no journal entry";
    }
}

void MailClient::refreshJournalCounts()
{
    const int pending = m_store.journalOpCount(accountKey(), false);
    const int failed = m_store.journalOpCount(accountKey(), true);
    if (pending == m_journalPending && failed == m_journalFailed)
        return;
    m_journalPending = pending;
    m_journalFailed = failed;
    Q_EMIT journalChanged();
}

void MailClient::expireJournalOps()
{
    const qint64 cutoff =
        QDateTime::currentSecsSinceEpoch() - qint64(kJournalMaxAgeDays) * 24 * 60 * 60;
    const QList<MailStore::JournalOp> stale = m_store.takeStaleJournalOps(accountKey(), cutoff);
    if (stale.isEmpty())
        return;
    // Already newest-first, which is the order an undo chain has to run in.
    for (const MailStore::JournalOp &op : stale)
        rollbackJournalOp(op);
    qCWarning(logJournal) << stale.size() << "op(s) older than" << kJournalMaxAgeDays
                          << "days dropped and rolled back";
    setStatus(tr("%n change(s) too old to still apply were undone", "", stale.size()));
}

bool MailClient::folderHasPendingOps(const QString &mailBox) const
{
    return m_store.journalFolders(accountKey()).contains(mailBox);
}

int MailClient::incomingCount() const
{
    if (m_selectedFolder.isEmpty())
        return 0;
    int count = 0;
    const QList<MailStore::JournalOp> live = m_store.journalOps(accountKey());
    for (const MailStore::JournalOp &op : live) {
        if (op.op == QLatin1String("move") && op.target == m_selectedFolder)
            count += op.remoteIds.size();
    }
    return count;
}

void MailClient::reportFailedChanges()
{
    refreshJournalCounts();
    if (m_journalFailed <= 0)
        return;
    // Deliberately not an errorOccurred() dialog: the change has already been
    // undone on screen, and the list in Settings is where it can be acted on.
    // This is the notice that something happened, an hour before the user
    // wonders why a message came back.
    setStatus(tr("%n change(s) could not be applied and were undone", "", m_journalFailed));
}

QVariantList MailClient::failedChanges() const
{
    QVariantList out;
    const QList<MailStore::JournalOp> retired = m_store.retiredJournalOps(accountKey());
    for (const MailStore::JournalOp &op : retired) {
        const int count = op.remoteIds.size();
        QString what;
        if (op.op == QLatin1String("flag")) {
            what = op.flagsAdd.contains(QLatin1String("seen"))
                ? tr("Mark %n read", "", count)
                : tr("Mark %n unread", "", count);
        } else if (op.op == QLatin1String("move")) {
            what = tr("Move %n to %1", "", count).arg(folderLeaf(op.target));
        } else if (op.op == QLatin1String("delete")) {
            what = tr("Delete %n", "", count);
        } else if (op.op == QLatin1String("folder_rename")) {
            what = tr("Rename folder to %1").arg(folderLeaf(op.target));
        } else if (op.op == QLatin1String("folder_delete")) {
            what = tr("Delete folder %1").arg(folderLeaf(op.folder));
        } else {
            what = op.op;
        }

        // The subjects are what make this a list rather than a dump: a row of
        // remote ids means nothing to a reader deciding whether to retry.
        QStringList named;
        const QStringList subjects =
            const_cast<MailStore &>(m_store).subjectsOf(op.folder, op.uids);
        for (const QString &s : subjects)
            named.append(s.isEmpty() ? tr("(no longer cached)") : s);
        QString which = named.join(QStringLiteral(", "));
        if (count > named.size())
            which = tr("%1 and %n more", "", count - named.size()).arg(which);

        QVariantMap row;
        row[QStringLiteral("id")] = op.id;
        row[QStringLiteral("what")] = what;
        row[QStringLiteral("from")] = folderLeaf(op.folder);
        row[QStringLiteral("which")] = which;
        row[QStringLiteral("why")] = shortenError(op.lastError);
        row[QStringLiteral("when")] =
            QDateTime::fromSecsSinceEpoch(op.queuedAt).toString(Qt::TextDate);
        out.append(row);
    }
    return out;
}

void MailClient::retryFailedChange(qint64 id)
{
    const QList<MailStore::JournalOp> retired = m_store.retiredJournalOps(accountKey());
    for (const MailStore::JournalOp &op : retired) {
        if (op.id != id)
            continue;
        // Retiring it rolled the change back, so retrying has to make it again
        // locally before it can be pushed — otherwise the op would describe a
        // change that is no longer there, and its next rollback would undo
        // something the user never did.
        reapplyJournalOp(op);
        m_store.reviveJournalOp(id);
        qCInfo(logJournal) << "op" << id << "re-queued by the user";
        refreshJournalCounts();
        drainJournal();
        return;
    }
}

void MailClient::discardFailedChange(qint64 id)
{
    m_store.dropJournalOp(id);
    refreshJournalCounts();
}

void MailClient::discardAllFailedChanges()
{
    m_store.clearRetiredJournalOps(accountKey());
    refreshJournalCounts();
}

void MailClient::markMessageRead(int row)
{
    // Opening a message is what marks it read, after it has been open for
    // view/markReadSeconds. 0 turns that off entirely, for anyone who keeps
    // unread as a to-do list and marks read by hand; a long value means only
    // a message actually read counts, not one glanced at while moving through
    // the list. Only this path is affected — marking read explicitly still
    // works.
    const double seconds = AdvancedConfig::d("view/markReadSeconds");
    if (seconds <= 0.0)
        return;
    const qint64 uid = m_messageModel.uidAt(row);
    if (uid < 0 || m_messageModel.seenAt(row))
        return;
    // One pending mark at a time: opening another message replaces it, so the
    // one left behind stays unread — which is the whole point of the delay.
    m_pendingReadUid = uid;
    if (!m_markReadTimer) {
        m_markReadTimer = new QTimer(this);
        m_markReadTimer->setSingleShot(true);
        connect(m_markReadTimer, &QTimer::timeout, this, [this] {
            // By the row it is on now: a sync or a re-sort may have moved it,
            // and it may have left the folder altogether.
            const int at = m_messageModel.rowForUid(m_pendingReadUid);
            if (at >= 0)
                applyReadMark(at);
        });
    }
    // Never below a millisecond: the default is a tenth of a second, which is
    // there to let a keypress move on before the mark lands, not to delay it.
    m_markReadTimer->start(qMax(1, qRound(seconds * 1000.0)));
}

void MailClient::applyReadMark(int row)
{
    const qint64 uid = m_messageModel.uidAt(row);
    if (uid < 0)
        return;
    if (m_messageModel.seenAt(row))
        return;
    // Through the journal, like every other flag change. This used to be a
    // bare setFlags(), sent only when connected() and never retried — and the
    // top row is auto-opened from cache on every account switch, before the
    // session is up, so that mark routinely stayed local. The header sync then
    // took the server's "unseen" verbatim (it can: only journalled changes are
    // protected), and the message came back unread on the next visit. A
    // journalled op is replayed after connect, holds the folder's sync off
    // until it lands, and is what storeHeaders() defers to meanwhile.
    markMessagesSeen({row}, true);
}

qint64 MailClient::readingUid() const
{
    return m_reading ? m_reading->m_uid : -1;
}

void MailClient::fetchMessage(int row)
{
    const qint64 uid = m_messageModel.uidAt(row);
    if (uid < 0) {
        m_detachPending = false;
        return;
    }
    // Remembered so draftData() can name the message it came from.
    m_reading->m_uid = uid;
    m_offlineFallback.reset(); // belongs to the previous fetch, if anything

    // Previously read message → serve from cache, no network needed.
    const QByteArray cachedRaw = m_store.cachedBody(m_selectedFolder, uid);
    if (!cachedRaw.isEmpty()) {
        auto msg = std::make_shared<KMime::Message>();
        msg->setContent(KMime::CRLFtoLF(cachedRaw));
        // A message cached whole is frozen before the parse, same as a fetched
        // one (see ImapBackend::buildMessage): encodedContent() then answers
        // with the stored octets and the DKIM verdict — when one is ever
        // recomputed here — judges what arrived, not KMime's re-assembly of
        // it. A message with detached attachments cannot be: restoring the
        // payloads below has to mutate the tree, which is exactly what frozen
        // forbids, and its stored verdict is the honest answer anyway.
        const QList<MailStore::PartRef> parts = m_store.partsFor(m_selectedFolder, uid);
        if (parts.isEmpty())
            msg->setFrozen(true);
        // The cached form is a stub: attachment payloads live in the file
        // store. Put them back before anything looks at the message. If a
        // payload has gone missing the cache entry is incomplete, so fall
        // through and re-fetch rather than showing an empty attachment. A
        // cached body with no header block gets the same treatment: however it
        // got in (a fetch bug once did), presenting it would show a broken
        // message when one network request produces the real one.
        msg->parse();
        MimeUtils::repairTransferEncodings(msg.get());
        // Self-heal for rows a stale-row fetch once poisoned (the body of a
        // different message stored under this uid — see requestMessageBody):
        // a cached body naming a Message-ID that is not this row's IS some
        // other message. Drop it and fall through to the network fetch, which
        // brings back the real one; offline, the "Not cached" path below says
        // so rather than presenting a message known to be the wrong one.
        if (const auto *mid = std::as_const(*msg).messageID(); mid && !mid->isEmpty()) {
            const QString rowMsgid = m_messageModel.msgidAt(row);
            if (!rowMsgid.isEmpty()
                && QString::fromLatin1(mid->identifier()) != rowMsgid) {
                qWarning() << "mailove: cached body under" << m_selectedFolder << uid
                           << "belongs to a different message - dropped, refetching";
                m_store.removeBodyOnly(m_selectedFolder, uid);
                msg.reset();
            }
        }
        if (!msg) {
            // poisoned row, handled above — straight to the refetch
        } else if ((msg->head().isEmpty() || !MimeUtils::restoreAttachments(msg.get(), parts))
            && connected()) {
            if (msg->head().isEmpty()) {
                // Unpresentable however the fetch goes; only this case still
                // clears the row up front.
                m_store.removeBodyOnly(m_selectedFolder, uid);
            } else {
                // Readable, just missing attachment payloads. The cache row is
                // NOT cleared here any more: a successful refetch overwrites
                // it (storeBody is INSERT OR REPLACE), and deleting first
                // meant a fetch that then failed — the connection dying is
                // when this path runs — left a blank pane where a perfectly
                // readable message had been a moment before.
                m_offlineFallback = msg;
            }
        } else {
        // The verifier keeps its own copy, so it is told at BOTH edges — not
        // just when a check starts. The heal path re-submits from inside the
        // verifier after this scope has closed, and it must read false there:
        // the refetched bytes are network-origin, which is what lets a second
        // mismatch be reported as a real failure instead of "unverified".
        m_presentingFromCache = true;
        m_verifier->setPresentingFromCache(true);
        presentMessage(msg);
        m_presentingFromCache = false;
        m_verifier->setPresentingFromCache(false);
        refineAttachKind(m_selectedFolder, uid, msg.get());
        rescoreWithBody(m_selectedFolder, uid, msg.get());
        noteReaction(m_selectedFolder, uid, msg.get());
        // By uid, not by the row captured with the click: the re-score above
        // may have filed this message into Junk and closed the gap in the
        // list, and marking "row" read would then mark its neighbour.
        const int liveRow = m_messageModel.rowForUid(uid);
        if (liveRow >= 0) {
            markMessageRead(liveRow);
            // No status crumb for opening a cached message — it's silent,
            // the message simply appears.
            // Read-ahead: sequential reading should never wait on the network.
            prefetchMessage(liveRow + 1);
            prefetchMessage(liveRow + 2);
        }
        return;
        }
    }

    // Neither path below presents anything, so the pane keeps whatever it was
    // showing — a message from a different row, folder or account — while
    // m_uid above already names the row that failed to load. That pairing is
    // what openMessageInWindow() reads to skip the fetch, so a double-click
    // would then detach the *previous* message into a window. Clearing puts
    // both back in agreement: nothing is being read.
    if (!connected()) {
        m_detachPending = false;
        m_reading->clear();
        setStatus(tr("Not cached - connect to load"));
        return;
    }

    const QString remoteId = m_messageModel.remoteIdAt(row);
    if (remoteId.isEmpty()) {
        m_detachPending = false;
        m_reading->clear();
        setStatus(tr("Message load failed"));
        return;
    }

    setBusy(true);
    // No "loading…" crumb — the busy spinner already shows activity; only a
    // failure is worth a status.
    requestMessageBody(row, uid, remoteId, false);
}

void MailClient::requestMessageBody(int row, qint64 uid, const QString &remoteId,
                                    bool isRetry)
{
    // The message arrives on bodyFetched(), which is a signal rather than a
    // callback because several bodies can answer one request. This is a
    // single-message read, so the connection is made single-shot against the
    // id asked for and torn down whichever way the request ends — a stray
    // connection here would re-present an old message under a later one.
    auto connection = std::make_shared<QMetaObject::Connection>();
    auto answered = std::make_shared<bool>(false);
    // Whether the reader still wants this answer when it lands. Two ways for
    // them not to: a newer request has been made (the serial moved on), or
    // they clicked a message that was already cached, which presents at once
    // and makes no request (m_reading names that one now). Either way the
    // body is still worth having — the shared bodyFetched handler in the
    // constructor caches every body the backend delivers — but presenting it
    // would put the *previous* message under the row the user is on. That is
    // exactly how a new arrival's row came to show the older message beneath
    // it: the cursor had been shifted onto the older one by the insert, its
    // fetch was still in flight, the user clicked the new (already cached)
    // arrival, and the older body then arrived and painted over it. Clicking
    // the same row again changes no cursor and so fetches nothing; only
    // leaving the folder re-presented the right message.
    const quint64 serial = ++m_bodyRequestSerial;
    const auto stillWanted = [this, serial, uid] {
        return serial == m_bodyRequestSerial && m_reading && m_reading->m_uid == uid;
    };

    *connection = connect(
        m_backend, &MailBackend::bodyFetched, this,
        [this, uid, remoteId, connection, answered, serial, stillWanted](
            const QString &folder, const QString &id,
            const std::shared_ptr<KMime::Message> &message) {
            if (id != remoteId || folder != m_selectedFolder || *answered)
                return;
            *answered = true;
            disconnect(*connection);

            if (!stillWanted()) {
                // A newer request owns the spinner; a cached click that made
                // none has nothing to wait for any more.
                if (serial == m_bodyRequestSerial)
                    setBusy(false);
                qCDebug(logTrace) << "body for" << uid << "arrived after the reader moved on"
                                  << "- cached, not shown";
                return;
            }
            setBusy(false);
            m_offlineFallback.reset(); // the real thing arrived; stub not needed
            presentMessage(message);
            // Index text: prefer the plain part, else strip the HTML.
            const QString indexText = !m_reading->m_textBody.isEmpty()
                ? m_reading->m_textBody
                : QTextDocumentFragment::fromHtml(m_reading->m_htmlBody).toPlainText();
            // Keyed by the uid captured with the click, never by the row: a
            // delta sync can re-sort the list while the fetch is in flight,
            // and uidAt(stale row) once filed this body under a different
            // message — which then opened as this one, from cache, forever.
            m_store.storeBody(m_selectedFolder, uid, m_reading->m_raw, indexText);
            refineAttachKind(m_selectedFolder, uid, message.get());
            rescoreWithBody(m_selectedFolder, uid, message.get());
            noteReaction(m_selectedFolder, uid, message.get());
            setStatus({});
            // The row-based side effects want the row this uid sits on NOW.
            const int liveRow = m_messageModel.rowForUid(uid);
            if (liveRow >= 0) {
                markMessageRead(liveRow);
                // Read-ahead: sequential reading should never wait on the
                // network.
                prefetchMessage(liveRow + 1);
                prefetchMessage(liveRow + 2);
            }
        });

    m_backend->fetchBodies(
        m_selectedFolder, {remoteId},
        [this, uid, remoteId, isRetry, connection, answered, serial, stillWanted](
            MailBackend::Error error, const QString &message) {
            // The request finished. If bodyFetched() never came, nothing was
            // delivered — the callback is the only place that can tell, since
            // a body that never arrives emits no signal at all.
            if (*answered)
                return;
            *answered = true;
            disconnect(*connection);

            // Same test as the delivery above. A failure for a message the
            // user has already left must not blank the pane they moved on to,
            // nor announce a load failure for something they are not loading.
            if (!stillWanted()) {
                if (serial == m_bodyRequestSerial)
                    setBusy(false);
                return;
            }

            // A backend may decline a body request outright when its bulk
            // transfers are all busy, reporting success because for the
            // backfill that is true: the id comes back round on a later pass.
            // Nothing comes back round for a message the user just clicked, so
            // the one caller with a person waiting on it asks again.
            if (error == MailBackend::Error::None && !isRetry) {
                QTimer::singleShot(250, this, [this, uid, remoteId] {
                    // Still the message being read? The uid says so; the row
                    // it sat on may have shifted under a delta sync meanwhile.
                    if (m_reading && m_reading->m_uid == uid)
                        requestMessageBody(m_messageModel.rowForUid(uid), uid, remoteId,
                                           true);
                    else
                        setBusy(false); // the user moved on
                });
                return;
            }

            setBusy(false);
            m_detachPending = false;
            // The network said no — but an imperfect cached copy may be
            // waiting (fetchMessage stashes one when only attachment payloads
            // are missing). A readable message with a caveat beats the blank
            // pane this used to leave whenever the connection died mid-open.
            if (m_offlineFallback && m_reading && m_reading->m_uid == uid) {
                const auto fallback = m_offlineFallback;
                m_offlineFallback.reset();
                m_presentingFromCache = true;
                m_verifier->setPresentingFromCache(true);
                presentMessage(fallback);
                m_presentingFromCache = false;
                m_verifier->setPresentingFromCache(false);
                setStatus(tr("Offline copy - some attachments unavailable"));
                return;
            }
            // Same as the bail-outs in fetchMessage(): the request is over and
            // nothing was presented, so the pane must not go on showing the
            // previously read message under the selected row.
            m_reading->clear();
            setStatus(tr("Message load failed"));
            if (error != MailBackend::Error::None && !message.isEmpty())
                Q_EMIT errorOccurred(message);
            // Asked twice, refused neither time, and nothing came: the likely
            // reason is that the message is not in this folder any more —
            // deleted or filed from another device, which IMAP never reports.
            // One header question settles it, and removes the row if so,
            // rather than leaving a message that fails the same way on every
            // click.
            if (error == MailBackend::Error::None)
                verifyUnreadIds(m_selectedFolder, {remoteId}, true);
        },
        /*interactive=*/true);
}

bool MailClient::refetchBodyForVerification(const QString &folder, qint64 uid,
                                            bool isRetry, MessageVerifier::BodyReady done)
{
    if (!connected())
        return false;
    // The backend names messages its own way, and this path holds a message
    // rather than a visible row — so the id comes from the cache, not the list
    // model. A message that is not cached cannot be the one whose cached body
    // failed to verify.
    const QString remoteId = m_store.remoteIdFor(folder, uid);
    if (remoteId.isEmpty())
        return false;

    // The body arrives on bodyFetched(), which is a signal rather than a
    // callback because one request can answer with several messages. This asks
    // for exactly one, so the connection is single-shot against the id asked
    // for and is torn down whichever way the request ends — a stray one here
    // would judge a later message against these octets.
    auto connection = std::make_shared<QMetaObject::Connection>();
    auto answered = std::make_shared<bool>(false);

    *connection = connect(
        m_backend, &MailBackend::bodyFetched, this,
        [this, folder, remoteId, done, connection, answered](
            const QString &f, const QString &id,
            const std::shared_ptr<KMime::Message> &message) {
            if (*answered || id != remoteId || f != folder)
                return;
            *answered = true;
            disconnect(*connection);
            done(message);
        });

    m_backend->fetchBodies(
        folder, {remoteId},
        [this, folder, uid, isRetry, done, connection, answered](MailBackend::Error error,
                                                                const QString &) {
            // The request finished. If bodyFetched() never came, nothing was
            // delivered — the callback is the only place that can tell, since a
            // body that never arrives emits no signal at all.
            if (*answered)
                return;
            *answered = true;
            disconnect(*connection);

            // A backend may decline a body request outright when its bulk
            // transfers are all busy, reporting success because for the
            // backfill that is true: the id comes back round on a later pass.
            // Nothing comes back round here, so the one attempt this message
            // gets is asked for again rather than spent on a refusal.
            if (error == MailBackend::Error::None && !isRetry) {
                QTimer::singleShot(250, this, [this, folder, uid, done] {
                    if (!refetchBodyForVerification(folder, uid, true, done))
                        done({});
                });
                return;
            }
            done({});
        },
        /*interactive=*/true,
        // The hash failed on the copy we had; the one thing this refetch must
        // not do is trust the same re-assembly again.
        /*exactBody=*/true);
    return true;
}

void MailClient::queueExternalMailto(const QStringList &links)
{
    bool added = false;
    for (const QString &link : links) {
        if (!link.startsWith(QLatin1String("mailto:"), Qt::CaseInsensitive))
            continue;
        m_externalMailto.append(link);
        added = true;
    }
    if (added)
        Q_EMIT externalMailtoQueued();
}

QStringList MailClient::takeExternalMailto()
{
    return std::exchange(m_externalMailto, {});
}

QVariantMap MailClient::mailtoData(const QUrl &url)
{
    if (url.scheme().compare(QLatin1String("mailto"), Qt::CaseInsensitive) != 0)
        return {};
    // The part before "?" is the To list; the query carries the rest. Both
    // are percent-encoded, and "," between addresses may itself be encoded.
    QStringList to;
    const QString pathPart = url.path(QUrl::FullyDecoded);
    for (const QString &a : pathPart.split(QLatin1Char(','), Qt::SkipEmptyParts)) {
        if (!a.trimmed().isEmpty())
            to.append(a.trimmed());
    }
    QString cc, bcc, subject, body;
    const QUrlQuery query(url.query(QUrl::FullyEncoded));
    const auto items = query.queryItems(QUrl::FullyDecoded);
    for (const auto &item : items) {
        const QString key = item.first.toLower();
        // "+" is a literal in a mailto query (RFC 6068 §2), not a space.
        const QString value = item.second;
        if (key == QLatin1String("to"))
            to.append(value.split(QLatin1Char(','), Qt::SkipEmptyParts));
        else if (key == QLatin1String("cc"))
            cc = value;
        else if (key == QLatin1String("bcc"))
            bcc = value;
        else if (key == QLatin1String("subject"))
            subject = value;
        else if (key == QLatin1String("body"))
            body = value;
    }
    for (QString &a : to)
        a = a.trimmed();
    to.removeAll(QString());
    return {{QStringLiteral("to"), to.join(QStringLiteral(", "))},
            {QStringLiteral("cc"), cc},
            {QStringLiteral("bcc"), bcc},
            {QStringLiteral("subject"), subject},
            {QStringLiteral("body"), body}};
}

void MailClient::openExternalUrl(const QUrl &url)
{
    const QString scheme = url.scheme();
    if (scheme != QLatin1String("http") && scheme != QLatin1String("https")
        && scheme != QLatin1String("mailto")) {
        Q_EMIT errorOccurred(tr("Refusing to open %1 link externally.").arg(scheme));
        return;
    }
    // No breadcrumb on success: the browser coming up is the feedback, and a
    // status line repeating it just pushes something useful out of the trail.
    // Failure still speaks up, because nothing else would.
    if (QDesktopServices::openUrl(url))
        qCDebug(logTrace, "opened %s externally", qUtf8Printable(url.host()));
    else
        Q_EMIT errorOccurred(tr("Could not open %1.").arg(url.toString()));
}

void MailClient::setRemoteContentAllowed(bool allow)
{
    m_reading->setRemoteContentAllowed(allow);
}

void MailClient::rememberRemoteContent(const QString &senderAddress, bool allow)
{
    // User toggle: remember the choice for this sender, unless remembering is
    // off (view/rememberRemoteContent) — then the toggle is for this view only.
    if (!AdvancedConfig::b("view/rememberRemoteContent"))
        return;
    qCDebug(logTrace) << "remote content toggle" << allow << "for sender" << senderAddress;
    m_store.setRemoteContentAllowedFor(senderAddress, allow);
}

static QString indexTextFor(KMime::Message *msg)
{
    // Encrypted mail is not full-text searchable, and this is the one line
    // that makes that true. The index is a plaintext SQLite table; putting a
    // decrypted body in it would undo the encryption for anyone who reads the
    // file, permanently and invisibly (doc/openpgp.md §4). Subject and headers
    // travel in the clear on the wire and stay indexed by the header path.
    //
    // Note this runs on the ciphertext even for a message the reader has open
    // and decrypted: the cache and the viewer never share a tree.
    if (PgpMime::classify(msg).isEncrypted())
        return {};
    KMime::Content *textPart = msg->mainBodyPart("text/plain");
    if (!textPart)
        textPart = MimeUtils::findPartByType(msg, "text/plain");
    if (textPart)
        return textPart->decodedText();
    KMime::Content *htmlPart = msg->mainBodyPart("text/html");
    if (!htmlPart)
        htmlPart = MimeUtils::findPartByType(msg, "text/html");
    if (htmlPart)
        return QTextDocumentFragment::fromHtml(htmlPart->decodedText().left(100000))
            .toPlainText();
    return {};
}

/// Extracts the searchable text of a batch of cached bodies on a worker thread
/// and writes it back to the index. A full MIME parse plus an HTML-to-text
/// conversion of up to 100 KB is far past the 20 ms budget, and open() seeds
/// the queue with every cached body — on a large cache that was hours of
/// GUI-thread CPU. None of it touches the UI, so none of it belongs there.
void MailClient::prefetchMessage(int row)
{
    m_sync->prefetchBody(m_selectedFolder, m_messageModel.uidAt(row));
}

void MailClient::processPrefetchQueue()
{
    m_sync->processPrefetchQueue();
}

void MailClient::storeFetchedBody(const QString &folder, qint64 uid,
                                  const std::shared_ptr<KMime::Message> &message)
{
    KMime::Message *msg = message.get();
    MimeUtils::parseIfNeeded(msg);
    // A message with no header block is a broken fetch, not a message. Caching
    // it would poison everything derived from the cache — the spam score, the
    // DKIM verdict, the viewer — and each of those records its answer, so the
    // damage outlives the body. Refuse it here, at the one door every fetched
    // body comes through; the backfill re-asks for what was never stored.
    if (msg->head().isEmpty()) {
        qWarning() << "mailove: refusing to cache headerless body" << folder << uid;
        return;
    }
    const QByteArray raw = msg->encodedContent();
    const qint64 cap = qint64(m_maxBodyMB) * 1024 * 1024;
    if (cap > 0 && raw.size() > cap) {
        // A single mail with a big attachment can outweigh thousands of normal
        // ones. Remember the refusal (so the backfill drops it) and move on —
        // opening the message still fetches it on demand.
        m_store.skipBody(folder, uid, raw.size());
        refineAttachKind(folder, uid, msg);
        refineCrypto(folder, uid, msg);
        // Scored even though the body was refused: the head is all the
        // attachment-name rules need once the MIME tree has been parsed, and a
        // message too big to cache is not a message too big to judge.
        rescoreWithBody(folder, uid, msg);
        noteBodyStored(folder);
        noteReaction(folder, uid, msg);
        return;
    }
    m_jobs->queueBodyWrite({m_store.scopedKey(folder), uid, raw, indexTextFor(msg)});
    noteBodyStored(folder);
    refineAttachKind(folder, uid, msg);
    refineCrypto(folder, uid, msg);
    rescoreWithBody(folder, uid, msg);
    noteReaction(folder, uid, msg);
    if (!m_sentFolder.isEmpty() && folder == m_sentFolder)
        harvestRecipients(msg, folder, uid);
}

void MailClient::startDkimVerification(MessageContext *ctx)
{
    m_verifier->setPresentingFromCache(m_presentingFromCache);
    m_verifier->startDkimVerification(ctx);
}

void MailClient::setViewerHandler(ViewerSchemeHandler *handler)
{
    m_viewerHandler = handler;
    m_presenter->setViewerHandler(handler);
}

void MailClient::setPgpEngine(PgpEngine *engine)
{
    m_pgp = engine;
    m_verifier->setPgpEngine(engine);
}

bool MailClient::startPgpVerification(MessageContext *ctx, KMime::Message *root)
{
    return m_verifier->startPgpVerification(ctx, root, m_presentingFromCache);
}

void MailClient::findAttachedKey(MessageContext *ctx, KMime::Content *root)
{
    m_presenter->findAttachedKey(ctx, root);
}

void MailClient::applyBodyParts(MessageContext *ctx, KMime::Message *root, bool junk)
{
    m_presenter->applyBodyParts(ctx, root, junk);
}

void MailClient::presentMessage(const std::shared_ptr<KMime::Message> &message)
{
    KMime::Message *msg = message.get();
    // The backend delivers the message already parsed. Calling parse() on a
    // parsed multipart message DESTROYS it: the body was consumed into the
    // child parts, so a re-parse from the now-empty body drops every part
    // and leaves a headers-only shell. Parse only if it hasn't happened yet.
    MimeUtils::parseIfNeeded(msg);

    MessageContext *ctx = m_reading;
    ctx->m_handler = m_viewerHandler;

    // What shape of OpenPGP this is, before anything else looks at the tree:
    // both the remote-content decision below and the part search further down
    // depend on the answer.
    const PgpMime::Structure pgp = PgpMime::classify(msg);

    // Privacy default: remote content blocked, unless the user previously
    // chose "load remote content" for this exact sender address. Must run
    // AFTER the parse guard — cache-served messages have no headers before it.
    ctx->m_senderAddress.clear();
    if (const auto *from = std::as_const(*msg).from(); from && !from->mailboxes().isEmpty())
        ctx->m_senderAddress =
            QString::fromLatin1(from->mailboxes().first().address()).toLower();
    // view/rememberRemoteContent off: nothing remembered counts, so every
    // message starts blocked (and the toggle stores nothing, see below).
    const bool remembered = AdvancedConfig::b("view/rememberRemoteContent")
        && m_store.remoteContentAllowedFor(ctx->m_senderAddress);
    qCDebug(logTrace) << "presenting message from" << ctx->m_senderAddress
                      << "remembered remote-content" << remembered;
    // Junk gets hostile-content handling: no remembered remote-content
    // allowance either — the user can still toggle it per view.
    const bool junk = isJunkFolder(m_selectedFolder);
    // Nor does an encrypted message inherit one. A remote request made from
    // decrypted mail can carry the plaintext to whoever chose the URL, and a
    // per-sender allowance granted for their ordinary mail was never a
    // decision about that (doc/openpgp.md §5). The toggle still works; it just
    // has to be a fresh, deliberate choice, and the viewer says why.
    ctx->applyRemoteAllowed(remembered && !junk && !pgp.isEncrypted());
    ctx->m_junk = junk;
    ctx->m_folder = m_selectedFolder;
    // A message in the Sent folder means its To/Cc were once our recipients —
    // feed them to the compose autocompletion.
    if (!m_sentFolder.isEmpty() && m_selectedFolder == m_sentFolder)
        harvestRecipients(msg, m_selectedFolder, ctx->m_uid);
    ctx->m_message = message; // keeps all parts alive
    ctx->m_raw = msg->encodedContent();
    ctx->m_decrypted.reset();
    ctx->m_decryptJob = 0;
    ctx->m_cryptoState.clear();
    ctx->m_cryptoDetail.clear();
    ctx->m_cryptoChecking = false;

    // For an encrypted message the parts worth showing are not in this tree at
    // all, so this has to settle before the part search below.
    if (pgp.kind == PgpMime::Kind::Partial) {
        ctx->m_cryptoState = QStringLiteral("partial");
        ctx->m_cryptoDetail =
            tr("Part of this message is encrypted. Mailove does not decrypt a "
               "fragment of a message: shown together with the parts that were "
               "never encrypted, there would be no way to tell which was which.");
    } else if (pgp.isEncrypted()) {
        // Remote content is not inherited for these: see the applyRemoteAllowed
        // call above and doc/openpgp.md §5.
        ctx->m_cryptoState = QStringLiteral("failed"); // until a job starts
        if (!m_pgp || !m_pgp->available()) {
            ctx->m_cryptoDetail = m_pgp ? m_pgp->unavailableReason()
                                        : tr("OpenPGP support is not available.");
        } else if (const quint64 job = m_pgp->decrypt(PgpMime::ciphertext(pgp))) {
            ctx->m_cryptoState = QStringLiteral("decrypting");
            ctx->m_decryptJob = job;
            ctx->m_cryptoChecking = true;
            ctx->m_cryptoDetail = tr("Decrypting…");
            m_verifier->trackDecryptJob(job, ctx);
        } else {
            ctx->m_cryptoDetail = tr("This message could not be decrypted.");
        }
    } else if (pgp.kind == PgpMime::Kind::Signed) {
        // Nothing is hidden here — the message reads either way — so it is
        // presented at once and the verdict lands on the badge when it lands.
        ctx->m_cryptoState = QStringLiteral("signed");
        if (startPgpVerification(ctx, msg)) {
            ctx->m_cryptoChecking = true;
            ctx->m_cryptoDetail = tr("Checking the signature…");
        } else {
            ctx->m_signatureStatus = QStringLiteral("error");
            ctx->m_cryptoDetail = m_pgp && !m_pgp->available()
                ? m_pgp->unavailableReason()
                : tr("The signature could not be checked.");
        }
    }

    // Body, preview, inline parts and attachments — and the view URL, which
    // applyBodyParts picks (junk folders open as plain text, always).
    applyBodyParts(ctx, msg, junk);
    const QString bodyUrl = ctx->m_bodyUrl;

    const KMime::Message *cmsg = msg;
    // Same repair as the list makes on its rows, so the pane and the row above
    // it never disagree about the same message.
    const QString subject = cmsg->subject()
        ? MimeUtils::repairedHeaderText(cmsg, "Subject", cmsg->subject()->asUnicodeString())
        : QString();
    const QString from = cmsg->from()
        ? MimeUtils::repairedHeaderText(cmsg, "From", cmsg->from()->asUnicodeString())
        : QString();
    const QString to = cmsg->to()
        ? MimeUtils::repairedHeaderText(cmsg, "To", cmsg->to()->asUnicodeString())
        : QString();
    const QString cc = cmsg->cc()
        ? MimeUtils::repairedHeaderText(cmsg, "Cc", cmsg->cc()->asUnicodeString())
        : QString();
    QString date;
    if (cmsg->date()) {
        const QDateTime local = DemoMode::date(cmsg->date()->dateTime()).toLocalTime();
        date = local.date() == QDate::currentDate()
            ? local.toString(QStringLiteral("hh:mm"))
            : local.toString(m_dateFormat + QStringLiteral(" hh:mm"));
    }
    // Imported archive mail gets no authentication verdicts at all: there is
    // no receiving server whose Authentication-Results could be trusted, and
    // years-old DKIM keys are long rotated — every check would just fail.
    const QString authInfo =
        m_acct.local ? QString() : trustedAuthResults(cmsg, trustedAuthDomains());

    ctx->m_subject = subject;
    ctx->m_from = from;
    ctx->m_to = to;
    ctx->m_cc = cc;
    ctx->m_date = date;
    ctx->m_authInfo = authInfo;
    ctx->m_bodyUrl = bodyUrl;
    ctx->m_hasMessage = true;
    fillReactionsFor(ctx);
    Q_EMIT ctx->messageChanged();
    Q_EMIT ctx->cryptoChanged();
    Q_EMIT messageLoaded(subject, from, to, cc, date, bodyUrl, authInfo);

    // Verify the signature ourselves. This is the one place it is started:
    // opening a message, not listing or prefetching one.
    startDkimVerification(ctx);

    // A double-click asked for this message in its own window; now that it is
    // presentable, hand a standalone copy to QML. The uid guard drops stale
    // requests — e.g. the user moved on to another message before the fetch
    // for the double-clicked one came back.
    if (m_detachPending) {
        m_detachPending = false;
        if (ctx->m_uid == m_detachUid)
            Q_EMIT messageWindowReady(detachReading());
    }
}

MessageContext *MailClient::detachReading()
{
    MessageContext *src = m_reading;
    auto *ctx = new MessageContext(this);
    ctx->m_handler = m_viewerHandler;
    ctx->m_message = src->m_message; // shared — parts stay alive for both
    ctx->m_attachmentParts = src->m_attachmentParts;
    ctx->m_attachments = src->m_attachments;
    ctx->m_htmlBody = src->m_htmlBody;
    ctx->m_textBody = src->m_textBody;
    ctx->m_raw = src->m_raw;
    ctx->m_uid = src->m_uid;
    // What makes this message *this* message: a uid is only unique within a
    // folder, and a folder name only within an account.
    ctx->m_sourceKey = accountKey() + QLatin1Char('\n') + m_selectedFolder
        + QLatin1Char('\n') + QString::number(src->m_uid);
    ctx->m_senderAddress = src->m_senderAddress;
    ctx->m_junk = src->m_junk;
    ctx->m_folder = src->m_folder;
    ctx->m_remoteAllowed = src->m_remoteAllowed;
    ctx->m_subject = src->m_subject;
    ctx->m_from = src->m_from;
    ctx->m_to = src->m_to;
    ctx->m_cc = src->m_cc;
    ctx->m_date = src->m_date;
    ctx->m_authInfo = src->m_authInfo;
    ctx->m_hasMessage = src->m_hasMessage;
    ctx->m_reactions = src->m_reactions;
    ctx->m_reactionEmoji = src->m_reactionEmoji;
    ctx->m_reactionTarget = src->m_reactionTarget;
    ctx->m_reactBlocked = src->m_reactBlocked;
    // Whatever we already know about the signature, so the window opens with
    // the badge the reading pane was showing rather than a blank space.
    ctx->m_dkimStatus = src->m_dkimStatus;
    ctx->m_dkimDetail = src->m_dkimDetail;
    ctx->m_dkimTrusted = src->m_dkimTrusted;
    ctx->m_arcStatus = src->m_arcStatus;
    ctx->m_arcSealer = src->m_arcSealer;
    ctx->m_arcDetail = src->m_arcDetail;
    ctx->m_dkimFromCache = src->m_dkimFromCache;
    // The decrypted tree is shared, not decrypted again: a second decryption
    // would mean a second passphrase prompt for a message already open.
    ctx->m_decrypted = src->m_decrypted;
    ctx->m_decryptedRaw = src->m_decryptedRaw;
    if (ctx->m_decrypted)
        ctx->markPlaintextHeld(true);
    ctx->m_decryptionKeyId = src->m_decryptionKeyId;
    ctx->m_cryptoState = src->m_cryptoState;
    ctx->m_cryptoDetail = src->m_cryptoDetail;
    ctx->m_cryptoChecking = src->m_cryptoChecking;
    ctx->m_decryptJob = src->m_decryptJob;
    ctx->m_signatureStatus = src->m_signatureStatus;
    ctx->m_signerName = src->m_signerName;
    ctx->m_signerEmail = src->m_signerEmail;
    ctx->m_signerFingerprint = src->m_signerFingerprint;
    ctx->m_signerTrusted = src->m_signerTrusted;
    ctx->m_verifyJob = src->m_verifyJob;
    ctx->m_pgpOctetsExact = src->m_pgpOctetsExact;
    ctx->m_pgpFromCache = src->m_pgpFromCache;
    // Own scheme-handler slot: the window keeps its body and inline images
    // however the reading pane moves on.
    if (m_viewerHandler && ctx->m_message)
        m_presenter->collectInlineParts(ctx, ctx->m_decrypted ? ctx->m_decrypted.get()
                                                              : ctx->m_message.get());
    // No HTML part to show — an encrypted message still being decrypted, among
    // others — means the HTML view would open blank.
    ctx->m_bodyUrl = (ctx->m_junk || ctx->m_htmlBody.isEmpty()) ? textViewUrlFor(ctx)
                                                                : htmlViewUrlFor(ctx);
    // A window detached mid-check is addressed by the same job ids as the pane
    // it came from, so it joins those jobs rather than starting ones of its own
    // (unlike DKIM below — re-running gpg would prompt again).
    m_verifier->adoptJobs(ctx, ctx->m_decryptJob, ctx->m_verifyJob);
    // A detach almost always happens while the reading pane's check is still in
    // flight — the verdict is addressed to that context by request id, so this
    // copy would sit at "checking" forever and show nothing but the server's
    // say-so. Run its own instead: once a verdict has been recorded this is a
    // primary-key lookup, and while one is still being established the second
    // verification reuses the worker's DNS cache, so it costs no query.
    if (src->m_dkimChecking)
        startDkimVerification(ctx);
    return ctx;
}

void MailClient::openMessageInWindow(int row)
{
    const qint64 uid = m_messageModel.uidAt(row);
    if (uid < 0)
        return;
    // The usual case: the first click of the double-click already loaded the
    // message into the reading pane — copy it straight into a window.
    if (m_reading->m_hasMessage && m_reading->m_uid == uid) {
        Q_EMIT messageWindowReady(detachReading());
        return;
    }
    // Still loading (or the click never fetched): ask for the message and
    // open the window when it arrives — see presentMessage().
    m_detachPending = true;
    m_detachUid = uid;
    fetchMessage(row);
}

/// Copies the FTS index into one whose tokenizer folds diacritics, so "ave"
/// finds "ávé". A tokenizer cannot be changed in place, and the copy is as big
/// as the mail behind it, so it runs in slices on a worker with the cursor
/// persisted after every slice: quitting resumes rather than restarts. The
/// window refuses to close while it runs, because the swap at the end is what
/// makes the work count.
void MailClient::startIndexRebuild()
{
    m_jobs->startIndexRebuild();
}
