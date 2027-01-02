// SPDX-FileCopyrightText: (c) 2027 Daniel Duris, dusoft@staznosti.sk
// SPDX-License-Identifier: LGPL-3.0-or-later

#include "mcpcontroller.h"

#include "accountstore.h"
#include "advancedconfig.h"
#include "mailstore.h"
#include "mcppolicy.h"
#include "mcpserver.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLoggingCategory>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QSaveFile>
#include <QStandardPaths>
#include <QThread>
#include <QClipboard>
#include <QCoreApplication>
#include <QGuiApplication>
#include <QSqlDatabase>
#include <QTimer>

#include <qt6keychain/keychain.h>

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <unistd.h>

namespace
{
Q_LOGGING_CATEGORY(logMcpCtl, "mailove.mcp")

const auto kWalletService = QStringLiteral("mailove");
/// Shorter than this in the wallet is not a token but a request for one —
/// which is how `mcp/token = new` in advanced.conf rotates it.
constexpr int kMinTokenChars = 32;
/// After a save, how long to wait before reading the wallet: the save hands a
/// typed token to the wallet asynchronously, and reading straight away could
/// see the old one.
constexpr int kWalletSettleMs = 700;

QString walletKey()
{
    return AdvancedConfig::walletKeyFor(QStringLiteral("mcp/token"));
}

QByteArray newToken()
{
    // 256 bits from the OS CSPRNG, base64url so it survives a shell and a
    // JSON config unquoted.
    QByteArray raw(32, Qt::Uninitialized);
    QRandomGenerator::system()->fillRange(reinterpret_cast<quint32 *>(raw.data()),
                                          raw.size() / int(sizeof(quint32)));
    const QByteArray token =
        raw.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
    raw.fill('\0');
    return token;
}
// --- crash cleanup -----------------------------------------------------------
//
// The connection file may hold the token (HTTP), so it must not outlive the
// server; neither should the socket file. A
// normal quit removes it in stop(); these handlers remove it when the process
// dies of a signal instead — a crash (SEGV, BUS, FPE, ILL, ABRT) or being told
// to go (TERM, INT, HUP, QUIT). Only async-signal-safe calls: unlink, sigaction
// and raise, on a path copied into a static buffer beforehand.
//
// SIGKILL and power loss cannot be caught. For those the file stays until the
// next start removes it (removeStaleConnectionFile), or the session ends:
// $XDG_RUNTIME_DIR is a tmpfs cleared at logout and never survives a reboot.

std::function<QByteArray()> g_testTokenSource;

char g_connPath[4096];
volatile std::sig_atomic_t g_connLive = 0;
/// The Unix socket, removed on a signal the same way: a socket file left
/// behind points clients at nothing, and the bridge would report Mailove as
/// running when it is not.
char g_sockPath[4096];
volatile std::sig_atomic_t g_sockLive = 0;
constexpr int kCleanupSignals[] = {SIGSEGV, SIGBUS, SIGFPE, SIGILL, SIGABRT,
                                   SIGTERM, SIGINT, SIGHUP, SIGQUIT};
struct sigaction g_previous[NSIG];

void cleanupOnSignal(int sig)
{
    const int savedErrno = errno;
    if (g_connLive) {
        g_connLive = 0;
        ::unlink(g_connPath);
    }
    if (g_sockLive) {
        g_sockLive = 0;
        ::unlink(g_sockPath);
    }
    // Hand the signal on to whatever was there before — usually the default,
    // which then crashes or terminates exactly as it would have without us.
    ::sigaction(sig, &g_previous[sig], nullptr);
    ::raise(sig);
    errno = savedErrno;
}

void installCleanupHandlers()
{
    static bool installed = false;
    if (installed)
        return;
    installed = true;
    for (int sig : kCleanupSignals) {
        struct sigaction current {};
        if (::sigaction(sig, nullptr, &current) != 0)
            continue;
        // A signal the process was told to ignore (HUP under nohup) stays
        // ignored: handling it would delete the file of a server that keeps
        // running.
        if (!(current.sa_flags & SA_SIGINFO) && current.sa_handler == SIG_IGN)
            continue;
        struct sigaction action {};
        action.sa_handler = cleanupOnSignal;
        sigemptyset(&action.sa_mask);
        action.sa_flags = SA_RESTART;
        if (::sigaction(sig, &action, &g_previous[sig]) != 0)
            g_previous[sig] = current;
    }
}

/// The pid recorded in the connection file at \a path, or 0.
qint64 ownerPid(const QString &path)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly))
        return 0;
    return QJsonDocument::fromJson(f.read(64 * 1024)).object().value(QStringLiteral("pid"))
        .toInteger();
}

bool processAlive(qint64 pid)
{
    if (pid <= 0)
        return false;
    // EPERM means it exists but is someone else's — alive all the same.
    return ::kill(pid_t(pid), 0) == 0 || errno == EPERM;
}
} // namespace

McpController::McpController(QObject *parent)
    : QObject(parent)
{
    const QByteArray path = QFile::encodeName(connectionFilePath());
    if (path.size() < qsizetype(sizeof(g_connPath)))
        std::memcpy(g_connPath, path.constData(), size_t(path.size()) + 1);
    const QByteArray sock = QFile::encodeName(socketPath());
    if (sock.size() < qsizetype(sizeof(g_sockPath)))
        std::memcpy(g_sockPath, sock.constData(), size_t(sock.size()) + 1);
    removeStaleConnectionFile();
    connect(&AdvancedConfig::instance(), &AdvancedConfig::reloaded, this,
            &McpController::onReloaded);
    // Close the port and remove the file when the event loop ends, not when
    // this object is finally destroyed: the teardown after it can stall for
    // seconds on a stuck IMAP socket, and the token has no business sitting
    // there for that long.
    if (QCoreApplication *app = QCoreApplication::instance()) {
        connect(app, &QCoreApplication::aboutToQuit, this, [this] {
            ++m_generation;
            stop();
        });
    }
    apply();
}

void McpController::removeStaleConnectionFile()
{
    // Left behind by an instance that was killed outright. A file whose owner
    // is still running is another Mailove's — a plain second launch is
    // allowed — and stays.
    const QString path = connectionFilePath();
    if (!QFile::exists(path))
        return;
    const qint64 pid = ownerPid(path);
    // Our own pid is stale only if nothing in this process wrote the file: an
    // earlier run that was killed and whose pid came round again.
    const bool ours = pid == QCoreApplication::applicationPid();
    if ((ours && !g_connLive) || (!ours && !processAlive(pid))) {
        QFile::remove(path);
        qCInfo(logMcpCtl, "MCP: removed a connection file left by an earlier run");
    }
}

McpController::~McpController()
{
    ++m_generation;
    stop();
}

quint16 McpController::resolvePort()
{
    const int configured = AdvancedConfig::i("mcp/port");
    if (configured > 0)
        return quint16(configured);
    QSettings s = AccountStore::settings();
    int port = s.value(QStringLiteral("mcp/randomPort"), 0).toInt();
    if (port <= 0 || port > 65535) {
        // Below Linux's ephemeral range (32768+), so an outgoing connection is
        // never handed the port the client was told about.
        port = int(QRandomGenerator::system()->bounded(10000, 32768));
        s.setValue(QStringLiteral("mcp/randomPort"), port);
    }
    return quint16(port);
}

QString McpController::connectionFilePath()
{
    // $XDG_RUNTIME_DIR is per-user, 0700 and on tmpfs: the token never reaches
    // a disk and nobody else can list the directory. Elsewhere, the app's own
    // data directory, with the file itself 0600 either way.
    QString dir = QStandardPaths::writableLocation(QStandardPaths::RuntimeLocation);
    if (dir.isEmpty())
        dir = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    return dir + QStringLiteral("/mailove/mcp.json");
}

QString McpController::socketPath()
{
    return QFileInfo(connectionFilePath()).absolutePath() + QStringLiteral("/mcp.sock");
}

McpController::Transport McpController::transport()
{
    const QString t = AdvancedConfig::s("mcp/transport").trimmed().toLower();
    if (t == QLatin1String("http"))
        return Transport::Http;
    // Anything but an explicit "http" is the socket: a typo must never be
    // what opens a TCP port.
    if (!t.isEmpty() && t != QLatin1String("socket"))
        qCWarning(logMcpCtl, "MCP: unknown transport \"%s\"; using socket", qUtf8Printable(t));
    return Transport::Socket;
}

QString McpController::bridgeCommand()
{
    // An AppImage runs from a mount that changes every launch; the image file
    // itself is what a client config can name.
    const QString appImage = qEnvironmentVariable("APPIMAGE");
    return !appImage.isEmpty() ? appImage : QCoreApplication::applicationFilePath();
}

void McpController::onReloaded()
{
    // Accounts, folders and the switch itself may have moved: the page reads
    // them through properties that all hang off this one signal.
    Q_EMIT statusChanged();
    // Off, and the socket, take effect at once; HTTP waits for the wallet to
    // settle, since a save may just have put a new token in it.
    if (!AdvancedConfig::b("mcp/enabled") || transport() == Transport::Socket) {
        apply();
        return;
    }
    const int gen = ++m_generation;
    QTimer::singleShot(kWalletSettleMs, this, [this, gen] {
        if (gen == m_generation)
            apply();
    });
}

void McpController::apply()
{
    const int gen = ++m_generation;
    if (!AdvancedConfig::b("mcp/enabled")) {
        setError(QString());
        stop();
        return;
    }
    if (transport() == Transport::Socket) {
        // No token and no wallet: the socket admits this OS user only.
        run(Transport::Socket, 0, {});
        return;
    }
    withToken(gen);
}

void McpController::setTokenSourceForTesting(std::function<QByteArray()> source)
{
    g_testTokenSource = std::move(source);
}

void McpController::withToken(int gen)
{
    if (g_testTokenSource) {
        const QByteArray token = g_testTokenSource();
        QTimer::singleShot(0, this, [this, gen, token] {
            if (gen == m_generation)
                run(Transport::Http, resolvePort(), token);
        });
        return;
    }
    auto *read = new QKeychain::ReadPasswordJob(kWalletService, this);
    read->setAutoDelete(true);
    read->setKey(walletKey());
    connect(read, &QKeychain::Job::finished, this, [this, read, gen] {
        if (gen != m_generation)
            return;
        const bool missing = read->error() == QKeychain::EntryNotFound;
        if (read->error() && !missing) {
            qCWarning(logMcpCtl, "MCP server not started: the system wallet could not be read (%s)",
                      qUtf8Printable(read->errorString()));
            setError(QStringLiteral("The system wallet could not be read, so the HTTP "
                                    "access token is not available."));
            stop();
            return;
        }
        const QByteArray stored = missing ? QByteArray() : read->textData().toUtf8();
        if (stored.size() >= kMinTokenChars) {
            run(Transport::Http, resolvePort(), stored);
            return;
        }
        const QByteArray token = newToken();
        auto *write = new QKeychain::WritePasswordJob(kWalletService, this);
        write->setAutoDelete(true);
        write->setKey(walletKey());
        write->setTextData(QString::fromLatin1(token));
        connect(write, &QKeychain::Job::finished, this, [this, write, gen, token] {
            if (gen != m_generation)
                return;
            if (write->error()) {
                // A token only this process knows would lock every client out
                // at the next start; better not to start at all.
                qCWarning(logMcpCtl,
                          "MCP server not started: the access token could not be saved "
                          "to the system wallet (%s)",
                          qUtf8Printable(write->errorString()));
                setError(QStringLiteral("The access token could not be saved to the "
                                        "system wallet."));
                stop();
                return;
            }
            qCInfo(logMcpCtl, "MCP: generated a new access token (kept in the system wallet)");
            run(Transport::Http, resolvePort(), token);
        });
        write->start();
    });
    read->start();
}

void McpController::run(Transport mode, quint16 port, const QByteArray &token)
{
    if (m_server && mode == m_transport && port == m_port && token == m_token)
        return;
    stop();
    start(mode, port, token);
}

void McpController::start(Transport mode, quint16 port, const QByteArray &token)
{
    m_thread = new QThread(this);
    m_thread->setObjectName(QStringLiteral("mcp"));
    m_server = new McpServer;
    m_server->moveToThread(m_thread);
    m_thread->start();
    bool ok = false;
    if (mode == Transport::Socket) {
        QMetaObject::invokeMethod(m_server, "listenSocket", Qt::BlockingQueuedConnection,
                                  Q_RETURN_ARG(bool, ok), Q_ARG(QString, socketPath()));
    } else {
        QMetaObject::invokeMethod(m_server, "listen", Qt::BlockingQueuedConnection,
                                  Q_RETURN_ARG(bool, ok), Q_ARG(quint16, port),
                                  Q_ARG(QByteArray, token));
    }
    if (!ok) {
        stop();
        setError(mode == Transport::Socket
                     ? QStringLiteral("Could not listen on %1. Another Mailove may "
                                      "already be serving it.").arg(socketPath())
                     : QStringLiteral("Port %1 on 127.0.0.1 is taken.").arg(port));
        return;
    }
    m_error.clear();
    m_transport = mode;
    m_port = port;
    m_token = token;
    if (mode == Transport::Socket) {
        installCleanupHandlers();
        g_sockLive = 1;
    }
    writeConnectionFile();
    qCInfo(logMcpCtl, mode == Transport::Socket
                          ? "MCP: how to connect is in %s"
                          : "MCP: URL and access token are in %s (readable only by you)",
           qUtf8Printable(connectionFilePath()));
    Q_EMIT statusChanged();
}

void McpController::stop()
{
    removeConnectionFile();
    // Before the shutdown below removes the socket file itself, so a signal
    // arriving meanwhile cannot unlink a path somebody else has taken since.
    if (m_server && m_transport == Transport::Socket)
        g_sockLive = 0;
    if (m_server) {
        m_server->stopping.storeRelaxed(1);
        QMetaObject::invokeMethod(m_server, "shutdown", Qt::BlockingQueuedConnection);
        m_thread->quit();
        m_thread->wait();
        delete m_server;
        m_server = nullptr;
        delete m_thread;
        m_thread = nullptr;
    }
    m_port = 0;
    m_token.fill('\0');
    m_token.clear();
    Q_EMIT statusChanged();
}

void McpController::writeConnectionFile() const
{
    const QString path = connectionFilePath();
    const QString dir = QFileInfo(path).absolutePath();
    QDir().mkpath(dir);
    QFile::setPermissions(dir, QFileDevice::ReadOwner | QFileDevice::WriteOwner
                                   | QFileDevice::ExeOwner);
    QJsonObject o{{QStringLiteral("pid"), QCoreApplication::applicationPid()}};
    if (m_transport == Transport::Socket) {
        // Nothing secret in this one: the socket needs no token.
        const QString cmd = bridgeCommand();
        o.insert(QStringLiteral("transport"), QStringLiteral("socket"));
        o.insert(QStringLiteral("socket"), socketPath());
        o.insert(QStringLiteral("command"), cmd);
        o.insert(QStringLiteral("args"), QJsonArray{QStringLiteral("--mcp-stdio")});
    } else {
        const QString url = QStringLiteral("http://127.0.0.1:%1/mcp").arg(m_port);
        const QString bearer = QStringLiteral("Bearer ") + QString::fromLatin1(m_token);
        o.insert(QStringLiteral("transport"), QStringLiteral("http"));
        o.insert(QStringLiteral("url"), url);
        o.insert(QStringLiteral("token"), QString::fromLatin1(m_token));
        o.insert(QStringLiteral("headers"),
                 QJsonObject{{QStringLiteral("Authorization"), bearer}});
    }
    QSaveFile f(path);
    // Permissions before a byte of content: the temporary file QSaveFile
    // writes into is what would otherwise sit there world-readable.
    if (!f.open(QIODevice::WriteOnly)
        || !f.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner)) {
        qCWarning(logMcpCtl, "MCP: could not write %s", qUtf8Printable(path));
        return;
    }
    f.write(QJsonDocument(o).toJson(QJsonDocument::Indented));
    if (!f.commit()) {
        qCWarning(logMcpCtl, "MCP: could not write %s", qUtf8Printable(path));
        return;
    }
    installCleanupHandlers();
    m_wroteFile = true;
    g_connLive = 1;
}

void McpController::removeConnectionFile() const
{
    // Only a file this process wrote. A second instance whose bind failed
    // comes through stop() too, and must not delete the running one's file.
    if (!m_wroteFile)
        return;
    m_wroteFile = false;
    g_connLive = 0;
    const QString path = connectionFilePath();
    if (ownerPid(path) == QCoreApplication::applicationPid())
        QFile::remove(path);
}

// --- settings page ---------------------------------------------------------

namespace
{
/// One rule of mcp/folders, as typed: [+|-]account:Folder[*].
struct FolderRule {
    bool allow = true;
    QString account;
    QString folder; ///< as typed, a trailing '*' included
};

QList<FolderRule> parseFolderRules(const QString &text)
{
    QList<FolderRule> out;
    const QStringList parts = text.split(u';', Qt::SkipEmptyParts);
    for (QString p : parts) {
        p = p.trimmed();
        if (p.isEmpty())
            continue;
        FolderRule r;
        if (p.startsWith(u'+') || p.startsWith(u'-')) {
            r.allow = p.front() == u'+';
            p.remove(0, 1);
        }
        const qsizetype colon = p.indexOf(u':');
        if (colon <= 0)
            continue;
        r.account = p.left(colon).trimmed();
        r.folder = p.mid(colon + 1).trimmed();
        out.append(r);
    }
    return out;
}

QString joinFolderRules(const QList<FolderRule> &rules)
{
    QStringList parts;
    for (const FolderRule &r : rules)
        parts << QStringLiteral("%1%2:%3").arg(r.allow ? u'+' : u'-').arg(r.account, r.folder);
    return parts.join(QLatin1String("; "));
}

bool namesContain(const QStringList &names, const QString &spec)
{
    for (const QString &n : names)
        if (!n.isEmpty() && n.compare(spec, Qt::CaseInsensitive) == 0)
            return true;
    return false;
}

std::optional<McpServer::Account> accountById(const QString &id)
{
    for (const McpServer::Account &a : McpServer::accounts())
        if (namesContain(a.names, id) || a.id.compare(id, Qt::CaseInsensitive) == 0)
            return a;
    return std::nullopt;
}

/// The exact (non-prefix) rule for \a folder of \a account: +1, -1 or 0.
int exactRule(const McpServer::Account &account, const QString &folder)
{
    int found = 0;
    for (const FolderRule &r : parseFolderRules(AdvancedConfig::s("mcp/folders")))
        if (!r.folder.endsWith(u'*') && r.folder == folder && namesContain(account.names, r.account))
            found = r.allow ? 1 : -1; // the last one typed is what counts here
    return found;
}

/// Shell-safe spelling of a path for the command-line examples.
QString shellQuoted(const QString &s)
{
    static const QRegularExpression plain(QStringLiteral("^[A-Za-z0-9_./@%+=:,-]+$"));
    if (plain.match(s).hasMatch())
        return s;
    QString q = s;
    q.replace(u'\'', QLatin1String("'\\''"));
    return u'\'' + q + u'\'';
}

/// A double-quoted string valid in JSON, TOML and YAML alike.
QString quoted(const QString &s)
{
    QString q = s;
    q.replace(u'\\', QLatin1String("\\\\"));
    q.replace(u'"', QLatin1String("\\\""));
    return u'"' + q + u'"';
}
} // namespace

bool McpController::enabled() const
{
    return AdvancedConfig::b("mcp/enabled");
}

QString McpController::transportName() const
{
    return transport() == Transport::Http ? QStringLiteral("http") : QStringLiteral("socket");
}

QString McpController::url() const
{
    if (!m_server || m_transport != Transport::Http)
        return {};
    return QStringLiteral("http://127.0.0.1:%1/mcp").arg(m_port);
}

bool McpController::allAccounts() const
{
    return AdvancedConfig::s("mcp/accounts").trimmed() == QLatin1String("*");
}

bool McpController::includeJunkTrash() const
{
    return AdvancedConfig::b("mcp/includeJunkTrash");
}

void McpController::setError(const QString &error)
{
    if (m_error == error)
        return;
    m_error = error;
    Q_EMIT statusChanged();
}

QVariantList McpController::accessAccounts() const
{
    const McpPolicy policy = McpPolicy::current();
    QVariantList out;
    for (const McpServer::Account &a : McpServer::accounts()) {
        out.append(QVariantMap{{QStringLiteral("id"), a.id},
                               {QStringLiteral("name"), a.name},
                               {QStringLiteral("label"), a.label},
                               {QStringLiteral("local"), a.local},
                               {QStringLiteral("enabled"), policy.accountEnabled(a.names)}});
    }
    return out;
}

QString McpController::accountIdAt(int index) const
{
    for (const McpServer::Account &a : McpServer::accounts())
        if (a.index == index)
            return a.id;
    return {};
}

QVariantList McpController::folders(const QString &accountId) const
{
    const auto account = accountById(accountId);
    if (!account)
        return {};
    QHash<QString, int> counts;
    QStringList names;
    {
        // Read-only, like the server's own connection, and gone again before
        // this returns: the page asks rarely and holds nothing open.
        const QString name = QStringLiteral("mailove-mcp-settings");
        QSqlDatabase db = MailStore::openWorkerConnection(name, /*readOnly=*/true);
        if (db.isOpen()) {
            // Every folder of the last listing (Drafts and other folders with
            // nothing cached included, as the right-click toggle offers them),
            // then any cached folder the listing no longer names.
            names = MailStore::cachedFoldersOn(db, account->key);
            counts = MailStore::folderCountsOn(db, account->key);
        }
        db = QSqlDatabase();
        QSqlDatabase::removeDatabase(name);
    }
    QStringList extra;
    for (auto it = counts.cbegin(); it != counts.cend(); ++it)
        if (!names.contains(it.key()))
            extra << it.key();
    extra.sort(Qt::CaseInsensitive);
    names += extra;
    const McpPolicy policy = McpPolicy::current();
    QVariantList out;
    for (const QString &f : names) {
        const bool jt = McpServer::junkOrTrash(*account, f);
        out.append(QVariantMap{{QStringLiteral("folder"), f},
                               {QStringLiteral("count"), counts.value(f)},
                               {QStringLiteral("visible"), policy.folderVisible(account->names, f, jt)},
                               {QStringLiteral("rule"), exactRule(*account, f)},
                               {QStringLiteral("junkTrash"), jt}});
    }
    return out;
}

bool McpController::folderVisible(const QString &accountId, const QString &folder) const
{
    const auto account = accountById(accountId);
    if (!account)
        return false;
    return McpPolicy::current().folderVisible(account->names, folder,
                                              McpServer::junkOrTrash(*account, folder));
}

QString McpController::setEnabled(bool on)
{
    return AdvancedConfig::instance().setValue(QStringLiteral("mcp/enabled"), on);
}

QString McpController::setTransport(const QString &name)
{
    return AdvancedConfig::instance().setValue(
        QStringLiteral("mcp/transport"),
        name == QLatin1String("http") ? QStringLiteral("http") : QStringLiteral("socket"));
}

QString McpController::setAllAccounts(bool all)
{
    if (all)
        return AdvancedConfig::instance().setValue(QStringLiteral("mcp/accounts"),
                                                   QStringLiteral("*"));
    // Leaving "all": keep every account that was on, named one by one, so
    // unticking the box changes nothing until an account is unticked.
    QStringList ids;
    const McpPolicy policy = McpPolicy::current();
    for (const McpServer::Account &a : McpServer::accounts())
        if (policy.accountEnabled(a.names))
            ids << a.id;
    return AdvancedConfig::instance().setValue(QStringLiteral("mcp/accounts"),
                                               ids.join(QLatin1String(", ")));
}

QString McpController::setAccountEnabled(const QString &accountId, bool on)
{
    const auto account = accountById(accountId);
    if (!account)
        return QStringLiteral("unknown account %1").arg(accountId);
    QStringList ids;
    if (allAccounts()) {
        for (const McpServer::Account &a : McpServer::accounts())
            ids << a.id;
    } else {
        for (const QString &part : AdvancedConfig::s("mcp/accounts").split(u',', Qt::SkipEmptyParts))
            if (!part.trimmed().isEmpty())
                ids << part.trimmed();
    }
    ids.erase(std::remove_if(ids.begin(), ids.end(),
                             [&](const QString &id) { return namesContain(account->names, id); }),
              ids.end());
    if (on)
        ids << account->id;
    return AdvancedConfig::instance().setValue(QStringLiteral("mcp/accounts"),
                                               ids.join(QLatin1String(", ")));
}

QString McpController::setIncludeJunkTrash(bool on)
{
    return AdvancedConfig::instance().setValue(QStringLiteral("mcp/includeJunkTrash"), on);
}

QString McpController::setFolderRule(const QString &accountId, const QString &folder, int rule)
{
    const auto account = accountById(accountId);
    if (!account)
        return QStringLiteral("unknown account %1").arg(accountId);
    QList<FolderRule> rules = parseFolderRules(AdvancedConfig::s("mcp/folders"));
    rules.erase(std::remove_if(rules.begin(), rules.end(),
                               [&](const FolderRule &r) {
                                   return !r.folder.endsWith(u'*') && r.folder == folder
                                       && namesContain(account->names, r.account);
                               }),
                rules.end());
    if (rule != 0)
        rules.append(FolderRule{rule > 0, account->id, folder});
    return AdvancedConfig::instance().setValue(QStringLiteral("mcp/folders"),
                                               joinFolderRules(rules));
}

QString McpController::setFolderVisible(const QString &accountId, const QString &folder,
                                        bool visible)
{
    const auto account = accountById(accountId);
    if (!account)
        return QStringLiteral("unknown account %1").arg(accountId);
    // What the folder would be with its exact rule gone: when that already
    // matches, removing the rule is the whole change.
    QList<FolderRule> rules = parseFolderRules(AdvancedConfig::s("mcp/folders"));
    rules.erase(std::remove_if(rules.begin(), rules.end(),
                               [&](const FolderRule &r) {
                                   return !r.folder.endsWith(u'*') && r.folder == folder
                                       && namesContain(account->names, r.account);
                               }),
                rules.end());
    const McpPolicy without(AdvancedConfig::s("mcp/accounts"), joinFolderRules(rules),
                            AdvancedConfig::b("mcp/includeJunkTrash"));
    const bool byDefault =
        without.folderVisible(account->names, folder, McpServer::junkOrTrash(*account, folder));
    return setFolderRule(accountId, folder, byDefault == visible ? 0 : (visible ? 1 : -1));
}

QString McpController::rotateToken()
{
    return AdvancedConfig::instance().setValue(QStringLiteral("mcp/token"), QStringLiteral("new"));
}

QVariantList McpController::examples(bool revealToken) const
{
    const bool http = transport() == Transport::Http;
    const QString cmd = bridgeCommand();
    const QString url = http ? (m_server ? QStringLiteral("http://127.0.0.1:%1/mcp").arg(m_port)
                                         : QStringLiteral("http://127.0.0.1:%1/mcp").arg(resolvePort()))
                             : QString();
    const QString auth = QStringLiteral("Bearer ")
        + (revealToken && !m_token.isEmpty() ? QString::fromLatin1(m_token)
                                             : QStringLiteral("<token>"));
    const QString J = quoted(cmd), U = quoted(url), A = quoted(auth);

    struct Ex {
        const char *name, *group, *where;
        QString socketText, httpText;
    };
    const QList<Ex> list = {
        {"OpenCode", "open", "~/.config/opencode/opencode.json",
         QStringLiteral("{\n  \"mcp\": {\n    \"mailove\": {\n      \"type\": \"local\",\n"
                        "      \"command\": [%1, \"--mcp-stdio\"],\n      \"enabled\": true\n    }\n  }\n}")
             .arg(J),
         QStringLiteral("{\n  \"mcp\": {\n    \"mailove\": {\n      \"type\": \"remote\",\n"
                        "      \"url\": %1,\n      \"headers\": { \"Authorization\": %2 },\n"
                        "      \"enabled\": true\n    }\n  }\n}").arg(U, A)},
        {"Codex CLI", "open", "~/.codex/config.toml",
         QStringLiteral("[mcp_servers.mailove]\ncommand = %1\nargs = [\"--mcp-stdio\"]").arg(J),
         QStringLiteral("[mcp_servers.mailove]\nurl = %1\nhttp_headers = { \"Authorization\" = %2 }")
             .arg(U, A)},
        {"Goose", "open", "~/.config/goose/config.yaml",
         QStringLiteral("extensions:\n  mailove:\n    name: mailove\n    type: stdio\n    cmd: %1\n"
                        "    args: [\"--mcp-stdio\"]\n    enabled: true\n    timeout: 300").arg(J),
         QStringLiteral("extensions:\n  mailove:\n    name: mailove\n    type: streamable_http\n"
                        "    uri: %1\n    headers:\n      Authorization: %2\n    enabled: true\n"
                        "    timeout: 300").arg(U, A)},
        {"OpenClaw", "open", "OpenClaw config, mcp.servers",
         QStringLiteral("{\n  \"mcp\": {\n    \"servers\": {\n      \"mailove\": {\n"
                        "        \"command\": %1,\n        \"args\": [\"--mcp-stdio\"]\n      }\n    }\n  }\n}")
             .arg(J),
         QStringLiteral("{\n  \"mcp\": {\n    \"servers\": {\n      \"mailove\": {\n"
                        "        \"url\": %1,\n        \"headers\": { \"Authorization\": %2 }\n"
                        "      }\n    }\n  }\n}").arg(U, A)},
        {"Claude Code", "paid", "Terminal",
         QStringLiteral("claude mcp add mailove -- %1 --mcp-stdio").arg(shellQuoted(cmd)),
         QStringLiteral("claude mcp add --transport http mailove %1 --header %2")
             .arg(url, shellQuoted(QStringLiteral("Authorization: ") + auth))},
        {"Cursor", "paid", "~/.cursor/mcp.json",
         QStringLiteral("{\n  \"mcpServers\": {\n    \"mailove\": {\n      \"command\": %1,\n"
                        "      \"args\": [\"--mcp-stdio\"]\n    }\n  }\n}").arg(J),
         QStringLiteral("{\n  \"mcpServers\": {\n    \"mailove\": {\n      \"url\": %1,\n"
                        "      \"headers\": { \"Authorization\": %2 }\n    }\n  }\n}").arg(U, A)},
        {"GitHub Copilot (VS Code)", "paid", ".vscode/mcp.json",
         QStringLiteral("{\n  \"servers\": {\n    \"mailove\": {\n      \"type\": \"stdio\",\n"
                        "      \"command\": %1,\n      \"args\": [\"--mcp-stdio\"]\n    }\n  }\n}").arg(J),
         QStringLiteral("{\n  \"servers\": {\n    \"mailove\": {\n      \"type\": \"http\",\n"
                        "      \"url\": %1,\n      \"headers\": { \"Authorization\": %2 }\n    }\n  }\n}")
             .arg(U, A)},
    };
    QVariantList out;
    for (const Ex &e : list) {
        out.append(QVariantMap{{QStringLiteral("name"), QString::fromLatin1(e.name)},
                               {QStringLiteral("group"), QString::fromLatin1(e.group)},
                               {QStringLiteral("where"), QString::fromLatin1(e.where)},
                               {QStringLiteral("text"), http ? e.httpText : e.socketText}});
    }
    return out;
}

void McpController::copyAuthHeader() const
{
    if (m_server && m_transport == Transport::Http && !m_token.isEmpty())
        copyToClipboard(QStringLiteral("Authorization: Bearer ") + QString::fromLatin1(m_token));
}

void McpController::copyToClipboard(const QString &text) const
{
    if (auto *gui = qobject_cast<QGuiApplication *>(QCoreApplication::instance()))
        gui->clipboard()->setText(text);
}
