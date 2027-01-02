// SPDX-FileCopyrightText: (c) 2027 Daniel Duris, dusoft@staznosti.sk
// SPDX-License-Identifier: LGPL-3.0-or-later

#pragma once

#include <QAtomicInt>
#include <QByteArray>
#include <QHash>
#include <QJsonObject>
#include <QObject>
#include <QPointer>
#include <QSqlDatabase>
#include <QStringList>

#include "messagelistmodel.h"

#include <optional>

class QThread;
class QLocalServer;
class QLocalSocket;
class QTcpServer;
class QTcpSocket;
class QTimer;

/**
 * Read-only MCP server (Model Context Protocol) with two transports, one of
 * which runs at a time (mcp/transport):
 *  - socket (default): a Unix socket in $XDG_RUNTIME_DIR/mailove/, speaking
 *    newline-delimited JSON-RPC — MCP's stdio framing — so `mailove
 *    --mcp-stdio` can bridge a client to it by copying bytes. Only the same OS
 *    user can reach it: the directory is 0700, the socket user-only, and the
 *    peer's uid is checked with SO_PEERCRED on every connection. No token.
 *  - http: streamable HTTP with single JSON responses on 127.0.0.1, guarded by
 *    the layers below.
 *
 * Configured only in advanced.conf — see the [mcp] group — and never from a
 * widget. Layers, outermost first:
 *  - bound to 127.0.0.1 only, and a peer that is not loopback is dropped
 *    before a byte is read;
 *  - Host must be exactly 127.0.0.1:PORT or localhost:PORT (DNS rebinding),
 *    and any request carrying Origin is refused (nothing in a browser);
 *  - every request needs Authorization: Bearer <token>, compared in constant
 *    time; after five bad tokens in a minute, bad tokens get 429 for a
 *    minute (the right one keeps working, so a neighbour cannot lock it out);
 *  - on Linux, a connection whose client socket belongs to another OS user is
 *    dropped, token or not (/proc/net/tcp);
 *  - strict HTTP subset: size caps, a request deadline, no Transfer-Encoding,
 *    no duplicate Host/Content-Length, one request per connection;
 *  - McpPolicy decides which accounts and folders exist at all;
 *  - the cache connection is SQLITE_OPEN_READONLY.
 *
 * Tools: list_accounts, list_folders, list_messages, search, get_message. No
 * tool sends, drafts, flags, moves or deletes, and none reaches the network:
 * everything is answered from the local cache.
 *
 * Lives on its own thread (McpController owns it): the socket, the HTTP
 * parsing and every database read happen there, never on the GUI thread.
 */
class McpServer : public QObject
{
    Q_OBJECT
public:
    explicit McpServer(QObject *parent = nullptr);
    ~McpServer() override;

    /// Set from any thread before shutdown(): a running search stops at its
    /// next batch instead of holding the GUI thread's blocking shutdown call.
    QAtomicInt stopping;

    /// One configured account as the server sees it. Public, with the two
    /// helpers below, so the settings page shows exactly what the server
    /// would (McpController), rather than a second reading of its own.
    struct Account {
        QString id;        ///< what tools call it: address, else storage key
        QString key;       ///< storage key the cache files it under
        QString name;      ///< display name, may be empty
        QStringList names; ///< every spelling the policy may name it by
        bool local = false;
        int index = -1;    ///< position in the settings' account list
        QString label;     ///< as the Settings account list shows it: address, login, host
    };
    /// Every configured account, in settings order (unnamed ones skipped).
    static QList<Account> accounts();
    /// Junk/Spam or Trash: the server's stated roles first, then the names.
    static bool junkOrTrash(const Account &account, const QString &folder);

public Q_SLOTS:
    /// Binds 127.0.0.1:\a port, accepting requests that carry \a token. False
    /// when the port is taken or the token is too short; never tries another
    /// port, so the URL a client was given stays the URL.
    bool listen(quint16 port, const QByteArray &token);
    /// Listens on the Unix socket at \a path. A socket already answered by
    /// another process (a second Mailove) is left alone and this returns
    /// false; a stale one left by a crash is replaced.
    bool listenSocket(const QString &path);
    /// Closes the listener and every connection and drops the cache
    /// connection, on this object's own thread.
    void shutdown();

private:
    struct Request {
        QByteArray method;
        QByteArray path;
        QHash<QByteArray, QByteArray> headers; ///< names lower-cased
        QByteArray body;
    };
    struct Conn {
        QByteArray buf;
        QTimer *deadline = nullptr;
    };

    void onNewConnection();
    void onReadyRead(QTcpSocket *sock);
    void respond(QTcpSocket *sock, int status, const QByteArray &body,
                 const QByteArray &contentType = "application/json",
                 const QList<QPair<QByteArray, QByteArray>> &extra = {});
    void handle(QTcpSocket *sock, const Request &req);
    /// Constant-time check of the Authorization header against the token.
    bool authorized(const QByteArray &authorization) const;
    /// Records a bad token; true while the lockout that follows is running.
    bool noteFailure();
    bool lockedOut() const;

    void onLocalConnection();
    void onLocalReadyRead(QLocalSocket *sock);
    /// One line of the socket transport in, its answer line (or nothing) out.
    QByteArray handleLine(const QByteArray &line);

    /// One JSON-RPC message in, its answer out; nullopt for a notification.
    std::optional<QJsonObject> dispatch(const QJsonObject &msg);
    QJsonObject callTool(const QString &name, const QJsonObject &args);

    // --- tools ---------------------------------------------------------------
    /// The listed account \a spec names, or nullopt.
    std::optional<Account> findAccount(const QString &spec, QString *error) const;
    /// True for mail MCP never shows (encrypted, or carrying encrypted mail).
    bool hidden(const QString &scopedFolder, const MessageListModel::Header &h);
    QSqlDatabase &db();

    QJsonObject toolListAccounts();
    QJsonObject toolListFolders(const QJsonObject &args);
    QJsonObject toolListMessages(const QJsonObject &args);
    QJsonObject toolSearch(const QJsonObject &args);
    QJsonObject toolGetMessage(const QJsonObject &args);

    QTcpServer *m_tcp = nullptr;
    quint16 m_port = 0;
    QByteArray m_tokenDigest; ///< SHA-256 of the token; the token itself is not kept
    QList<qint64> m_failures; ///< ms timestamps of recent bad tokens
    qint64 m_lockedUntil = 0;
    QHash<QTcpSocket *, Conn> m_conns;
    QLocalServer *m_local = nullptr;
    QHash<QLocalSocket *, QByteArray> m_lines; ///< partial line per socket client
    QSqlDatabase m_db;
    bool m_dbTried = false;
};
