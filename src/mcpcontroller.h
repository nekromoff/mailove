// SPDX-FileCopyrightText: (c) 2027 Daniel Duris, dusoft@staznosti.sk
// SPDX-License-Identifier: LGPL-3.0-or-later

#pragma once

#include <QByteArray>
#include <QObject>
#include <QString>
#include <QVariantList>

#include <functional>

class McpServer;
class QThread;

/**
 * Starts, stops and moves the MCP server as advanced.conf says, on the GUI
 * thread, and owns the access token of the HTTP transport. The default socket
 * transport needs no token and never touches the wallet.
 *
 * mcp/enabled off — the default — means no thread, no socket, nothing bound,
 * and no connection file. A save that turns it off closes the port on the
 * spot; one that turns it on, changes the port or replaces the token
 * (re)binds, with no restart.
 *
 * The token lives in the system wallet under AdvancedConfig::walletKeyFor(
 * "mcp/token") and nowhere else on disk except the connection file, which is
 * mode 0600 in $XDG_RUNTIME_DIR. That file is removed when the server stops,
 * when the application quits, when the process dies of a catchable signal
 * (crash or TERM/INT/HUP/QUIT), and — for SIGKILL — at the next start. It
 * carries the writer's pid so a second instance never deletes the first
 * one's. The token is never logged. No wallet, no server: a failed read or write leaves it off.
 */
class McpController : public QObject
{
    Q_OBJECT
    // --- for the AI clients settings page (QML singleton "Mcp") -------------
    /// mcp/enabled as saved.
    Q_PROPERTY(bool enabled READ enabled NOTIFY statusChanged)
    /// A listener is up right now.
    Q_PROPERTY(bool running READ running NOTIFY statusChanged)
    /// "socket" or "http", as the setting resolves.
    Q_PROPERTY(QString transportName READ transportName NOTIFY statusChanged)
    /// http://127.0.0.1:PORT/mcp while HTTP runs, else empty.
    Q_PROPERTY(QString url READ url NOTIFY statusChanged)
    Q_PROPERTY(QString socket READ socketPath CONSTANT)
    Q_PROPERTY(QString command READ bridgeCommand CONSTANT)
    /// Why it is enabled but not running; empty otherwise.
    Q_PROPERTY(QString error READ error NOTIFY statusChanged)
    /// mcp/accounts is "*".
    Q_PROPERTY(bool allAccounts READ allAccounts NOTIFY statusChanged)
    Q_PROPERTY(bool includeJunkTrash READ includeJunkTrash NOTIFY statusChanged)
public:
    explicit McpController(QObject *parent = nullptr);
    ~McpController() override;

    /// mcp/transport. Socket unless the setting says "http" outright.
    enum class Transport { Socket, Http };
    static Transport transport();
    /// The Unix socket the server listens on, beside the connection file.
    static QString socketPath();
    /// What a client runs to reach the socket: this binary, or the AppImage.
    static QString bridgeCommand();

    /// The port to bind: mcp/port when set, else one picked at random the
    /// first time and remembered in mailove.conf (mcp/randomPort).
    static quint16 resolvePort();
    /// Where the URL and token are written while the server runs.
    static QString connectionFilePath();
    /// Tests only: take the token from here instead of the wallet, so the
    /// file lifecycle can be checked in a sandbox with no keyring. Never set
    /// by the application.
    static void setTokenSourceForTesting(std::function<QByteArray()> source);

    bool enabled() const;
    bool running() const { return m_server != nullptr; }
    QString transportName() const;
    QString url() const;
    QString error() const { return m_error; }
    bool allAccounts() const;
    bool includeJunkTrash() const;

    /// Each configured account: {id, name, enabled} — enabled as the policy
    /// reads mcp/accounts, the same answer the server gives.
    Q_INVOKABLE QVariantList accessAccounts() const;
    /// The id (address, else storage key) of the account at \a index in the
    /// settings list — Mail.currentAccount's numbering. Empty if none.
    Q_INVOKABLE QString accountIdAt(int index) const;
    /// Folders of \a accountId — the last folder listing in server order, then
    /// any other folder with cached mail — as {folder, count, visible, rule,
    /// junkTrash}; rule is +1 / -1 for an
    /// exact folder rule in mcp/folders, 0 for none.
    Q_INVOKABLE QVariantList folders(const QString &accountId) const;
    Q_INVOKABLE bool folderVisible(const QString &accountId, const QString &folder) const;

    // Writers: each rewrites one advanced.conf key through AdvancedConfig and
    // returns its error, empty on success. The file stays the one source.
    Q_INVOKABLE QString setEnabled(bool on);
    Q_INVOKABLE QString setTransport(const QString &name);
    Q_INVOKABLE QString setAllAccounts(bool all);
    Q_INVOKABLE QString setAccountEnabled(const QString &accountId, bool on);
    Q_INVOKABLE QString setIncludeJunkTrash(bool on);
    /// Sets (+1 allow, -1 hide) or clears (0) the exact rule for one folder.
    Q_INVOKABLE QString setFolderRule(const QString &accountId, const QString &folder, int rule);
    /// The right-click toggle: leaves the folder \a visible with the fewest
    /// rules — drops its exact rule when the account setting already agrees.
    Q_INVOKABLE QString setFolderVisible(const QString &accountId, const QString &folder,
                                         bool visible);
    /// Replaces the HTTP token with a fresh one (mcp/token = new).
    Q_INVOKABLE QString rotateToken();

    /// Ready-to-paste client configurations for the running transport:
    /// {name, group ("open"/"paid"), where, text}, open-source clients first,
    /// shown as one ungrouped list. The token is masked unless
    /// \a revealToken. Vendor-neutral data; the page decides whether to show it.
    Q_INVOKABLE QVariantList examples(bool revealToken) const;
    Q_INVOKABLE void copyToClipboard(const QString &text) const;
    /// Puts "Authorization: Bearer <token>" on the clipboard while HTTP runs,
    /// so the token reaches QML only as far as the clipboard.
    Q_INVOKABLE void copyAuthHeader() const;

Q_SIGNALS:
    void statusChanged();

public Q_SLOTS:
    /// Brings the server in line with the current settings.
    void apply();

private:
    void onReloaded();
    /// Reads the token from the wallet (making one when there is none, or
    /// when what is there is too short to be one), then calls run().
    void withToken(int generation);
    void run(Transport mode, quint16 port, const QByteArray &token);
    void start(Transport mode, quint16 port, const QByteArray &token);
    void stop();
    void writeConnectionFile() const;
    /// Removes the file only if this process wrote it.
    void removeConnectionFile() const;
    /// At startup: removes a file whose writer is no longer running.
    void removeStaleConnectionFile();

    QThread *m_thread = nullptr;
    McpServer *m_server = nullptr;
    Transport m_transport = Transport::Socket;
    quint16 m_port = 0;
    QByteArray m_token;
    /// Bumped on every apply(), so a wallet answer for an older one is dropped.
    int m_generation = 0;
    /// This controller wrote the connection file (and so may remove it).
    mutable bool m_wroteFile = false;
    QString m_error;
    void setError(const QString &error);
};
