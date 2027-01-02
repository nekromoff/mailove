// SPDX-FileCopyrightText: (c) 2027 Daniel Duris, dusoft@staznosti.sk
// SPDX-License-Identifier: LGPL-3.0-or-later

#include "mcpbridge.h"

#include <QFile>

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>

#ifdef Q_OS_UNIX
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>
#endif

namespace
{
void fail(const char *why)
{
    std::fprintf(stderr, "mailove --mcp-stdio: %s\n", why);
    std::fflush(stderr);
}

#ifdef Q_OS_UNIX
bool writeAll(int fd, const char *data, ssize_t len)
{
    while (len > 0) {
        const ssize_t n = ::write(fd, data, size_t(len));
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        data += n;
        len -= n;
    }
    return true;
}

bool peerIsSameUser(int fd)
{
#if defined(Q_OS_LINUX)
    struct ucred cred {};
    socklen_t len = sizeof(cred);
    return ::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) == 0 && cred.uid == ::getuid();
#else
    uid_t uid = 0;
    gid_t gid = 0;
    return ::getpeereid(fd, &uid, &gid) == 0 && uid == ::getuid();
#endif
}
#endif
} // namespace

int runMcpStdioBridge(const QString &socketPath)
{
#ifndef Q_OS_UNIX
    Q_UNUSED(socketPath);
    fail("the MCP bridge needs a Unix system");
    return 1;
#else
    // A client that vanishes must end this with EPIPE, not kill it mid-write.
    std::signal(SIGPIPE, SIG_IGN);

    const QByteArray path = QFile::encodeName(socketPath);
    struct sockaddr_un addr {};
    if (path.isEmpty() || path.size() >= qsizetype(sizeof(addr.sun_path))) {
        fail("no usable socket path ($XDG_RUNTIME_DIR unset or too long)");
        return 1;
    }

    struct stat st {};
    if (::lstat(path.constData(), &st) != 0) {
        fail("Mailove is not running, or its MCP server is off "
             "(Settings > Advanced: [mcp] enabled = true, transport = socket)");
        return 1;
    }
    // Ours, and a socket — not a symlink, not something another user put here.
    if (!S_ISSOCK(st.st_mode) || st.st_uid != ::getuid()) {
        fail("refusing the MCP socket: it is not a socket owned by you");
        return 1;
    }

    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        fail("could not create a socket");
        return 1;
    }
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, path.constData(), size_t(path.size()));
    if (::connect(fd, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        fail("Mailove is not running, or its MCP server is off "
             "(Settings > Advanced: [mcp] enabled = true, transport = socket)");
        return 1;
    }
    if (!peerIsSameUser(fd)) {
        ::close(fd);
        fail("refusing the MCP socket: the process behind it is not yours");
        return 1;
    }

    char buf[65536];
    bool stdinOpen = true;
    while (true) {
        struct pollfd fds[2] = {{STDIN_FILENO, short(stdinOpen ? POLLIN : 0), 0},
                                {fd, POLLIN, 0}};
        if (::poll(fds, 2, -1) < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (stdinOpen && (fds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
            const ssize_t n = ::read(STDIN_FILENO, buf, sizeof(buf));
            if (n > 0) {
                if (!writeAll(fd, buf, n)) {
                    fail("Mailove closed the connection");
                    ::close(fd);
                    return 1;
                }
            } else if (n == 0 || errno != EINTR) {
                // The client is done sending; let the answers still in flight
                // come back before leaving.
                stdinOpen = false;
                ::shutdown(fd, SHUT_WR);
            }
        }
        if (fds[1].revents & (POLLIN | POLLHUP | POLLERR)) {
            const ssize_t n = ::read(fd, buf, sizeof(buf));
            if (n > 0) {
                if (!writeAll(STDOUT_FILENO, buf, n))
                    break; // the client went away
            } else if (n == 0 || errno != EINTR) {
                ::close(fd);
                if (stdinOpen) {
                    fail("Mailove closed the connection (quit, or MCP turned off)");
                    return 1;
                }
                return 0;
            }
        }
    }
    ::close(fd);
    return 0;
#endif
}
