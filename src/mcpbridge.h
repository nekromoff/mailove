// SPDX-FileCopyrightText: (c) 2027 Daniel Duris, dusoft@staznosti.sk
// SPDX-License-Identifier: LGPL-3.0-or-later

#pragma once

#include <QString>

/**
 * `mailove --mcp-stdio`: what an MCP client runs to reach a running Mailove.
 *
 * Connects to the server's Unix socket and copies bytes both ways: stdin to
 * the socket, the socket to stdout. The server already speaks MCP's stdio
 * framing (one JSON-RPC message per line), so nothing here parses anything.
 *
 * Before the first byte is sent it checks that the socket file belongs to this
 * user and that the process answering on it runs as this user (SO_PEERCRED).
 * A socket planted by anyone else is refused, so nothing the client sends can
 * reach a stranger.
 *
 * Returns the process exit code: 0 when the client hung up, 1 when Mailove is
 * not reachable (the reason goes to stderr, which MCP clients show) or went
 * away mid-session.
 */
int runMcpStdioBridge(const QString &socketPath);
