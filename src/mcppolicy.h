// SPDX-FileCopyrightText: (c) 2027 Daniel Duris, dusoft@staznosti.sk
// SPDX-License-Identifier: LGPL-3.0-or-later

#pragma once

#include <QList>
#include <QString>
#include <QStringList>

/**
 * Which accounts and folders the MCP server may show — nothing else.
 *
 * Two advanced settings feed it (set from Settings → AI clients, the folder
 * right-click menu, or advanced.conf directly):
 *
 *   mcp/accounts = jane@example.com, work@corp.org     (or * for all)
 *   mcp/folders  = -jane@example.com:Private*; +other@x.org:INBOX
 *
 * An account is named by its address, its login or its storage key, case
 * ignored. A folder rule is [+|-]account:Folder, where account may be * and a
 * trailing * on the folder matches it and everything under it.
 *
 * The most specific rule wins. An exact folder beats a prefix, a longer prefix
 * beats a shorter one, and at equal folder specificity a named account beats *.
 * Any folder rule beats the account setting, both ways: a disabled account can
 * still expose one folder, an enabled one can hide one. With no folder rule a
 * folder follows its account, except Junk/Spam and Trash, which stay hidden
 * unless includeJunkTrash is set.
 *
 * Pure, and kept apart from the server on purpose: this is the one piece whose
 * mistakes would leak mail, and it can be tested without a socket or a cache.
 */
class McpPolicy
{
public:
    McpPolicy(const QString &accounts, const QString &folders, bool includeJunkTrash);
    /// The policy in force now, from AdvancedConfig. Cheap; built per request so
    /// a save applies to the very next call.
    static McpPolicy current();

    /// \a names are every way the account can be spelled (address, login,
    /// storage key); matching ignores case.
    bool accountEnabled(const QStringList &names) const;
    /// Enabled, or has at least one allowing folder rule — what list_accounts
    /// shows, so an agent can reach a folder exposed on its own.
    bool accountListed(const QStringList &names) const;
    bool folderVisible(const QStringList &names, const QString &folder, bool junkOrTrash) const;

private:
    struct Rule {
        bool allow = true;
        QString account; ///< lower-cased; "*" for any
        QString folder;  ///< without the trailing '*'
        bool prefix = false;
    };
    static bool nameMatches(const QString &pattern, const QStringList &names);
    static QString normalizeFolder(const QString &folder);

    QStringList m_accounts;
    bool m_allAccounts = false;
    QList<Rule> m_rules;
    bool m_includeJunkTrash = false;
};
