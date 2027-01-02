// SPDX-FileCopyrightText: (c) 2027 Daniel Duris, dusoft@staznosti.sk
// SPDX-License-Identifier: LGPL-3.0-or-later

#include "mcppolicy.h"

#include "advancedconfig.h"

#include <QRegularExpression>

McpPolicy::McpPolicy(const QString &accounts, const QString &folders, bool includeJunkTrash)
    : m_includeJunkTrash(includeJunkTrash)
{
    // Commas or semicolons: an address never holds either, and accepting both
    // saves a user the guess of which list uses which.
    static const QRegularExpression listSep(QStringLiteral("[,;]"));
    for (const QString &raw : accounts.split(listSep, Qt::SkipEmptyParts)) {
        const QString a = raw.trimmed().toLower();
        if (a.isEmpty())
            continue;
        if (a == QLatin1String("*"))
            m_allAccounts = true;
        else
            m_accounts.append(a);
    }
    // Semicolons only: a folder name may well hold a comma ("Receipts, 2024").
    for (const QString &raw : folders.split(u';', Qt::SkipEmptyParts)) {
        QString t = raw.trimmed();
        if (t.isEmpty())
            continue;
        Rule r;
        if (t.startsWith(u'+') || t.startsWith(u'-')) {
            r.allow = t.front() == u'+';
            t.remove(0, 1);
        }
        const int colon = t.indexOf(u':');
        if (colon <= 0 || colon == t.size() - 1)
            continue; // no account or no folder: not a rule we can read
        r.account = t.left(colon).trimmed().toLower();
        QString f = t.mid(colon + 1).trimmed();
        if (f.endsWith(u'*')) {
            r.prefix = true;
            f.chop(1);
        }
        r.folder = normalizeFolder(f);
        if (r.account.isEmpty() || (r.folder.isEmpty() && !r.prefix))
            continue;
        m_rules.append(r);
    }
}

McpPolicy McpPolicy::current()
{
    return McpPolicy(AdvancedConfig::s("mcp/accounts"), AdvancedConfig::s("mcp/folders"),
                     AdvancedConfig::b("mcp/includeJunkTrash"));
}

bool McpPolicy::nameMatches(const QString &pattern, const QStringList &names)
{
    if (pattern == QLatin1String("*"))
        return true;
    for (const QString &n : names)
        if (!n.isEmpty() && n.compare(pattern, Qt::CaseInsensitive) == 0)
            return true;
    return false;
}

QString McpPolicy::normalizeFolder(const QString &folder)
{
    // RFC 3501 spells the inbox case-insensitively — "inbox" and "INBOX" are one
    // folder, and its sub-folders share the prefix. Nothing else is folded:
    // other names are the server's and may differ only in case.
    if (folder.size() >= 5 && folder.left(5).compare(QLatin1String("INBOX"), Qt::CaseInsensitive) == 0
        && (folder.size() == 5 || !folder.at(5).isLetterOrNumber()))
        return QStringLiteral("INBOX") + folder.mid(5);
    return folder;
}

bool McpPolicy::accountEnabled(const QStringList &names) const
{
    if (m_allAccounts)
        return true;
    for (const QString &a : m_accounts)
        if (nameMatches(a, names))
            return true;
    return false;
}

bool McpPolicy::accountListed(const QStringList &names) const
{
    if (accountEnabled(names))
        return true;
    for (const Rule &r : m_rules)
        if (r.allow && nameMatches(r.account, names))
            return true;
    return false;
}

bool McpPolicy::folderVisible(const QStringList &names, const QString &folder,
                              bool junkOrTrash) const
{
    const QString f = normalizeFolder(folder);
    int bestScore = -1;
    bool bestAllow = false;
    for (const Rule &r : m_rules) {
        if (!nameMatches(r.account, names))
            continue;
        int spec;
        if (r.prefix) {
            if (!f.startsWith(r.folder))
                continue;
            spec = 1 + int(r.folder.size()); // longer prefix, more specific
        } else {
            if (f != r.folder)
                continue;
            spec = 1 << 20; // exact always beats any prefix
        }
        const int score = spec * 2 + (r.account == QLatin1String("*") ? 0 : 1);
        // Ties between rules of equal weight go to the hiding one: a user who
        // wrote both +x and -x is safer read as meaning -x.
        if (score > bestScore || (score == bestScore && !r.allow)) {
            bestScore = score;
            bestAllow = r.allow;
        }
    }
    if (bestScore >= 0)
        return bestAllow;
    if (!accountEnabled(names))
        return false;
    return m_includeJunkTrash || !junkOrTrash;
}
