// SPDX-FileCopyrightText: (c) 2027 Daniel Duris, dusoft@staznosti.sk
// SPDX-License-Identifier: LGPL-3.0-or-later

/**
 * McpPolicy: which accounts and folders the MCP server may show. Pure logic,
 * no files. Exit 0 = every check passed.
 */

#include "mcppolicy.h"

#include <cstdio>

static int failures = 0;

static void check(bool ok, const char *what)
{
    std::fprintf(stderr, "%s %s\n", ok ? "  ok  " : "  FAIL", what);
    if (!ok)
        ++failures;
}

int main()
{
    const QStringList jane = {QStringLiteral("jane@example.com"), QStringLiteral("jane"),
                              QStringLiteral("jane@imap.example.com")};
    const QStringList work = {QStringLiteral("me@corp.org"), QStringLiteral("me@corp.org"),
                              QStringLiteral("me@corp.org@mail.corp.org")};

    {
        const McpPolicy p(QString(), QString(), false);
        check(!p.accountEnabled(jane), "empty settings expose no account");
        check(!p.accountListed(jane), "empty settings list no account");
        check(!p.folderVisible(jane, QStringLiteral("INBOX"), false), "empty settings expose no folder");
    }
    {
        const McpPolicy p(QStringLiteral(" JANE@example.com "), QString(), false);
        check(p.accountEnabled(jane), "account matched by address, case and spaces ignored");
        check(!p.accountEnabled(work), "other account stays off");
        check(p.folderVisible(jane, QStringLiteral("INBOX"), false), "folder follows enabled account");
        check(!p.folderVisible(jane, QStringLiteral("Junk"), true), "junk hidden by default");
        check(!p.folderVisible(jane, QStringLiteral("Trash"), true), "trash hidden by default");
    }
    {
        const McpPolicy p(QStringLiteral("jane"), QString(), true);
        check(p.accountEnabled(jane), "account matched by login");
        check(p.folderVisible(jane, QStringLiteral("Junk"), true), "includeJunkTrash exposes junk");
    }
    {
        const McpPolicy p(QStringLiteral("*"), QString(), false);
        check(p.accountEnabled(jane) && p.accountEnabled(work), "* enables every account");
    }
    {
        const McpPolicy p(QStringLiteral("jane@example.com, me@corp.org"),
                          QStringLiteral("-jane@example.com:Private*; -*:Secret; "
                                         "+jane@example.com:Private/Shared"),
                          false);
        check(!p.folderVisible(jane, QStringLiteral("Private"), false), "prefix rule hides the folder");
        check(!p.folderVisible(jane, QStringLiteral("Private/Tax"), false), "prefix rule hides sub-folder");
        check(p.folderVisible(jane, QStringLiteral("Private/Shared"), false),
              "exact allow beats the prefix hide");
        check(!p.folderVisible(work, QStringLiteral("Secret"), false), "* account rule applies to all");
        check(p.folderVisible(work, QStringLiteral("Secretary"), false), "exact rule does not match longer name");
        check(p.folderVisible(jane, QStringLiteral("INBOX"), false), "unrelated folder still visible");
    }
    {
        // Account off, one folder on.
        const McpPolicy p(QString(), QStringLiteral("+me@corp.org:INBOX/Reports"), false);
        check(!p.accountEnabled(work), "folder rule does not enable the account");
        check(p.accountListed(work), "but the account is listed so the folder can be reached");
        check(p.folderVisible(work, QStringLiteral("INBOX/Reports"), false), "allowed folder visible");
        check(!p.folderVisible(work, QStringLiteral("INBOX"), false), "rest of the account hidden");
        check(!p.accountListed(jane), "other account not listed");
    }
    {
        const McpPolicy p(QStringLiteral("jane"), QStringLiteral("+jane:Junk"), false);
        check(p.folderVisible(jane, QStringLiteral("Junk"), true), "explicit + exposes one junk folder");
    }
    {
        const McpPolicy p(QStringLiteral("jane"), QStringLiteral("-jane:inbox"), false);
        check(!p.folderVisible(jane, QStringLiteral("INBOX"), false), "INBOX matched case-insensitively");
        check(p.folderVisible(jane, QStringLiteral("Inboxes"), false), "but not a folder merely starting so");
    }
    {
        const McpPolicy p(QStringLiteral("jane"), QStringLiteral("+jane:A; -jane:A"), false);
        check(!p.folderVisible(jane, QStringLiteral("A"), false), "equal rules: hiding wins");
    }
    {
        const McpPolicy p(QStringLiteral("jane"), QStringLiteral("-jane:A*; +*:A/B*"), false);
        check(p.folderVisible(jane, QStringLiteral("A/B/C"), false), "longer prefix wins over account match");
        check(!p.folderVisible(jane, QStringLiteral("A/X"), false), "shorter prefix applies elsewhere");
    }
    {
        const McpPolicy p(QStringLiteral("jane"), QStringLiteral("garbage; :x; jane:; +jane"), false);
        check(p.folderVisible(jane, QStringLiteral("INBOX"), false), "malformed rules are ignored");
    }

    std::fprintf(stderr, failures ? "\n%d FAILED\n" : "\nall passed\n", failures);
    return failures ? 1 : 0;
}
