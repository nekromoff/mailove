// SPDX-FileCopyrightText: (c) 2026 Daniel Duris, dusoft@staznosti.sk
// SPDX-License-Identifier: LGPL-3.0-or-later

/// Checks the compose journal — the composer's local crash net: that an entry
/// written is read back whole, that writes and removals land in the order they
/// were asked for (a removal never overtaken by an older write), that entries
/// are scoped to their account, that a file name cannot be steered out of the
/// directory, and that the files are owner-only. Runs in a temporary
/// directory; touches nothing of the user's.
///
/// Exit 0 = all checks passed.

#include "composejournal.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QTemporaryDir>
#include <QTextStream>

namespace
{
QTextStream out(stdout);
int failures = 0;

void check(bool ok, const char *what)
{
    out << (ok ? "ok   " : "FAIL ") << what << '\n';
    if (!ok)
        ++failures;
    out.flush();
}

QVariantMap entry(const QString &account, const QString &subject)
{
    return {{QStringLiteral("account"), account},
            {QStringLiteral("subject"), subject},
            {QStringLiteral("body"), QStringLiteral("<p>Hello</p>")},
            {QStringLiteral("attachments"), QStringList{QStringLiteral("file:///tmp/a.pdf")}},
            {QStringLiteral("sourceDraftUid"), 42}};
}
} // namespace

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);
    QTemporaryDir tmp;
    const QString dir = tmp.path() + QStringLiteral("/compose-journal");

    {
        ComposeJournal j(dir);
        j.write(QStringLiteral("a1"), entry(QStringLiteral("me@host"), QStringLiteral("first")));
        j.waitForDone();
        const QVariantList list = j.entries(QStringLiteral("me@host"));
        check(list.size() == 1, "a written entry is read back");
        const QVariantMap e = list.value(0).toMap();
        check(e.value(QStringLiteral("subject")).toString() == QStringLiteral("first")
                  && e.value(QStringLiteral("body")).toString() == QStringLiteral("<p>Hello</p>")
                  && e.value(QStringLiteral("sourceDraftUid")).toInt() == 42
                  && e.value(QStringLiteral("attachments")).toStringList()
                         == QStringList{QStringLiteral("file:///tmp/a.pdf")},
              "its fields come back as written");
        check(e.value(QStringLiteral("id")).toString() == QStringLiteral("a1")
                  && !e.value(QStringLiteral("savedAt")).toString().isEmpty(),
              "the journal adds the id and the time of the write");

        // Rewriting an entry replaces it rather than adding a second one.
        j.write(QStringLiteral("a1"), entry(QStringLiteral("me@host"), QStringLiteral("edited")));
        j.waitForDone();
        const QVariantList again = j.entries(QStringLiteral("me@host"));
        check(again.size() == 1
                  && again.value(0).toMap().value(QStringLiteral("subject")).toString()
                         == QStringLiteral("edited"),
              "a rewrite replaces the entry");

        // Scoped by account: another account's leftovers are not offered here.
        j.write(QStringLiteral("b1"), entry(QStringLiteral("other@host"), QStringLiteral("x")));
        j.waitForDone();
        check(j.entries(QStringLiteral("me@host")).size() == 1
                  && j.entries(QStringLiteral("other@host")).size() == 1,
              "entries are scoped to their account");

        // Order: a write queued before a removal must not resurrect the entry.
        for (int i = 0; i < 20; ++i)
            j.write(QStringLiteral("a1"),
                    entry(QStringLiteral("me@host"), QStringLiteral("burst %1").arg(i)));
        j.remove(QStringLiteral("a1"));
        j.waitForDone();
        check(j.entries(QStringLiteral("me@host")).isEmpty(),
              "a removal after queued writes leaves the entry removed");

        // A path in the id is refused, not followed.
        j.write(QStringLiteral("../escape"), entry(QStringLiteral("me@host"), QStringLiteral("x")));
        j.waitForDone();
        check(!QFile::exists(tmp.path() + QStringLiteral("/escape.json")),
              "an id that climbs out of the directory is refused");

#ifdef Q_OS_UNIX
        const QFile::Permissions p = QFile::permissions(dir + QStringLiteral("/b1.json"));
        check(!(p & (QFile::ReadGroup | QFile::ReadOther | QFile::WriteGroup
                     | QFile::WriteOther)),
              "an entry file is owner-only");
#endif
    }

    // Queued writes finish before the journal goes away: a normal quit right
    // after an autosave still leaves that autosave on disk.
    {
        auto *j = new ComposeJournal(dir);
        j->write(QStringLiteral("c1"), entry(QStringLiteral("me@host"), QStringLiteral("last")));
        delete j;
        ComposeJournal reread(dir);
        check(reread.entries(QStringLiteral("me@host")).size() == 1,
              "the last write survives the journal's destruction");
    }

    out << (failures == 0 ? "all checks passed" : "SOME CHECKS FAILED") << '\n';
    return failures == 0 ? 0 : 1;
}
