// SPDX-FileCopyrightText: (c) 2026 Daniel Duris, dusoft@staznosti.sk
// SPDX-License-Identifier: LGPL-3.0-or-later

#include "composejournal.h"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLoggingCategory>
#include <QSaveFile>
#include <QStandardPaths>
#include <algorithm>

Q_LOGGING_CATEGORY(lcJournal, "mailove.composejournal")

namespace {
/// Ids come from the composer (a UUID), but they become file names: anything
/// that could climb out of the directory is refused rather than trusted.
bool validId(const QString &id)
{
    if (id.isEmpty() || id.size() > 64)
        return false;
    return std::all_of(id.cbegin(), id.cend(), [](QChar c) {
        return c.isLetterOrNumber() || c == QLatin1Char('-') || c == QLatin1Char('_');
    });
}
} // namespace

ComposeJournal::ComposeJournal(const QString &dir, QObject *parent)
    : QObject(parent)
    , m_dir(dir.isEmpty()
                ? QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)
                      + QStringLiteral("/compose-journal")
                : dir)
{
    // One thread: tasks run in the order they were queued, which is what makes
    // write-then-remove come out removed.
    m_pool.setMaxThreadCount(1);
}

ComposeJournal::~ComposeJournal()
{
    m_pool.waitForDone();
}

QString ComposeJournal::pathFor(const QString &id) const
{
    return m_dir + QLatin1Char('/') + id + QStringLiteral(".json");
}

void ComposeJournal::write(const QString &id, const QVariantMap &entry)
{
    if (!validId(id))
        return;
    // Once per entry, not per keystroke-batch: enough to see in the log that
    // the net was there when something went wrong.
    if (!m_logged.contains(id)) {
        m_logged.insert(id);
        qCInfo(lcJournal) << "compose journal: writing entry" << id;
    }
    QVariantMap stored = entry;
    stored.insert(QStringLiteral("id"), id);
    stored.insert(QStringLiteral("savedAt"),
                  QDateTime::currentDateTimeUtc().toString(Qt::ISODate));
    const QString dir = m_dir;
    const QString path = pathFor(id);
    // QString/QVariant are implicitly shared and copied into the task, so the
    // worker never touches anything the GUI thread goes on editing.
    m_pool.start([dir, path, stored] {
        QDir().mkpath(dir);
        // Unsent mail in plain text: owner-only, like the mail cache.
        QFile::setPermissions(dir, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
        const QByteArray json =
            QJsonDocument(QJsonObject::fromVariantMap(stored)).toJson(QJsonDocument::Compact);
        // QSaveFile: a crash mid-write leaves the previous entry, never half of one.
        QSaveFile file(path);
        if (!file.open(QIODevice::WriteOnly)) {
            qCWarning(lcJournal) << "cannot write" << path << file.errorString();
            return;
        }
        file.setPermissions(QFile::ReadOwner | QFile::WriteOwner);
        file.write(json);
        if (!file.commit())
            qCWarning(lcJournal) << "cannot commit" << path << file.errorString();
    });
}

void ComposeJournal::remove(const QString &id)
{
    if (!validId(id))
        return;
    const QString path = pathFor(id);
    if (m_logged.remove(id))
        qCInfo(lcJournal) << "compose journal: entry" << id << "dropped";
    m_pool.start([path] { QFile::remove(path); });
}

QVariantList ComposeJournal::entries(const QString &accountKey) const
{
    QVariantList out;
    const QDir dir(m_dir);
    const QStringList files =
        dir.entryList({QStringLiteral("*.json")}, QDir::Files, QDir::NoSort);
    for (const QString &name : files) {
        QFile file(dir.filePath(name));
        if (!file.open(QIODevice::ReadOnly))
            continue;
        const QJsonDocument doc = QJsonDocument::fromJson(file.readAll());
        if (!doc.isObject())
            continue;
        const QVariantMap entry = doc.object().toVariantMap();
        if (entry.value(QStringLiteral("account")).toString() != accountKey)
            continue;
        out.append(entry);
    }
    std::sort(out.begin(), out.end(), [](const QVariant &a, const QVariant &b) {
        return a.toMap().value(QStringLiteral("savedAt")).toString()
            > b.toMap().value(QStringLiteral("savedAt")).toString();
    });
    return out;
}

void ComposeJournal::waitForDone()
{
    m_pool.waitForDone();
}
