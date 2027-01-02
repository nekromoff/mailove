// SPDX-FileCopyrightText: (c) 2026 Daniel Duris, dusoft@staznosti.sk
// SPDX-License-Identifier: LGPL-3.0-or-later

#pragma once

#include <QObject>
#include <QSet>
#include <QThreadPool>
#include <QVariantList>
#include <QVariantMap>

/// The composer's crash net: what is being written, kept on local disk so a
/// crash, a killed session or a misclick costs at most one autosave interval.
/// Nothing goes to the server from here — the Drafts folder gets a message
/// only when the user saves one (or closes or quits and says so).
///
/// One JSON file per composer session, named by its id, owner-only. Writes
/// and removals run on one worker thread, in the order they were asked for,
/// so a removal can never be overtaken by an older write still on its way.
/// The caller hands over finished strings: the body's HTML has to be read on
/// the GUI thread anyway (the document is being edited there), and copying
/// the document for a worker costs more than serializing it.
///
/// Messages set to be encrypted are never journalled — the composer does not
/// ask, and this class would write whatever it is given in the clear.
class ComposeJournal : public QObject
{
    Q_OBJECT
public:
    /// \a dir defaults to <AppDataLocation>/compose-journal.
    explicit ComposeJournal(const QString &dir = QString(), QObject *parent = nullptr);
    /// Finishes every queued write, so a normal quit never loses the last one.
    ~ComposeJournal() override;

    /// Replaces entry \a id with \a entry (asynchronously). \a entry is stored
    /// as given, plus "id" and "savedAt" (ISO 8601, UTC).
    void write(const QString &id, const QVariantMap &entry);
    /// Deletes entry \a id (asynchronously); a missing one is fine.
    void remove(const QString &id);
    /// Every readable entry whose "account" is \a accountKey, newest first.
    /// Reads the disk directly, so call it after waitForDone() when a write
    /// may still be queued.
    QVariantList entries(const QString &accountKey) const;
    /// Blocks until every queued write and removal has happened.
    void waitForDone();

    QString directory() const { return m_dir; }

private:
    QString pathFor(const QString &id) const;

    QString m_dir;
    QThreadPool m_pool;
    QSet<QString> m_logged; ///< entries whose first write has been logged
};
