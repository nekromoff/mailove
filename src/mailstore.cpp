// SPDX-FileCopyrightText: (c) 2026 Daniel Duris, dusoft@staznosti.sk
// SPDX-License-Identifier: LGPL-3.0-or-later

#include "mailstore.h"

#include "advancedconfig.h"

#include "attachmentstore.h"
#include "spamheuristics.h"

#include <QDateTime>
#include <QHash>
#include <QDir>
#include <QLoggingCategory>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSqlError>
#include <QSqlQuery>
#include <QStandardPaths>

#include <cstdio>
#include <QThread>

/// Cache migrations, on the console. Deliberately its own category and
/// deliberately exempt from the quiet-by-default filter rules (see
/// MailClient::applyLogFilterRules): a migration runs once on one machine, can
/// take minutes, and holds the user in a modal while it does — when someone
/// reports "it hung on start" this trail is the only record of which step,
/// over how many rows, and how far it got. A handful of lines per launch, and
/// none after the last migration is done, so it cannot drown anything.
///
/// Row counts and durations only. Never a folder name, an address or an
/// account key: what is being migrated is the user's mail.
Q_LOGGING_CATEGORY(logMigrate, "mailove.migrate")

/// The store runs on the GUI thread: any call here directly delays input
/// handling and rendering. The UI budget is 20 ms — make violations loud.
namespace
{
struct SlowGuard {
    explicit SlowGuard(const char *operation)
        : op(operation)
    {
        timer.start();
    }
    ~SlowGuard()
    {
        const qint64 ms = timer.elapsed();
        if (ms > 20)
            qWarning() << "mailstore: SLOW" << op << ms << "ms on the GUI thread";
    }
    QElapsedTimer timer;
    const char *op;
};

/// One-time migrations record themselves in meta_flags so they cost a single
/// indexed lookup on every later start instead of a full-table pass. Both
/// helpers assume meta_flags exists (open() creates it first thing).
bool migrationDone(const QSqlDatabase &db, const QString &flag)
{
    QSqlQuery q(db);
    q.prepare(QStringLiteral("SELECT 1 FROM meta_flags WHERE flag = ?"));
    q.addBindValue(flag);
    return q.exec() && q.next();
}

void markMigrationDone(const QSqlDatabase &db, const QString &flag)
{
    QSqlQuery q(db);
    q.prepare(QStringLiteral("INSERT OR IGNORE INTO meta_flags (flag) VALUES (?)"));
    q.addBindValue(flag);
    q.exec();
}

/// Whether \a name is a table in the cache. Only the migration worker needs
/// this: it runs on a connection of its own and so cannot ask the instance
/// whether FTS5 was available when the cache was opened.
bool tableExists(const QSqlDatabase &db, const QString &name)
{
    QSqlQuery q(db);
    q.prepare(QStringLiteral("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?"));
    q.addBindValue(name);
    return q.exec() && q.next();
}

/// Rows a migration changes per slice. Small enough that the write lock is
/// handed back several times a second on a slow disk, large enough that the
/// per-statement overhead stays in the noise.
constexpr int kMigrationChunk = 500;

/// First column of \a sql as a number, 0 if it does not run. Used to size a
/// migration's work before it starts, which is the whole basis of the estimate
/// the modal shows.
qint64 countOf(const QSqlDatabase &db, const QString &sql)
{
    QSqlQuery q(db);
    return (q.exec(sql) && q.next()) ? q.value(0).toLongLong() : 0;
}

/// Repeats \a slice until it reports nothing left to do, adding what each pass
/// changed to \a done and reporting the fraction of \a total finished. \a slice
/// returns the rows it changed, 0 when finished, or -1 on failure. Returns
/// false if it failed or \a cancelled turned true — in both cases the caller
/// must leave the migration's flag unset so the next launch resumes it.
///
/// \a yield is for the one caller whose slices all run inside a single
/// transaction (the fts re-key): the pause below exists to hand the write lock
/// to whoever is waiting on busy_timeout, and a slice that never releases the
/// lock has nothing to hand over — sleeping would only stretch the exclusive
/// window. Everyone else leaves it on.
bool runInChunks(const std::function<int()> &slice, qint64 total, qint64 &done,
                 const std::function<void(int)> &progress,
                 const std::function<bool()> &cancelled, bool yield = true)
{
    while (!cancelled()) {
        const int n = slice();
        if (n < 0)
            return false;
        if (n == 0)
            return true;
        done += n;
        if (total > 0)
            progress(int(qMin<qint64>(99, done * 100 / total)));
        // Yield the write lock between slices: the user's own writes must never
        // queue behind a migration. The sync workers are paused for the run,
        // but GUI-thread writes (the spam sweep on connect, and whatever else
        // is not enumerated anywhere) are not — without this gap they lose the
        // lock race every retry and stall the event loop on busy_timeout.
        if (yield)
            QThread::msleep(10);
    }
    return false;
}

/// One slice of a chunked DELETE: removes up to kMigrationChunk rows of
/// \a table matching \a whereClause (which must begin with " WHERE"), and
/// returns how many went. Addressed by rowid because SQLite only accepts
/// LIMIT on DELETE itself in builds compiled to allow it.
int deleteChunk(QSqlDatabase &db, const QString &table, const QString &whereClause)
{
    QSqlQuery del(db);
    del.prepare(QStringLiteral("DELETE FROM %1 WHERE rowid IN"
                               " (SELECT rowid FROM %1%2 LIMIT ?)")
                    .arg(table, whereClause));
    del.addBindValue(kMigrationChunk);
    if (!del.exec())
        return -1;
    return del.numRowsAffected();
}
}

QString MailStore::databaseFilePath()
{
    return QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)
        + QStringLiteral("/mailove.db");
}

bool MailStore::open()
{
    const QString dir = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    QDir().mkpath(dir);
    // Cached mail is private data — owner-only on the whole directory so the
    // -wal/-shm side files are covered too.
    QFile::setPermissions(dir, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);

    m_db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), QStringLiteral("mailstore"));
    m_db.setDatabaseName(dir + QStringLiteral("/mailove.db"));
    if (!m_db.open()) {
        qWarning() << "mailstore: cannot open database:" << m_db.lastError().text();
        return false;
    }
    QFile::setPermissions(dir + QStringLiteral("/mailove.db"),
                          QFile::ReadOwner | QFile::WriteOwner);

    SlowGuard guard("open");
    QSqlQuery q(m_db);
    q.exec(QStringLiteral("PRAGMA journal_mode=WAL"));
    // NORMAL, not the FULL default: FULL fsyncs the WAL on every commit, which
    // put a disk sync inside every storeHeaders() on this thread — the single
    // biggest source of "SLOW … on the GUI thread". In WAL mode NORMAL cannot
    // corrupt the database; a power cut can only cost the last commits, and a
    // cache of mail the server still has is exactly the data that can afford it.
    q.exec(QStringLiteral("PRAGMA synchronous=NORMAL"));
    // The purge and vacuum workers write on their own connections. Without a
    // busy timeout this connection would fail its writes outright the moment
    // one of them held the lock, instead of waiting the few ms it takes.
    q.exec(QStringLiteral("PRAGMA busy_timeout=%1").arg(AdvancedConfig::i("db/busyTimeoutMs")));

    // Gates every one-time migration below, so create it before the first one.
    q.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS meta_flags (flag TEXT PRIMARY KEY)"));
    // Resumable progress for migrations too long to finish in one run.
    q.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS meta_values ("
                          " key TEXT PRIMARY KEY, value TEXT)"));
    if (!q.exec(QStringLiteral(
            "CREATE TABLE IF NOT EXISTS messages ("
            " folder TEXT NOT NULL, uid INTEGER NOT NULL,"
            " subject TEXT, sender TEXT, date INTEGER, seen INTEGER DEFAULT 0,"
            " PRIMARY KEY(folder, uid))"))) {
        qWarning() << "mailstore: schema failed:" << q.lastError().text();
        return false;
    }
    q.exec(QStringLiteral(
        "CREATE TABLE IF NOT EXISTS bodies ("
        " folder TEXT NOT NULL, uid INTEGER NOT NULL, raw BLOB,"
        " PRIMARY KEY(folder, uid))"));

    q.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS folders ("
                          " mailbox TEXT PRIMARY KEY, sortkey INTEGER)"));

    // Per-account folder lists (the legacy global "folders" table is adopted
    // into this one on first run, see adoptLegacyCache()).
    q.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS account_folders ("
                          " account TEXT NOT NULL, mailbox TEXT NOT NULL,"
                          " sortkey INTEGER, uidvalidity INTEGER DEFAULT 0,"
                          " PRIMARY KEY(account, mailbox))"));

    // Attachment payloads live in files keyed by content hash (see
    // attachmentstore.h); these two tables are the index over that store.
    // `refs` is what makes eviction possible at all — the old
    // (folder, uid) -> BLOB layout had nowhere to record that the same
    // payload was reachable from several messages.
    q.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS attachments ("
                          " hash TEXT PRIMARY KEY, size INTEGER NOT NULL,"
                          " stored INTEGER NOT NULL, codec INTEGER NOT NULL DEFAULT 0,"
                          " refs INTEGER NOT NULL DEFAULT 0, last_used INTEGER DEFAULT 0)"));
    q.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS message_parts ("
                          " folder TEXT NOT NULL, uid INTEGER NOT NULL, part_id TEXT NOT NULL,"
                          " hash TEXT NOT NULL, filename TEXT, mime TEXT, encoding TEXT,"
                          " PRIMARY KEY(folder, uid, part_id))"));
    // Dropping a folder has to find its parts by (folder, uid); releasing a
    // payload has to count the remaining referrers by hash.
    q.exec(QStringLiteral("CREATE INDEX IF NOT EXISTS idx_message_parts_hash"
                          " ON message_parts(hash)"));

    // The first attachment migration mis-reported the codec of deduplicated
    // payloads and skipped those messages, having already moved its cursor
    // past them. Rewind once so they get another pass; messages already
    // migrated simply parse, find nothing large inline, and cost one read.
    if (!migrationDone(m_db, QStringLiteral("attach_migrate_reset1"))) {
        q.exec(QStringLiteral(
            "DELETE FROM meta_values WHERE key = 'attach_migrate_cursor'"));
        q.exec(QStringLiteral("DELETE FROM meta_flags WHERE flag = 'attach_migrate1'"));
        markMigrationDone(m_db, QStringLiteral("attach_migrate_reset1"));
    }

    // Bodies deliberately not cached because they exceed the size limit.
    // Without this the backfill would ask for them again on every single pass:
    // uidsWithoutBody() cannot tell "never fetched" from "refused to store".
    q.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS body_skipped ("
                          " folder TEXT NOT NULL, uid INTEGER NOT NULL,"
                          " size INTEGER DEFAULT 0,"
                          " PRIMARY KEY(folder, uid))"));

    // Senders the user chose to always load remote content for.
    q.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS remote_senders ("
                          " sender TEXT PRIMARY KEY)"));

    // Senders the user has explicitly taken out of the spam folder.
    //
    // A table rather than a column on the message, because the message does
    // not survive the statement: rescuing it moves it, and confirmJournalOp()
    // hard-deletes the old row the moment the server agrees the move happened.
    // Whatever records the decision has to outlive the row that expressed it,
    // and the copy that arrives in the inbox afterwards is a different folder
    // and a different uid with nothing linking it back.
    //
    // Keyed on the normalized address (lowercased, +tag stripped) and not
    // scoped to an account, exactly like the recipients allowlist: it is a
    // statement about a person, and the same person writing to another of the
    // user's mailboxes is not a new question. Distinct from recipients
    // precisely because that list is revocable by an authentication failure by
    // design — this one is the user overruling that, which is the whole point
    // of it and is why it cannot be inferred from mail having been sent.
    q.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS not_spam_senders ("
                          " addr_norm TEXT PRIMARY KEY, added INTEGER NOT NULL DEFAULT 0)"));

    // Fingerprints of mail the user moved to the junk folder — the spam
    // scorer's junk-content-match signal (SpamHeuristics::contentHash()).
    // Learned from the move gesture, seeded once by junk_hash1 from what
    // already sat in junk folders, forgotten again when a message is rescued.
    q.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS junk_content_hashes ("
                          " hash TEXT PRIMARY KEY, added INTEGER NOT NULL DEFAULT 0)"));
    // The same corpus cut finer: one row per sentence fingerprint
    // (SpamHeuristics::contentParts()), for the near-duplicate rule. A
    // sentence is either in the user's junk or it is not — no counts, so a
    // rescue removes its sentences outright rather than "one vote" of them.
    q.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS junk_content_parts ("
                          " hash TEXT PRIMARY KEY, added INTEGER NOT NULL DEFAULT 0)"));

    // Senders the user has moved to spam — the junk-sender rule. The mirror
    // of not_spam_senders, keyed the same way (normalized, not per account).
    // `verified` records whether the junked message's From was DMARC-verified:
    // 1 means the address itself sent spam, 0 means it may have been forged,
    // and the rule then spares mail that does verify as the real owner's.
    q.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS junk_senders ("
                          " addr_norm TEXT PRIMARY KEY, verified INTEGER NOT NULL DEFAULT 0,"
                          " added INTEGER NOT NULL DEFAULT 0)"));

    // Emoji reactions (RFC 9078, and Gmail's JSON part): who answered which
    // message with what. Keyed by the Message-ID reacted *to*, because the
    // reaction and its target are different messages, usually in different
    // folders, and the target is where the reaction is shown. src/src_uid
    // name the message that carried it (empty for one sent from here before
    // its Sent copy has been seen), so a folder's reaction mails can be
    // marked in the list without opening them.
    q.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS reactions ("
                          " account TEXT NOT NULL, target TEXT NOT NULL,"
                          " sender TEXT NOT NULL, name TEXT NOT NULL DEFAULT '',"
                          " emoji TEXT NOT NULL, date INTEGER NOT NULL DEFAULT 0,"
                          " src TEXT NOT NULL DEFAULT '', src_uid INTEGER NOT NULL DEFAULT 0,"
                          " PRIMARY KEY (account, target, sender, emoji))"));
    q.exec(QStringLiteral(
        "CREATE INDEX IF NOT EXISTS idx_reactions_src ON reactions (src, src_uid)"));

    // How much mail each sending organization has a history of here — the
    // spam scorer's familiarity signal (SpamHeuristics::Context::seenFromOrg).
    //
    // An aggregate rather than a query over messages, because the question
    // "how many messages are from this domain" has no index that can answer it:
    // messages.sender holds a full mailbox value, so any direct answer is a
    // full scan of the largest table in the cache, on the GUI thread, per
    // sender. Counting forward as mail is stored costs one indexed upsert per
    // new message instead.
    q.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS sender_domains ("
                          " org TEXT PRIMARY KEY, seen INTEGER NOT NULL DEFAULT 0,"
                          " first_seen INTEGER NOT NULL DEFAULT 0,"
                          " last_seen INTEGER NOT NULL DEFAULT 0)"));

    // Addresses mail was sent to, for compose autocompletion.
    q.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS recipients ("
                          " account TEXT NOT NULL, address TEXT NOT NULL,"
                          " name TEXT DEFAULT '', last_used INTEGER DEFAULT 0,"
                          " use_count INTEGER DEFAULT 0,"
                          " PRIMARY KEY(account, address))"));

    // Which Sent messages each of those addresses came from. This is what
    // makes a recipient removable: deleting one message the address appears in
    // must not forget the address, deleting the last one must. use_count alone
    // could never answer that — it counts sightings, not messages, so nothing
    // could tell a second sighting of one message from a second message.
    // A recipient with no rows here (typed into compose, allowlisted out of
    // spam) is not message-derived and is never pruned.
    q.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS recipient_refs ("
                          " account TEXT NOT NULL, folder TEXT NOT NULL,"
                          " uid INTEGER NOT NULL, address TEXT NOT NULL,"
                          " PRIMARY KEY(folder, uid, address))"));
    // The primary key answers "which addresses does this message hold"; this
    // index answers the opposite question, "is any message left holding this
    // address", which is the one the prune asks per removed address.
    q.exec(QStringLiteral("CREATE INDEX IF NOT EXISTS idx_recipient_refs_addr"
                          " ON recipient_refs(account, address)"));

    // Schema upgrades for pre-existing databases; fail silently if present.
    q.exec(QStringLiteral("ALTER TABLE folders ADD COLUMN uidvalidity INTEGER DEFAULT 0"));
    q.exec(QStringLiteral("ALTER TABLE messages ADD COLUMN suspicious INTEGER DEFAULT 0"));
    q.exec(QStringLiteral("ALTER TABLE messages ADD COLUMN auth TEXT DEFAULT ''"));
    q.exec(QStringLiteral("ALTER TABLE messages ADD COLUMN attach INTEGER DEFAULT 0"));
    q.exec(QStringLiteral("ALTER TABLE messages ADD COLUMN color INTEGER DEFAULT 0"));
    // Bulk sends: which batch an outbox row belongs to and how big it started.
    q.exec(QStringLiteral("ALTER TABLE outbox ADD COLUMN batch INTEGER NOT NULL DEFAULT 0"));
    q.exec(QStringLiteral("ALTER TABLE outbox ADD COLUMN batch_total INTEGER NOT NULL DEFAULT 0"));
    // Message-ID is the only stable identity a message has: IMAP UIDs are
    // per-folder and do not survive a move or a UIDVALIDITY reset. NULL means
    // "not known yet" and is what backfillMessageIds() looks for; '' means
    // "looked, and the message has no Message-ID".
    q.exec(QStringLiteral("ALTER TABLE messages ADD COLUMN msgid TEXT"));
    // Our own DKIM/ARC verdict, kept so a message is verified once rather than
    // on every open. That is not just a speed matter: re-checking costs a DNS
    // query per open, and for a message whose attachments were lifted out of
    // the body there is no longer a byte-exact copy to re-check against — the
    // verdict recorded while we still had one is the only honest answer.
    // Empty status = never verified, which is what makes this self-filling.
    q.exec(QStringLiteral("ALTER TABLE messages ADD COLUMN dkim TEXT DEFAULT ''"));
    q.exec(QStringLiteral("ALTER TABLE messages ADD COLUMN dkim_detail TEXT DEFAULT ''"));
    q.exec(QStringLiteral("ALTER TABLE messages ADD COLUMN dkim_trusted INTEGER DEFAULT 0"));
    q.exec(QStringLiteral("ALTER TABLE messages ADD COLUMN arc TEXT DEFAULT ''"));
    q.exec(QStringLiteral("ALTER TABLE messages ADD COLUMN arc_sealer TEXT DEFAULT ''"));
    // The To line, for the Sent and Drafts folders where every message is from
    // the user and the From column says the same thing on every row. Only
    // written for those folders — see MailClient::listsRecipients().
    q.exec(QStringLiteral("ALTER TABLE messages ADD COLUMN recipients TEXT DEFAULT ''"));
    q.exec(QStringLiteral("ALTER TABLE messages ADD COLUMN arc_detail TEXT DEFAULT ''"));
    // Deleted or moved away, but not yet on the server. Nothing is destroyed
    // locally until the server agrees it is gone, which is what makes rolling
    // a failed change back possible at all — the row, its body and its
    // attachments are all still here. Every read above filters these out; only
    // confirmation purges them. See doc/OFFLINE_FIRST_ROADMAP.md.
    q.exec(QStringLiteral("ALTER TABLE messages ADD COLUMN soft_deleted INTEGER DEFAULT 0"));

    // OpenPGP shape of the message (doc/openpgp.md §8): 0 none, 1 encrypted,
    // 2 signed, 3 both. Set from the raw head at header-store time and refined
    // once the body arrives, exactly like attach.
    q.exec(QStringLiteral("ALTER TABLE messages ADD COLUMN crypto INTEGER DEFAULT 0"));
    // $Forwarded (RFC 5788 / JMAP $forwarded): the user forwarded this
    // message, from here or from any other client. No backfill sweep goes with
    // this column — the fact lives on the server, and every header window the
    // sync walks re-upserts the rows it covers, so cached mail fills itself in
    // as those windows come round. Nothing local could reconstruct it anyway:
    // forwards sent before this column existed left no record here.
    q.exec(QStringLiteral("ALTER TABLE messages ADD COLUMN forwarded INTEGER DEFAULT 0"));
    // How many attachments the body actually carries, for the marker column's
    // tooltip: ordinary files and .ics invitations counted apart, because each
    // has its own glyph and a message can hold both. Written only by the body
    // pass that refines `attach`, never by a header refresh — the head can say
    // "there are attachments" and cannot say how many, and 0 here means "not
    // counted yet", not "none".
    q.exec(QStringLiteral("ALTER TABLE messages ADD COLUMN attach_n INTEGER DEFAULT 0"));
    q.exec(QStringLiteral("ALTER TABLE messages ADD COLUMN ics_n INTEGER DEFAULT 0"));
    // Local spam verdict (see spamheuristics.h). The score is stored rather
    // than the verdict so that moving a threshold re-judges old mail instead of
    // freezing yesterday's opinion into the cache. spam_state says how much was
    // known when it was computed (MessageListModel::SpamState — 0 never
    // scored, 1 headers only, 2 with the body, 3 exempt, 4 answered by the
    // user), which is what lets the score be refined when the body lands
    // rather than treated as final.
    q.exec(QStringLiteral("ALTER TABLE messages ADD COLUMN spam_score INTEGER DEFAULT 0"));
    q.exec(QStringLiteral("ALTER TABLE messages ADD COLUMN spam_state INTEGER DEFAULT 0"));
    q.exec(QStringLiteral("ALTER TABLE messages ADD COLUMN spam_detail TEXT DEFAULT ''"));
    // 2.9: the body fetch became octet-faithful (see ImapBackend::buildMessage
    // — before it, every cached body was KMime's re-assembly of the message
    // rather than the message, and on a tight nested boundary the two differ
    // by the byte that fails the DKIM body hash, KDE bug 523826). A verdict is
    // recorded once and never re-checked, so without this sweep the fix would
    // reach only mail fetched from now on. Recent bodies are dropped — the
    // backfill re-fetches them through the faithful path — and everything
    // derived from them is cleared so it re-derives on open: the DKIM/ARC
    // verdict against octets that are finally what the sender signed, the
    // spam score from a body that is really the message. A month is the
    // horizon where a wrong badge still changes what the reader does; older
    // mail keeps its verdict and costs nothing.
    //
    // Imported archives are left alone: their bodies came off disk, not
    // through the fetch, and there is no server to re-fetch from — deleting
    // one would destroy the only copy. spam_state 3 and 4 survive because they
    // are the exemption and the user's own answer, not a derivation.
    //
    // Deferred: see pendingMigrations().
    //
    // The allowlist asks "have I ever written to this address", across every
    // account and ignoring any +tag. Neither half of the (account, address)
    // primary key can answer that, hence a normalized column of its own.
    // The backend's own name for a message (see Header::remoteId). Nullable
    // and deliberately never backfilled: for the IMAP rows already on disk the
    // uid *is* the remote id, so a sweep over `messages` would rewrite every
    // row in a multi-gigabyte cache to say what the primary key already says.
    // The read path substitutes the uid when this is NULL instead.
    q.exec(QStringLiteral("ALTER TABLE messages ADD COLUMN remote_id TEXT"));
    // Opaque per-folder sync position, whatever the backend needs to resume a
    // delta sync: IMAP has uidvalidity (its own column, kept as-is so existing
    // caches keep working), JMAP stores its Email/changes state string here.
    // The store never interprets it.
    q.exec(QStringLiteral("ALTER TABLE account_folders ADD COLUMN sync_state TEXT DEFAULT ''"));
    q.exec(QStringLiteral("ALTER TABLE recipients ADD COLUMN addr_norm TEXT DEFAULT ''"));
    q.exec(QStringLiteral("CREATE INDEX IF NOT EXISTS idx_recipients_norm"
                          " ON recipients(addr_norm)"));
    if (!migrationDone(m_db, QStringLiteral("recipients_norm"))) {
        // Small table (one row per person ever mailed), so a full rewrite here
        // is nothing like a sweep over messages. The CASE only splits on '+'
        // once the local part is known to contain one, so a '+' in a domain
        // cannot truncate the address.
        q.exec(QStringLiteral(
            "UPDATE recipients SET addr_norm = CASE"
            " WHEN instr(substr(address, 1, instr(address, '@') - 1), '+') > 0"
            "  THEN substr(address, 1, instr(address, '+') - 1)"
            "       || substr(address, instr(address, '@'))"
            " ELSE address END"
            " WHERE addr_norm = '' OR addr_norm IS NULL"));
        markMigrationDone(m_db, QStringLiteral("recipients_norm"));
    }
    // Carrying the sort keys, for the same reason idx_messages_color does:
    // "every failing message in this folder, newest first" is then a seek plus
    // a LIMIT rather than a full folder read and sort. The lookup on open goes
    // through the (folder, uid) primary key and needs neither of these.
    q.exec(QStringLiteral("CREATE INDEX IF NOT EXISTS idx_messages_dkim"
                          " ON messages(folder, dkim, date DESC, uid DESC)"));
    q.exec(QStringLiteral("CREATE INDEX IF NOT EXISTS idx_messages_arc"
                          " ON messages(folder, arc, date DESC, uid DESC)"));
    q.exec(QStringLiteral("CREATE INDEX IF NOT EXISTS idx_messages_msgid"
                          " ON messages(msgid)"));
    // (folder, color) alone could find the rows but not order them, so the
    // colour filter still sorted the whole folder. Carrying the sort keys in
    // the index makes it a seek plus a LIMIT.
    if (!migrationDone(m_db, QStringLiteral("color_index2"))) {
        q.exec(QStringLiteral("DROP INDEX IF EXISTS idx_messages_color"));
        markMigrationDone(m_db, QStringLiteral("color_index2"));
    }
    q.exec(QStringLiteral("CREATE INDEX IF NOT EXISTS idx_messages_color"
                          " ON messages(folder, color, date DESC, uid DESC)"
                          " WHERE soft_deleted = 0"));
    // Every list query is "newest first within a folder". Without this the
    // only usable index is the (folder, uid) primary key, which yields uid
    // order — so SQLite read the whole folder into a temp B-tree and sorted it
    // before applying LIMIT. On a 200k-message folder that is a full sort to
    // show 1000 rows, on the GUI thread, on every open, scroll and search.
    q.exec(QStringLiteral("CREATE INDEX IF NOT EXISTS idx_messages_date"
                          " ON messages(folder, date DESC, uid DESC)"
                          " WHERE soft_deleted = 0"));
    // The other direction, and deliberately tiny: rollback and the startup
    // reconcile both ask "which rows of this folder are provisionally gone",
    // and the answer is almost always none. A full index would be the whole
    // cache over again to serve a query that usually returns nothing.
    q.exec(QStringLiteral("CREATE INDEX IF NOT EXISTS idx_messages_deleted"
                          " ON messages(folder, uid) WHERE soft_deleted = 1"));

    // remove_diacritics 2 folds accents in both the index and the query, so
    // "ave" finds "ávé" — the default (1) leaves several Latin ranges alone.
    m_ftsAvailable = q.exec(QStringLiteral(
        "CREATE VIRTUAL TABLE IF NOT EXISTS fts USING fts5("
        " subject, sender, body, folder UNINDEXED, uid UNINDEXED,"
        " tokenize = \"unicode61 remove_diacritics 2\")"));
    if (!m_ftsAvailable)
        qWarning() << "mailstore: FTS5 unavailable:" << q.lastError().text();

    // An index built before that option folds nothing, and there is no way to
    // change a tokenizer in place — it has to be rebuilt. Only noted here;
    // doing it costs a pass over the whole index and belongs on a worker.
    refreshFtsRebuildNeeded();

    // fts_rowid, fts_rebuild1 and attach_backfill used to run here. All three
    // walk the whole index or the whole body table; they are deferred, see
    // pendingMigrations().
    //
    // fts_pending is created here rather than by the migration that fills it:
    // the drip-feed reindexer reads it from the first tick, which is long
    // before a migration queued behind the modal can have created it.
    q.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS fts_pending ("
                          " folder TEXT NOT NULL, uid INTEGER NOT NULL,"
                          " PRIMARY KEY(folder, uid))"));

    // The journal: every change the server has still to be told about. Created
    // here rather than deferred behind the modal because it is two cheap
    // statements and everything else has to be able to read it — the first
    // mutation may happen before a migration queued behind the modal has run.
    //
    // AUTOINCREMENT, not a bare rowid. SQLite reuses rowids after a delete, so
    // a plain INTEGER PRIMARY KEY could hand a newly appended op an id lower
    // than one already waiting, silently reordering the queue. Replay order is
    // the correctness property of the whole design.
    //
    // The lists are \x1f-joined rather than JSON: the cache already joins an
    // account key to a mailbox with the unit separator (scopedIn), no mailbox
    // or backend id can contain it, and it does not make the cache depend on
    // SQLite's JSON1 extension being compiled in.
    q.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS journal ("
                          " id INTEGER PRIMARY KEY AUTOINCREMENT,"
                          " account TEXT NOT NULL,"
                          " op TEXT NOT NULL,"
                          " folder TEXT NOT NULL,"
                          " remote_ids TEXT DEFAULT '',"
                          // The same messages named the cache's way. The server
                          // is told about remote_ids; rolling the change back
                          // has to find the local rows, and only the uid can do
                          // that. Two names for one thing, because the two sides
                          // of a provisional change genuinely use two.
                          " uids TEXT DEFAULT '',"
                          " target TEXT DEFAULT '',"
                          " flags_add TEXT DEFAULT '',"
                          " flags_del TEXT DEFAULT '',"
                          " queued_at INTEGER NOT NULL,"
                          " tries INTEGER NOT NULL DEFAULT 0,"
                          " last_error TEXT DEFAULT '',"
                          " retired INTEGER NOT NULL DEFAULT 0)"));
    // Replay reads "this account's live ops in id order" and the sync asks
    // "does this folder have any"; both are this index.
    q.exec(QStringLiteral("CREATE INDEX IF NOT EXISTS idx_journal_account"
                          " ON journal(account, retired, id)"));
    // The outbox: sends the server has still to be handed. AUTOINCREMENT for
    // the same reason as the journal — id is the send order, and a reused id
    // would reorder the queue. The wire is one blob on purpose; see the
    // header. "sender" rather than the roadmap's "from", which is an SQL
    // keyword.
    q.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS outbox ("
                          " id INTEGER PRIMARY KEY AUTOINCREMENT,"
                          " account TEXT NOT NULL,"
                          " wire BLOB NOT NULL,"
                          " envelope TEXT NOT NULL,"
                          " sender TEXT NOT NULL,"
                          " subject TEXT DEFAULT '',"
                          " created INTEGER NOT NULL,"
                          " attempts INTEGER NOT NULL DEFAULT 0,"
                          " last_error TEXT DEFAULT '',"
                          " next_try INTEGER NOT NULL DEFAULT 0,"
                          " state INTEGER NOT NULL DEFAULT 0,"
                          " encrypted INTEGER NOT NULL DEFAULT 0,"
                          " has_attachments INTEGER NOT NULL DEFAULT 0,"
                          " batch INTEGER NOT NULL DEFAULT 0,"
                          " batch_total INTEGER NOT NULL DEFAULT 0)"));
    // The drain reads "this account's queued rows in id order" and the badge
    // asks how many rows there are at all; both are this index.
    q.exec(QStringLiteral("CREATE INDEX IF NOT EXISTS idx_outbox_account"
                          " ON outbox(account, state, id)"));
    return true;
}

void MailStore::refreshFtsRebuildNeeded()
{
    if (!m_ftsAvailable)
        return;
    QSqlQuery schema(m_db);
    if (schema.exec(QStringLiteral(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'fts'"))
        && schema.next()) {
        m_ftsRebuildNeeded =
            !schema.value(0).toString().contains(QLatin1String("remove_diacritics 2"));
    }
}

// --- deferred one-time migrations ------------------------------------------

QList<MailStore::Migration> MailStore::pendingMigrations(const QString &account) const
{
    QList<Migration> out;
    if (!m_db.isOpen())
        return out;

    // Ordered by what the user notices first, with one exception: the legacy
    // adoption goes before everything, because until it has run this account's
    // cached mail is under folder keys nothing else here matches.
    //
    // Skipped for a local archive (empty \a account): its key was born after
    // that migration and must not adopt another account's leftovers.
    if (!account.isEmpty() && !migrationDone(m_db, QStringLiteral("legacy_adopt1"))) {
        out.append({QStringLiteral("legacy_adopt1"),
                    tr("Claiming cached mail for this account")});
    }
    if (!migrationDone(m_db, QStringLiteral("ghost_sweep1")))
        out.append({QStringLiteral("ghost_sweep1"), tr("Removing unreadable cached rows")});
    if (!migrationDone(m_db, QStringLiteral("raw_refetch_29"))) {
        out.append({QStringLiteral("raw_refetch_29"),
                    tr("Clearing signature checks made against re-assembled mail")});
    }
    if (!migrationDone(m_db, QStringLiteral("body_msgid_heal1"))) {
        out.append({QStringLiteral("body_msgid_heal1"),
                    tr("Checking cached mail is filed under the right message")});
    }
    // Both FTS steps are pointless without an index to migrate, and their flags
    // must stay unset so they run if FTS5 turns up on a later start.
    if (m_ftsAvailable) {
        if (!migrationDone(m_db, QStringLiteral("fts_rowid")))
            out.append({QStringLiteral("fts_rowid"), tr("Re-keying the search index")});
        if (!migrationDone(m_db, QStringLiteral("fts_rebuild1")))
            out.append({QStringLiteral("fts_rebuild1"), tr("Repairing the search index")});
    }
    if (!migrationDone(m_db, QStringLiteral("attach_backfill")))
        out.append({QStringLiteral("attach_backfill"), tr("Finding attachments in cached mail")});
    // Last, because everything works without it: the list indexes of a cache
    // written before soft delete existed are unfiltered, and the queries that
    // now say "AND soft_deleted = 0" still use them, just with a row check on
    // top. Rebuilding them as partial indexes takes a pass over `messages`,
    // which is precisely why it is not done in open().
    if (!migrationDone(m_db, QStringLiteral("softdelete_index1"))) {
        out.append({QStringLiteral("softdelete_index1"),
                    tr("Rebuilding the message list index")});
    }
    // Also last, and also invisible in the list until it matters: seeding the
    // junk-content corpus from mail already filed as spam. Runs fine after
    // everything above; before legacy_adopt1 it would merely see fewer junk
    // folders, which the ordering rules out anyway.
    if (!migrationDone(m_db, QStringLiteral("junk_hash1"))) {
        out.append({QStringLiteral("junk_hash1"),
                    tr("Learning the mail already in your spam folders")});
    }
    // The same walk again for the sentence fingerprints, on a cache that was
    // seeded before they existed. Its own flag, so a cache that has done
    // junk_hash1 still gets this one.
    if (!migrationDone(m_db, QStringLiteral("junk_parts1"))) {
        out.append({QStringLiteral("junk_parts1"),
                    tr("Learning the wording of the mail in your spam folders")});
    }
    return out;
}

void MailStore::runMigration(QSqlDatabase &db, const Migration &step, const QString &account,
                             const std::function<void(int)> &progress,
                             const std::function<bool()> &cancelled,
                             const std::function<QString(const QByteArray &)> &bodyHash,
                             const std::function<QStringList(const QByteArray &)> &bodyParts)
{
    // Every step below works in chunks against a total counted up front, even
    // where one statement would have done the job. Two reasons, and the modal
    // is both of them: a single UPDATE over a multi-gigabyte table reports
    // nothing until it returns, so the user is shown a bar that cannot move and
    // no idea how long to wait; and it holds the write lock for its whole run,
    // where a chunk loop yields between slices.
    //
    // The price is that a step is no longer one transaction. That costs nothing
    // here because each chunk matches only rows it has not already changed, so
    // an interrupted run leaves consistent rows behind and simply repeats: the
    // flag is set at the end or not at all.

    // Logs the step's outcome however it leaves — every branch below returns
    // early, and the interesting cases (cancelled, failed) are exactly the ones
    // that would otherwise slip out silently. The flag is the ground truth for
    // "did it finish", so the destructor asks the cache rather than trusting a
    // bool somebody has to remember to set.
    struct StepLog {
        ~StepLog()
        {
            const bool complete = migrationDone(db, flag);
            qCInfo(logMigrate).nospace()
                << "migration " << flag << (complete ? ": done" : ": STOPPED, resumes next start")
                << ", " << rows << " rows, " << timer.elapsed() << " ms";
        }
        const QSqlDatabase &db;
        QString flag;
        qint64 rows = 0; ///< what it set out to change, counted before starting
        QElapsedTimer timer;
    } log{db, step.flag, 0, {}};
    log.timer.start();
    qCInfo(logMigrate) << "migration" << step.flag << "starting";

    if (step.flag == QLatin1String("legacy_adopt1")) {
        // Global folder list -> this account's per-account list, then the
        // unscoped message/body/index rows get this account's key as a prefix.
        QSqlQuery q(db);
        q.prepare(QStringLiteral(
            "INSERT OR IGNORE INTO account_folders (account, mailbox, sortkey, uidvalidity)"
            " SELECT ?, mailbox, sortkey, uidvalidity FROM folders"));
        q.addBindValue(account);
        q.exec();
        q.exec(QStringLiteral("DELETE FROM folders"));

        QStringList tables{QStringLiteral("messages"), QStringLiteral("bodies")};
        if (tableExists(db, QStringLiteral("fts")))
            tables.append(QStringLiteral("fts"));

        const QString unscoped = QStringLiteral(" WHERE instr(folder, char(31)) = 0");
        qint64 total = 0;
        for (const QString &table : std::as_const(tables))
            total += countOf(db, QStringLiteral("SELECT COUNT(*) FROM %1%2").arg(table, unscoped));
        log.rows = total;
        if (total == 0) {
            markMigrationDone(db, step.flag);
            return;
        }

        // The prefix is what stops a row matching, so each pass takes rows the
        // last one left — no cursor, and a repeat run finds only what is left.
        const QString prefix = account + QChar(0x1f);
        qint64 done = 0;
        for (const QString &table : std::as_const(tables)) {
            // Unlike the synchronous version this replaced, the adoption no
            // longer runs before the account can connect: the sync may have
            // written a scoped row for a message whose unscoped twin is still
            // waiting here — in the half-second before the pause lands, or in
            // a session an earlier run was interrupted under. Renaming the
            // twin would then collide with the (folder, uid) primary key,
            // aborting the whole UPDATE — and since the scoped row is not
            // going anywhere, aborting it on every future launch too. Each
            // slice therefore clears duplicates first, dropping the unscoped
            // copy: the scoped one was synced moments ago and is the fresher
            // of the two. fts has no unique constraint, so no such pass.
            const bool hasKey = table != QLatin1String("fts");
            const bool ok = runInChunks([&] {
                if (hasKey) {
                    QSqlQuery dup(db);
                    dup.prepare(
                        QStringLiteral(
                            "DELETE FROM %1 WHERE rowid IN (SELECT t.rowid FROM %1 t"
                            " WHERE instr(t.folder, char(31)) = 0 AND EXISTS"
                            "  (SELECT 1 FROM %1 s WHERE s.folder = ? || t.folder"
                            "   AND s.uid = t.uid) LIMIT ?)")
                            .arg(table));
                    dup.addBindValue(prefix);
                    dup.addBindValue(kMigrationChunk);
                    if (!dup.exec())
                        return -1;
                    // The whole slice, so the rename below never runs while a
                    // duplicate could still be hiding past the LIMIT.
                    if (const int removed = dup.numRowsAffected(); removed > 0)
                        return removed;
                }
                QSqlQuery upd(db);
                upd.prepare(QStringLiteral("UPDATE %1 SET folder = ? || folder"
                                           " WHERE rowid IN (SELECT rowid FROM %1%2 LIMIT ?)")
                                .arg(table, unscoped));
                upd.addBindValue(prefix);
                upd.addBindValue(kMigrationChunk);
                if (!upd.exec())
                    return -1;
                return upd.numRowsAffected();
            }, total, done, progress, cancelled);
            if (!ok)
                return; // cancelled or failed: the flag stays unset
        }
        markMigrationDone(db, step.flag);
        return;
    }

    if (step.flag == QLatin1String("ghost_sweep1")) {
        // Rows cached by earlier versions with no uid, or with no content at
        // all ("(no subject), 1970"), which can never be opened. Neither
        // predicate is indexable, hence a full pass - once, since no current
        // code writes them.
        const QString ghosts = QStringLiteral(
            " WHERE uid <= 0 OR (IFNULL(subject,'') = '' AND IFNULL(sender,'') = ''"
            "  AND IFNULL(date,0) <= 0)");
        qint64 total = countOf(db, QStringLiteral("SELECT COUNT(*) FROM messages") + ghosts)
            + countOf(db, QStringLiteral("SELECT COUNT(*) FROM bodies WHERE uid <= 0"));
        log.rows = total;
        if (total == 0) {
            markMigrationDone(db, step.flag);
            return;
        }
        qint64 done = 0;
        if (!runInChunks([&] {
                return deleteChunk(db, QStringLiteral("messages"), ghosts);
            }, total, done, progress, cancelled)) {
            return;
        }
        if (!runInChunks([&] {
                return deleteChunk(db, QStringLiteral("bodies"),
                                   QStringLiteral(" WHERE uid <= 0"));
            }, total, done, progress, cancelled)) {
            return;
        }
        markMigrationDone(db, step.flag);
        return;
    }

    if (step.flag == QLatin1String("raw_refetch_29")) {
        // Recent bodies go, so the backfill re-fetches them through the
        // octet-faithful path, and everything derived from them is cleared so
        // it re-derives on open. See the note in open().
        const QString recent = QStringLiteral(
            " folder NOT LIKE 'import:%' AND date >= strftime('%s','now','-30 days')");
        const QString staleBodies = QStringLiteral(
            " WHERE rowid IN (SELECT b.rowid FROM bodies b JOIN messages m"
            "  ON m.folder = b.folder AND m.uid = b.uid"
            "  WHERE b.folder NOT LIKE 'import:%'"
            "   AND m.date >= strftime('%s','now','-30 days'))");
        // The verdict columns are what stops a message matching the second
        // pass, so it too shrinks its own work and needs no cursor.
        const QString unclearedVerdicts = QStringLiteral(" WHERE") + recent
            + QStringLiteral(" AND (dkim <> '' OR dkim_detail <> ''"
                             " OR dkim_trusted <> 0 OR arc <> '' OR arc_sealer <> ''"
                             " OR arc_detail <> '' OR spam_score <> 0 OR spam_detail <> ''"
                             " OR spam_state NOT IN (0, 3, 4))");

        qint64 total = countOf(db, QStringLiteral("SELECT COUNT(*) FROM bodies") + staleBodies)
            + countOf(db, QStringLiteral("SELECT COUNT(*) FROM messages") + unclearedVerdicts);
        log.rows = total;
        if (total == 0) {
            markMigrationDone(db, step.flag);
            return;
        }
        qint64 done = 0;
        if (!runInChunks([&] {
                return deleteChunk(db, QStringLiteral("bodies"), staleBodies);
            }, total, done, progress, cancelled)) {
            return;
        }
        if (!runInChunks([&] {
                QSqlQuery upd(db);
                upd.prepare(QStringLiteral(
                    "UPDATE messages SET dkim = '', dkim_detail = '', dkim_trusted = 0,"
                    " arc = '', arc_sealer = '', arc_detail = '', spam_score = 0,"
                    " spam_detail = '',"
                    " spam_state = CASE WHEN spam_state >= 3 THEN spam_state ELSE 0 END"
                    " WHERE rowid IN (SELECT rowid FROM messages%1 LIMIT ?)")
                                .arg(unclearedVerdicts));
                upd.addBindValue(kMigrationChunk);
                if (!upd.exec())
                    return -1;
                return upd.numRowsAffected();
            }, total, done, progress, cancelled)) {
            return;
        }
        markMigrationDone(db, step.flag);
        return;
    }

    if (step.flag == QLatin1String("body_msgid_heal1")) {
        // A stale-row fetch in 3.3 could store a fetched body under the uid of
        // a *neighbouring* message: new arrivals re-sorted the list while the
        // fetch was in flight, and the delivery resolved its row again. The
        // header row is right; the body under it is some other message's, and
        // opening that row showed the wrong mail — from cache, forever. So:
        // any cached body whose own Message-ID is not its header row's is
        // dropped (the backfill re-fetches the real one), and the row's
        // derived verdicts are cleared the raw_refetch_29 way, because a spam
        // re-score or DKIM check made against the wrong body is worthless.
        const qint64 total = countOf(db, QStringLiteral(
            "SELECT COUNT(*) FROM bodies b JOIN messages m"
            " ON m.folder = b.folder AND m.uid = b.uid WHERE m.msgid <> ''"));
        log.rows = total;
        if (total == 0) {
            markMigrationDone(db, step.flag);
            return;
        }
        // The message's own Message-ID, folded onto the next line or not.
        // Only the header block is searched (it ends at the first blank line)
        // so an attached message/rfc822 can never answer for the message.
        static const QRegularExpression msgidRe(
            QStringLiteral("^message-id:[ \\t]*(?:\\r?\\n[ \\t]+)?<([^>\\s]+)>"),
            QRegularExpression::CaseInsensitiveOption
                | QRegularExpression::MultilineOption);
        qint64 cursor = 0;
        qint64 done = 0;
        qint64 healed = 0;
        const bool ok = runInChunks([&] {
            QSqlQuery scan(db);
            scan.prepare(QStringLiteral(
                "SELECT b.rowid, b.folder, b.uid, substr(b.raw, 1, 65536), m.msgid"
                " FROM bodies b JOIN messages m ON m.folder = b.folder AND m.uid = b.uid"
                " WHERE m.msgid <> '' AND b.rowid > ? ORDER BY b.rowid LIMIT ?"));
            scan.addBindValue(cursor);
            scan.addBindValue(kMigrationChunk);
            if (!scan.exec())
                return -1;
            struct Bad {
                QString folder;
                qint64 uid;
            };
            QList<Bad> bad;
            int seen = 0;
            while (scan.next()) {
                ++seen;
                cursor = scan.value(0).toLongLong();
                const QByteArray head = scan.value(3).toByteArray();
                int end = head.indexOf("\r\n\r\n");
                if (end < 0)
                    end = head.indexOf("\n\n");
                const QString text =
                    QString::fromLatin1(end > 0 ? head.left(end) : head);
                const auto m = msgidRe.match(text);
                // No Message-ID in the body's own headers is no verdict either
                // way — headerless stubs are ghost_sweep1's business, not ours.
                if (!m.hasMatch())
                    continue;
                if (m.captured(1) != scan.value(4).toString())
                    bad.append({scan.value(1).toString(), scan.value(2).toLongLong()});
            }
            if (seen == 0)
                return 0;
            if (!bad.isEmpty()) {
                db.transaction();
                for (const Bad &b : std::as_const(bad)) {
                    releasePartsOn(db, b.folder, {b.uid});
                    QSqlQuery del(db);
                    del.prepare(QStringLiteral(
                        "DELETE FROM bodies WHERE folder = ? AND uid = ?"));
                    del.addBindValue(b.folder);
                    del.addBindValue(b.uid);
                    del.exec();
                    QSqlQuery upd(db);
                    upd.prepare(QStringLiteral(
                        "UPDATE messages SET dkim = '', dkim_detail = '', dkim_trusted = 0,"
                        " arc = '', arc_sealer = '', arc_detail = '', spam_score = 0,"
                        " spam_detail = '',"
                        " spam_state = CASE WHEN spam_state >= 3 THEN spam_state ELSE 0 END"
                        " WHERE folder = ? AND uid = ?"));
                    upd.addBindValue(b.folder);
                    upd.addBindValue(b.uid);
                    upd.exec();
                    qCInfo(logMigrate).noquote()
                        << "body_msgid_heal1: dropped mis-filed body"
                        << b.folder.section(QChar(0x1f), -1) << b.uid;
                }
                db.commit();
                healed += bad.size();
            }
            return seen;
        }, total, done, progress, cancelled);
        if (ok) {
            qCInfo(logMigrate) << "body_msgid_heal1:" << healed
                               << "mis-filed cached bodies dropped";
            markMigrationDone(db, step.flag);
        }
        return;
    }

    if (step.flag == QLatin1String("fts_rowid")) {
        // Keys every fts row by its messages.rowid. folder/uid are UNINDEXED in
        // fts5, so per-message maintenance filtered on them was a full scan of
        // the whole index - O(index) CPU for EVERY header stored and body
        // cached. rowid lookups are O(1).
        //
        // The one step that must be a single transaction after all: it swaps
        // the index out from under every reader, and a half-copied fts_new
        // left behind by an interrupted run is not something a repeat could
        // tell from a complete one.
        const qint64 total = qMax<qint64>(1, countOf(db, QStringLiteral("SELECT COUNT(*) FROM fts")));
        log.rows = total;
        db.transaction();
        QSqlQuery mig(db);
        bool ok = mig.exec(QStringLiteral(
            "CREATE VIRTUAL TABLE fts_new USING fts5("
            " subject, sender, body, folder UNINDEXED, uid UNINDEXED,"
            " tokenize = \"unicode61 remove_diacritics 2\")"));
        qint64 cursor = 0;
        qint64 done = 0;
        ok = ok && runInChunks([&] {
            QSqlQuery copy(db);
            copy.prepare(QStringLiteral(
                "INSERT INTO fts_new (rowid, subject, sender, body, folder, uid)"
                " SELECT m.rowid, f.subject, f.sender, f.body, f.folder, f.uid"
                " FROM fts f JOIN messages m ON m.folder = f.folder AND m.uid = f.uid"
                " WHERE f.rowid > ? ORDER BY f.rowid LIMIT ?"));
            copy.addBindValue(cursor);
            copy.addBindValue(kMigrationChunk);
            if (!copy.exec())
                return -1;
            // Rows of the old index with no message behind them are dropped by
            // the join, so the number copied says neither how far this slice
            // reached nor how much of the index it got through — ask the index
            // itself for both.
            QSqlQuery reached(db);
            reached.prepare(QStringLiteral(
                "SELECT COUNT(*), IFNULL(MAX(rowid), 0) FROM"
                " (SELECT rowid FROM fts WHERE rowid > ? ORDER BY rowid LIMIT ?)"));
            reached.addBindValue(cursor);
            reached.addBindValue(kMigrationChunk);
            if (!reached.exec() || !reached.next())
                return -1;
            const int seen = reached.value(0).toInt();
            if (seen == 0)
                return 0;
            cursor = reached.value(1).toLongLong();
            return seen;
            // No yield: every slice here runs inside the one transaction
            // above, so the lock never drops between them and there is
            // nothing to hand over — see runInChunks.
        }, total, done, progress, cancelled, /* yield = */ false);
        ok = ok && mig.exec(QStringLiteral("DROP TABLE fts"));
        ok = ok && mig.exec(QStringLiteral("ALTER TABLE fts_new RENAME TO fts"));
        if (ok && db.commit()) {
            markMigrationDone(db, step.flag);
        } else {
            qWarning() << "mailstore: fts re-key failed, retrying next start:"
                       << mig.lastError().text();
            db.rollback();
        }
        return;
    }

    if (step.flag == QLatin1String("fts_rebuild1")) {
        // Self-healing: (re)creates the header rows for every message missing
        // from fts, and queues every cached body for background text
        // re-indexing. Both halves skip what they have already done, so an
        // interrupted run resumes rather than starting over.
        const QString missing = QStringLiteral(
            " WHERE NOT EXISTS (SELECT 1 FROM fts WHERE rowid = messages.rowid)");
        const QString unqueued = QStringLiteral(
            " WHERE NOT EXISTS (SELECT 1 FROM fts_pending p"
            "  WHERE p.folder = bodies.folder AND p.uid = bodies.uid)");
        qint64 total = countOf(db, QStringLiteral("SELECT COUNT(*) FROM messages") + missing)
            + countOf(db, QStringLiteral("SELECT COUNT(*) FROM bodies") + unqueued);
        log.rows = total;
        if (total == 0) {
            markMigrationDone(db, step.flag);
            return;
        }
        qint64 done = 0;
        if (!runInChunks([&] {
                QSqlQuery ins(db);
                ins.prepare(QStringLiteral(
                    "INSERT INTO fts (rowid, subject, sender, body, folder, uid)"
                    " SELECT rowid, IFNULL(subject, ''), IFNULL(sender, ''), '', folder, uid"
                    " FROM messages%1 LIMIT ?").arg(missing));
                ins.addBindValue(kMigrationChunk);
                if (!ins.exec())
                    return -1;
                return ins.numRowsAffected();
            }, total, done, progress, cancelled)) {
            return;
        }
        if (!runInChunks([&] {
                QSqlQuery ins(db);
                ins.prepare(QStringLiteral(
                    "INSERT OR IGNORE INTO fts_pending (folder, uid)"
                    " SELECT folder, uid FROM bodies%1 LIMIT ?").arg(unqueued));
                ins.addBindValue(kMigrationChunk);
                if (!ins.exec())
                    return -1;
                return ins.numRowsAffected();
            }, total, done, progress, cancelled)) {
            return;
        }
        markMigrationDone(db, step.flag);
        return;
    }

    if (step.flag == QLatin1String("attach_backfill")) {
        // Rows cached before the attach column existed get their flag
        // recomputed from the raw bodies already on disk. The only step that
        // reads blobs, and so the slowest of them by far: a cursor rather than
        // a self-shrinking predicate, because "has been looked at" is not
        // something the row records.
        const qint64 total = countOf(db, QStringLiteral("SELECT COUNT(*) FROM bodies"));
        log.rows = total;
        if (total == 0) {
            markMigrationDone(db, step.flag);
            return;
        }
        qint64 cursor = 0;
        qint64 done = 0;
        const bool ok = runInChunks([&] {
            QSqlQuery bodies(db);
            bodies.prepare(QStringLiteral(
                "SELECT rowid, folder, uid, raw FROM bodies WHERE rowid > ?"
                " ORDER BY rowid LIMIT ?"));
            bodies.addBindValue(cursor);
            bodies.addBindValue(kMigrationChunk);
            if (!bodies.exec())
                return -1;

            QList<QPair<QString, qint64>> withAttachments;
            int seen = 0;
            while (bodies.next()) {
                ++seen;
                cursor = bodies.value(0).toLongLong();
                const QByteArray raw = bodies.value(3).toByteArray();
                const int crlf = raw.indexOf("\r\n\r\n");
                const int headEnd = crlf >= 0 ? crlf : raw.indexOf("\n\n");
                if (headIndicatesAttachment(headEnd > 0 ? raw.left(headEnd) : raw)) {
                    withAttachments.append(
                        {bodies.value(1).toString(), bodies.value(2).toLongLong()});
                }
            }
            if (seen == 0)
                return 0;
            if (!withAttachments.isEmpty()) {
                db.transaction();
                QSqlQuery upd(db);
                upd.prepare(QStringLiteral(
                    "UPDATE messages SET attach = 1 WHERE folder = ? AND uid = ?"));
                for (const auto &row : std::as_const(withAttachments)) {
                    upd.addBindValue(row.first);
                    upd.addBindValue(row.second);
                    upd.exec();
                }
                db.commit();
            }
            return seen;
        }, total, done, progress, cancelled);
        if (ok)
            markMigrationDone(db, step.flag);
        return;
    }

    if (step.flag == QLatin1String("junk_hash1") || step.flag == QLatin1String("junk_parts1")) {
        // junk_parts1 is the same walk for the sentence fingerprints of the
        // near-duplicate rule (SpamHeuristics::contentParts()): same folders,
        // same cursor, a different table and several rows per body.
        const bool parts = step.flag == QLatin1String("junk_parts1");
        // One-time seed for the junk-content-match rule: every body already
        // sitting in a junk-named folder gets its plain text fingerprinted
        // into junk_content_hashes, so the rule knows the spam the user filed
        // before the rule existed. Junk-ness is the shared name heuristic —
        // the server's \Junk answer is not in the cache, and these are every
        // account's folders, not just the open one's. Like attach_backfill
        // this reads blobs by cursor; unlike it, each blob is fully parsed,
        // which is what \a bodyHash is for.
        if (parts ? !bodyParts : !bodyHash) {
            // No parser, no backfill — leave the flag unset so a launch that
            // has one (any real client) picks it up, rather than latching the
            // step done with nothing learned.
            return;
        }
        QStringList junk;
        QSqlQuery folders(db);
        folders.exec(QStringLiteral("SELECT DISTINCT folder FROM bodies"));
        while (folders.next()) {
            const QString key = folders.value(0).toString();
            if (SpamHeuristics::folderNameLooksJunk(key.section(QChar(0x1f), -1)))
                junk.append(key);
        }
        qint64 total = 0;
        for (const QString &f : std::as_const(junk)) {
            QSqlQuery n(db);
            n.prepare(QStringLiteral("SELECT COUNT(*) FROM bodies WHERE folder = ?"));
            n.addBindValue(f);
            if (n.exec() && n.next())
                total += n.value(0).toLongLong();
        }
        log.rows = total;
        if (total == 0) {
            markMigrationDone(db, step.flag);
            return;
        }
        qint64 done = 0;
        bool stopped = false;
        for (const QString &f : std::as_const(junk)) {
            qint64 cursor = 0;
            const bool ok = runInChunks([&] {
                QSqlQuery bodies(db);
                bodies.prepare(QStringLiteral(
                    "SELECT uid, raw FROM bodies WHERE folder = ? AND uid > ?"
                    " ORDER BY uid LIMIT ?"));
                bodies.addBindValue(f);
                bodies.addBindValue(cursor);
                bodies.addBindValue(kMigrationChunk);
                if (!bodies.exec())
                    return -1;
                QStringList hashes;
                int seen = 0;
                while (bodies.next()) {
                    ++seen;
                    cursor = bodies.value(0).toLongLong();
                    const QByteArray raw = bodies.value(1).toByteArray();
                    if (parts) {
                        hashes += bodyParts(raw);
                    } else if (const QString h = bodyHash(raw); !h.isEmpty()) {
                        hashes.append(h);
                    }
                }
                if (seen == 0)
                    return 0;
                if (!hashes.isEmpty()) {
                    db.transaction();
                    QSqlQuery ins(db);
                    ins.prepare(parts
                        ? QStringLiteral("INSERT OR IGNORE INTO junk_content_parts"
                                         " (hash, added) VALUES (?, ?)")
                        : QStringLiteral("INSERT OR IGNORE INTO junk_content_hashes"
                                         " (hash, added) VALUES (?, ?)"));
                    const qint64 now = QDateTime::currentSecsSinceEpoch();
                    for (const QString &h : std::as_const(hashes)) {
                        ins.addBindValue(h);
                        ins.addBindValue(now);
                        ins.exec();
                    }
                    db.commit();
                }
                return seen;
            }, total, done, progress, cancelled);
            if (!ok) {
                // Cancelled or failed: the flag stays unset and the whole seed
                // repeats next launch — INSERT OR IGNORE makes the repeat free.
                stopped = true;
                break;
            }
        }
        if (!stopped)
            markMigrationDone(db, step.flag);
        return;
    }

    if (step.flag == QLatin1String("softdelete_index1")) {
        // The one step here that cannot be chunked: SQLite builds an index in
        // one statement or not at all. It is also the one that does not need
        // to be — CREATE INDEX sorts the table it reads rather than walking it
        // row by row, so the cost is a fraction of the sweeps above, and the
        // modal simply leaves the bar indeterminate.
        //
        // Idempotent because each pair is dropped and recreated together: an
        // interrupted run leaves either the old index or the new one, and the
        // reads work against both. Only the flag at the end says it is done.
        log.rows = countOf(db, QStringLiteral("SELECT COUNT(*) FROM messages"));
        struct PartialIndex {
            const char *name;
            const char *columns;
            const char *predicate;
        };
        static constexpr PartialIndex kIndexes[] = {
            {"idx_messages_date", "folder, date DESC, uid DESC", "soft_deleted = 0"},
            {"idx_messages_color", "folder, color, date DESC, uid DESC", "soft_deleted = 0"},
            // idx_messages_unseen is deliberately not here. It is built lazily
            // by unreadCountsOn() on a worker connection under its own flag,
            // and rebuilding it from two places is how one of them ends up
            // dropping an index the other believes it has created.
        };
        QSqlQuery q(db);
        for (const PartialIndex &idx : kIndexes) {
            if (cancelled())
                return;
            const QString name = QString::fromLatin1(idx.name);
            q.exec(QStringLiteral("DROP INDEX IF EXISTS %1").arg(name));
            if (!q.exec(QStringLiteral("CREATE INDEX IF NOT EXISTS %1 ON messages(%2) WHERE %3")
                            .arg(name, QLatin1String(idx.columns),
                                 QLatin1String(idx.predicate)))) {
                qCWarning(logMigrate) << "index rebuild failed:" << q.lastError().text();
                return; // the flag stays unset; the next start tries again
            }
        }
        markMigrationDone(db, step.flag);
        return;
    }

    qWarning() << "mailstore: unknown migration" << step.flag;
}

void MailStore::setAccountKey(const QString &key)
{
    m_accountKey = key;
    // The TLD profile describes one account's outgoing mail; keeping it across
    // a switch would score the new account's inbox against the old one's habits.
    m_tldProfileAt = 0;
}

QString MailStore::scoped(const QString &folder) const
{
    return scopedIn(m_accountKey, folder);
}

QString MailStore::scopedIn(const QString &account, const QString &folder)
{
    if (account.isEmpty())
        return folder;
    return account + QChar(0x1f) + folder;
}

QStringList MailStore::cachedFolders(const QString &account)
{
    QStringList out;
    if (!m_db.isOpen())
        return out;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral(
        "SELECT mailbox FROM account_folders WHERE account = ? ORDER BY sortkey"));
    q.addBindValue(account);
    if (q.exec()) {
        while (q.next())
            out.append(q.value(0).toString());
    }
    return out;
}

void MailStore::storeFolders(const QString &account, const QStringList &folders)
{
    if (!m_db.isOpen())
        return;
    m_db.transaction();
    QSqlQuery q(m_db);
    // Preserve each folder's cached UIDVALIDITY across the rewrite.
    QHash<QString, qint64> validity;
    q.prepare(QStringLiteral(
        "SELECT mailbox, uidvalidity FROM account_folders WHERE account = ?"));
    q.addBindValue(account);
    if (q.exec()) {
        while (q.next())
            validity.insert(q.value(0).toString(), q.value(1).toLongLong());
    }
    q.prepare(QStringLiteral("DELETE FROM account_folders WHERE account = ?"));
    q.addBindValue(account);
    q.exec();
    q.prepare(QStringLiteral("INSERT INTO account_folders"
                             " (account, mailbox, sortkey, uidvalidity) VALUES (?, ?, ?, ?)"));
    for (int i = 0; i < folders.size(); ++i) {
        q.addBindValue(account);
        q.addBindValue(folders.at(i));
        q.addBindValue(i);
        q.addBindValue(validity.value(folders.at(i), 0));
        q.exec();
    }
    m_db.commit();
}

namespace
{
std::function<bool(const QString &)> g_isJunkFolder;
}

void MailStore::setJunkFolderTest(std::function<bool(const QString &)> isJunk)
{
    g_isJunkFolder = std::move(isJunk);
}

/// Applies the junk-folder verdict to rows just read from the cache.
///
/// Everything in a junk folder is spam by definition, and most of what is in
/// one predates any scoring — filed by the server or by hand, with no stored
/// verdict at all. Done on the way out of the database rather than written
/// into it, so that moving a message out of junk stops it being marked
/// immediately instead of waiting for a write to catch up.
///
/// A verdict the user has settled (state 3, "not spam") is left alone, as is a
/// row that some rule already marked on its own evidence.
void applyJunkVerdict(QList<MessageListModel::Header> &rows, const QString &scopedFolder)
{
    if (rows.isEmpty() || !g_isJunkFolder)
        return;
    // The whole key, account part included: the cache holds every account's
    // rows, and whether a "Junk" folder means anything depends on whose it is
    // — an imported archive's does not. The predicate does the splitting.
    if (!g_isJunkFolder(scopedFolder))
        return;
    for (MessageListModel::Header &h : rows) {
        if (h.spamState >= MessageListModel::SpamExempt
            || h.spamScore >= SpamHeuristics::spamThreshold())
            continue;
        SpamHeuristics::Score s;
        s.verdict = SpamHeuristics::Verdict::Spam;
        s.total = SpamHeuristics::JunkFolderWeight;
        s.hits.append({QStringLiteral("junk-folder"), SpamHeuristics::JunkFolderWeight,
                       QStringLiteral("This message is in your Junk folder - you or your "
                                      "mail server put it there")});
        h.spamScore = s.total;
        h.spamState = 1;
        h.spamDetail = s.explanation();
    }
}

static QList<MessageListModel::Header> readHeaderRows(QSqlQuery &q)
{
    QList<MessageListModel::Header> out;
    if (!q.exec())
        return out;
    while (q.next()) {
        MessageListModel::Header h;
        h.uid = q.value(0).toLongLong();
        h.subject = q.value(1).toString();
        h.from = q.value(2).toString();
        h.date = QDateTime::fromSecsSinceEpoch(q.value(3).toLongLong());
        h.seen = q.value(4).toBool();
        h.suspicious = q.value(5).toBool();
        h.authInfo = q.value(6).toString();
        h.attachKind = q.value(7).toInt();
        h.colorLabel = q.value(8).toInt();
        h.crypto = q.value(9).toInt();
        h.spamScore = q.value(10).toInt();
        h.spamState = q.value(11).toInt();
        h.spamDetail = q.value(12).toString();
        h.remoteId = q.value(13).toString();
        h.to = q.value(14).toString();
        h.forwarded = q.value(15).toBool();
        h.attachCount = q.value(16).toInt();
        h.calendarCount = q.value(17).toInt();
        out.append(h);
    }
    return out;
}

QList<MessageListModel::Header> MailStore::cachedHeaders(const QString &folder, int limit)
{
    if (!m_db.isOpen())
        return {};
    SlowGuard guard("cachedHeaders");
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("SELECT uid, subject, sender, date, seen, suspicious, auth, attach,"
                             " color, crypto, spam_score, spam_state, spam_detail,"
                             " IFNULL(remote_id, CAST(uid AS TEXT)), IFNULL(recipients, ''),"
                             " forwarded, attach_n, ics_n"
                             " FROM messages WHERE folder = ? AND soft_deleted = 0"
                             " ORDER BY date DESC, uid DESC LIMIT ?"));
    q.addBindValue(scoped(folder));
    q.addBindValue(limit);
    QList<MessageListModel::Header> rows = readHeaderRows(q);
    applyJunkVerdict(rows, scoped(folder));
    return rows;
}

QList<MessageListModel::Header> MailStore::cachedHeadersByUids(const QString &folder,
                                                               const QList<qint64> &uids)
{
    return cachedHeadersByUidsOn(m_db, scoped(folder), uids);
}

QList<MessageListModel::Header> MailStore::cachedHeadersByUidsOn(QSqlDatabase &db,
                                                                 const QString &key,
                                                                 const QList<qint64> &uids)
{
    if (!db.isOpen() || uids.isEmpty())
        return {};
    QList<MessageListModel::Header> rows;
    // SQLite's bound-parameter limit is comfortably above a search answer's
    // 200, but chunk anyway: the cap is the caller's, not the store's.
    constexpr int chunk = 500;
    for (int at = 0; at < uids.size(); at += chunk) {
        const int n = qMin(chunk, int(uids.size()) - at);
        QString marks;
        for (int i = 0; i < n; ++i)
            marks += i ? QStringLiteral(",?") : QStringLiteral("?");
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT uid, subject, sender, date, seen, suspicious, auth, attach,"
                                 " color, crypto, spam_score, spam_state, spam_detail,"
                                 " IFNULL(remote_id, CAST(uid AS TEXT)), IFNULL(recipients, ''),"
                                 " forwarded, attach_n, ics_n"
                                 " FROM messages WHERE folder = ? AND soft_deleted = 0"
                                 " AND uid IN (") + marks + QLatin1Char(')'));
        q.addBindValue(key);
        for (int i = 0; i < n; ++i)
            q.addBindValue(uids.at(at + i));
        rows += readHeaderRows(q);
    }
    applyJunkVerdict(rows, key);
    return rows;
}

QList<MessageListModel::Header> MailStore::cachedHeadersBefore(const QString &folder,
                                                               qint64 dateSecs, qint64 uid,
                                                               int limit)
{
    if (!m_db.isOpen())
        return {};
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("SELECT uid, subject, sender, date, seen, suspicious, auth, attach,"
                             " color, crypto, spam_score, spam_state, spam_detail,"
                             " IFNULL(remote_id, CAST(uid AS TEXT)), IFNULL(recipients, ''),"
                             " forwarded, attach_n, ics_n"
                             " FROM messages WHERE folder = ? AND soft_deleted = 0"
                             " AND (date < ? OR (date = ? AND uid < ?))"
                             " ORDER BY date DESC, uid DESC LIMIT ?"));
    q.addBindValue(scoped(folder));
    q.addBindValue(dateSecs);
    q.addBindValue(dateSecs);
    q.addBindValue(uid);
    q.addBindValue(limit);
    QList<MessageListModel::Header> rows = readHeaderRows(q);
    applyJunkVerdict(rows, scoped(folder));
    return rows;
}

/// The sort key expressions behind MessageListModel::lessThan(), by column.
/// lower() is ASCII-only where the model case-folds in full, so around a page
/// boundary the two can disagree on a name starting with an accented capital.
/// The model re-sorts whatever arrives, so that only ever moves the boundary
/// of a page by a row or two — it cannot misorder one; at worst a row near the
/// boundary is fetched twice and deduped by uid.
static QString sortKeySql(int column)
{
    switch (MessageListModel::SortColumn(column)) {
    case MessageListModel::SortColumn::From:
        // Whichever name the column is showing — see primeKeys(). The two must
        // agree or a page boundary would sort by one field and the page's
        // contents by the other.
        return QStringLiteral("CASE WHEN IFNULL(recipients, '') = ''"
                              " THEN IFNULL(lower(sender), '') ELSE lower(recipients) END");
    case MessageListModel::SortColumn::Subject:
        return QStringLiteral("IFNULL(lower(subject), '')");
    case MessageListModel::SortColumn::Attachment:
        return QStringLiteral("(IFNULL(attach, 0) IN (1, 2))");
    default:
        return QStringLiteral("date");
    }
}

/// The anchor row's value of that key, as a bind value.
static QVariant sortKeyValue(int column, const MessageListModel::Header &h)
{
    switch (MessageListModel::SortColumn(column)) {
    case MessageListModel::SortColumn::From:
        return (h.to.isEmpty() ? h.from : h.to).toLower();
    case MessageListModel::SortColumn::Subject:
        return h.subject.toLower();
    case MessageListModel::SortColumn::Attachment:
        return int(MessageListModel::kindHasAttachment(h.attachKind));
    default:
        return h.date.isValid() ? h.date.toSecsSinceEpoch() : 0;
    }
}

QList<MessageListModel::Header> MailStore::sortedHeaders(const QString &folder, int column,
                                                         bool descending, int limit,
                                                         const MessageListModel::Header *after)
{
    SlowGuard guard("sortedHeaders");
    return sortedHeadersOn(m_db, scoped(folder), column, descending, limit, after);
}

QList<MessageListModel::Header> MailStore::sortedHeadersOn(QSqlDatabase &db,
                                                           const QString &scopedFolder,
                                                           int column, bool descending, int limit,
                                                           const MessageListModel::Header *after)
{
    if (!db.isOpen() || scopedFolder.isEmpty())
        return {};

    const bool byAttachment =
        MessageListModel::SortColumn(column) == MessageListModel::SortColumn::Attachment;
    const QString key = sortKeySql(column);
    const QLatin1String dir(descending ? " DESC" : " ASC");
    const QLatin1String rev(descending ? " ASC" : " DESC");
    // Ties break on uid exactly as lessThan() does, which makes the ordering
    // total: every row has one place, so "the next page" is well-defined.
    // Inside an attachment group the model orders chronologically *against*
    // the group direction, hence `rev` on the date there.
    QString order = QStringLiteral(" ORDER BY ") + key + dir;
    if (byAttachment)
        order += QStringLiteral(", date") + rev;
    order += QStringLiteral(", uid") + dir;

    // Keyset predicate: strictly after \a after in that total order.
    const QLatin1String cmp(descending ? "<" : ">");
    const QLatin1String cmpRev(descending ? ">" : "<");
    QString where;
    if (after) {
        if (byAttachment)
            where = QStringLiteral(" AND (%1 %2 ? OR (%1 = ? AND (date %3 ?"
                                   " OR (date = ? AND uid %2 ?))))")
                        .arg(key, cmp, cmpRev);
        else
            where = QStringLiteral(" AND (%1 %2 ? OR (%1 = ? AND uid %2 ?))").arg(key, cmp);
    }

    QSqlQuery q(db);
    q.prepare(QStringLiteral("SELECT uid, subject, sender, date, seen, suspicious, auth, attach,"
                             " color, crypto, spam_score, spam_state, spam_detail,"
                             " IFNULL(remote_id, CAST(uid AS TEXT)), IFNULL(recipients, ''),"
                             " forwarded, attach_n, ics_n"
                             " FROM messages WHERE folder = ? AND soft_deleted = 0")
              + where + order + QStringLiteral(" LIMIT ?"));
    q.addBindValue(scopedFolder);
    if (after) {
        const QVariant anchor = sortKeyValue(column, *after);
        q.addBindValue(anchor);
        q.addBindValue(anchor);
        if (byAttachment) {
            const qint64 date = after->date.isValid() ? after->date.toSecsSinceEpoch() : 0;
            q.addBindValue(date);
            q.addBindValue(date);
        }
        q.addBindValue(after->uid);
    }
    q.addBindValue(limit);
    QList<MessageListModel::Header> rows = readHeaderRows(q);
    applyJunkVerdict(rows, scopedFolder);
    return rows;
}

QList<MessageListModel::Header> MailStore::headersByColor(const QString &folder, int color,
                                                          int limit)
{
    if (!m_db.isOpen())
        return {};
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("SELECT uid, subject, sender, date, seen, suspicious, auth, attach,"
                             " color, crypto, spam_score, spam_state, spam_detail,"
                             " IFNULL(remote_id, CAST(uid AS TEXT)), IFNULL(recipients, ''),"
                             " forwarded, attach_n, ics_n"
                             " FROM messages WHERE folder = ? AND color = ?"
                             " AND soft_deleted = 0"
                             " ORDER BY date DESC, uid DESC LIMIT ?"));
    q.addBindValue(scoped(folder));
    q.addBindValue(color);
    q.addBindValue(limit);
    QList<MessageListModel::Header> rows = readHeaderRows(q);
    applyJunkVerdict(rows, scoped(folder));
    return rows;
}

int MailStore::cachedHeaderCount(const QString &folder)
{
    return cachedHeaderCountIn(m_accountKey, folder);
}

int MailStore::cachedHeaderCountIn(const QString &account, const QString &folder)
{
    if (!m_db.isOpen())
        return 0;
    QSqlQuery q(m_db);
    // The predicate matters more here than anywhere else: the all-folders
    // backfill decides whether a folder needs syncing at all by comparing this
    // with the server's message count (SyncEngine::applyFolderOpened). Counting
    // rows the user has already deleted would inflate it past the server's
    // figure and skip syncing the folder outright.
    q.prepare(QStringLiteral(
        "SELECT COUNT(*) FROM messages WHERE folder = ? AND soft_deleted = 0"));
    q.addBindValue(scopedIn(account, folder));
    return (q.exec() && q.next()) ? q.value(0).toInt() : 0;
}

qint64 MailStore::maxCachedUid(const QString &folder)
{
    return maxCachedUidIn(m_accountKey, folder);
}

qint64 MailStore::maxCachedUidIn(const QString &account, const QString &folder)
{
    if (!m_db.isOpen())
        return 0;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("SELECT MAX(uid) FROM messages WHERE folder = ?"));
    q.addBindValue(scopedIn(account, folder));
    return (q.exec() && q.next()) ? q.value(0).toLongLong() : 0;
}

void MailStore::storeHeaders(const QString &folder,
                             const QList<MessageListModel::Header> &headers)
{
    storeHeadersIn(m_accountKey, folder, headers);
}

void MailStore::storeHeadersIn(const QString &account, const QString &folder,
                               const QList<MessageListModel::Header> &headers)
{
    if (!m_db.isOpen())
        return;
    SlowGuard guard("storeHeaders");
    // The upsert takes the server's seen/forwarded verbatim, on the promise
    // that a folder owing the server a flag change is not synced. That holds
    // when a fetch is *issued*, not when it lands: a header window asked for a
    // moment before the user opened a message answers with the flag from
    // before the mark, and would undo it. So a row still named by a live flag
    // op keeps what the op says — the op is the newer truth until it lands.
    QHash<qint64, bool> seen;
    QHash<qint64, bool> forwarded;
    for (const JournalOp &op : journalOpsFor(account, folder)) {
        if (op.op != QLatin1String("flag") || op.folder != folder)
            continue;
        // In id order, so a later op on the same row wins, as it will on the
        // server.
        for (qint64 uid : op.uids) {
            if (op.flagsAdd.contains(QLatin1String("seen")))
                seen.insert(uid, true);
            else if (op.flagsDel.contains(QLatin1String("seen")))
                seen.insert(uid, false);
            if (op.flagsAdd.contains(QLatin1String("forwarded")))
                forwarded.insert(uid, true);
            else if (op.flagsDel.contains(QLatin1String("forwarded")))
                forwarded.insert(uid, false);
        }
    }
    if (seen.isEmpty() && forwarded.isEmpty()) {
        storeHeadersOn(m_db, scopedIn(account, folder), headers, m_ftsAvailable);
        return;
    }
    QList<MessageListModel::Header> held = headers;
    for (MessageListModel::Header &h : held) {
        h.seen = seen.value(h.uid, h.seen);
        h.forwarded = forwarded.value(h.uid, h.forwarded);
    }
    storeHeadersOn(m_db, scopedIn(account, folder), held, m_ftsAvailable);
}

void MailStore::storeHeadersOn(QSqlDatabase &db, const QString &scopedFolder,
                               const QList<MessageListModel::Header> &headers,
                               bool ftsAvailable)
{
    if (!db.isOpen() || headers.isEmpty())
        return;
    db.transaction();
    const QString key = scopedFolder;
    QSqlQuery q(db);
    // Header refreshes only know "has attachment or not" (attach 0/1); a
    // refined kind learned from the full body (2 = calendar invite, 3 = the
    // body has no attachment despite the head) survives.
    q.prepare(QStringLiteral(
        "INSERT INTO messages"
        " (folder, uid, subject, sender, date, seen, suspicious, auth, attach, msgid,"
        " crypto, spam_score, spam_state, spam_detail, remote_id, recipients, forwarded)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT(folder, uid) DO UPDATE SET"
        " subject = excluded.subject, sender = excluded.sender, date = excluded.date,"
        // Never overwrite a known Message-ID with an unknown one: a header
        // refresh that could not read it must not erase what a body gave us.
        " msgid = COALESCE(excluded.msgid, messages.msgid),"
        // The server's answer, plainly. This used to be
        // MAX(messages.seen, excluded.seen) — a hand-rolled guard from before
        // the journal existed, protecting a local read mark whose STORE had
        // never gone out. It only ever worked in one direction: it defended
        // "read" and let the server clobber "unread", and it was also why a
        // message read on another device kept its unread pill here for good.
        // The journal covers the case properly now — a folder with an
        // unreplayed op is not synced at all, so nothing can land on top of a
        // local change before it has been pushed. Two rules that disagreed
        // about the same thing are now one.
        " seen = excluded.seen,"
        // Same rule, and for the same reason: $Forwarded is the server's to
        // state, and a folder with an unreplayed flag op is not synced at all,
        // so a local mark cannot be clobbered before it has been pushed.
        " forwarded = excluded.forwarded,"
        // soft_deleted is deliberately absent from the column list above: a
        // merge must not resurrect a row the user has deleted but the server
        // has not been told about yet. Leaving it out of the INSERT defaults it
        // to 0 for genuinely new rows and leaves it untouched on conflict,
        // which is exactly both rules.
        " suspicious = excluded.suspicious, auth = excluded.auth,"
        " attach = CASE WHEN messages.attach > 1 AND excluded.attach = 1"
        " THEN messages.attach ELSE excluded.attach END,"
        // Same rule for crypto: a header refresh can only see the outer type,
        // so it must not undo "signed *and* encrypted" learned from the body.
        " crypto = CASE WHEN messages.crypto > excluded.crypto AND excluded.crypto > 0"
        " THEN messages.crypto ELSE excluded.crypto END,"
        // A header refresh only ever knows what the headers say, so it must not
        // undo a richer verdict: a score computed with the body (state 2), or a
        // sender the user has since cleared by hand (state 3), both outrank it.
        " spam_score = CASE WHEN messages.spam_state > excluded.spam_state"
        " THEN messages.spam_score ELSE excluded.spam_score END,"
        " spam_detail = CASE WHEN messages.spam_state > excluded.spam_state"
        " THEN messages.spam_detail ELSE excluded.spam_detail END,"
        " spam_state = MAX(messages.spam_state, excluded.spam_state),"
        // Same COALESCE rule as msgid: a producer that does not know the
        // backend id (the Thunderbird importer, an older cached row being
        // refreshed) must not erase one that is already recorded.
        " remote_id = COALESCE(excluded.remote_id, messages.remote_id),"
        // Same rule again: a producer that does not fill it (any folder that is
        // not Sent or Drafts) must not blank what is already recorded.
        // IFNULL, not a bare comparison: a producer that leaves the field
        // default-constructed binds SQL NULL, and NULL = '' is NULL, so the
        // CASE fell through and erased the stored value.
        " recipients = CASE WHEN IFNULL(excluded.recipients, '') = ''"
        " THEN messages.recipients ELSE excluded.recipients END"));
    QSqlQuery ins(db);
    if (ftsAvailable) {
        // Keyed by messages.rowid — an O(1) lookup. Never filter fts by its
        // UNINDEXED folder/uid columns here: that is a full-index scan.
        ins.prepare(QStringLiteral(
            "INSERT INTO fts (rowid, subject, sender, body, folder, uid)"
            " SELECT m.rowid, ?, ?, '', ?, ? FROM messages m"
            " WHERE m.folder = ? AND m.uid = ?"
            " AND NOT EXISTS (SELECT 1 FROM fts WHERE rowid = m.rowid)"));
    }
    // Familiarity counts messages, not sightings: storeHeaders runs again over
    // mail already cached on every refresh and rescore, so a blind increment
    // would let one much-refreshed folder invent a history the user never had.
    // The primary-key probe below is what makes it idempotent.
    QSqlQuery seenBefore(db);
    seenBefore.prepare(QStringLiteral(
        "SELECT 1 FROM messages WHERE folder = ? AND uid = ?"));
    QSqlQuery bumpOrg(db);
    bumpOrg.prepare(QStringLiteral(
        "INSERT INTO sender_domains (org, seen, first_seen, last_seen)"
        " VALUES (?, 1, ?, ?)"
        " ON CONFLICT(org) DO UPDATE SET"
        "  seen = seen + 1,"
        "  first_seen = MIN(first_seen, excluded.first_seen),"
        "  last_seen = MAX(last_seen, excluded.last_seen)"));

    for (const auto &h : headers) {
        seenBefore.addBindValue(key);
        seenBefore.addBindValue(h.uid);
        const bool isNew = !(seenBefore.exec() && seenBefore.next());
        seenBefore.finish();
        if (isNew) {
            const QString org =
                SpamHeuristics::organizationalDomainOf(SpamHeuristics::addressOf(h.from));
            const qint64 when = h.date.isValid() ? h.date.toSecsSinceEpoch() : 0;
            if (!org.isEmpty() && when > 0) {
                bumpOrg.addBindValue(org);
                bumpOrg.addBindValue(when);
                bumpOrg.addBindValue(when);
                bumpOrg.exec();
                bumpOrg.finish();
            }
        }

        q.addBindValue(key);
        q.addBindValue(h.uid);
        q.addBindValue(h.subject);
        q.addBindValue(h.from);
        q.addBindValue(h.date.toSecsSinceEpoch());
        q.addBindValue(h.seen ? 1 : 0);
        q.addBindValue(h.suspicious ? 1 : 0);
        q.addBindValue(h.authInfo);
        q.addBindValue(h.attachKind);
        q.addBindValue(h.msgid.isEmpty() ? QVariant(QMetaType(QMetaType::QString)) : h.msgid);
        q.addBindValue(h.crypto);
        q.addBindValue(h.spamScore);
        q.addBindValue(h.spamState);
        q.addBindValue(h.spamDetail);
        q.addBindValue(h.remoteId.isEmpty() ? QVariant(QMetaType(QMetaType::QString))
                                            : h.remoteId);
        q.addBindValue(h.to);
        q.addBindValue(h.forwarded ? 1 : 0);
        q.exec();
        if (ftsAvailable) {
            ins.addBindValue(h.subject);
            ins.addBindValue(h.from);
            ins.addBindValue(key);
            ins.addBindValue(h.uid);
            ins.addBindValue(key);
            ins.addBindValue(h.uid);
            ins.exec();
        }
    }
    db.commit();
}

void MailStore::setSpamVerdict(const QString &folder, qint64 uid, int score, int state,
                               const QString &detail)
{
    if (!m_db.isOpen())
        return;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("UPDATE messages SET spam_score = ?, spam_state = ?,"
                             " spam_detail = ? WHERE folder = ? AND uid = ?"));
    q.addBindValue(score);
    q.addBindValue(state);
    q.addBindValue(detail);
    q.addBindValue(scoped(folder));
    q.addBindValue(uid);
    q.exec();
}

QList<MailStore::RawRow> MailStore::rawsMissingRecipientsOn(QSqlDatabase &db,
                                                            const QString &scopedFolder,
                                                            int limit)
{
    QList<RawRow> out;
    if (!db.isOpen())
        return out;
    QSqlQuery q(db);
    q.prepare(QStringLiteral(
        "SELECT m.uid, b.raw FROM messages m JOIN bodies b"
        " ON b.folder = m.folder AND b.uid = m.uid"
        " WHERE m.folder = ? AND IFNULL(m.recipients, '') = ''"
        " AND b.raw IS NOT NULL AND length(b.raw) > 0"
        " ORDER BY m.date DESC LIMIT ?"));
    q.addBindValue(scopedFolder);
    q.addBindValue(limit);
    if (!q.exec())
        return out;
    while (q.next())
        out.append({q.value(0).toLongLong(), q.value(1).toByteArray()});
    return out;
}

QStringList MailStore::allCachedFolderKeysOn(QSqlDatabase &db)
{
    QStringList out;
    if (!db.isOpen())
        return out;
    QSqlQuery q(db);
    if (!q.exec(QStringLiteral("SELECT DISTINCT folder FROM messages")))
        return out;
    while (q.next())
        out.append(q.value(0).toString());
    return out;
}

int MailStore::missingRecipientCountOn(QSqlDatabase &db, const QString &scopedFolder)
{
    if (!db.isOpen())
        return 0;
    QSqlQuery q(db);
    q.prepare(QStringLiteral(
        "SELECT COUNT(*) FROM messages m JOIN bodies b"
        " ON b.folder = m.folder AND b.uid = m.uid"
        " WHERE m.folder = ? AND IFNULL(m.recipients, '') = ''"
        " AND b.raw IS NOT NULL AND length(b.raw) > 0"));
    q.addBindValue(scopedFolder);
    return (q.exec() && q.next()) ? q.value(0).toInt() : 0;
}

void MailStore::setRecipientsBatchOn(QSqlDatabase &db, const QString &scopedFolder,
                                    const QHash<qint64, QString> &byUid)
{
    if (!db.isOpen() || byUid.isEmpty())
        return;
    db.transaction();
    QSqlQuery q(db);
    q.prepare(QStringLiteral("UPDATE messages SET recipients = ?"
                             " WHERE folder = ? AND uid = ?"));
    const QString key = scopedFolder;
    for (auto it = byUid.cbegin(); it != byUid.cend(); ++it) {
        // A message genuinely addressed to nobody (a Bcc-only send) would be
        // re-read on every pass otherwise, so it is marked done with a space
        // rather than left empty. The list trims it back to nothing.
        q.addBindValue(it.value().isEmpty() ? QStringLiteral(" ") : it.value());
        q.addBindValue(key);
        q.addBindValue(it.key());
        q.exec();
    }
    db.commit();
}

int MailStore::spamStateOf(const QString &folder, qint64 uid)
{
    if (!m_db.isOpen())
        return 0;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("SELECT spam_state FROM messages WHERE folder = ? AND uid = ?"));
    q.addBindValue(scoped(folder));
    q.addBindValue(uid);
    if (!q.exec() || !q.next())
        return 0;
    return q.value(0).toInt();
}

void MailStore::setAttachKind(const QString &folder, qint64 uid, int kind)
{
    if (!m_db.isOpen())
        return;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("UPDATE messages SET attach = ? WHERE folder = ? AND uid = ?"));
    q.addBindValue(kind);
    q.addBindValue(scoped(folder));
    q.addBindValue(uid);
    q.exec();
}

int MailStore::spamScoreOf(const QString &folder, qint64 uid)
{
    if (!m_db.isOpen())
        return 0;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("SELECT spam_score FROM messages WHERE folder = ? AND uid = ?"));
    q.addBindValue(scoped(folder));
    q.addBindValue(uid);
    return (q.exec() && q.next()) ? q.value(0).toInt() : 0;
}

void MailStore::setAttachCounts(const QString &folder, qint64 uid, int files, int calendars)
{
    if (!m_db.isOpen())
        return;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral(
        "UPDATE messages SET attach_n = ?, ics_n = ? WHERE folder = ? AND uid = ?"));
    q.addBindValue(files);
    q.addBindValue(calendars);
    q.addBindValue(scoped(folder));
    q.addBindValue(uid);
    q.exec();
}

void MailStore::setCrypto(const QString &folder, qint64 uid, int kind)
{
    if (!m_db.isOpen())
        return;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("UPDATE messages SET crypto = ? WHERE folder = ? AND uid = ?"));
    q.addBindValue(kind);
    q.addBindValue(scoped(folder));
    q.addBindValue(uid);
    q.exec();
}

void MailStore::setColorLabel(const QString &folder, qint64 uid, int color)
{
    if (!m_db.isOpen())
        return;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("UPDATE messages SET color = ? WHERE folder = ? AND uid = ?"));
    q.addBindValue(color);
    q.addBindValue(scoped(folder));
    q.addBindValue(uid);
    q.exec();
}

MailStore::AuthVerdict MailStore::authVerdict(const QString &folder, qint64 uid)
{
    AuthVerdict v;
    if (!m_db.isOpen())
        return v;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral(
        "SELECT dkim, dkim_detail, dkim_trusted, arc, arc_sealer, arc_detail"
        " FROM messages WHERE folder = ? AND uid = ?"));
    q.addBindValue(scoped(folder));
    q.addBindValue(uid);
    if (q.exec() && q.next()) {
        v.dkimStatus = q.value(0).toString();
        v.dkimDetail = q.value(1).toString();
        v.dkimTrusted = q.value(2).toBool();
        v.arcStatus = q.value(3).toString();
        v.arcSealer = q.value(4).toString();
        v.arcDetail = q.value(5).toString();
    }
    return v;
}

void MailStore::storeAuthVerdict(const QString &folder, qint64 uid, const AuthVerdict &v)
{
    if (!m_db.isOpen() || v.isEmpty())
        return;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral(
        "UPDATE messages SET dkim = ?, dkim_detail = ?, dkim_trusted = ?,"
        " arc = ?, arc_sealer = ?, arc_detail = ? WHERE folder = ? AND uid = ?"));
    q.addBindValue(v.dkimStatus);
    q.addBindValue(v.dkimDetail);
    q.addBindValue(v.dkimTrusted ? 1 : 0);
    q.addBindValue(v.arcStatus);
    q.addBindValue(v.arcSealer);
    q.addBindValue(v.arcDetail);
    q.addBindValue(scoped(folder));
    q.addBindValue(uid);
    q.exec();
}

QList<MailStore::AgedMessage> MailStore::messagesOlderThan(const QString &folder,
                                                           qint64 cutoffSecs)
{
    QList<AgedMessage> out;
    if (!m_db.isOpen() || folder.isEmpty())
        return out;
    QSqlQuery q(m_db);
    // date <= 0 is a message whose Date header was missing or unparseable —
    // the rows that show as 1970. Treated as old: a message that cannot say
    // when it was sent should not be able to sit in spam forever by saying
    // nothing.
    //
    // The remote id falls back to the uid in decimal, exactly as remoteIdFor()
    // does: that is what an IMAP backend expects, and what rows cached before
    // the remote_id column existed hold implicitly.
    q.prepare(QStringLiteral("SELECT uid, IFNULL(remote_id, CAST(uid AS TEXT)), IFNULL(recipients, '') FROM messages"
                             " WHERE folder = ? AND soft_deleted = 0"
                             " AND (date < ? OR date <= 0)"));
    q.addBindValue(scoped(folder));
    q.addBindValue(cutoffSecs);
    if (!q.exec())
        return out;
    while (q.next())
        out.append({q.value(0).toLongLong(), q.value(1).toString()});
    return out;
}

void MailStore::setUnseen(const QString &folder, qint64 uid)
{
    if (!m_db.isOpen())
        return;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("UPDATE messages SET seen = 0 WHERE folder = ? AND uid = ?"));
    q.addBindValue(scoped(folder));
    q.addBindValue(uid);
    q.exec();
}

QList<MailStore::AgedMessage> MailStore::unseenMessages(const QString &folder)
{
    QList<AgedMessage> out;
    if (!m_db.isOpen())
        return out;
    QSqlQuery q(m_db);
    // Same remote-id fallback as remoteIdFor(): rows cached before the
    // remote_id column existed carry the uid in decimal implicitly.
    q.prepare(QStringLiteral("SELECT uid, IFNULL(remote_id, CAST(uid AS TEXT)), IFNULL(recipients, '') FROM messages"
                             " WHERE folder = ? AND seen = 0 AND soft_deleted = 0"));
    q.addBindValue(scoped(folder));
    if (!q.exec())
        return out;
    while (q.next())
        out.append({q.value(0).toLongLong(), q.value(1).toString()});
    return out;
}

void MailStore::setFolderSeen(const QString &folder)
{
    if (!m_db.isOpen())
        return;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("UPDATE messages SET seen = 1"
                             " WHERE folder = ? AND seen = 0"));
    q.addBindValue(scoped(folder));
    q.exec();
}

void MailStore::setSeen(const QString &folder, qint64 uid)
{
    if (!m_db.isOpen())
        return;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("UPDATE messages SET seen = 1 WHERE folder = ? AND uid = ?"));
    q.addBindValue(scoped(folder));
    q.addBindValue(uid);
    q.exec();
}

bool MailStore::isForwarded(const QString &folder, qint64 uid)
{
    if (!m_db.isOpen())
        return false;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("SELECT forwarded FROM messages WHERE folder = ? AND uid = ?"));
    q.addBindValue(scoped(folder));
    q.addBindValue(uid);
    return q.exec() && q.next() && q.value(0).toBool();
}

void MailStore::setForwarded(const QString &folder, qint64 uid, bool forwarded)
{
    if (!m_db.isOpen())
        return;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("UPDATE messages SET forwarded = ? WHERE folder = ? AND uid = ?"));
    q.addBindValue(forwarded ? 1 : 0);
    q.addBindValue(scoped(folder));
    q.addBindValue(uid);
    q.exec();
}

int MailStore::clearUnseenIn(const QString &account, const QString &folder)
{
    if (!m_db.isOpen())
        return 0;
    // Small in practice, and indexed: idx_messages_unseen holds only the
    // unread rows, so a folder with no stale flags costs an empty index probe.
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("UPDATE messages SET seen = 1 WHERE folder = ? AND seen = 0"));
    q.addBindValue(scopedIn(account, folder));
    if (!q.exec())
        return 0;
    return q.numRowsAffected();
}

QList<qint64> MailStore::uidsWithoutBody(const QString &folder, int limit)
{
    QList<qint64> out;
    if (!m_db.isOpen())
        return out;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral(
        "SELECT m.uid FROM messages m"
        " LEFT JOIN bodies b ON b.folder = m.folder AND b.uid = m.uid"
        " LEFT JOIN body_skipped s ON s.folder = m.folder AND s.uid = m.uid"
        " WHERE m.folder = ? AND b.uid IS NULL AND s.uid IS NULL"
        " AND m.soft_deleted = 0"
        " ORDER BY m.date DESC, m.uid DESC LIMIT ?"));
    q.addBindValue(scoped(folder));
    q.addBindValue(limit);
    if (q.exec()) {
        while (q.next())
            out.append(q.value(0).toLongLong());
    }
    return out;
}

int MailStore::missingBodyCount(const QString &folder)
{
    if (!m_db.isOpen())
        return 0;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral(
        "SELECT COUNT(*) FROM messages m"
        " LEFT JOIN bodies b ON b.folder = m.folder AND b.uid = m.uid"
        " LEFT JOIN body_skipped s ON s.folder = m.folder AND s.uid = m.uid"
        " WHERE m.folder = ? AND b.uid IS NULL AND s.uid IS NULL"
        " AND m.soft_deleted = 0"));
    q.addBindValue(scoped(folder));
    return (q.exec() && q.next()) ? q.value(0).toInt() : 0;
}

void MailStore::skipBody(const QString &folder, qint64 uid, qint64 size)
{
    if (!m_db.isOpen())
        return;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral(
        "INSERT OR REPLACE INTO body_skipped (folder, uid, size) VALUES (?, ?, ?)"));
    q.addBindValue(scoped(folder));
    q.addBindValue(uid);
    q.addBindValue(size);
    q.exec();
}

int MailStore::unskipBodiesUpTo(qint64 maxSize)
{
    if (!m_db.isOpen())
        return 0;
    QSqlQuery q(m_db);
    // maxSize <= 0 means "no limit" — everything previously refused is fair
    // game again, so the backfill picks it up on its next pass.
    if (maxSize <= 0) {
        q.exec(QStringLiteral("DELETE FROM body_skipped"));
    } else {
        q.prepare(QStringLiteral("DELETE FROM body_skipped WHERE size <= ?"));
        q.addBindValue(maxSize);
        q.exec();
    }
    return q.numRowsAffected();
}

QString MailStore::remoteIdFor(const QString &folder, qint64 uid)
{
    if (!m_db.isOpen())
        return {};
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("SELECT IFNULL(remote_id, CAST(uid AS TEXT)), IFNULL(recipients, '') FROM messages"
                             " WHERE folder = ? AND uid = ?"));
    q.addBindValue(scoped(folder));
    q.addBindValue(uid);
    if (q.exec() && q.next())
        return q.value(0).toString();
    return {};
}

QByteArray MailStore::cachedBody(const QString &folder, qint64 uid)
{
    if (!m_db.isOpen())
        return {};
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("SELECT raw FROM bodies WHERE folder = ? AND uid = ?"));
    q.addBindValue(scoped(folder));
    q.addBindValue(uid);
    if (q.exec() && q.next())
        return q.value(0).toByteArray();
    return {};
}

QByteArray MailStore::cachedBodyOn(QSqlDatabase &db, const QString &scopedFolder, qint64 uid)
{
    if (!db.isOpen())
        return {};
    QSqlQuery q(db);
    q.prepare(QStringLiteral("SELECT raw FROM bodies WHERE folder = ? AND uid = ?"));
    q.addBindValue(scopedFolder);
    q.addBindValue(uid);
    if (q.exec() && q.next())
        return q.value(0).toByteArray();
    return {};
}

QStringList MailStore::cachedFoldersOn(QSqlDatabase &db, const QString &account)
{
    QStringList out;
    if (!db.isOpen() || account.isEmpty())
        return out;
    QSqlQuery q(db);
    q.prepare(QStringLiteral(
        "SELECT mailbox FROM account_folders WHERE account = ? ORDER BY sortkey"));
    q.addBindValue(account);
    if (q.exec()) {
        while (q.next())
            out.append(q.value(0).toString());
    }
    return out;
}

QHash<QString, int> MailStore::folderCountsOn(QSqlDatabase &db, const QString &account)
{
    QHash<QString, int> out;
    if (!db.isOpen() || account.isEmpty())
        return out;
    // A range on the scoped key rather than LIKE: the separator is \x1f, so
    // every folder of the account sorts between "account\x1f" and
    // "account\x20", and the (folder, …) index answers it without a scan of
    // every other account's rows.
    QSqlQuery q(db);
    q.prepare(QStringLiteral("SELECT folder, COUNT(*) FROM messages"
                             " WHERE folder >= ? AND folder < ? AND soft_deleted = 0"
                             " GROUP BY folder"));
    q.addBindValue(account + QChar(0x1f));
    q.addBindValue(account + QChar(0x20));
    if (!q.exec())
        return out;
    while (q.next())
        out.insert(q.value(0).toString().section(QChar(0x1f), 1), q.value(1).toInt());
    return out;
}

int MailStore::cryptoOn(QSqlDatabase &db, const QString &scopedFolder, qint64 uid)
{
    if (!db.isOpen())
        return 0;
    QSqlQuery q(db);
    q.prepare(QStringLiteral("SELECT crypto FROM messages WHERE folder = ? AND uid = ?"));
    q.addBindValue(scopedFolder);
    q.addBindValue(uid);
    return q.exec() && q.next() ? q.value(0).toInt() : 0;
}

bool MailStore::ftsAvailableOn(QSqlDatabase &db)
{
    if (!db.isOpen())
        return false;
    QSqlQuery q(db);
    return q.exec(QStringLiteral("SELECT 1 FROM sqlite_master WHERE name = 'fts'")) && q.next();
}

void MailStore::storeParts(const QString &folder, qint64 uid, const QList<PartRef> &parts)
{
    storePartsOn(m_db, scoped(folder), uid, parts);
}

void MailStore::storePartsOn(QSqlDatabase &db, const QString &key, qint64 uid,
                             const QList<PartRef> &parts)
{
    if (!db.isOpen() || parts.isEmpty())
        return;
    QSqlQuery att(db);
    // The payload row may already exist from another message referencing the
    // same bytes; only the reference count moves in that case.
    att.prepare(QStringLiteral(
        "INSERT INTO attachments (hash, size, stored, codec, refs, last_used)"
        " VALUES (?, ?, ?, ?, 1, ?)"
        " ON CONFLICT(hash) DO UPDATE SET refs = refs + 1, last_used = excluded.last_used"));
    QSqlQuery part(db);
    part.prepare(QStringLiteral(
        "INSERT OR REPLACE INTO message_parts"
        " (folder, uid, part_id, hash, filename, mime, encoding) VALUES (?, ?, ?, ?, ?, ?, ?)"));
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    for (const PartRef &p : parts) {
        att.addBindValue(p.hash);
        att.addBindValue(p.size);
        att.addBindValue(p.stored);
        att.addBindValue(p.codec);
        att.addBindValue(now);
        att.exec();
        part.addBindValue(key);
        part.addBindValue(uid);
        part.addBindValue(p.partId);
        part.addBindValue(p.hash);
        part.addBindValue(p.filename);
        part.addBindValue(p.mime);
        part.addBindValue(QString()); // encoding: payloads are stored decoded
        part.exec();
    }
}

QList<MailStore::PartRef> MailStore::partsFor(const QString &folder, qint64 uid)
{
    QList<PartRef> out;
    if (!m_db.isOpen())
        return out;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral(
        "SELECT p.part_id, p.hash, p.filename, p.mime, a.size, a.stored, a.codec"
        " FROM message_parts p LEFT JOIN attachments a ON a.hash = p.hash"
        " WHERE p.folder = ? AND p.uid = ?"));
    q.addBindValue(scoped(folder));
    q.addBindValue(uid);
    if (!q.exec())
        return out;
    while (q.next()) {
        PartRef p;
        p.partId = q.value(0).toString();
        p.hash = q.value(1).toString();
        p.filename = q.value(2).toString();
        p.mime = q.value(3).toString();
        p.size = q.value(4).toLongLong();
        p.stored = q.value(5).toLongLong();
        p.codec = q.value(6).toInt();
        out.append(p);
    }
    return out;
}

qint64 MailStore::releaseParts(const QString &scopedFolder, const QList<qint64> &uids)
{
    return releasePartsOn(m_db, scopedFolder, uids);
}

qint64 MailStore::releasePartsOn(QSqlDatabase &db, const QString &scopedFolder,
                                 const QList<qint64> &uids)
{
    if (!db.isOpen() || uids.isEmpty())
        return 0;
    QStringList uidList;
    uidList.reserve(uids.size());
    for (qint64 u : uids)
        uidList << QString::number(u);
    const QString uidIn = uidList.join(QLatin1Char(','));

    // Which payloads do these messages reference, and how many times?
    QHash<QString, int> releasing;
    {
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT hash FROM message_parts"
                                 " WHERE folder = ? AND uid IN (%1)")
                      .arg(uidIn));
        q.addBindValue(scopedFolder);
        if (q.exec()) {
            while (q.next())
                releasing[q.value(0).toString()] += 1;
        }
    }
    if (releasing.isEmpty())
        return 0;

    QSqlQuery del(db);
    del.prepare(QStringLiteral("DELETE FROM message_parts WHERE folder = ? AND uid IN (%1)")
                    .arg(uidIn));
    del.addBindValue(scopedFolder);
    del.exec();

    qint64 freed = 0;
    QSqlQuery dec(db);
    dec.prepare(QStringLiteral("UPDATE attachments SET refs = refs - ? WHERE hash = ?"));
    QSqlQuery look(db);
    look.prepare(QStringLiteral("SELECT refs, stored FROM attachments WHERE hash = ?"));
    QSqlQuery drop(db);
    drop.prepare(QStringLiteral("DELETE FROM attachments WHERE hash = ?"));
    for (auto it = releasing.cbegin(); it != releasing.cend(); ++it) {
        dec.addBindValue(it.value());
        dec.addBindValue(it.key());
        dec.exec();
        look.addBindValue(it.key());
        if (!look.exec() || !look.next())
            continue;
        if (look.value(0).toLongLong() > 0)
            continue; // still referenced by another message
        freed += look.value(1).toLongLong();
        drop.addBindValue(it.key());
        drop.exec();
        AttachmentStore::remove(it.key());
    }
    return freed;
}

qint64 MailStore::attachmentBytes()
{
    if (!m_db.isOpen())
        return 0;
    QSqlQuery q(m_db);
    if (!q.exec(QStringLiteral("SELECT IFNULL(SUM(stored), 0) FROM attachments")) || !q.next())
        return 0;
    return q.value(0).toLongLong();
}

bool MailStore::attachmentMigrationPending()
{
    return m_db.isOpen() && !migrationDone(m_db, QStringLiteral("attach_migrate1"));
}

int MailStore::migrateAttachmentsChunk(
    QSqlDatabase &db, qint64 &cursor, int limit, qint64 &bytesSaved,
    const std::function<QByteArray(const QByteArray &, QList<PartRef> *)> &splitFn)
{
    if (!db.isOpen() || limit <= 0)
        return 0;
    // Keyset pagination by rowid: OFFSET would re-walk the whole table on
    // every chunk, and rows are being rewritten underneath us as we go.
    struct Row {
        qint64 rowid;
        QString folder;
        qint64 uid;
        QByteArray raw;
    };
    QList<Row> rows;
    {
        QSqlQuery q(db);
        q.prepare(QStringLiteral(
            "SELECT rowid, folder, uid, raw FROM bodies WHERE rowid > ?"
            " ORDER BY rowid LIMIT ?"));
        q.addBindValue(cursor);
        q.addBindValue(limit);
        if (!q.exec())
            return 0;
        while (q.next())
            rows.append({q.value(0).toLongLong(), q.value(1).toString(),
                         q.value(2).toLongLong(), q.value(3).toByteArray()});
    }
    if (rows.isEmpty())
        return 0;

    db.transaction();
    QSqlQuery upd(db);
    upd.prepare(QStringLiteral("UPDATE bodies SET raw = ? WHERE rowid = ?"));
    for (const Row &row : rows) {
        cursor = row.rowid;
        QList<PartRef> parts;
        const QByteArray stub = splitFn(row.raw, &parts);
        if (parts.isEmpty())
            continue; // nothing big enough to lift out
        bytesSaved += row.raw.size() - stub.size();
        upd.addBindValue(stub);
        upd.addBindValue(row.rowid);
        upd.exec();
        storePartsOn(db, row.folder, row.uid, parts);
    }
    QSqlQuery cur(db);
    cur.prepare(QStringLiteral(
        "INSERT OR REPLACE INTO meta_values (key, value) VALUES ('attach_migrate_cursor', ?)"));
    cur.addBindValue(QString::number(cursor));
    cur.exec();
    if (!db.commit())
        db.rollback();
    return rows.size();
}

void MailStore::finishAttachmentMigration(QSqlDatabase &db)
{
    markMigrationDone(db, QStringLiteral("attach_migrate1"));
}

int MailStore::sweepOrphanAttachments()
{
    if (!m_db.isOpen())
        return 0;
    const QStringList onDisk = AttachmentStore::allHashes();
    if (onDisk.isEmpty())
        return 0;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("SELECT 1 FROM attachments WHERE hash = ?"));
    int removed = 0;
    for (const QString &hash : onDisk) {
        q.addBindValue(hash);
        if (q.exec() && q.next())
            continue; // known payload
        if (AttachmentStore::remove(hash))
            ++removed;
    }
    return removed;
}

QSqlDatabase MailStore::openWorkerConnection(const QString &name, bool readOnly)
{
    QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), name);
    db.setDatabaseName(QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)
                       + QStringLiteral("/mailove.db"));
    if (readOnly)
        db.setConnectOptions(QStringLiteral("QSQLITE_OPEN_READONLY"));
    if (!db.open()) {
        qWarning() << "mailstore: worker connection failed:" << db.lastError().text();
        return {};
    }
    QSqlQuery pragma(db);
    // Several connections write now; each must wait rather than fail.
    pragma.exec(QStringLiteral("PRAGMA busy_timeout=%1").arg(AdvancedConfig::i("db/busyTimeoutMs")));
    // synchronous is per-connection (WAL is per-file). Same NORMAL as the GUI
    // connection: a FULL commit here fsyncs while holding the write lock, and
    // the GUI thread is what ends up waiting on it.
    pragma.exec(QStringLiteral("PRAGMA synchronous=NORMAL"));
    return db;
}

void MailStore::writeBodiesOn(QSqlDatabase &db, const QList<BodyWrite> &batch)
{
    if (!db.isOpen() || batch.isEmpty())
        return;
    db.transaction();
    QSqlQuery body(db);
    body.prepare(QStringLiteral(
        "INSERT OR REPLACE INTO bodies (folder, uid, raw) VALUES (?, ?, ?)"));
    QSqlQuery del(db);
    del.prepare(QStringLiteral(
        "DELETE FROM fts WHERE rowid ="
        " (SELECT rowid FROM messages WHERE folder = ? AND uid = ?)"));
    QSqlQuery ins(db);
    ins.prepare(QStringLiteral(
        "INSERT INTO fts (rowid, subject, sender, body, folder, uid)"
        " SELECT rowid, subject, sender, ?, folder, uid FROM messages"
        " WHERE folder = ? AND uid = ?"));
    QSqlQuery done(db);
    done.prepare(QStringLiteral("DELETE FROM fts_pending WHERE folder = ? AND uid = ?"));
    for (const BodyWrite &w : batch) {
        body.addBindValue(w.scopedFolder);
        body.addBindValue(w.uid);
        body.addBindValue(w.raw);
        body.exec();
        del.addBindValue(w.scopedFolder);
        del.addBindValue(w.uid);
        del.exec();
        ins.addBindValue(w.indexText);
        ins.addBindValue(w.scopedFolder);
        ins.addBindValue(w.uid);
        ins.exec();
        done.addBindValue(w.scopedFolder);
        done.addBindValue(w.uid);
        done.exec();
        // Part rows share the stub's transaction: a payload file with no row
        // is recoverable (the orphan sweep deletes it), a row with no file is
        // not — the message would read back with an empty attachment.
        storePartsOn(db, w.scopedFolder, w.uid, w.parts);
    }
    if (!db.commit())
        db.rollback();
}

void MailStore::removeBodyOnly(const QString &folder, qint64 uid)
{
    if (!m_db.isOpen())
        return;
    const QString key = scoped(folder);
    m_db.transaction();
    releasePartsOn(m_db, key, {uid});
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("DELETE FROM bodies WHERE folder = ? AND uid = ?"));
    q.addBindValue(key);
    q.addBindValue(uid);
    q.exec();
    m_db.commit();
}

void MailStore::storeBody(const QString &folder, qint64 uid, const QByteArray &raw,
                          const QString &indexText)
{
    if (!m_db.isOpen() || raw.isEmpty())
        return;
    SlowGuard guard("storeBody");
    m_db.transaction();
    const QString key = scoped(folder);
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral(
        "INSERT OR REPLACE INTO bodies (folder, uid, raw) VALUES (?, ?, ?)"));
    q.addBindValue(key);
    q.addBindValue(uid);
    q.addBindValue(raw);
    q.exec();

    if (m_ftsAvailable) {
        // Re-index this message with the body text included (rowid-keyed —
        // filtering fts on folder/uid would scan the whole index).
        QSqlQuery del(m_db);
        del.prepare(QStringLiteral(
            "DELETE FROM fts WHERE rowid ="
            " (SELECT rowid FROM messages WHERE folder = ? AND uid = ?)"));
        del.addBindValue(key);
        del.addBindValue(uid);
        del.exec();
        QSqlQuery ins(m_db);
        ins.prepare(QStringLiteral(
            "INSERT INTO fts (rowid, subject, sender, body, folder, uid)"
            " SELECT rowid, subject, sender, ?, folder, uid FROM messages"
            " WHERE folder = ? AND uid = ?"));
        ins.addBindValue(indexText);
        ins.addBindValue(key);
        ins.addBindValue(uid);
        ins.exec();
        // Freshly indexed — no background re-index needed anymore.
        QSqlQuery done(m_db);
        done.prepare(QStringLiteral("DELETE FROM fts_pending WHERE folder = ? AND uid = ?"));
        done.addBindValue(key);
        done.addBindValue(uid);
        done.exec();
    }
    m_db.commit();
}

QList<MailStore::PendingBody> MailStore::pendingBodyIndex(int limit)
{
    QList<PendingBody> out;
    if (!m_db.isOpen() || !m_ftsAvailable)
        return out;
    QSqlQuery q(m_db);
    // CROSS JOIN, not JOIN: it is the one way to pin the join order. A plain
    // JOIN lets SQLite drive from `bodies` and probe fts_pending per row, and
    // it does — which with an empty queue means scanning every row of a
    // quarter-million-row table to return nothing, on the GUI thread, on every
    // tick of a 300 ms timer. Driving from fts_pending costs exactly as many
    // primary-key lookups as there are queued rows (none, when there are none).
    q.prepare(QStringLiteral(
        "SELECT b.folder, b.uid, b.raw FROM fts_pending p"
        " CROSS JOIN bodies b ON b.folder = p.folder AND b.uid = p.uid LIMIT ?"));
    q.addBindValue(limit);
    if (q.exec()) {
        while (q.next()) {
            PendingBody p;
            p.scopedFolder = q.value(0).toString();
            p.uid = q.value(1).toLongLong();
            p.raw = q.value(2).toByteArray();
            out.append(p);
        }
    }
    // Only rows without a cached body can be left once the join comes back
    // empty — they can never be indexed, so drop them and finish the rebuild.
    if (out.isEmpty())
        q.exec(QStringLiteral("DELETE FROM fts_pending"));
    return out;
}

void MailStore::finishBodyIndex(const QString &scopedFolder, qint64 uid,
                                const QString &indexText)
{
    if (!m_db.isOpen())
        return;
    SlowGuard guard("finishBodyIndex");
    m_db.transaction();
    if (m_ftsAvailable) {
        QSqlQuery del(m_db);
        del.prepare(QStringLiteral(
            "DELETE FROM fts WHERE rowid ="
            " (SELECT rowid FROM messages WHERE folder = ? AND uid = ?)"));
        del.addBindValue(scopedFolder);
        del.addBindValue(uid);
        del.exec();
        QSqlQuery ins(m_db);
        ins.prepare(QStringLiteral(
            "INSERT INTO fts (rowid, subject, sender, body, folder, uid)"
            " SELECT rowid, IFNULL(subject, ''), IFNULL(sender, ''), ?, folder, uid"
            " FROM messages WHERE folder = ? AND uid = ?"));
        ins.addBindValue(indexText);
        ins.addBindValue(scopedFolder);
        ins.addBindValue(uid);
        ins.exec();
    }
    QSqlQuery done(m_db);
    done.prepare(QStringLiteral("DELETE FROM fts_pending WHERE folder = ? AND uid = ?"));
    done.addBindValue(scopedFolder);
    done.addBindValue(uid);
    done.exec();
    m_db.commit();
}

void MailStore::finishBodyIndexBatch(
    const QList<std::tuple<QString, qint64, QString>> &entries)
{
    if (!m_db.isOpen() || entries.isEmpty())
        return;
    SlowGuard guard("finishBodyIndexBatch");
    // One transaction for the whole batch. Per-message commits meant one fsync
    // per cached body — 122k of them on a full index rebuild.
    m_db.transaction();
    QSqlQuery del(m_db);
    del.prepare(QStringLiteral(
        "DELETE FROM fts WHERE rowid ="
        " (SELECT rowid FROM messages WHERE folder = ? AND uid = ?)"));
    QSqlQuery ins(m_db);
    ins.prepare(QStringLiteral(
        "INSERT INTO fts (rowid, subject, sender, body, folder, uid)"
        " SELECT rowid, IFNULL(subject, ''), IFNULL(sender, ''), ?, folder, uid"
        " FROM messages WHERE folder = ? AND uid = ?"));
    QSqlQuery done(m_db);
    done.prepare(QStringLiteral("DELETE FROM fts_pending WHERE folder = ? AND uid = ?"));
    for (const auto &entry : entries) {
        const QString &folder = std::get<0>(entry);
        const qint64 uid = std::get<1>(entry);
        if (m_ftsAvailable) {
            del.addBindValue(folder);
            del.addBindValue(uid);
            del.exec();
            ins.addBindValue(std::get<2>(entry));
            ins.addBindValue(folder);
            ins.addBindValue(uid);
            ins.exec();
        }
        done.addBindValue(folder);
        done.addBindValue(uid);
        done.exec();
    }
    m_db.commit();
}

void MailStore::removeMessages(const QString &folder, const QList<qint64> &uids)
{
    removeMessagesIn(m_accountKey, folder, uids);
}

void MailStore::removeMessagesIn(const QString &account, const QString &folder,
                                 const QList<qint64> &uids)
{
    if (!m_db.isOpen() || uids.isEmpty())
        return;
    SlowGuard guard("removeMessages");
    const QString key = scopedIn(account, folder);
    m_db.transaction();
    // Give back the attachment references first: once the part rows are gone
    // the payloads on disk would have no way of ever being freed.
    releaseParts(key, uids);
    // Same shape of bookkeeping for the compose autocompletion: an address is
    // only forgotten once no Sent message holds it any more. A no-op for every
    // folder but Sent, which is the only one with refs.
    dropSentRecipientsScoped(key, uids);
    // fts first (rowid-keyed via messages, which must still exist), then the
    // regular tables.
    if (m_ftsAvailable) {
        QSqlQuery q(m_db);
        q.prepare(QStringLiteral(
            "DELETE FROM fts WHERE rowid ="
            " (SELECT rowid FROM messages WHERE folder = ? AND uid = ?)"));
        for (qint64 uid : uids) {
            q.addBindValue(key);
            q.addBindValue(uid);
            q.exec();
        }
    }
    for (const char *table : {"messages", "bodies"}) {
        QSqlQuery q(m_db);
        q.prepare(QStringLiteral("DELETE FROM %1 WHERE folder = ? AND uid = ?")
                      .arg(QLatin1String(table)));
        for (qint64 uid : uids) {
            q.addBindValue(key);
            q.addBindValue(uid);
            q.exec();
        }
    }
    m_db.commit();
}

qint64 MailStore::uidValidity(const QString &folder)
{
    if (!m_db.isOpen())
        return 0;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral(
        "SELECT uidvalidity FROM account_folders WHERE account = ? AND mailbox = ?"));
    q.addBindValue(m_accountKey);
    q.addBindValue(folder);
    return (q.exec() && q.next()) ? q.value(0).toLongLong() : 0;
}

void MailStore::setUidValidity(const QString &folder, qint64 validity)
{
    if (!m_db.isOpen())
        return;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral(
        "UPDATE account_folders SET uidvalidity = ? WHERE account = ? AND mailbox = ?"));
    q.addBindValue(validity);
    q.addBindValue(m_accountKey);
    q.addBindValue(folder);
    q.exec();
}

QString MailStore::syncState(const QString &folder)
{
    return syncStateIn(m_accountKey, folder);
}

QString MailStore::syncStateIn(const QString &account, const QString &folder)
{
    if (!m_db.isOpen())
        return {};
    QSqlQuery q(m_db);
    // The UIDVALIDITY fallback: rows written before sync_state existed hold
    // their resume point in the older column, and an IMAP backend's token is
    // that number spelled as text — so the two are the same value and reading
    // one for the other is exact, not an approximation. NULLIF keeps a folder
    // that never recorded either (uidvalidity 0) reading as "no position".
    q.prepare(QStringLiteral(
        "SELECT IFNULL(NULLIF(sync_state, ''), NULLIF(CAST(uidvalidity AS TEXT), '0'))"
        " FROM account_folders WHERE account = ? AND mailbox = ?"));
    q.addBindValue(account);
    q.addBindValue(folder);
    return (q.exec() && q.next()) ? q.value(0).toString() : QString();
}

void MailStore::setSyncState(const QString &folder, const QString &state)
{
    setSyncStateIn(m_accountKey, folder, state);
}

void MailStore::setSyncStateIn(const QString &account, const QString &folder,
                               const QString &state)
{
    if (!m_db.isOpen())
        return;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral(
        "UPDATE account_folders SET sync_state = ? WHERE account = ? AND mailbox = ?"));
    q.addBindValue(state);
    q.addBindValue(account);
    q.addBindValue(folder);
    q.exec();
}

void MailStore::clearFolder(const QString &folder)
{
    if (!m_db.isOpen())
        return;
    SlowGuard guard("clearFolder");
    m_db.transaction();
    QSqlQuery q(m_db);
    // Attachment payloads are refcounted, so the folder's references have to
    // be given back before its part rows go — otherwise the files leak.
    {
        QList<qint64> uids;
        QSqlQuery pick(m_db);
        pick.prepare(QStringLiteral("SELECT uid FROM message_parts WHERE folder = ?"));
        pick.addBindValue(scoped(folder));
        if (pick.exec()) {
            while (pick.next())
                uids.append(pick.value(0).toLongLong());
        }
        releaseParts(scoped(folder), uids);
    }
    // The refs, but not the recipients: this is the cache being thrown away
    // and re-synced, not mail being deleted. Nobody stopped being someone the
    // user wrote to because the server reset its UIDVALIDITY.
    forgetRecipientRefs(folder);
    // fts first: its rows are found via messages rowids, so the messages
    // rows must still be there.
    if (m_ftsAvailable) {
        q.prepare(QStringLiteral(
            "DELETE FROM fts WHERE rowid IN"
            " (SELECT rowid FROM messages WHERE folder = ?)"));
        q.addBindValue(scoped(folder));
        q.exec();
    }
    for (const char *table : {"messages", "bodies"}) {
        q.prepare(QStringLiteral("DELETE FROM %1 WHERE folder = ?").arg(QLatin1String(table)));
        q.addBindValue(scoped(folder));
        q.exec();
    }
    m_db.commit();
}

void MailStore::renameFolderOn(QSqlDatabase &db, const QString &account,
                               const QString &oldFolder, const QString &newFolder,
                               QChar separator)
{
    if (!db.isOpen() || oldFolder.isEmpty() || newFolder.isEmpty()
        || oldFolder == newFolder || separator.isNull())
        return;

    const auto key = [&account](const QString &folder) {
        return account.isEmpty() ? folder : account + QChar(0x1f) + folder;
    };
    const QString oldKey = key(oldFolder);
    const QString newKey = key(newFolder);

    // The subtree is every key starting with "<oldKey><separator>". Written as
    // a half-open range rather than a LIKE so SQLite can seek the (folder, uid)
    // primary key instead of scanning tables that hold gigabytes of bodies.
    const auto range = [separator](const QString &prefix) {
        const QString lo = prefix + separator;
        QString hi = lo;
        hi[hi.size() - 1] = QChar(ushort(separator.unicode() + 1));
        return std::pair<QString, QString>{lo, hi};
    };
    const auto [lo, hi] = range(oldKey);
    const auto [boxLo, boxHi] = range(oldFolder);

    db.transaction();
    QSqlQuery q(db);
    // fts rows are keyed by messages.rowid, which an UPDATE of a non-rowid
    // column preserves — and its own folder column is UNINDEXED and never
    // filtered on (search() joins on rowid), so the index needs no touching.
    for (const char *table : {"messages", "bodies", "body_skipped", "message_parts"}) {
        const QString name = QLatin1String(table);
        // OR REPLACE: a folder of the same name may have been cached at the
        // destination before; the moved rows are the current truth.
        q.prepare(QStringLiteral("UPDATE OR REPLACE %1 SET folder = ? WHERE folder = ?").arg(name));
        q.addBindValue(newKey);
        q.addBindValue(oldKey);
        q.exec();

        q.prepare(QStringLiteral("UPDATE OR REPLACE %1 SET folder = ? || substr(folder, ?)"
                                 " WHERE folder >= ? AND folder < ?").arg(name));
        q.addBindValue(newKey);
        q.addBindValue(oldKey.size() + 1);
        q.addBindValue(lo);
        q.addBindValue(hi);
        q.exec();
    }

    // The per-account folder list stores bare mailbox paths, not scoped keys.
    q.prepare(QStringLiteral("UPDATE OR REPLACE account_folders SET mailbox = ?"
                             " WHERE account = ? AND mailbox = ?"));
    q.addBindValue(newFolder);
    q.addBindValue(account);
    q.addBindValue(oldFolder);
    q.exec();
    q.prepare(QStringLiteral("UPDATE OR REPLACE account_folders"
                             " SET mailbox = ? || substr(mailbox, ?)"
                             " WHERE account = ? AND mailbox >= ? AND mailbox < ?"));
    q.addBindValue(newFolder);
    q.addBindValue(oldFolder.size() + 1);
    q.addBindValue(account);
    q.addBindValue(boxLo);
    q.addBindValue(boxHi);
    q.exec();
    db.commit();
}

QHash<QString, int> MailStore::unreadCounts(const QString &account) const
{
    if (!m_db.isOpen())
        return {};
    QSqlDatabase db = m_db;
    return unreadCountsOn(db, account);
}

int MailStore::applyUnseenSet(const QString &account, const QString &folder,
                              const QStringList &unseenIds)
{
    if (!m_db.isOpen())
        return 0;
    const QString scopedFolder = account + QLatin1Char('\x1f') + folder;
    // Bound as a temporary table rather than an IN list: an inbox can hold
    // thousands of unread ids, and SQLite's parameter limit is not something
    // to discover in the field.
    QSqlQuery drop(m_db);
    drop.exec(QStringLiteral("DROP TABLE IF EXISTS temp.server_unseen"));
    QSqlQuery make(m_db);
    if (!make.exec(QStringLiteral("CREATE TEMP TABLE server_unseen (id TEXT PRIMARY KEY)"))) {
        qWarning() << "mailstore: unseen reconcile failed:" << make.lastError().text();
        return 0;
    }
    m_db.transaction();
    QSqlQuery ins(m_db);
    ins.prepare(QStringLiteral("INSERT OR IGNORE INTO temp.server_unseen (id) VALUES (?)"));
    for (const QString &id : unseenIds) {
        ins.addBindValue(id);
        ins.exec();
    }
    int changed = 0;
    // Read here, unread on the server.
    QSqlQuery up(m_db);
    up.prepare(QStringLiteral(
        "UPDATE messages SET seen = 0 WHERE folder = ? AND seen = 1 AND soft_deleted = 0"
        " AND IFNULL(remote_id, CAST(uid AS TEXT)) IN (SELECT id FROM temp.server_unseen)"));
    up.addBindValue(scopedFolder);
    if (up.exec())
        changed += up.numRowsAffected();
    // Unread here, not on the server — the stale-flag case, and the common one.
    QSqlQuery down(m_db);
    down.prepare(QStringLiteral(
        "UPDATE messages SET seen = 1 WHERE folder = ? AND seen = 0 AND soft_deleted = 0"
        " AND IFNULL(remote_id, CAST(uid AS TEXT)) NOT IN (SELECT id FROM temp.server_unseen)"));
    down.addBindValue(scopedFolder);
    if (down.exec())
        changed += down.numRowsAffected();
    m_db.commit();
    QSqlQuery cleanup(m_db);
    cleanup.exec(QStringLiteral("DROP TABLE IF EXISTS temp.server_unseen"));
    return changed;
}

QHash<QString, int> MailStore::cachedRowCounts(const QString &account) const
{
    QHash<QString, int> out;
    if (!m_db.isOpen())
        return out;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral(
        "SELECT folder, COUNT(*) FROM messages WHERE folder LIKE ? AND soft_deleted = 0"
        " GROUP BY folder"));
    q.addBindValue(account + QStringLiteral("\x1f%"));
    if (!q.exec())
        return out;
    const int prefix = account.size() + 1;
    while (q.next())
        out.insert(q.value(0).toString().mid(prefix), q.value(1).toInt());
    return out;
}

bool MailStore::workDoneOn(QSqlDatabase &db, const QString &flag)
{
    return migrationDone(db, flag);
}

void MailStore::markWorkDoneOn(QSqlDatabase &db, const QString &flag)
{
    markMigrationDone(db, flag);
}

bool MailStore::workDone(const QString &flag) const
{
    return m_db.isOpen() && migrationDone(m_db, flag);
}

QHash<QString, int> MailStore::unreadCountsOn(QSqlDatabase &db, const QString &account)
{
    QHash<QString, int> out;
    if (!db.isOpen() || account.isEmpty())
        return out;

    QSqlQuery q(db);
    // A partial index over unread rows only. The full (folder, seen) index
    // would be one entry per cached message — hundreds of thousands of them,
    // for a question about the few that are unread. This one holds only the
    // unread rows, so it stays small and the count below is an index-only
    // range scan.
    //
    // Building it is still one pass over `messages`, which is why this runs on
    // a worker connection and is done once, recorded in meta_flags. Without it
    // the planner picked idx_messages_color and had to visit every row of the
    // account in the table to read `seen`.
    // Version 2 of it excludes the soft-deleted rows as well, so the count is
    // answered from the index alone rather than by visiting the table to check.
    // A new name and a new flag rather than a rebuild in place: the old index
    // stays usable until the new one exists, so an interrupted build costs a
    // slower count rather than none at all.
    if (!migrationDone(db, QStringLiteral("unseen_index2"))) {
        if (q.exec(QStringLiteral("CREATE INDEX IF NOT EXISTS idx_messages_unseen2"
                                  " ON messages(folder) WHERE seen = 0 AND soft_deleted = 0"))) {
            q.exec(QStringLiteral("DROP INDEX IF EXISTS idx_messages_unseen"));
            markMigrationDone(db, QStringLiteral("unseen_index2"));
        }
    }

    // Half-open range over "account\x1f<folder>", the same trick renameFolderOn
    // uses — a LIKE could not seek the index.
    const QString lo = account + QChar(0x1f);
    QString hi = lo;
    hi[hi.size() - 1] = QChar(0x20);

    // Soft-deleted rows excluded, or a locally deleted unread message keeps
    // its sidebar pill and the folder reads as having mail that is not there.
    q.prepare(QStringLiteral("SELECT folder, count(*) FROM messages"
                             " WHERE folder >= ? AND folder < ? AND seen = 0"
                             " AND soft_deleted = 0"
                             " GROUP BY folder"));
    q.addBindValue(lo);
    q.addBindValue(hi);
    if (!q.exec())
        return out;
    while (q.next()) {
        const QString key = q.value(0).toString();
        const int count = q.value(1).toInt();
        if (count > 0)
            out.insert(key.mid(lo.size()), count); // strip the account scope
    }
    return out;
}

int MailStore::purgeChunkOn(QSqlDatabase &db, const QString &key, int limit)
{
    if (!db.isOpen() || key.isEmpty() || limit <= 0)
        return 0;

    // Take one chunk of rowids up front: fts is keyed by messages.rowid, so
    // every delete below is driven by the same fixed set and the three tables
    // cannot drift apart if a later statement fails.
    QList<qint64> rowids;
    QList<qint64> uids;
    {
        QSqlQuery pick(db);
        pick.prepare(QStringLiteral(
            "SELECT rowid, uid FROM messages WHERE folder = ? LIMIT ?"));
        pick.addBindValue(key);
        pick.addBindValue(limit);
        if (pick.exec()) {
            while (pick.next()) {
                rowids.append(pick.value(0).toLongLong());
                uids.append(pick.value(1).toLongLong());
            }
        }
    }

    if (rowids.isEmpty()) {
        // Headers are gone; sweep any bodies left behind (a body can outlive
        // its header if a previous purge was interrupted between the two).
        QSqlQuery rest(db);
        rest.prepare(QStringLiteral(
            "DELETE FROM bodies WHERE rowid IN"
            " (SELECT rowid FROM bodies WHERE folder = ? LIMIT ?)"));
        rest.addBindValue(key);
        rest.addBindValue(limit);
        return (rest.exec() ? rest.numRowsAffected() : 0);
    }

    QStringList rowList;
    rowList.reserve(rowids.size());
    for (qint64 r : std::as_const(rowids))
        rowList << QString::number(r);
    QStringList uidList;
    uidList.reserve(uids.size());
    for (qint64 u : std::as_const(uids))
        uidList << QString::number(u);
    // Numeric ids straight from SQL — no user input, so inlining them (rather
    // than binding N placeholders) is safe and keeps this to three statements.
    const QString rowIn = rowList.join(QLatin1Char(','));
    const QString uidIn = uidList.join(QLatin1Char(','));

    db.transaction();
    // Hand back this chunk's attachment references before its rows go, or the
    // payload files would be orphaned with no row left to free them.
    releasePartsOn(db, key, uids);
    QSqlQuery q(db);
    // fts may be absent on a build without FTS5; the DELETE then simply fails.
    q.exec(QStringLiteral("DELETE FROM fts WHERE rowid IN (%1)").arg(rowIn));
    q.prepare(QStringLiteral("DELETE FROM fts_pending WHERE folder = ? AND uid IN (%1)")
                  .arg(uidIn));
    q.addBindValue(key);
    q.exec();
    // The refs go with the rows they point at, but no recipient is pruned
    // here: this is cache eviction, not deletion. Nobody threw the mail away,
    // mailove just stopped keeping a copy of it, and forgetting who it was
    // addressed to is not part of that bargain.
    q.prepare(QStringLiteral("DELETE FROM recipient_refs WHERE folder = ? AND uid IN (%1)")
                  .arg(uidIn));
    q.addBindValue(key);
    q.exec();
    q.prepare(QStringLiteral("DELETE FROM bodies WHERE folder = ? AND uid IN (%1)").arg(uidIn));
    q.addBindValue(key);
    q.exec();
    q.exec(QStringLiteral("DELETE FROM messages WHERE rowid IN (%1)").arg(rowIn));
    const int removed = q.numRowsAffected();
    if (!db.commit()) {
        db.rollback();
        return 0;
    }
    return removed > 0 ? removed : rowids.size();
}

void MailStore::purgeFolder(const QString &scopedFolder, const QAtomicInt &cancel,
                            const std::function<void(int)> &progress)
{
    const QString name = QStringLiteral("mailstore-purge");
    int total = 0;
    {
        QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), name);
        db.setDatabaseName(QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)
                           + QStringLiteral("/mailove.db"));
        if (db.open()) {
            QSqlQuery pragma(db);
            // The GUI thread is the other writer. Chunks are small enough that
            // it never waits long, but it must be willing to wait at all.
            pragma.exec(QStringLiteral("PRAGMA busy_timeout=%1").arg(AdvancedConfig::i("db/busyTimeoutMs")));
            // NORMAL so each chunk's commit hands the write lock back without
            // an fsync in the middle — see open() for why that is safe here.
            pragma.exec(QStringLiteral("PRAGMA synchronous=NORMAL"));
            // 100 rows keeps a single write-lock hold to a few ms, so a folder
            // switch on the GUI thread is never stuck behind this.
            while (!cancel.loadRelaxed()) {
                const int removed = purgeChunkOn(db, scopedFolder, 100);
                if (removed <= 0)
                    break;
                total += removed;
                if (progress)
                    progress(total);
                // Yield the write lock between chunks — without this the purge
                // would hold it back-to-back and starve the GUI thread.
                QThread::msleep(20);
            }
            db.close();
        }
    }
    QSqlDatabase::removeDatabase(name);
}

qint64 MailStore::databaseBytes() const
{
    if (!m_db.isOpen())
        return 0;
    // The write-ahead log counts. In WAL mode a burst of writes lands there
    // and only reaches the main file at the next checkpoint, so the two are
    // both "the cache" as far as the disk is concerned — reading only the
    // main file reported 4 KB for a database holding megabytes of unflushed
    // mail, and made the figure in Settings wander for reasons no user could
    // connect to anything they did.
    const QString path = m_db.databaseName();
    return QFileInfo(path).size() + QFileInfo(path + QStringLiteral("-wal")).size();
}

qint64 MailStore::reclaimableBytes()
{
    if (!m_db.isOpen())
        return 0;
    QSqlQuery q(m_db);
    if (!q.exec(QStringLiteral("SELECT * FROM pragma_freelist_count(), pragma_page_size()"))
        || !q.next())
        return 0;
    return q.value(0).toLongLong() * q.value(1).toLongLong();
}

bool MailStore::vacuumInto(const QString &target, QString *error)
{
    // A leftover from a run that was killed part way. Left in place it would
    // fail the VACUUM INTO below, which refuses to write over a file.
    QFile::remove(target);

    const QString name = QStringLiteral("mailstore-compact");
    bool ok = false;
    {
        QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), name);
        db.setDatabaseName(databaseFilePath());
        if (!db.open()) {
            if (error)
                *error = db.lastError().text();
        } else {
            QSqlQuery q(db);
            q.exec(QStringLiteral("PRAGMA busy_timeout=%1")
                       .arg(AdvancedConfig::i("db/rebuildBusyTimeoutMs")));
            // Quoted rather than bound: VACUUM INTO takes an expression, and
            // the escaping rule for a SQL string literal is one doubled quote.
            QString path = target;
            path.replace(QLatin1Char('\''), QLatin1String("''"));
            ok = q.exec(QStringLiteral("VACUUM INTO '%1'").arg(path));
            if (!ok && error)
                *error = q.lastError().text();
            db.close();
        }
    }
    QSqlDatabase::removeDatabase(name);
    if (!ok)
        QFile::remove(target); // a half-written copy is worse than none
    return ok;
}

bool MailStore::swapInCompacted(const QString &compacted, QString *error)
{
    const QString path = databaseFilePath();
    if (!QFile::exists(compacted)) {
        if (error)
            *error = QStringLiteral("the compacted cache is missing");
        return false;
    }

    m_db.close();
    // The handle has to go too, or the re-add below is refused as a duplicate
    // connection name — and Qt warns that the old one is "still in use".
    m_db = QSqlDatabase();
    QSqlDatabase::removeDatabase(QStringLiteral("mailstore"));

    // Closing the last connection checkpoints and removes the write-ahead log,
    // but a crash could have left one behind — and a WAL belonging to the file
    // we are about to replace would be applied to its replacement, which is
    // how a compaction turns into corruption.
    QFile::remove(path + QStringLiteral("-wal"));
    QFile::remove(path + QStringLiteral("-shm"));

    // std::rename, not QFile::rename: this has to replace an existing file,
    // which QFile refuses to do, and it has to be atomic — at no instant may
    // there be no cache at that path. Both files are in the same directory,
    // so it is a single directory entry swap.
    const bool renamed = std::rename(QFile::encodeName(compacted).constData(),
                                     QFile::encodeName(path).constData()) == 0;
    if (!renamed && error)
        *error = QStringLiteral("could not put the compacted cache in place");
    QFile::setPermissions(path, QFile::ReadOwner | QFile::WriteOwner);

    // Reopened either way: on a failed rename the original file is still
    // there, untouched, and the client has to be able to read it again.
    m_db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"),
                                     QStringLiteral("mailstore"));
    m_db.setDatabaseName(path);
    if (!m_db.open()) {
        if (error)
            *error = m_db.lastError().text();
        return false;
    }
    // The pragmas only. Not the schema or the migrations: this file is a
    // byte-for-byte compacted copy of one that already passed both, and
    // re-running them here would put the migration modal in front of a user
    // who asked for disk space back.
    QSqlQuery q(m_db);
    q.exec(QStringLiteral("PRAGMA journal_mode=WAL"));
    q.exec(QStringLiteral("PRAGMA synchronous=NORMAL"));
    q.exec(QStringLiteral("PRAGMA busy_timeout=%1").arg(AdvancedConfig::i("db/busyTimeoutMs")));
    q.exec(QStringLiteral("PRAGMA foreign_keys=ON"));
    return renamed;
}


QString MailStore::messageIdFromHead(const QByteArray &head)
{
    static const QRegularExpression re(
        QStringLiteral("^Message-ID\\s*:(.*?)(?=\\r?\\n[^ \\t]|\\z)"),
        QRegularExpression::MultilineOption | QRegularExpression::DotMatchesEverythingOption
            | QRegularExpression::CaseInsensitiveOption);
    const auto m = re.match(QString::fromLatin1(head));
    if (!m.hasMatch())
        return {};
    QString v = m.captured(1);
    v.remove(QLatin1Char('\r'));
    v.remove(QLatin1Char('\n'));
    const int lt = v.indexOf(QLatin1Char('<'));
    const int gt = v.lastIndexOf(QLatin1Char('>'));
    if (lt >= 0 && gt > lt)
        v = v.mid(lt + 1, gt - lt - 1);
    return v.trimmed();
}

int MailStore::backfillMessageIds(int limit)
{
    if (!m_db.isOpen())
        return 0;
    QSqlQuery sel(m_db);
    // Reads only the head of each body: pulling whole payloads here would drag
    // gigabytes through for a value that always lives in the first few KB.
    // Rows with no cached body are not joined and stay NULL, which is honest —
    // we genuinely do not know their Message-ID yet.
    sel.prepare(QStringLiteral(
        "SELECT m.folder, m.uid, substr(b.raw, 1, 16384) FROM messages m"
        " JOIN bodies b ON b.folder = m.folder AND b.uid = m.uid"
        " WHERE m.msgid IS NULL LIMIT ?"));
    sel.addBindValue(limit);
    if (!sel.exec())
        return 0;

    struct Row {
        QString folder;
        qint64 uid;
        QString msgid;
    };
    QList<Row> rows;
    while (sel.next()) {
        rows.append({sel.value(0).toString(), sel.value(1).toLongLong(),
                     messageIdFromHead(sel.value(2).toByteArray())});
    }
    if (rows.isEmpty())
        return 0;

    QSqlQuery upd(m_db);
    upd.prepare(QStringLiteral("UPDATE messages SET msgid = ? WHERE folder = ? AND uid = ?"));
    m_db.transaction();
    for (const Row &r : rows) {
        // '' rather than NULL when the message carries no Message-ID, so the
        // next pass does not pick the same rows up again forever.
        upd.addBindValue(r.msgid);
        upd.addBindValue(r.folder);
        upd.addBindValue(r.uid);
        upd.exec();
    }
    m_db.commit();
    return rows.size();
}

QList<QPair<QString, qint64>> MailStore::sharedCopies(const QString &folder,
                                                      const QList<qint64> &uids, CopyKey by)
{
    QList<QPair<QString, qint64>> out;
    if (!m_db.isOpen() || uids.isEmpty())
        return out;
    const QString source = scoped(folder);
    QSqlQuery q(m_db);
    if (by == CopyKey::Uid) {
        // The same uid in every mailbox, so this is primary-key lookups per
        // folder rather than a scan of the account. Chunked: "mark all read"
        // can name more uids than one statement may bind.
        const QStringList others = cachedFolders(m_accountKey);
        constexpr int kChunk = 500;
        for (int at = 0; at < uids.size(); at += kChunk) {
            const QList<qint64> chunk = uids.mid(at, kChunk);
            QStringList marks;
            for (int i = 0; i < chunk.size(); ++i)
                marks.append(QStringLiteral("?"));
            q.prepare(QStringLiteral("SELECT uid FROM messages WHERE folder = ? AND uid IN (%1)")
                          .arg(marks.join(QLatin1Char(','))));
            for (const QString &other : others) {
                if (other == folder)
                    continue;
                q.addBindValue(scoped(other));
                for (qint64 uid : chunk)
                    q.addBindValue(uid);
                if (!q.exec())
                    continue;
                while (q.next())
                    out.append({other, q.value(0).toLongLong()});
            }
        }
        return out;
    }
    // By Message-ID, over idx_messages_msgid, kept inside the open account: the
    // same mail delivered to two accounts is two messages.
    const QString prefix = scoped(QString());
    QSqlQuery idq(m_db);
    idq.prepare(QStringLiteral("SELECT msgid FROM messages WHERE folder = ? AND uid = ?"));
    q.prepare(QStringLiteral("SELECT folder, uid FROM messages WHERE msgid = ? AND folder != ?"
                             " AND substr(folder, 1, ?) = ?"));
    for (qint64 uid : uids) {
        idq.addBindValue(source);
        idq.addBindValue(uid);
        if (!idq.exec() || !idq.next())
            continue;
        const QString msgid = idq.value(0).toString();
        if (msgid.isEmpty())
            continue;
        q.addBindValue(msgid);
        q.addBindValue(source);
        q.addBindValue(prefix.size());
        q.addBindValue(prefix);
        if (!q.exec())
            continue;
        while (q.next())
            out.append({q.value(0).toString().mid(prefix.size()), q.value(1).toLongLong()});
    }
    return out;
}

QList<QPair<QString, qint64>> MailStore::locateByMessageId(const QString &msgid)
{
    QList<QPair<QString, qint64>> out;
    if (!m_db.isOpen() || msgid.isEmpty())
        return out;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("SELECT folder, uid FROM messages WHERE msgid = ?"));
    q.addBindValue(msgid);
    if (!q.exec())
        return out;
    while (q.next())
        out.append({q.value(0).toString(), q.value(1).toLongLong()});
    return out;
}

bool MailStore::headIndicatesAttachment(const QByteArray &head)
{
    static const QRegularExpression ctRe(
        QStringLiteral("(?:^|\\n)content-type:((?:[^\\n]|\\n[ \\t])*)"),
        QRegularExpression::CaseInsensitiveOption);
    const QRegularExpressionMatch m = ctRe.match(QString::fromLatin1(head));
    return m.hasMatch()
        && m.captured(1).contains(QLatin1String("multipart/mixed"), Qt::CaseInsensitive);
}

bool MailStore::remoteContentAllowedFor(const QString &sender)
{
    if (!m_db.isOpen() || sender.isEmpty())
        return false;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("SELECT 1 FROM remote_senders WHERE sender = ?"));
    q.addBindValue(sender);
    return q.exec() && q.next();
}

void MailStore::setRemoteContentAllowedFor(const QString &sender, bool allowed)
{
    if (!m_db.isOpen() || sender.isEmpty())
        return;
    QSqlQuery q(m_db);
    if (allowed)
        q.prepare(QStringLiteral("INSERT OR IGNORE INTO remote_senders (sender) VALUES (?)"));
    else
        q.prepare(QStringLiteral("DELETE FROM remote_senders WHERE sender = ?"));
    q.addBindValue(sender);
    q.exec();
}

void MailStore::addRecipient(const QString &address, const QString &name,
                             const QString &account)
{
    const QString key = account.isEmpty() ? m_accountKey : account;
    if (!m_db.isOpen() || key.isEmpty() || !address.contains(QLatin1Char('@')))
        return;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral(
        "INSERT INTO recipients (account, address, addr_norm, name, last_used, use_count)"
        " VALUES (?, ?, ?, ?, ?, 1)"
        " ON CONFLICT(account, address) DO UPDATE SET"
        "  use_count = use_count + 1, last_used = excluded.last_used,"
        "  addr_norm = excluded.addr_norm,"
        "  name = CASE WHEN excluded.name != '' THEN excluded.name ELSE name END"));
    q.addBindValue(key);
    q.addBindValue(address.trimmed().toLower());
    q.addBindValue(SpamHeuristics::normalizeAddress(address));
    q.addBindValue(name.trimmed());
    q.addBindValue(QDateTime::currentSecsSinceEpoch());
    q.exec();
    m_tldProfileAt = 0; // a new address can change where "your mail goes"
}

void MailStore::addSentRecipient(const QString &folder, qint64 uid, const QString &address,
                                 const QString &name)
{
    if (!m_db.isOpen() || m_accountKey.isEmpty() || uid < 0
        || !address.contains(QLatin1Char('@')))
        return;
    QSqlQuery ref(m_db);
    ref.prepare(QStringLiteral(
        "INSERT OR IGNORE INTO recipient_refs (account, folder, uid, address)"
        " VALUES (?, ?, ?, ?)"));
    ref.addBindValue(m_accountKey);
    ref.addBindValue(scoped(folder));
    ref.addBindValue(uid);
    ref.addBindValue(address.trimmed().toLower());
    if (!ref.exec() || ref.numRowsAffected() <= 0)
        return; // this message was already counted — opening it again is not
                // a second use, and treating it as one is what made use_count
                // drift away from anything a delete could undo.
    addRecipient(address, name);
}

void MailStore::dropSentRecipients(const QString &folder, const QList<qint64> &uids)
{
    dropSentRecipientsScoped(scoped(folder), uids);
}

void MailStore::dropSentRecipientsScoped(const QString &scopedFolder,
                                        const QList<qint64> &uids)
{
    if (!m_db.isOpen() || uids.isEmpty())
        return;
    QStringList uidList;
    uidList.reserve(uids.size());
    for (qint64 u : uids)
        uidList << QString::number(u);
    dropRecipientRefs(QStringLiteral("folder = ? AND uid IN (%1)").arg(uidList.join(
                          QLatin1Char(','))),
                      scopedFolder);
}

void MailStore::forgetRecipientRefs(const QString &folder)
{
    if (!m_db.isOpen())
        return;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("DELETE FROM recipient_refs WHERE folder = ?"));
    q.addBindValue(scoped(folder));
    q.exec();
}

void MailStore::dropRecipientRefs(const QString &where, const QString &scopedFolder)
{
    // Which addresses are at stake has to be read before the refs go — the
    // whole question afterwards is whether any *other* message still holds
    // them, and the answer changes as soon as these rows are deleted.
    QStringList addresses;
    {
        QSqlQuery pick(m_db);
        pick.prepare(QStringLiteral("SELECT DISTINCT address FROM recipient_refs WHERE ")
                     + where);
        pick.addBindValue(scopedFolder);
        if (pick.exec()) {
            while (pick.next())
                addresses.append(pick.value(0).toString());
        }
    }
    if (addresses.isEmpty())
        return;

    QSqlQuery del(m_db);
    del.prepare(QStringLiteral("DELETE FROM recipient_refs WHERE ") + where);
    del.addBindValue(scopedFolder);
    del.exec();

    // Only addresses that just lost a ref are considered, so an address that
    // never had one (typed into compose, allowlisted out of spam) cannot be
    // reached by this at all.
    QSqlQuery prune(m_db);
    prune.prepare(QStringLiteral(
        "DELETE FROM recipients WHERE account = ? AND address = ?"
        " AND NOT EXISTS (SELECT 1 FROM recipient_refs"
        "                 WHERE account = ? AND address = ?)"));
    for (const QString &address : std::as_const(addresses)) {
        prune.addBindValue(m_accountKey);
        prune.addBindValue(address);
        prune.addBindValue(m_accountKey);
        prune.addBindValue(address);
        prune.exec();
    }
    m_tldProfileAt = 0;
}

void MailStore::addSentRecipientsOn(QSqlDatabase &db, const QString &account,
                                    const QString &scopedFolder,
                                    const QList<SentRecipient> &batch)
{
    if (!db.isOpen() || batch.isEmpty())
        return;
    db.transaction();
    QSqlQuery ref(db);
    ref.prepare(QStringLiteral(
        "INSERT OR IGNORE INTO recipient_refs (account, folder, uid, address)"
        " VALUES (?, ?, ?, ?)"));
    QSqlQuery rcpt(db);
    rcpt.prepare(QStringLiteral(
        "INSERT INTO recipients (account, address, addr_norm, name, last_used, use_count)"
        " VALUES (?, ?, ?, ?, ?, 1)"
        " ON CONFLICT(account, address) DO UPDATE SET"
        "  use_count = use_count + 1, last_used = excluded.last_used,"
        "  addr_norm = excluded.addr_norm,"
        "  name = CASE WHEN excluded.name != '' THEN excluded.name ELSE name END"));
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    for (const SentRecipient &r : batch) {
        const QString address = r.address.trimmed().toLower();
        if (!address.contains(QLatin1Char('@')))
            continue;
        ref.addBindValue(account);
        ref.addBindValue(scopedFolder);
        ref.addBindValue(r.uid);
        ref.addBindValue(address);
        if (!ref.exec() || ref.numRowsAffected() <= 0)
            continue;
        rcpt.addBindValue(account);
        rcpt.addBindValue(address);
        rcpt.addBindValue(SpamHeuristics::normalizeAddress(address));
        rcpt.addBindValue(r.name.trimmed());
        rcpt.addBindValue(now);
        rcpt.exec();
    }
    db.commit();
}

bool MailStore::isKnownCorrespondent(const QString &address)
{
    if (!m_db.isOpen())
        return false;
    const QString needle = SpamHeuristics::normalizeAddress(address);
    if (needle.isEmpty() || !needle.contains(QLatin1Char('@')))
        return false;
    // Deliberately not filtered by account: a person you wrote to from one
    // address is the same person when they write to another of yours, and
    // scoping the allowlist per account would mark their reply as spam in every
    // mailbox but the one you happened to use.
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("SELECT 1 FROM recipients WHERE addr_norm = ? LIMIT 1"));
    q.addBindValue(needle);
    return q.exec() && q.next();
}

QSet<QString> MailStore::knownCorrespondents(const QSet<QString> &addresses)
{
    QSet<QString> out;
    if (!m_db.isOpen() || addresses.isEmpty())
        return out;
    // One statement for a whole FETCH batch. Scoring runs over every header the
    // sync delivers, and a query per message would put a few thousand round
    // trips on the path that also has to keep the list responsive.
    QStringList needles;
    needles.reserve(addresses.size());
    for (const QString &a : addresses) {
        const QString n = SpamHeuristics::normalizeAddress(a);
        if (!n.isEmpty() && n.contains(QLatin1Char('@')))
            needles.append(n);
    }
    if (needles.isEmpty())
        return out;
    // Chunked: SQLite's default parameter limit is 999, and a large folder can
    // easily deliver more distinct senders than that in one batch.
    constexpr int chunk = 500;
    for (qsizetype start = 0; start < needles.size(); start += chunk) {
        const QStringList slice = needles.mid(start, chunk);
        const QString placeholders =
            QStringList(slice.size(), QStringLiteral("?")).join(QLatin1Char(','));
        QSqlQuery q(m_db);
        q.prepare(QStringLiteral("SELECT DISTINCT addr_norm FROM recipients"
                                 " WHERE addr_norm IN (%1)")
                      .arg(placeholders));
        for (const QString &n : slice)
            q.addBindValue(n);
        if (!q.exec())
            continue;
        while (q.next())
            out.insert(q.value(0).toString());
    }
    return out;
}

/// The subset of \a msgids that idx_messages_msgid finds a row for, with
/// \a extraWhere ("" or " AND …") narrowing which rows count. Angle brackets
/// are stripped from the needles, as they are in the column.
static QSet<QString> lookupMessageIds(QSqlDatabase &db, const QSet<QString> &msgids,
                                      const QString &extraWhere)
{
    QSet<QString> out;
    if (!db.isOpen() || msgids.isEmpty())
        return out;
    QStringList needles;
    needles.reserve(msgids.size());
    for (const QString &raw : msgids) {
        QString id = raw.trimmed();
        if (id.startsWith(QLatin1Char('<')) && id.endsWith(QLatin1Char('>')))
            id = id.mid(1, id.size() - 2);
        if (!id.isEmpty())
            needles.append(id);
    }
    if (needles.isEmpty())
        return out;
    // Chunked exactly as knownCorrespondents() is, and for the same reason: a
    // References header can name a dozen ancestors, so one batch of headers can
    // ask about far more ids than SQLite will bind at once.
    constexpr int chunk = 500;
    for (qsizetype start = 0; start < needles.size(); start += chunk) {
        const QStringList slice = needles.mid(start, chunk);
        const QString placeholders =
            QStringList(slice.size(), QStringLiteral("?")).join(QLatin1Char(','));
        QSqlQuery q(db);
        q.prepare(QStringLiteral("SELECT DISTINCT msgid FROM messages WHERE msgid IN (%1)%2")
                      .arg(placeholders, extraWhere));
        for (const QString &n : slice)
            q.addBindValue(n);
        if (!q.exec())
            continue;
        while (q.next())
            out.insert(q.value(0).toString());
    }
    return out;
}

QSet<QString> MailStore::knownMessageIds(const QSet<QString> &msgids)
{
    return lookupMessageIds(m_db, msgids, QString());
}

static QString bareMessageId(const QString &raw)
{
    QString id = raw.trimmed();
    if (id.startsWith(QLatin1Char('<')) && id.endsWith(QLatin1Char('>')))
        id = id.mid(1, id.size() - 2);
    return id;
}

void MailStore::addReaction(const QString &target, const QString &sender, const QString &name,
                            const QStringList &emoji, qint64 date, const QString &folder,
                            qint64 uid)
{
    const QString id = bareMessageId(target);
    const QString who = sender.trimmed().toLower();
    if (!m_db.isOpen() || id.isEmpty() || who.isEmpty() || emoji.isEmpty())
        return;
    const QString src = folder.isEmpty() ? QString() : scoped(folder);
    QSqlQuery q(m_db);
    for (const QString &e : emoji) {
        q.prepare(QStringLiteral(
            "INSERT INTO reactions (account, target, sender, name, emoji, date, src, src_uid)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(account, target, sender, emoji) DO UPDATE SET"
            " name = CASE WHEN excluded.name != '' THEN excluded.name ELSE name END,"
            " date = excluded.date,"
            // A known carrier is never replaced by "none": the Sent copy of a
            // reaction made here names the message, the send itself cannot.
            " src = CASE WHEN excluded.src != '' THEN excluded.src ELSE src END,"
            " src_uid = CASE WHEN excluded.src != '' THEN excluded.src_uid ELSE src_uid END"));
        q.addBindValue(m_accountKey);
        q.addBindValue(id);
        q.addBindValue(who);
        q.addBindValue(name);
        q.addBindValue(e);
        q.addBindValue(date);
        q.addBindValue(src);
        q.addBindValue(uid);
        q.exec();
    }
}

void MailStore::removeReactionsFrom(const QString &folder, qint64 uid)
{
    if (!m_db.isOpen() || folder.isEmpty())
        return;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("DELETE FROM reactions WHERE src = ? AND src_uid = ?"));
    q.addBindValue(scoped(folder));
    q.addBindValue(uid);
    q.exec();
}

QList<MailStore::ReactionRow> MailStore::reactionsTo(const QString &target)
{
    QList<ReactionRow> out;
    const QString id = bareMessageId(target);
    if (!m_db.isOpen() || id.isEmpty())
        return out;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("SELECT emoji, sender, name, date FROM reactions"
                             " WHERE account = ? AND target = ? ORDER BY date, rowid"));
    q.addBindValue(m_accountKey);
    q.addBindValue(id);
    if (!q.exec())
        return out;
    while (q.next()) {
        out.append({q.value(0).toString(), q.value(1).toString(), q.value(2).toString(),
                    q.value(3).toLongLong()});
    }
    return out;
}

QHash<qint64, QString> MailStore::reactionMailIn(const QString &folder)
{
    QHash<qint64, QString> out;
    if (!m_db.isOpen() || folder.isEmpty())
        return out;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral(
        "SELECT src_uid, emoji FROM reactions WHERE src = ? ORDER BY rowid"));
    q.addBindValue(scoped(folder));
    if (!q.exec())
        return out;
    while (q.next())
        out[q.value(0).toLongLong()] += q.value(1).toString();
    return out;
}

QString MailStore::subjectOfMessageId(const QString &msgid)
{
    const QString id = bareMessageId(msgid);
    if (!m_db.isOpen() || id.isEmpty())
        return {};
    QSqlQuery q(m_db);
    // The account's own copy: the same Message-ID in another account's cache
    // is another mailbox's mail. The folder column is "<account>\x1f<path>".
    q.prepare(QStringLiteral("SELECT subject FROM messages WHERE msgid = ?"
                             " AND folder >= ? AND folder < ? LIMIT 1"));
    q.addBindValue(id);
    q.addBindValue(m_accountKey + QChar(0x1f));
    q.addBindValue(m_accountKey + QChar(0x20));
    return (q.exec() && q.next()) ? q.value(0).toString() : QString();
}

void MailStore::setNotSpamSender(const QString &address, bool notSpam)
{
    if (!m_db.isOpen())
        return;
    const QString norm = SpamHeuristics::normalizeAddress(address);
    if (norm.isEmpty() || !norm.contains(QLatin1Char('@')))
        return;
    QSqlQuery q(m_db);
    if (notSpam) {
        q.prepare(QStringLiteral("INSERT INTO not_spam_senders (addr_norm, added)"
                                 " VALUES (?, ?) ON CONFLICT(addr_norm) DO UPDATE SET"
                                 " added = excluded.added"));
        q.addBindValue(norm);
        q.addBindValue(QDateTime::currentSecsSinceEpoch());
    } else {
        // Moving their mail *to* spam is the same statement in reverse, and it
        // has to be able to undo this one — an override the user cannot take
        // back is a worse trap than the false positive it was fixing.
        q.prepare(QStringLiteral("DELETE FROM not_spam_senders WHERE addr_norm = ?"));
        q.addBindValue(norm);
    }
    q.exec();
}

void MailStore::setJunkSender(const QString &address, bool junk, bool verified)
{
    if (!m_db.isOpen())
        return;
    const QString norm = SpamHeuristics::normalizeAddress(address);
    if (norm.isEmpty() || !norm.contains(QLatin1Char('@')))
        return;
    QSqlQuery q(m_db);
    if (junk) {
        // Once verified, always verified: a later junking of a forged copy
        // must not downgrade what a genuine one already proved.
        q.prepare(QStringLiteral("INSERT INTO junk_senders (addr_norm, verified, added)"
                                 " VALUES (?, ?, ?) ON CONFLICT(addr_norm) DO UPDATE SET"
                                 " verified = max(verified, excluded.verified),"
                                 " added = excluded.added"));
        q.addBindValue(norm);
        q.addBindValue(verified ? 1 : 0);
        q.addBindValue(QDateTime::currentSecsSinceEpoch());
    } else {
        q.prepare(QStringLiteral("DELETE FROM junk_senders WHERE addr_norm = ?"));
        q.addBindValue(norm);
    }
    q.exec();
}

QHash<QString, bool> MailStore::junkSenders(const QSet<QString> &addresses)
{
    QHash<QString, bool> out;
    if (!m_db.isOpen() || addresses.isEmpty())
        return out;
    QStringList needles;
    needles.reserve(addresses.size());
    for (const QString &a : addresses) {
        const QString n = SpamHeuristics::normalizeAddress(a);
        if (!n.isEmpty() && n.contains(QLatin1Char('@')))
            needles.append(n);
    }
    // Chunked like knownCorrespondents(): asked once per FETCH batch.
    constexpr int chunk = 500;
    for (qsizetype start = 0; start < needles.size(); start += chunk) {
        const QStringList slice = needles.mid(start, chunk);
        const QString placeholders =
            QStringList(slice.size(), QStringLiteral("?")).join(QLatin1Char(','));
        QSqlQuery q(m_db);
        q.prepare(QStringLiteral("SELECT addr_norm, verified FROM junk_senders"
                                 " WHERE addr_norm IN (%1)").arg(placeholders));
        for (const QString &n : slice)
            q.addBindValue(n);
        if (!q.exec())
            continue;
        while (q.next())
            out.insert(q.value(0).toString(), q.value(1).toInt() != 0);
    }
    return out;
}

void MailStore::addJunkContentHash(const QString &hash)
{
    if (!m_db.isOpen() || hash.isEmpty())
        return;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("INSERT OR IGNORE INTO junk_content_hashes (hash, added)"
                             " VALUES (?, ?)"));
    q.addBindValue(hash);
    q.addBindValue(QDateTime::currentSecsSinceEpoch());
    q.exec();
}

void MailStore::removeJunkContentHash(const QString &hash)
{
    if (!m_db.isOpen() || hash.isEmpty())
        return;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("DELETE FROM junk_content_hashes WHERE hash = ?"));
    q.addBindValue(hash);
    q.exec();
}

bool MailStore::junkContentHashKnown(const QString &hash)
{
    if (!m_db.isOpen() || hash.isEmpty())
        return false;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("SELECT 1 FROM junk_content_hashes WHERE hash = ? LIMIT 1"));
    q.addBindValue(hash);
    return q.exec() && q.next();
}

void MailStore::addJunkContentParts(const QStringList &hashes)
{
    if (!m_db.isOpen() || hashes.isEmpty())
        return;
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    m_db.transaction();
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("INSERT OR IGNORE INTO junk_content_parts (hash, added)"
                             " VALUES (?, ?)"));
    for (const QString &h : hashes) {
        q.addBindValue(h);
        q.addBindValue(now);
        q.exec();
    }
    m_db.commit();
}

void MailStore::removeJunkContentParts(const QStringList &hashes)
{
    if (!m_db.isOpen() || hashes.isEmpty())
        return;
    m_db.transaction();
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("DELETE FROM junk_content_parts WHERE hash = ?"));
    for (const QString &h : hashes) {
        q.addBindValue(h);
        q.exec();
    }
    m_db.commit();
}

int MailStore::junkContentPartsKnown(const QStringList &hashes)
{
    if (!m_db.isOpen() || hashes.isEmpty())
        return 0;
    int known = 0;
    constexpr int chunk = 500;
    for (qsizetype start = 0; start < hashes.size(); start += chunk) {
        const QStringList slice = hashes.mid(start, chunk);
        QSqlQuery q(m_db);
        q.prepare(QStringLiteral("SELECT COUNT(*) FROM junk_content_parts WHERE hash IN (%1)")
                      .arg(QStringList(slice.size(), QStringLiteral("?"))
                               .join(QLatin1Char(','))));
        for (const QString &h : slice)
            q.addBindValue(h);
        if (q.exec() && q.next())
            known += q.value(0).toInt();
    }
    return known;
}

QHash<QString, QHash<QString, bool>> MailStore::junkSendersByDomain(const QSet<QString> &orgs)
{
    QHash<QString, QHash<QString, bool>> out;
    if (!m_db.isOpen() || orgs.isEmpty())
        return out;
    // The whole list, grouped here rather than in SQL: what makes two
    // addresses one organization is the Public Suffix List, which SQLite does
    // not have, and the list is as long as the number of senders one person
    // has junked by hand.
    QSqlQuery q(m_db);
    if (!q.exec(QStringLiteral("SELECT addr_norm, verified FROM junk_senders")))
        return out;
    while (q.next()) {
        const QString addr = q.value(0).toString();
        const QString org = SpamHeuristics::organizationalDomainOf(addr);
        if (orgs.contains(org))
            out[org].insert(addr, q.value(1).toInt() != 0);
    }
    return out;
}

QHash<QString, QStringList> MailStore::messageIdSenders(const QSet<QString> &msgids)
{
    QHash<QString, QStringList> out;
    if (!m_db.isOpen() || msgids.isEmpty())
        return out;
    QStringList needles;
    needles.reserve(msgids.size());
    for (const QString &raw : msgids) {
        const QString id = bareMessageId(raw);
        if (!id.isEmpty())
            needles.append(id);
    }
    constexpr int chunk = 500;
    for (qsizetype start = 0; start < needles.size(); start += chunk) {
        const QStringList slice = needles.mid(start, chunk);
        QSqlQuery q(m_db);
        q.prepare(QStringLiteral("SELECT DISTINCT msgid, sender FROM messages"
                                 " WHERE msgid IN (%1)")
                      .arg(QStringList(slice.size(), QStringLiteral("?"))
                               .join(QLatin1Char(','))));
        for (const QString &n : slice)
            q.addBindValue(n);
        if (!q.exec())
            continue;
        while (q.next())
            out[q.value(0).toString()].append(q.value(1).toString());
    }
    return out;
}

int MailStore::clearSpamVerdictsFrom(const QString &address)
{
    if (!m_db.isOpen())
        return 0;
    const QString norm = SpamHeuristics::normalizeAddress(address);
    if (norm.isEmpty() || !norm.contains(QLatin1Char('@')))
        return 0;
    // A rescue is about the person, so it has to reach the mail of theirs that
    // is already cached and already marked — in the inbox, in every other
    // folder, and in the message the user is looking at. Verdicts are computed
    // once and stored; without this the answer would only apply to mail that
    // arrives from now on, which is not what pressing the button looks like.
    //
    // A LIKE over the whole table, because `sender` holds a display value
    // ("Name <addr>") and there is no index that can answer this. That is
    // affordable here and nowhere else: this runs when a person presses a
    // button, once, not on the sync path.
    //
    // Matched on both spellings — the normalized address and the one that was
    // passed — because the column keeps whatever the message said, +tag and
    // all, while the list this is keyed on has the tag stripped.
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("UPDATE messages SET spam_score = ?, spam_state = ?,"
                             " spam_detail = '' WHERE spam_state < ?"
                             " AND (LOWER(sender) LIKE ? OR LOWER(sender) LIKE ?)"));
    q.addBindValue(SpamHeuristics::UserNotSpamWeight);
    q.addBindValue(int(MessageListModel::SpamUserCleared));
    q.addBindValue(int(MessageListModel::SpamUserCleared));
    q.addBindValue(QStringLiteral("%%%1%%").arg(norm));
    q.addBindValue(QStringLiteral("%%%1%%").arg(address.trimmed().toLower()));
    if (!q.exec())
        return 0;
    return q.numRowsAffected();
}

QSet<QString> MailStore::notSpamSenders(const QSet<QString> &addresses)
{
    QSet<QString> out;
    if (!m_db.isOpen() || addresses.isEmpty())
        return out;
    QStringList needles;
    needles.reserve(addresses.size());
    for (const QString &a : addresses) {
        const QString n = SpamHeuristics::normalizeAddress(a);
        if (!n.isEmpty() && n.contains(QLatin1Char('@')))
            needles.append(n);
    }
    if (needles.isEmpty())
        return out;
    // Chunked like knownCorrespondents(), and batched into the same pass for
    // the same reason: this is asked once per header the sync delivers.
    constexpr int chunk = 500;
    for (qsizetype start = 0; start < needles.size(); start += chunk) {
        const QStringList slice = needles.mid(start, chunk);
        const QString placeholders =
            QStringList(slice.size(), QStringLiteral("?")).join(QLatin1Char(','));
        QSqlQuery q(m_db);
        q.prepare(QStringLiteral("SELECT addr_norm FROM not_spam_senders"
                                 " WHERE addr_norm IN (%1)").arg(placeholders));
        for (const QString &n : slice)
            q.addBindValue(n);
        if (!q.exec())
            continue;
        while (q.next())
            out.insert(q.value(0).toString());
    }
    return out;
}

QSet<QString> MailStore::userClearedMessageIds(const QSet<QString> &msgids)
{
    // Soft-deleted rows are deliberately not excluded — see the header. While
    // the move is in flight the only row carrying the user's answer is the
    // outgoing copy, which is soft-deleted the moment the rescue is journalled.
    return lookupMessageIds(m_db, msgids,
                            QStringLiteral(" AND spam_state = %1")
                                .arg(int(MessageListModel::SpamUserCleared)));
}

QHash<QString, MailStore::DomainHistory>
MailStore::senderDomainHistory(const QSet<QString> &orgs)
{
    QHash<QString, DomainHistory> out;
    if (!m_db.isOpen() || orgs.isEmpty())
        return out;
    const QStringList list(orgs.cbegin(), orgs.cend());
    // Same chunking as knownCorrespondents, for the same reason: one statement
    // per FETCH batch rather than one per message, and never more bound
    // parameters than SQLite's default limit allows.
    constexpr int chunk = 500;
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    for (qsizetype start = 0; start < list.size(); start += chunk) {
        const QStringList slice = list.mid(start, chunk);
        const QString placeholders =
            QStringList(slice.size(), QStringLiteral("?")).join(QLatin1Char(','));
        QSqlQuery q(m_db);
        q.prepare(QStringLiteral("SELECT org, seen, first_seen FROM sender_domains"
                                 " WHERE org IN (%1)")
                      .arg(placeholders));
        for (const QString &o : slice)
            q.addBindValue(o);
        if (!q.exec())
            continue;
        while (q.next()) {
            DomainHistory h;
            h.seen = q.value(1).toInt();
            const qint64 first = q.value(2).toLongLong();
            // Age is measured to now rather than to last_seen: what the scorer
            // is asking is "has this domain been around a while", and a domain
            // that wrote fifty times last Tuesday should not read as old.
            h.days = first > 0 && now > first ? static_cast<int>((now - first) / 86400) : 0;
            out.insert(q.value(0).toString(), h);
        }
    }
    return out;
}

MailStore::SentTldProfile MailStore::sentTldProfile()
{
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    // Five minutes. Long enough that a whole FETCH batch is answered from one
    // scan, short enough that a Sent folder syncing in the background is
    // reflected while the user is still looking at the same inbox.
    constexpr qint64 ttl = 300;
    if (m_tldProfileAt > 0 && m_tldProfileAccount == m_accountKey
        && now - m_tldProfileAt < ttl)
        return m_tldProfile;

    SentTldProfile out;
    m_tldProfile = out;
    m_tldProfileAt = now;
    m_tldProfileAccount = m_accountKey;
    if (!m_db.isOpen() || m_accountKey.isEmpty())
        return out;

    // One row per address, not per sighting: use_count would let a single
    // colleague written to daily define the whole profile, which is a
    // statement about one habit rather than about where the mail goes.
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("SELECT addr_norm FROM recipients WHERE account = ?"));
    q.addBindValue(m_accountKey);
    if (!q.exec())
        return out;

    QHash<QString, int> counts;
    int sample = 0;
    while (q.next()) {
        const QString tld = SpamHeuristics::tldOf(q.value(0).toString());
        if (tld.isEmpty())
            continue;
        ++counts[tld];
        ++sample;
    }
    out.sample = sample;
    if (sample <= 0) {
        m_tldProfile = out;
        return out;
    }

    // A share threshold rather than a rank one. Ranking says "the top tenth of
    // your TLDs", which for the four or five TLDs a normal mailbox writes to
    // means exactly one — and the second one, holding a third of the mail,
    // would then read as unusual. What the rule needs to know is whether a TLD
    // carries a real part of the correspondence, and that is a share.
    const int pct = qBound(1, AdvancedConfig::i("spam/tldSharePercent"), 100);
    for (auto it = counts.cbegin(); it != counts.cend(); ++it) {
        if (it.value() * 100 >= sample * pct)
            out.familiar.append(it.key());
    }
    out.familiar.sort();
    m_tldProfile = out;
    return out;
}

QStringList MailStore::recipientCompletions(const QString &prefix, int limit)
{
    QStringList out;
    const QString needle = prefix.trimmed().toLower();
    if (!m_db.isOpen() || m_accountKey.isEmpty() || needle.isEmpty())
        return out;
    QString esc = needle;
    esc.replace(QLatin1Char('\\'), QLatin1String("\\\\"))
        .replace(QLatin1Char('%'), QLatin1String("\\%"))
        .replace(QLatin1Char('_'), QLatin1String("\\_"));
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral(
        "SELECT address FROM recipients WHERE account = ?"
        " AND (address LIKE ? ESCAPE '\\' OR lower(name) LIKE ? ESCAPE '\\')"
        " ORDER BY use_count DESC, last_used DESC LIMIT ?"));
    q.addBindValue(m_accountKey);
    const QString pattern = QLatin1Char('%') + esc + QLatin1Char('%');
    q.addBindValue(pattern);
    q.addBindValue(pattern);
    q.addBindValue(limit);
    if (q.exec()) {
        while (q.next())
            out.append(q.value(0).toString());
    }
    return out;
}

QList<MessageListModel::Header> MailStore::search(const QString &folder,
                                                  const QString &keyword, bool byRecipient)
{
    QList<MessageListModel::Header> out;
    if (!m_db.isOpen())
        return out;
    SlowGuard guard("search");
    searchOn(m_db, scoped(folder), keyword, m_ftsAvailable,
             [&out](const QList<MessageListModel::Header> &batch) {
                 out += batch;
                 return true;
             },
             false, byRecipient);
    return out;
}

void MailStore::searchOn(QSqlDatabase &db, const QString &scopedFolder, const QString &keyword,
                         bool ftsAvailable, const SearchSink &deliver, bool headersOnly,
                         bool byRecipient)
{
    if (!db.isOpen() || keyword.trimmed().isEmpty())
        return;
    QSet<qint64> seen;
    bool cancelled = false;

    // Handed over in batches rather than at the end: the two passes below walk
    // an index that may hold a hundred thousand rows for the folder, and the
    // reader wants the first names on screen while that is still going. The
    // sink returns false to abandon a search whose answer nobody is waiting for
    // any more — a newer query, or a folder switch.
    constexpr int kBatch = 10;
    const auto readRows = [&](QSqlQuery &q) {
        QList<MessageListModel::Header> batch;
        while (q.next()) {
            MessageListModel::Header h;
            h.uid = q.value(0).toLongLong();
            if (seen.contains(h.uid))
                continue;
            seen.insert(h.uid);
            h.subject = q.value(1).toString();
            h.from = q.value(2).toString();
            h.date = QDateTime::fromSecsSinceEpoch(q.value(3).toLongLong());
            h.seen = q.value(4).toBool();
            h.suspicious = q.value(5).toBool();
            h.authInfo = q.value(6).toString();
            h.attachKind = q.value(7).toInt();
            h.colorLabel = q.value(8).toInt();
            h.spamScore = q.value(9).toInt();
            h.spamState = q.value(10).toInt();
            h.spamDetail = q.value(11).toString();
            h.to = q.value(12).toString();
            h.forwarded = q.value(13).toBool();
            h.attachCount = q.value(14).toInt();
            h.calendarCount = q.value(15).toInt();
            batch.append(h);
            if (batch.size() < kBatch)
                continue;
            if (!deliver(batch)) {
                cancelled = true;
                return;
            }
            batch.clear();
        }
        if (!batch.isEmpty() && !deliver(batch))
            cancelled = true;
    };

    if (ftsAvailable) {
        QSqlQuery q(db);
        // MATCH must be a one-shot subquery, not a JOIN: with the join, the
        // planner put messages on the outside and re-ran the whole FTS query
        // for every row of the folder — tens of seconds where this form is
        // milliseconds (EXPLAIN: LIST SUBQUERY vs SCAN f per row).
        q.prepare(QStringLiteral(
            "SELECT m.uid, m.subject, m.sender, m.date, m.seen, m.suspicious, m.auth, m.attach,"
            " m.color, m.spam_score, m.spam_state, m.spam_detail, IFNULL(m.recipients, ''),"
            " m.forwarded, m.attach_n, m.ics_n"
            " FROM messages m"
            " WHERE m.rowid IN (SELECT rowid FROM fts WHERE fts MATCH ?)"
            " AND m.folder = ? AND m.soft_deleted = 0"
            " ORDER BY m.date DESC LIMIT 200"));
        // Quote as a literal phrase so FTS5 operators in user input can't
        // break it; the trailing * makes it a prefix query, so partial words
        // match too ("hung" finds "hungarian").
        QString phrase = keyword;
        phrase.replace(QLatin1Char('"'), QStringLiteral("\"\""));
        // {subject sender} is fts5's column filter — body stays out of the
        // match when only headers are wanted.
        // The index has no recipients column — adding one means rebuilding it,
        // and the substring pass below already answers a name in To. So a
        // recipient search narrows FTS to the subject and lets LIKE do the rest.
        const QString columns = byRecipient ? QStringLiteral("{subject}")
                                            : QStringLiteral("{subject sender}");
        q.addBindValue(headersOnly ? QStringLiteral("%1 : \"%2\"*").arg(columns, phrase)
                                   : QStringLiteral("\"%1\"*").arg(phrase));
        q.addBindValue(scopedFolder);
        if (q.exec())
            readRows(q);
        else
            qWarning() << "mailstore: fts search failed:" << q.lastError().text();
        // A pass that stopped on an error was sqlite3_interrupt()ed from the
        // GUI thread (see MailClient::abandonLocalSearch); the interrupt
        // flag only outlives the statement it hit, so the next pass would
        // run to the end. Ask the sink instead — an empty batch is the
        // question "still wanted?" — and it also covers an interrupt that
        // landed in the gap between the two statements.
        if (q.lastError().isValid() || !deliver({}))
            return;
    }
    if (cancelled)
        return;

    // Substring pass over subject/sender — catches word-internal fragments
    // the token-based FTS index cannot ("gari" inside "hungarian").
    QSqlQuery like(db);
    like.prepare(QStringLiteral(
        "SELECT uid, subject, sender, date, seen, suspicious, auth, attach, color,"
        " spam_score, spam_state, spam_detail, IFNULL(recipients, ''), forwarded,"
        " attach_n, ics_n FROM messages"
        " WHERE folder = ? AND soft_deleted = 0"
        " AND (subject LIKE ? ESCAPE '\\' OR %1 LIKE ? ESCAPE '\\')"
        " ORDER BY date DESC LIMIT 200")
                     // Whichever column the list is showing. In Sent every row
                     // has the same sender, so matching it finds the whole
                     // folder or nothing — the recipient is the name a person
                     // is actually looking for there.
                     .arg(byRecipient ? QStringLiteral("recipients")
                                      : QStringLiteral("sender")));
    QString escaped = keyword;
    escaped.replace(QLatin1Char('\\'), QStringLiteral("\\\\"));
    escaped.replace(QLatin1Char('%'), QStringLiteral("\\%"));
    escaped.replace(QLatin1Char('_'), QStringLiteral("\\_"));
    const QString pattern = QLatin1Char('%') + escaped + QLatin1Char('%');
    like.addBindValue(scopedFolder);
    like.addBindValue(pattern);
    like.addBindValue(pattern);
    if (like.exec())
        readRows(like);
}

// --- Diacritics-folding index rebuild --------------------------------------
//
// The tokenizer of an fts5 table is fixed at creation, so teaching the index to
// ignore accents means building a second one and swapping it in. It is done in
// slices on a worker, with the cursor persisted, because the index is as large
// as the mail that produced it: a single statement would hold the write lock
// for minutes and quitting halfway would throw the work away.

bool MailStore::beginFtsRebuild(QSqlDatabase &db)
{
    QSqlQuery q(db);
    if (!q.exec(QStringLiteral(
            "CREATE VIRTUAL TABLE IF NOT EXISTS fts_dia USING fts5("
            " subject, sender, body, folder UNINDEXED, uid UNINDEXED,"
            " tokenize = \"unicode61 remove_diacritics 2\")"))) {
        qWarning() << "mailstore: cannot create the folded index:" << q.lastError().text();
        return false;
    }
    return true;
}

qint64 MailStore::ftsRebuildCursor(QSqlDatabase &db)
{
    QSqlQuery q(db);
    q.prepare(QStringLiteral("SELECT value FROM meta_values WHERE key = 'fts_dia_cursor'"));
    return (q.exec() && q.next()) ? q.value(0).toLongLong() : 0;
}

int MailStore::copyFtsChunk(QSqlDatabase &db, qint64 *cursor, int limit)
{
    // Copied out of the old index rather than re-derived from the messages and
    // bodies: the body column holds text that cost a MIME parse to produce, and
    // re-extracting it for every cached message would turn minutes into days.
    QSqlQuery read(db);
    read.prepare(QStringLiteral(
        "SELECT rowid, subject, sender, body, folder, uid FROM fts"
        " WHERE rowid > ? ORDER BY rowid LIMIT ?"));
    read.addBindValue(*cursor);
    read.addBindValue(limit);
    if (!read.exec()) {
        qWarning() << "mailstore: index rebuild read failed:" << read.lastError().text();
        return -1;
    }

    db.transaction();
    QSqlQuery write(db);
    write.prepare(QStringLiteral(
        "INSERT INTO fts_dia (rowid, subject, sender, body, folder, uid)"
        " VALUES (?, ?, ?, ?, ?, ?)"));
    int copied = 0;
    qint64 last = *cursor;
    while (read.next()) {
        last = read.value(0).toLongLong();
        write.addBindValue(last);
        write.addBindValue(read.value(1));
        write.addBindValue(read.value(2));
        write.addBindValue(read.value(3));
        write.addBindValue(read.value(4));
        write.addBindValue(read.value(5));
        if (!write.exec()) {
            qWarning() << "mailstore: index rebuild write failed:" << write.lastError().text();
            db.rollback();
            return -1;
        }
        ++copied;
    }
    QSqlQuery mark(db);
    mark.prepare(QStringLiteral(
        "INSERT OR REPLACE INTO meta_values (key, value) VALUES ('fts_dia_cursor', ?)"));
    mark.addBindValue(QString::number(last));
    mark.exec();
    db.commit();
    *cursor = last;
    return copied;
}

bool MailStore::finishFtsRebuild(QSqlDatabase &db)
{
    // One transaction for the swap itself: at no point may a reader find the
    // search index missing.
    db.transaction();
    QSqlQuery q(db);
    const bool ok = q.exec(QStringLiteral("DROP TABLE fts"))
        && q.exec(QStringLiteral("ALTER TABLE fts_dia RENAME TO fts"))
        && q.exec(QStringLiteral("DELETE FROM meta_values WHERE key = 'fts_dia_cursor'"));
    if (!ok) {
        qWarning() << "mailstore: index swap failed, keeping the old index:"
                   << q.lastError().text();
        db.rollback();
        return false;
    }
    db.commit();
    return true;
}

qint64 MailStore::indexedMessageCount(QSqlDatabase &db)
{
    QSqlQuery q(db);
    // messages, not fts: counting an fts5 table means walking its own storage,
    // and this is only the denominator of a percentage.
    return (q.exec(QStringLiteral("SELECT count(*) FROM messages")) && q.next())
        ? q.value(0).toLongLong()
        : 0;
}

void MailStore::queueForReindex(QSqlDatabase &db, const QList<BodyWrite> &batch)
{
    if (!db.isOpen() || batch.isEmpty())
        return;
    QSqlQuery q(db);
    q.prepare(QStringLiteral(
        "INSERT OR IGNORE INTO fts_pending (folder, uid) VALUES (?, ?)"));
    for (const BodyWrite &w : batch) {
        q.addBindValue(w.scopedFolder);
        q.addBindValue(w.uid);
        q.exec();
    }
}

// --- the journal ------------------------------------------------------------
//
// Storage only. What an op *means* — which backend call it becomes, how it is
// undone, what confirming it purges — is MailClient's, because it is the only
// thing that holds a backend. Everything here is the durable list and the
// bookkeeping that keeps its order honest.

namespace
{
/// Column order shared by every read below and by journalRowOf().
constexpr const char *kJournalColumns =
    "id, account, op, folder, remote_ids, uids, target, flags_add, flags_del,"
    " queued_at, tries, last_error, retired";

/// The unit separator, as everywhere else in the cache — a mailbox path and a
/// backend message id can hold anything except this.
QString joinList(const QStringList &parts)
{
    return parts.join(QChar(0x1f));
}
QStringList splitList(const QString &packed)
{
    return packed.isEmpty() ? QStringList() : packed.split(QChar(0x1f));
}
} // namespace

MailStore::JournalOp MailStore::journalRowOf(const QSqlQuery &q)
{
    JournalOp op;
    op.id = q.value(0).toLongLong();
    op.account = q.value(1).toString();
    op.op = q.value(2).toString();
    op.folder = q.value(3).toString();
    op.remoteIds = splitList(q.value(4).toString());
    for (const QString &uid : splitList(q.value(5).toString()))
        op.uids.append(uid.toLongLong());
    op.target = q.value(6).toString();
    op.flagsAdd = splitList(q.value(7).toString());
    op.flagsDel = splitList(q.value(8).toString());
    op.queuedAt = q.value(9).toLongLong();
    op.tries = q.value(10).toInt();
    op.lastError = q.value(11).toString();
    op.retired = q.value(12).toInt() != 0;
    return op;
}

QList<MailStore::JournalOp> MailStore::journalSelect(const QString &where,
                                                     const QVariantList &binds) const
{
    QList<JournalOp> out;
    if (!m_db.isOpen())
        return out;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("SELECT %1 FROM journal %2")
                  .arg(QLatin1String(kJournalColumns), where));
    for (const QVariant &b : binds)
        q.addBindValue(b);
    if (!q.exec())
        return out;
    while (q.next())
        out.append(journalRowOf(q));
    return out;
}

qint64 MailStore::appendJournalOp(JournalOp op)
{
    if (!m_db.isOpen())
        return 0;
    if (op.account.isEmpty())
        op.account = m_accountKey;
    if (op.queuedAt <= 0)
        op.queuedAt = QDateTime::currentSecsSinceEpoch();
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral(
        "INSERT INTO journal (account, op, folder, remote_ids, uids, target,"
        " flags_add, flags_del, queued_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"));
    q.addBindValue(op.account);
    q.addBindValue(op.op);
    q.addBindValue(op.folder);
    q.addBindValue(joinList(op.remoteIds));
    QStringList uidText;
    uidText.reserve(op.uids.size());
    for (qint64 uid : std::as_const(op.uids))
        uidText.append(QString::number(uid));
    q.addBindValue(joinList(uidText));
    q.addBindValue(op.target);
    q.addBindValue(joinList(op.flagsAdd));
    q.addBindValue(joinList(op.flagsDel));
    q.addBindValue(op.queuedAt);
    if (!q.exec()) {
        qWarning() << "mailstore: journal append failed:" << q.lastError().text();
        return 0;
    }
    return q.lastInsertId().toLongLong();
}

QList<MailStore::JournalOp> MailStore::journalOps(const QString &account) const
{
    return journalSelect(QStringLiteral("WHERE account = ? AND retired = 0 ORDER BY id"),
                         {account});
}

QList<MailStore::JournalOp> MailStore::retiredJournalOps(const QString &account) const
{
    return journalSelect(QStringLiteral("WHERE account = ? AND retired = 1 ORDER BY id DESC"),
                         {account});
}

QList<MailStore::JournalOp> MailStore::journalOpsFor(const QString &account,
                                                     const QString &folder) const
{
    // Both ends of a move: an op that names the folder as its source and one
    // that is about to file mail into it are equally invalidated when the
    // folder's uids are renumbered.
    return journalSelect(
        QStringLiteral("WHERE account = ? AND retired = 0 AND (folder = ? OR target = ?)"
                       " ORDER BY id"),
        {account, folder, folder});
}

int MailStore::journalOpCount(const QString &account, bool retired) const
{
    if (!m_db.isOpen())
        return 0;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("SELECT count(*) FROM journal WHERE account = ? AND retired = ?"));
    q.addBindValue(account);
    q.addBindValue(retired ? 1 : 0);
    return (q.exec() && q.next()) ? q.value(0).toInt() : 0;
}

QSet<QString> MailStore::journalFolders(const QString &account) const
{
    QSet<QString> out;
    if (!m_db.isOpen())
        return out;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("SELECT folder, target FROM journal"
                             " WHERE account = ? AND retired = 0"));
    q.addBindValue(account);
    if (!q.exec())
        return out;
    while (q.next()) {
        out.insert(q.value(0).toString());
        // A move's destination is as unsyncable as its source: until the push
        // lands, the message the user can already see there is not on the
        // server, and a merge would purge it as a row the server never sent.
        const QString target = q.value(1).toString();
        if (!target.isEmpty())
            out.insert(target);
    }
    return out;
}

void MailStore::recordJournalFailure(qint64 id, const QString &error)
{
    if (!m_db.isOpen())
        return;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral(
        "UPDATE journal SET tries = tries + 1, last_error = ? WHERE id = ?"));
    q.addBindValue(error);
    q.addBindValue(id);
    q.exec();
}

void MailStore::retireJournalOp(qint64 id, const QString &error)
{
    if (!m_db.isOpen())
        return;
    QSqlQuery q(m_db);
    // The error is only overwritten when one is given: the cascade retires an
    // op's dependents, and their own last failure (if any) is less use to the
    // reader than the failure that actually stopped the chain.
    // IFNULL, not a bare comparison: a default-constructed QString binds as
    // SQL NULL, and "NULL = ''" is NULL rather than true — so the CASE fell
    // through to the ELSE and erased the very reason it was meant to keep.
    // The same trap the recipients column fell into in storeHeadersOn().
    q.prepare(QStringLiteral("UPDATE journal SET retired = 1,"
                             " last_error = CASE WHEN IFNULL(?, '') = ''"
                             "  THEN last_error ELSE ? END"
                             " WHERE id = ?"));
    q.addBindValue(error);
    q.addBindValue(error);
    q.addBindValue(id);
    q.exec();
}

void MailStore::dropJournalOp(qint64 id)
{
    if (!m_db.isOpen())
        return;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("DELETE FROM journal WHERE id = ?"));
    q.addBindValue(id);
    q.exec();
}

void MailStore::reviveJournalOp(qint64 id)
{
    if (!m_db.isOpen())
        return;
    QSqlQuery q(m_db);
    // queued_at is reset too, or an op retried after a week is dropped by the
    // age cap before it gets its second chance.
    q.prepare(QStringLiteral("UPDATE journal SET retired = 0, tries = 0, last_error = '',"
                             " queued_at = ? WHERE id = ?"));
    q.addBindValue(QDateTime::currentSecsSinceEpoch());
    q.addBindValue(id);
    q.exec();
}

void MailStore::clearRetiredJournalOps(const QString &account)
{
    if (!m_db.isOpen())
        return;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("DELETE FROM journal WHERE account = ? AND retired = 1"));
    q.addBindValue(account);
    q.exec();
}

void MailStore::dropAccountJournal(const QString &account)
{
    if (!m_db.isOpen())
        return;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("DELETE FROM journal WHERE account = ?"));
    q.addBindValue(account);
    q.exec();
}

QList<MailStore::JournalOp> MailStore::takeStaleJournalOps(const QString &account,
                                                           qint64 cutoffSecs)
{
    const QList<JournalOp> stale = journalSelect(
        QStringLiteral("WHERE account = ? AND retired = 0 AND queued_at < ? ORDER BY id DESC"),
        {account, cutoffSecs});
    // Newest first, because the caller rolls them back in that order — the same
    // rule the retire cascade follows, and for the same reason.
    for (const JournalOp &op : stale)
        dropJournalOp(op.id);
    return stale;
}

void MailStore::rewriteJournalFolder(const QString &account, qint64 afterId,
                                     const QString &from, const QString &to, QChar separator)
{
    if (!m_db.isOpen() || from.isEmpty() || from == to)
        return;
    // The subtree moves with its root, exactly as MailStore::renameFolderOn
    // re-keys the cached rows: "Work" -> "Archive/Work" also makes
    // "Work/2025" into "Archive/Work/2025".
    const QString prefix = from + separator;
    QSqlQuery q(m_db);
    // substr() rather than LIKE: a mailbox may legitimately be called
    // "50% off" or "read_me", and LIKE would read those as wildcards.
    q.prepare(QStringLiteral(
        "UPDATE journal SET"
        " folder = CASE WHEN folder = :from THEN :to"
        "               WHEN substr(folder, 1, :plen) = :prefix"
        "                    THEN :to || substr(folder, :cut)"
        "               ELSE folder END,"
        " target = CASE WHEN target = :from THEN :to"
        "               WHEN substr(target, 1, :plen) = :prefix"
        "                    THEN :to || substr(target, :cut)"
        "               ELSE target END"
        " WHERE account = :account AND id > :after AND retired = 0"
        "  AND (folder = :from OR substr(folder, 1, :plen) = :prefix"
        "       OR target = :from OR substr(target, 1, :plen) = :prefix)"));
    q.bindValue(QStringLiteral(":from"), from);
    q.bindValue(QStringLiteral(":to"), to);
    q.bindValue(QStringLiteral(":prefix"), prefix);
    q.bindValue(QStringLiteral(":plen"), prefix.size());
    // 1-based, and one past the old root: substr() then yields the separator
    // and everything under it, which is what the new root is glued to.
    q.bindValue(QStringLiteral(":cut"), from.size() + 1);
    q.bindValue(QStringLiteral(":account"), account);
    q.bindValue(QStringLiteral(":after"), afterId);
    if (!q.exec())
        qWarning() << "mailstore: journal folder rewrite failed:" << q.lastError().text();
}

QList<MailStore::JournalOp> MailStore::rewriteJournalIds(const QString &account, qint64 afterId,
                                                         const QString &from, const QString &to,
                                                         const QStringList &movedIds,
                                                         const QHash<QString, MovedMessage> &moved)
{
    QList<JournalOp> unnameable;
    if (!m_db.isOpen())
        return unnameable;
    const QSet<QString> relocated(movedIds.cbegin(), movedIds.cend());
    // Read, rewrite in C++, write back. The alternative is a per-id string
    // substitution in SQL over a \x1f-joined list, which cannot tell "12" from
    // "123" without re-implementing the split — and the queue is a handful of
    // rows, not a table.
    const QList<JournalOp> later = journalSelect(
        QStringLiteral("WHERE account = ? AND retired = 0 AND id > ? AND folder = ? ORDER BY id"),
        {account, afterId, from});
    for (const JournalOp &op : later) {
        if (op.remoteIds.isEmpty())
            continue; // a folder op: rewriteJournalFolder()'s business, not this
        // Only ops about the messages that moved. This test was missing, and
        // with no rename table to consult every later op in the folder fell
        // into "cannot be named": confirming one delete retired the deletes
        // and read marks queued behind it for *other* messages. Their rollback
        // put the deleted mail back, marked the read mail unread and reloaded
        // the list under the cursor — which is how the highlighted row and the
        // reading pane came to name two different messages.
        if (std::none_of(op.remoteIds.cbegin(), op.remoteIds.cend(),
                         [&relocated](const QString &id) { return relocated.contains(id); }))
            continue;
        QStringList rewritten;
        QStringList rewrittenUids;
        bool lost = false;
        for (const QString &id : op.remoteIds) {
            const auto it = moved.constFind(id);
            if (it == moved.cend()) {
                // The move succeeded but the server did not say under what name
                // the message now lives (no UIDPLUS COPYUID). It is still there
                // and the user's change stands; this later op simply has
                // nothing left to address.
                lost = true;
                break;
            }
            rewritten.append(it->remoteId);
            rewrittenUids.append(QString::number(it->uid));
        }
        if (lost) {
            unnameable.append(op);
            continue;
        }
        QSqlQuery q(m_db);
        q.prepare(QStringLiteral(
            "UPDATE journal SET folder = ?, remote_ids = ?, uids = ? WHERE id = ?"));
        q.addBindValue(to);
        q.addBindValue(joinList(rewritten));
        q.addBindValue(joinList(rewrittenUids));
        q.addBindValue(op.id);
        q.exec();
    }
    return unnameable;
}

// --- the outbox --------------------------------------------------------------
//
// Same division of labour as the journal above: the rows and their state
// machine live here, what a row *means* — the sendMessage() call, the Sent
// copy, the breadcrumbs — is MailClient's, the only thing holding a backend.

namespace
{
/// Column order shared by every outbox read and outboxRowOf().
constexpr const char *kOutboxColumns =
    "id, account, wire, envelope, sender, subject, created, attempts,"
    " last_error, next_try, state, encrypted, has_attachments, batch, batch_total";
} // namespace

MailStore::OutboxMessage MailStore::outboxRowOf(const QSqlQuery &q)
{
    OutboxMessage msg;
    msg.id = q.value(0).toLongLong();
    msg.account = q.value(1).toString();
    msg.wire = q.value(2).toByteArray();
    msg.envelope = splitList(q.value(3).toString());
    msg.sender = q.value(4).toString();
    msg.subject = q.value(5).toString();
    msg.created = q.value(6).toLongLong();
    msg.attempts = q.value(7).toInt();
    msg.lastError = q.value(8).toString();
    msg.nextTry = q.value(9).toLongLong();
    msg.state = q.value(10).toInt();
    msg.encrypted = q.value(11).toInt() != 0;
    msg.hasAttachments = q.value(12).toInt() != 0;
    msg.batch = q.value(13).toLongLong();
    msg.batchTotal = q.value(14).toInt();
    return msg;
}

QList<MailStore::OutboxMessage> MailStore::outboxSelect(const QString &where,
                                                        const QVariantList &binds) const
{
    QList<OutboxMessage> out;
    if (!m_db.isOpen())
        return out;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("SELECT %1 FROM outbox %2")
                  .arg(QLatin1String(kOutboxColumns), where));
    for (const QVariant &b : binds)
        q.addBindValue(b);
    if (!q.exec())
        return out;
    while (q.next())
        out.append(outboxRowOf(q));
    return out;
}

qint64 MailStore::enqueueOutbox(OutboxMessage msg)
{
    if (!m_db.isOpen())
        return 0;
    if (msg.account.isEmpty())
        msg.account = m_accountKey;
    if (msg.created <= 0)
        msg.created = QDateTime::currentSecsSinceEpoch();
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral(
        "INSERT INTO outbox (account, wire, envelope, sender, subject, created,"
        " next_try, encrypted, has_attachments, batch, batch_total)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"));
    q.addBindValue(msg.account);
    q.addBindValue(msg.wire);
    q.addBindValue(joinList(msg.envelope));
    q.addBindValue(msg.sender);
    q.addBindValue(msg.subject);
    q.addBindValue(msg.created);
    q.addBindValue(msg.nextTry);
    q.addBindValue(msg.encrypted ? 1 : 0);
    q.addBindValue(msg.hasAttachments ? 1 : 0);
    q.addBindValue(msg.batch);
    q.addBindValue(msg.batchTotal);
    if (!q.exec()) {
        qWarning() << "mailstore: outbox enqueue failed:" << q.lastError().text();
        return 0;
    }
    return q.lastInsertId().toLongLong();
}

qint64 MailStore::enqueueOutboxBatch(QList<OutboxMessage> msgs)
{
    if (!m_db.isOpen() || msgs.isEmpty())
        return 0;
    if (!m_db.transaction())
        return 0;
    // The batch id is the first row's id, which is not known until that row
    // is in: the first row is inserted with batch 0 and patched afterwards,
    // inside the same transaction.
    qint64 batch = 0;
    for (OutboxMessage &msg : msgs) {
        msg.batch = batch;
        msg.batchTotal = msgs.size();
        const qint64 id = enqueueOutbox(msg);
        if (id == 0) {
            m_db.rollback();
            return 0;
        }
        if (batch == 0) {
            batch = id;
            QSqlQuery q(m_db);
            q.prepare(QStringLiteral("UPDATE outbox SET batch = ? WHERE id = ?"));
            q.addBindValue(batch);
            q.addBindValue(id);
            if (!q.exec()) {
                m_db.rollback();
                return 0;
            }
            msg.batch = batch;
        }
    }
    if (!m_db.commit()) {
        m_db.rollback();
        return 0;
    }
    return batch;
}

qint64 MailStore::activeOutboxBatch(const QString &account) const
{
    if (!m_db.isOpen())
        return 0;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("SELECT MIN(batch) FROM outbox WHERE account = ?"
                             " AND batch != 0 AND state IN (0, 1)"));
    q.addBindValue(account);
    if (!q.exec() || !q.next())
        return 0;
    return q.value(0).toLongLong();
}

MailStore::OutboxBatchProgress MailStore::outboxBatchProgress(const QString &account,
                                                              qint64 batch) const
{
    OutboxBatchProgress p;
    if (!m_db.isOpen() || batch == 0)
        return p;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral(
        "SELECT MAX(batch_total), SUM(state IN (0, 1)), SUM(state = 2)"
        " FROM outbox WHERE account = ? AND batch = ?"));
    q.addBindValue(account);
    q.addBindValue(batch);
    if (!q.exec() || !q.next())
        return p;
    p.total = q.value(0).toInt();
    p.remaining = q.value(1).toInt();
    p.failed = q.value(2).toInt();
    return p;
}

int MailStore::dropOutboxBatch(const QString &account, qint64 batch)
{
    if (!m_db.isOpen() || batch == 0)
        return 0;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("DELETE FROM outbox WHERE account = ? AND batch = ?"
                             " AND state != 1"));
    q.addBindValue(account);
    q.addBindValue(batch);
    if (!q.exec())
        return 0;
    return q.numRowsAffected();
}

QList<MailStore::OutboxMessage> MailStore::outboxMessages(const QString &account) const
{
    return outboxSelect(QStringLiteral("WHERE account = ? ORDER BY id"), {account});
}

MailStore::OutboxMessage MailStore::outboxMessage(qint64 id) const
{
    const auto rows = outboxSelect(QStringLiteral("WHERE id = ?"), {id});
    return rows.isEmpty() ? OutboxMessage() : rows.first();
}

MailStore::OutboxMessage MailStore::nextOutboxMessage(const QString &account,
                                                      qint64 nowSecs) const
{
    const auto rows = outboxSelect(
        QStringLiteral("WHERE account = ? AND state = 0 AND next_try <= ? AND batch = 0"
                       " ORDER BY id LIMIT 1"),
        {account, nowSecs});
    return rows.isEmpty() ? OutboxMessage() : rows.first();
}

MailStore::OutboxMessage MailStore::nextOutboxBatchMessage(const QString &account,
                                                           qint64 batch,
                                                           qint64 nowSecs) const
{
    const auto rows = outboxSelect(
        QStringLiteral("WHERE account = ? AND batch = ? AND state = 0 AND next_try <= ?"
                       " ORDER BY id LIMIT 1"),
        {account, batch, nowSecs});
    return rows.isEmpty() ? OutboxMessage() : rows.first();
}

int MailStore::outboxCount(const QString &account) const
{
    if (!m_db.isOpen())
        return 0;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("SELECT COUNT(*) FROM outbox WHERE account = ?"));
    q.addBindValue(account);
    if (!q.exec() || !q.next())
        return 0;
    return q.value(0).toInt();
}

qint64 MailStore::outboxNextTry(const QString &account) const
{
    if (!m_db.isOpen())
        return 0;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral(
        "SELECT MIN(next_try) FROM outbox WHERE account = ? AND state = 0 AND batch = 0"));
    q.addBindValue(account);
    if (!q.exec() || !q.next() || q.value(0).isNull())
        return 0;
    return q.value(0).toLongLong();
}

void MailStore::markOutboxSending(qint64 id)
{
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("UPDATE outbox SET state = 1 WHERE id = ?"));
    q.addBindValue(id);
    q.exec();
}

void MailStore::recordOutboxFailure(qint64 id, const QString &error, qint64 nextTry,
                                    bool permanent)
{
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral(
        "UPDATE outbox SET state = ?, attempts = attempts + 1, last_error = ?,"
        " next_try = ? WHERE id = ?"));
    q.addBindValue(permanent ? int(Failed) : int(Queued));
    q.addBindValue(error);
    q.addBindValue(nextTry);
    q.addBindValue(id);
    q.exec();
}

void MailStore::deferOutboxMessage(qint64 id)
{
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("UPDATE outbox SET state = 0 WHERE id = ?"));
    q.addBindValue(id);
    q.exec();
}

void MailStore::dropOutboxMessage(qint64 id)
{
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("DELETE FROM outbox WHERE id = ?"));
    q.addBindValue(id);
    q.exec();
}

void MailStore::reviveOutboxMessage(qint64 id)
{
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral(
        "UPDATE outbox SET state = 0, attempts = 0, last_error = '', next_try = 0"
        " WHERE id = ?"));
    q.addBindValue(id);
    q.exec();
}

int MailStore::recoverStaleOutbox(const QString &account, const QString &note)
{
    if (!m_db.isOpen())
        return 0;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral(
        "UPDATE outbox SET state = 2, last_error = ? WHERE account = ? AND state = 1"));
    q.addBindValue(note);
    q.addBindValue(account);
    if (!q.exec())
        return 0;
    return q.numRowsAffected();
}

void MailStore::dropAccountOutbox(const QString &account)
{
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("DELETE FROM outbox WHERE account = ?"));
    q.addBindValue(account);
    q.exec();
}

QStringList MailStore::subjectsOf(const QString &folder, const QList<qint64> &uids, int limit)
{
    QStringList out;
    if (!m_db.isOpen() || uids.isEmpty())
        return out;
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("SELECT subject FROM messages WHERE folder = ? AND uid = ?"));
    const QString key = scoped(folder);
    for (qint64 uid : uids) {
        if (out.size() >= limit)
            break;
        q.addBindValue(key);
        q.addBindValue(uid);
        out.append((q.exec() && q.next()) ? q.value(0).toString() : QString());
    }
    return out;
}

// --- soft delete ------------------------------------------------------------

namespace
{
/// Both directions of the flag are the same statement.
void setSoftDeleted(QSqlDatabase &db, const QString &scopedFolder, const QList<qint64> &uids,
                    bool deleted)
{
    if (!db.isOpen() || uids.isEmpty())
        return;
    db.transaction();
    QSqlQuery q(db);
    q.prepare(QStringLiteral("UPDATE messages SET soft_deleted = ?"
                             " WHERE folder = ? AND uid = ?"));
    for (qint64 uid : uids) {
        q.addBindValue(deleted ? 1 : 0);
        q.addBindValue(scopedFolder);
        q.addBindValue(uid);
        q.exec();
    }
    db.commit();
}
} // namespace

void MailStore::softDeleteMessages(const QString &folder, const QList<qint64> &uids)
{
    setSoftDeleted(m_db, scoped(folder), uids, true);
}

void MailStore::softDeleteMessagesIn(const QString &account, const QString &folder,
                                     const QList<qint64> &uids)
{
    setSoftDeleted(m_db, scopedIn(account, folder), uids, true);
}

void MailStore::restoreSoftDeleted(const QString &folder, const QList<qint64> &uids)
{
    setSoftDeleted(m_db, scoped(folder), uids, false);
}

QHash<QString, QList<qint64>> MailStore::softDeletedIn(const QString &account) const
{
    QHash<QString, QList<qint64>> out;
    if (!m_db.isOpen() || account.isEmpty())
        return out;
    // Half-open range over "account\x1f<folder>", the same trick
    // unreadCountsOn() uses — a LIKE could not seek the index.
    const QString lo = account + QChar(0x1f);
    QString hi = lo;
    hi[hi.size() - 1] = QChar(0x20);
    QSqlQuery q(m_db);
    q.prepare(QStringLiteral("SELECT folder, uid FROM messages"
                             " WHERE soft_deleted = 1 AND folder >= ? AND folder < ?"));
    q.addBindValue(lo);
    q.addBindValue(hi);
    if (!q.exec())
        return out;
    while (q.next())
        out[q.value(0).toString().section(QChar(0x1f), 1)].append(q.value(1).toLongLong());
    return out;
}
