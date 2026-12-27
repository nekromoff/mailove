// SPDX-FileCopyrightText: (c) 2026 Daniel Duris, dusoft@staznosti.sk
// SPDX-License-Identifier: LGPL-3.0-or-later

/// Pass/fail checks for the spam scorer, as opposed to tests/spamtool, which
/// only prints what fired.
///
/// Two things are being guarded, and the second matters more than the first.
/// One: every rule still fires on the shape it was written for — a rule that
/// silently stops matching is a filter quietly getting worse, and nothing else
/// in the build would notice. Two: none of the ham below ever reaches the
/// unsure threshold. A spam filter's only real cost is the wanted message it
/// hides, so the ham set is the part of this file that must never be relaxed
/// to make a new rule fit; the rule gets a lower weight instead.
///
/// The messages are written inline rather than kept as .eml files: each one
/// exists to exercise exactly one rule, and having the header that triggers it
/// three lines above the assertion is what keeps the pair honest.
///
/// Self-contained: no cache, no network, no keyring, and a throwaway config
/// location — every weight is overridable through advanced.conf now, so a
/// reader's own file would otherwise decide what this test measures. The
/// Public Suffix List is
/// loaded from a handful of rules written into this file rather than the real
/// one, so the domain-alignment rules are exercised the same way on every
/// machine and a stale download cannot change what a check means.
///
/// Exit 0 = all checks passed.

#include "advancedconfig.h"
#include "publicsuffixlist.h"
#include "spamheuristics.h"

#include <QByteArray>
#include <QCoreApplication>
#include <QDir>
#include <QStringList>
#include <QTextStream>

namespace
{
QTextStream out(stdout);
int failures = 0;

void check(bool ok, const QString &what)
{
    out << (ok ? "ok   " : "FAIL ") << what << '\n';
    if (!ok)
        ++failures;
    out.flush();
}

bool fired(const SpamHeuristics::Score &s, const char *id)
{
    for (const SpamHeuristics::Hit &h : s.hits) {
        if (h.id == QLatin1String(id))
            return true;
    }
    return false;
}

/// The evidence line a rule wrote, for the rules whose wording is load-bearing:
/// "written in Cyrillic" and "disguised as Cyrillic" are opposite accusations
/// carrying the same weight, and only the detail tells the user which is meant.
QString detailOf(const SpamHeuristics::Score &s, const char *id)
{
    for (const SpamHeuristics::Hit &h : s.hits) {
        if (h.id == QLatin1String(id))
            return h.detail;
    }
    return QString();
}

QString hitList(const SpamHeuristics::Score &s)
{
    QStringList ids;
    for (const SpamHeuristics::Hit &h : s.hits)
        ids.append(QStringLiteral("%1%2").arg(h.id).arg(h.weight));
    return ids.join(QLatin1Char(' '));
}

SpamHeuristics::Message headOnly(const char *head)
{
    SpamHeuristics::Message m;
    m.head = QByteArray(head);
    return m;
}

/// A well-formed head with nothing wrong with it, so a rule under test is the
/// only thing a fixture is missing. Anything a fixture wants to break it
/// replaces by writing that field itself.
const char *plainHead()
{
    return "Received: from mail.sender.test (mail.sender.test [198.51.100.7])"
           " by mx.example.org; Fri, 14 Aug 2026 09:00:01 +0000\r\n"
           "From: Alice Sender <alice@sender.test>\r\n"
           "To: You <you@example.org>\r\n"
           "Subject: Lunch on Thursday\r\n"
           "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
           "Message-ID: <c1@sender.test>\r\n";
}

/// One rule, one message. Asserts the rule fired and — because a rule that
/// fires with the wrong strength is as much a defect as one that does not fire
/// — that the verdict came out where it was meant to.
void expectRule(const char *id, const char *head, SpamHeuristics::Verdict want,
                const SpamHeuristics::Context &ctx = {})
{
    const SpamHeuristics::Score s = SpamHeuristics::score(headOnly(head), ctx);
    check(fired(s, id), QStringLiteral("%1 fires (total %2: %3)")
                            .arg(QLatin1String(id))
                            .arg(s.total)
                            .arg(hitList(s)));
    check(s.verdict == want, QStringLiteral("%1 verdict %2, wanted %3")
                                 .arg(QLatin1String(id))
                                 .arg(int(s.verdict))
                                 .arg(int(want)));
}

// --- the new header rules ------------------------------------------------

void testBrandImpersonation()
{
    expectRule("brand-impersonation",
               "Received: from x.test (x.test [198.51.100.9]) by mx.example.org;"
               " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
               "From: \"PayPal Service\" <billing@secure-x1z.test>\r\n"
               "To: You <you@example.org>\r\n"
               "Subject: Your account\r\n"
               "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
               "Message-ID: <b1@secure-x1z.test>\r\n",
               SpamHeuristics::Verdict::Unsure);

    // The same name from the domain the brand really uses must say nothing.
    const SpamHeuristics::Score genuine = SpamHeuristics::score(
        headOnly("Received: from mx.paypal.com (mx.paypal.com [198.51.100.9])"
                 " by mx.example.org; Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                 "From: \"PayPal Service\" <service@paypal.com>\r\n"
                 "To: You <you@example.org>\r\n"
                 "Subject: Your receipt\r\n"
                 "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                 "Message-ID: <b2@paypal.com>\r\n"),
        {});
    check(!fired(genuine, "brand-impersonation"),
          QStringLiteral("brand-impersonation silent on the brand's own domain (%1)")
              .arg(hitList(genuine)));

    // And familiarity clears it, for the brand that mails via a bulk sender.
    SpamHeuristics::Context familiar;
    familiar.seenFromOrg = 40;
    familiar.daysKnownOrg = 200;
    const SpamHeuristics::Score known = SpamHeuristics::score(
        headOnly("Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
                 " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                 "From: \"Apple\" <no-reply@apple-mailer.test>\r\n"
                 "To: You <you@example.org>\r\n"
                 "Subject: Your receipt\r\n"
                 "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                 "Message-ID: <b3@apple-mailer.test>\r\n"),
        familiar);
    check(!fired(known, "brand-impersonation"),
          QStringLiteral("brand-impersonation silent on a familiar domain (%1)")
              .arg(hitList(known)));
}

void testFreemailShapes()
{
    expectRule("freemail-reply-to",
               "Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
               " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
               "From: Finance <finance@supplier-co.test>\r\n"
               "Reply-To: supplier.finance881@gmail.com\r\n"
               "To: You <you@example.org>\r\n"
               "Subject: Updated bank details\r\n"
               "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
               "Message-ID: <f1@supplier-co.test>\r\n",
               SpamHeuristics::Verdict::Unsure);

    expectRule("freemail-brand-name",
               "Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
               " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
               "From: \"Acme Billing Support\" <acme.billing44@gmail.com>\r\n"
               "To: You <you@example.org>\r\n"
               "Subject: Invoice overdue\r\n"
               "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
               "Message-ID: <f2@gmail.com>\r\n",
               SpamHeuristics::Verdict::Unsure);

    // An ordinary person mailing from the same provider must stay clean.
    const SpamHeuristics::Score person = SpamHeuristics::score(
        headOnly("Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
                 " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                 "From: \"Jana Novakova\" <jana.novakova@gmail.com>\r\n"
                 "To: You <you@example.org>\r\n"
                 "Subject: Photos from Saturday\r\n"
                 "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                 "Message-ID: <f3@gmail.com>\r\n"),
        {});
    check(!fired(person, "freemail-brand-name"),
          QStringLiteral("freemail-brand-name silent on a person (%1)").arg(hitList(person)));
}

void testEnvelopeAndRouting()
{
    // A platform posting for a domain that authorises it in SPF. Scored at all,
    // this was 6% of a real inbox; the rule is gone and this pins it gone.
    const SpamHeuristics::Score esp = SpamHeuristics::score(
        headOnly("Return-Path: <bounce@mailin.fr>\r\n"
                 "Received: from a.mailin.fr (a.mailin.fr [198.51.100.9]) by mx.example.org;"
                 " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                 "From: Alerts <alerts@phish.id>\r\n"
                 "To: You <you@example.org>\r\n"
                 "Subject: Statement ready\r\n"
                 "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                 "Message-ID: <e1@mailin.fr>\r\n"),
        {});
    check(!fired(esp, "return-path-mismatch") && esp.total == 0,
          QStringLiteral("a platform posting under its own envelope scores nothing (%1)")
              .arg(hitList(esp)));

    expectRule("single-hop-unknown",
               "Received: from unknown ([203.0.113.9]) by mx.example.org;"
               " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
               "From: Sender <s@one-hop.test>\r\n"
               "To: You <you@example.org>\r\n"
               "Subject: Hello\r\n"
               "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
               "Message-ID: <e2@one-hop.test>\r\n",
               SpamHeuristics::Verdict::Ham);

    // The same one hop with no "from" clause at all, but written by a server
    // that logged the client in ("with ESMTPSA"): Purelymail's and Proton's
    // submission line, which hides the client's address on purpose. This is
    // the user's own reply-all coming back to them, and it fired the rule.
    const SpamHeuristics::Score submitted = SpamHeuristics::score(
        headOnly("Received: by smtp.purelymail.com (Purelymail SMTP) with ESMTPSA id -1721655070;"
                 " (version=TLSv1.3 cipher=TLS_AES_256_GCM_SHA384);"
                 " Wed, 16 Sep 2026 11:25:39 +0000 (UTC)\r\n"
                 "From: Sender <s@one-hop.test>\r\n"
                 "To: You <you@example.org>\r\n"
                 "Subject: Re: hello\r\n"
                 "Date: Wed, 16 Sep 2026 13:25:37 +0200\r\n"
                 "Message-ID: <e2b@smtp.purelymail.com>\r\n"),
        {});
    check(!fired(submitted, "single-hop-unknown"),
          QStringLiteral("an authenticated submission hop is not an unknown host (%1)")
              .arg(hitList(submitted)));

    expectRule("undisclosed-recipients",
               "Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
               " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
               "From: Sender <s@blast.test>\r\n"
               "To: undisclosed-recipients:;\r\n"
               "Subject: Offer inside\r\n"
               "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
               "Message-ID: <e3@blast.test>\r\n",
               SpamHeuristics::Verdict::Ham);

    SpamHeuristics::Context mine;
    mine.ownAddresses = {QStringLiteral("you@example.org")};
    expectRule("not-addressed-to-you",
               "Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
               " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
               "From: Sender <s@blast.test>\r\n"
               "To: someone-else@elsewhere.test\r\n"
               "Subject: Offer inside\r\n"
               "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
               "Message-ID: <e4@blast.test>\r\n",
               SpamHeuristics::Verdict::Ham, mine);

    // Delivered-To answers the alias the account list does not know about.
    const SpamHeuristics::Score alias = SpamHeuristics::score(
        headOnly("Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
                 " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                 "Delivered-To: you@example.org\r\n"
                 "From: Sender <s@list.test>\r\n"
                 "To: announce@list.test\r\n"
                 "Subject: Release notes\r\n"
                 "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                 "Message-ID: <e5@list.test>\r\n"),
        mine);
    check(!fired(alias, "not-addressed-to-you"),
          QStringLiteral("not-addressed-to-you silent when Delivered-To is ours (%1)")
              .arg(hitList(alias)));
}

void testSubjectTricks()
{
    expectRule("zero-width-obfuscation",
               "Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
               " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
               "From: Sender <s@x1z.test>\r\n"
               "To: You <you@example.org>\r\n"
               "Subject: Pay\xE2\x80\x8BPal account limited\r\n"
               "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
               "Message-ID: <s1@x1z.test>\r\n",
               SpamHeuristics::Verdict::Unsure);

    expectRule("charset-mismatch",
               "Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
               " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
               "From: Sender <s@x1z.test>\r\n"
               "To: You <you@example.org>\r\n"
               "Subject: =?gb2312?B?SGVsbG8gZnJpZW5k?=\r\n"
               "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
               "Message-ID: <s2@x1z.test>\r\n",
               SpamHeuristics::Verdict::Ham);
}

void testThreadReplyIsHam()
{
    SpamHeuristics::Context ctx;
    ctx.inReplyToKnown = true;
    // A reply that would otherwise have collected several small penalties.
    const SpamHeuristics::Score s = SpamHeuristics::score(
        headOnly("Received: from unknown ([203.0.113.9]) by mx.example.org;"
                 " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                 "From: Colleague <c@partner.test>\r\n"
                 "Reply-To: c.private@gmail.com\r\n"
                 "To: You <you@example.org>\r\n"
                 "Subject: Re: the contract\r\n"
                 "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                 "In-Reply-To: <earlier@example.org>\r\n"
                 "Message-ID: <t1@partner.test>\r\n"),
        ctx);
    check(fired(s, "thread-reply"),
          QStringLiteral("thread-reply fires (%1)").arg(hitList(s)));
    check(s.verdict == SpamHeuristics::Verdict::Ham,
          QStringLiteral("a reply in a known thread stays ham (total %1)").arg(s.total));
}

/// Four false positives found by running the scorer over a real mailbox, each
/// one a rule reading a legitimate arrangement as an attack. They are grouped
/// here because they share a cause: the assumption that the domain in From is
/// the only domain a legitimate message may involve. It is not — mail crosses
/// relays, is posted by mailing platforms, and links to a brand's own alias
/// domains, and none of that is evidence of anything.
void testMeasuredFalsePositives()
{
    // 1. Google Groups rewrites From to the list and keeps the author's name
    //    in the display name. Reading the two together said the user's own
    //    company was impersonating Google.
    const SpamHeuristics::Score viaList = SpamHeuristics::score(
        headOnly("Received: from mail-relay.test (mail-relay.test [198.51.100.2])"
                 " by mx.example.org; Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                 "From: \"'Google Ads' via mcc\" <mcc@company.test>\r\n"
                 "To: You <you@example.org>\r\n"
                 "Subject: Your campaign report\r\n"
                 "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                 "Message-ID: <v1@company.test>\r\n"),
        {});
    check(!fired(viaList, "brand-impersonation"),
          QStringLiteral("a \"X via list\" relay is not brand impersonation (%1)")
              .arg(hitList(viaList)));

    // 2. A mailing list breaks SPF and DKIM by design; ARC is what carries the
    //    original verdict past it. Without reading ARC the scorer marked every
    //    list a user subscribes to, and revoked Rule 0 for lists they post to.
    SpamHeuristics::Context relayFail;
    relayFail.authFailed = true;
    relayFail.arcPassed = true;
    relayFail.knownCorrespondent = true;
    const char *listMail =
        "Received: from lists.project.test (lists.project.test [198.51.100.8])"
        " by mx.example.org; Fri, 14 Aug 2026 09:00:01 +0000\r\n"
        "From: Contributor <contributor@personal.test>\r\n"
        "To: devel@lists.project.test\r\n"
        "Subject: [PATCH] tidy up the parser\r\n"
        "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
        "List-Id: <devel.lists.project.test>\r\n"
        "List-Unsubscribe: <https://lists.project.test/u>\r\n"
        "Message-ID: <v2@personal.test>\r\n";
    const SpamHeuristics::Score arcOk = SpamHeuristics::score(headOnly(listMail), relayFail);
    check(!fired(arcOk, "auth-fail") && !fired(arcOk, "known-contact-spoofed"),
          QStringLiteral("arc=pass explains a relay's SPF/DKIM failure (%1)")
              .arg(hitList(arcOk)));
    check(arcOk.exempt || arcOk.verdict == SpamHeuristics::Verdict::Ham,
          QStringLiteral("list mail with arc=pass stays ham (total %1)").arg(arcOk.total));

    // Without ARC the same failure must still count: this is a suppression
    // with a reason, not a way for anything claiming to be a list to opt out.
    SpamHeuristics::Context noArc = relayFail;
    noArc.arcPassed = false;
    const SpamHeuristics::Score noArcScore = SpamHeuristics::score(headOnly(listMail), noArc);
    check(fired(noArcScore, "known-contact-spoofed"),
          QStringLiteral("without ARC the failure still counts (%1)").arg(hitList(noArcScore)));

    // 3. A brand's own link shortener is not a mismatch. c.gle is Google's.
    SpamHeuristics::Message m;
    m.head = QByteArray("Received: from mx.google.com (mx.google.com [198.51.100.1])"
                        " by mx.example.org; Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                        "From: Google <googlebase-noreply@google.com>\r\n"
                        "To: You <you@example.org>\r\n"
                        "Subject: Merchant Center update\r\n"
                        "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                        "Message-ID: <v3@google.com>\r\n");
    m.html = QStringLiteral("<a href=\"https://c.gle/abc123\">www.google.com</a>");
    const SpamHeuristics::Score alias = SpamHeuristics::score(m, {});
    check(!fired(alias, "link-text-mismatch") && !fired(alias, "url-shortener"),
          QStringLiteral("a brand's own shortener is not a mismatch (%1)").arg(hitList(alias)));

    // But a lookalike still is: the family test must not become a way through.
    // The second form is the one that matters — a brand's domain used as a
    // *prefix* of somebody else's must never read as belonging to the brand.
    m.html = QStringLiteral("<a href=\"https://google.com.evil-x1z.test/a\">www.google.com</a>");
    const SpamHeuristics::Score prefixed = SpamHeuristics::score(m, {});
    check(fired(prefixed, "link-text-mismatch"),
          QStringLiteral("a brand name as someone else's prefix still fires (%1)")
              .arg(hitList(prefixed)));

    m.html = QStringLiteral("<a href=\"https://g00gle-login.test/abc\">www.google.com</a>");
    const SpamHeuristics::Score fake = SpamHeuristics::score(m, {});
    check(fired(fake, "link-text-mismatch"),
          QStringLiteral("a genuine link mismatch still fires (%1)").arg(hitList(fake)));

    // 3b. The general form of the same problem, and the reason the alias table
    //     cannot be the mechanism: a brand's asset and CDN domains are not
    //     enumerable, and there will always be one more. Nothing here depends
    //     on stripecdn.com being listed — it is exempt because the *sender* is
    //     Stripe, and a brand cannot impersonate itself.
    m.head = QByteArray("Received: from mx.stripe.com (mx.stripe.com [198.51.100.1])"
                        " by mx.example.org; Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                        "From: Stripe <receipts@stripe.com>\r\n"
                        "To: You <you@example.org>\r\n"
                        "Subject: Your receipt\r\n"
                        "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                        "Message-ID: <v5@stripe.com>\r\n");
    m.html = QStringLiteral("<a href=\"https://stripe.assets.stripecdn.test/x\">View</a>");
    const SpamHeuristics::Score ownCdn = SpamHeuristics::score(m, {});
    check(ownCdn.total == 0,
          QStringLiteral("a brand's own unlisted CDN is not impersonation (%1)")
              .arg(hitList(ownCdn)));

    // The exemption is conditioned on authentication: a forged From claiming to
    // be the brand must not be able to buy silence with the claim itself.
    SpamHeuristics::Context forgedBrand;
    forgedBrand.authFailed = true;
    const SpamHeuristics::Score forgedCdn = SpamHeuristics::score(m, forgedBrand);
    check(forgedCdn.verdict == SpamHeuristics::Verdict::Spam,
          QStringLiteral("the same mail with a failed authentication is marked (total %1: %2)")
              .arg(forgedCdn.total)
              .arg(hitList(forgedCdn)));

    // 4. Mailing platforms mint Message-IDs on their own domain while the
    //    sending domain authorises them in SPF. The rule that read that as a
    //    discrepancy fired on 61% of a real mailbox and is gone; this pins it.
    const SpamHeuristics::Score espMsgid = SpamHeuristics::score(
        headOnly("Received: from mail.mandrillapp.com (mail.mandrillapp.com [198.51.100.10])"
                 " by mx.example.org; Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                 "From: Petition <info@chcemvediet.sk>\r\n"
                 "To: You <you@example.org>\r\n"
                 "Subject: Your request was answered\r\n"
                 "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                 "Message-ID: <v4@mandrillapp.com>\r\n"),
        {});
    check(!fired(espMsgid, "msgid-domain-mismatch"),
          QStringLiteral("an ESP-minted Message-ID is not scored (%1)").arg(hitList(espMsgid)));
    check(espMsgid.total < SpamHeuristics::UnsureThreshold,
          QStringLiteral("ordinary platform-sent mail scores %1, under %2")
              .arg(espMsgid.total)
              .arg(SpamHeuristics::UnsureThreshold));
}

/// Ordinary bulk mail through a mailing platform: a different envelope domain,
/// a different Reply-To, a Message-ID minted by the platform. Three separate
/// rules used to read that as three findings and reach the unsure threshold on
/// it; two of them are now gone and the third cannot get there alone.
void testPlatformMailStaysQuiet()
{
    const SpamHeuristics::Score s = SpamHeuristics::score(
        headOnly("Return-Path: <bounce@esp.test>\r\n"
                 "Received: from mta.esp.test (mta.esp.test [198.51.100.11])"
                 " by mx.example.org; Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                 "From: Shop <news@shop.test>\r\n"
                 "Reply-To: replies@esp.test\r\n"
                 "To: You <you@example.org>\r\n"
                 "Subject: This week's offers\r\n"
                 "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                 "Message-ID: <a1@esp.test>\r\n"),
        {});
    check(s.total < SpamHeuristics::UnsureThreshold,
          QStringLiteral("bulk mail through an ESP scores %1, under %2 (%3)")
              .arg(s.total)
              .arg(SpamHeuristics::UnsureThreshold)
              .arg(hitList(s)));
}

/// The junk folder, which is a fact rather than a guess and outranks every
/// other rule here — including Rule 0, whose whole purpose is to protect mail
/// from people the user writes to. If the user threw a known contact's message
/// in the bin, the filter's opinion about that contact is not the relevant one.
void testJunkFolderIsDecisive()
{
    SpamHeuristics::Context junk;
    junk.inJunkFolder = true;
    const char *ordinary =
        "Received: from mail.sender.test (mail.sender.test [198.51.100.7])"
        " by mx.example.org; Fri, 14 Aug 2026 09:00:01 +0000\r\n"
        "From: Alice Sender <alice@sender.test>\r\n"
        "To: You <you@example.org>\r\n"
        "Subject: Lunch on Thursday\r\n"
        "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
        "Message-ID: <j1@sender.test>\r\n";

    const SpamHeuristics::Score s = SpamHeuristics::score(headOnly(ordinary), junk);
    check(fired(s, "junk-folder") && s.verdict == SpamHeuristics::Verdict::Spam,
          QStringLiteral("mail in the junk folder is marked (total %1)").arg(s.total));

    // Rule 0 must not exempt it: the user's own filing beats the allowlist.
    SpamHeuristics::Context knownInJunk = junk;
    knownInJunk.knownCorrespondent = true;
    const SpamHeuristics::Score known = SpamHeuristics::score(headOnly(ordinary), knownInJunk);
    check(!known.exempt && known.verdict == SpamHeuristics::Verdict::Spam,
          QStringLiteral("a known contact moved to junk is still marked (total %1, exempt %2)")
              .arg(known.total)
              .arg(known.exempt));

    // Nor may any accumulation of ham credit pull it back out.
    SpamHeuristics::Context hammy = junk;
    hammy.crypto = 2;          // OpenPGP signed, -50
    hammy.authPassed = true;
    hammy.inReplyToKnown = true; // -30
    hammy.seenFromOrg = 100;
    hammy.daysKnownOrg = 400;  // familiar, so auth-pass is worth -25
    const SpamHeuristics::Score credited = SpamHeuristics::score(headOnly(ordinary), hammy);
    check(credited.verdict == SpamHeuristics::Verdict::Spam,
          QStringLiteral("no amount of ham credit unmarks junk (total %1: %2)")
              .arg(credited.total)
              .arg(hitList(credited)));

    // And the tooltip still explains the rest, not just the folder.
    SpamHeuristics::Message m;
    m.head = QByteArray(ordinary);
    m.attachmentNames = {QStringLiteral("invoice.pdf.exe")};
    const SpamHeuristics::Score withMore = SpamHeuristics::score(m, junk);
    check(fired(withMore, "junk-folder") && fired(withMore, "attachment-double-extension"),
          QStringLiteral("scoring continues past the junk rule (%1)").arg(hitList(withMore)));

    // The same message outside the junk folder is untouched by any of this.
    const SpamHeuristics::Score elsewhere = SpamHeuristics::score(headOnly(ordinary), {});
    check(!fired(elsewhere, "junk-folder") && elsewhere.total == 0,
          QStringLiteral("the rule is about the folder, nothing else (%1)")
              .arg(hitList(elsewhere)));

    // The reverse fact, which is the user speaking rather than being spoken
    // for: they took this message out of the junk folder. It has to beat the
    // folder rule outright — a rescued message whose old copy is still filed
    // as junk is the disagreement the user was settling — and it has to beat
    // any pile of accusations the message itself attracts, or a false positive
    // could not be corrected at all.
    SpamHeuristics::Context rescued = junk;
    rescued.userNotSpam = true;
    const SpamHeuristics::Score cleared = SpamHeuristics::score(headOnly(ordinary), rescued);
    check(fired(cleared, "user-not-spam") && !fired(cleared, "junk-folder"),
          QStringLiteral("the user's rescue replaces the junk-folder rule (%1)")
              .arg(hitList(cleared)));
    check(cleared.verdict == SpamHeuristics::Verdict::Ham,
          QStringLiteral("…and the message comes out unmarked (total %1)").arg(cleared.total));

    SpamHeuristics::Message loaded;
    loaded.head = QByteArray(ordinary);
    loaded.attachmentNames = {QStringLiteral("invoice.pdf.exe")};
    loaded.text = QStringLiteral("CLICK HERE http://bit.ly/x to claim your prize now!!!");
    const SpamHeuristics::Score stillClear = SpamHeuristics::score(loaded, rescued);
    check(stillClear.verdict == SpamHeuristics::Verdict::Ham
              && stillClear.total < SpamHeuristics::UnsureThreshold,
          QStringLiteral("no accumulation of rules overturns it (total %1: %2)")
              .arg(stillClear.total)
              .arg(hitList(stillClear)));
}

/// The scorer reads the raw head, where any non-ASCII header travels as an
/// RFC 2047 encoded-word — so every rule that judges a name or a subject has
/// to be shown the decoded text or it is judging base64. Measured before the
/// fix, subject-confusable had never fired on a real junk folder: the mail it
/// exists for was invisible to it.
/// junk-sender: an address the user moved to spam before. Faked and real are
/// told apart by DMARC — a verified junking condemns the address, an
/// unverified one only mail that cannot prove it is the real owner's.
void testJunkSender()
{
    const char *mail =
        "Received: from mail.sender.test (mail.sender.test [198.51.100.7])"
        " by mx.example.org; Fri, 14 Aug 2026 09:00:01 +0000\r\n"
        "From: Bob Seller <bob@sender.test>\r\n"
        "To: You <you@example.org>\r\n"
        "Subject: Weekly offer\r\n"
        "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
        "Message-ID: <js1@sender.test>\r\n";
    const QString dmarcPass = QStringLiteral("mx.example.org; spf=pass; dkim=pass; dmarc=pass");
    const QString spfOnly = QStringLiteral("mx.example.org; spf=pass smtp.mailfrom=bulk.test");

    check(SpamHeuristics::authResultsFromVerified(dmarcPass)
              && !SpamHeuristics::authResultsFromVerified(spfOnly),
          QStringLiteral("only dmarc/compauth pass verifies the From domain"));

    // Verified junking: everything from the address, verified or not.
    SpamHeuristics::Context verified;
    verified.junkSender = SpamHeuristics::Context::JunkSenderVerified;
    verified.authInfo = dmarcPass;
    verified.authPassed = true;
    const SpamHeuristics::Score v = SpamHeuristics::score(headOnly(mail), verified);
    check(fired(v, "junk-sender") && v.verdict == SpamHeuristics::Verdict::Spam,
          QStringLiteral("a verified junk sender is marked (%1)").arg(hitList(v)));

    // ...and it beats Rule 0: the user's answer outranks having written to them.
    SpamHeuristics::Context known = verified;
    known.knownCorrespondent = true;
    const SpamHeuristics::Score k = SpamHeuristics::score(headOnly(mail), known);
    check(!k.exempt && fired(k, "junk-sender") && k.verdict == SpamHeuristics::Verdict::Spam,
          QStringLiteral("a junked known contact is not exempted (%1, exempt %2)")
              .arg(hitList(k)).arg(k.exempt));

    // Unverified junking, new mail also unverified: fires (could be the same forger).
    SpamHeuristics::Context faked;
    faked.junkSender = SpamHeuristics::Context::JunkSenderUnverified;
    faked.authInfo = spfOnly;
    faked.authPassed = true;
    const SpamHeuristics::Score f = SpamHeuristics::score(headOnly(mail), faked);
    check(fired(f, "junk-sender") && f.verdict == SpamHeuristics::Verdict::Spam,
          QStringLiteral("unverified junking catches unverified mail (%1)").arg(hitList(f)));

    // Unverified junking, new mail DMARC-verified: the real owner goes free.
    SpamHeuristics::Context real = faked;
    real.authInfo = dmarcPass;
    const SpamHeuristics::Score r = SpamHeuristics::score(headOnly(mail), real);
    check(!fired(r, "junk-sender") && r.verdict != SpamHeuristics::Verdict::Spam,
          QStringLiteral("the verified real owner is spared (%1)").arg(hitList(r)));
    SpamHeuristics::Context realKnown = real;
    realKnown.knownCorrespondent = true;
    check(SpamHeuristics::score(headOnly(mail), realKnown).exempt,
          QStringLiteral("…and keeps the known-contact exemption"));

    // A dmarc=pass alongside a failure is not verification.
    SpamHeuristics::Context mixed = faked;
    mixed.authInfo = QStringLiteral("mx.example.org; dkim=fail; dmarc=pass");
    mixed.authFailed = true;
    check(fired(SpamHeuristics::score(headOnly(mail), mixed), "junk-sender"),
          QStringLiteral("a pass beside a failure does not clear an unverified junking"));

    // The user's own address is never condemned by it.
    SpamHeuristics::Context own = verified;
    own.ownAddresses = {QStringLiteral("bob@sender.test")};
    check(!fired(SpamHeuristics::score(headOnly(mail), own), "junk-sender"),
          QStringLiteral("never fires for the user's own address"));

    // A rescue outranks it, and the junk folder owns mail already there.
    SpamHeuristics::Context rescued = verified;
    rescued.userNotSpam = true;
    check(!fired(SpamHeuristics::score(headOnly(mail), rescued), "junk-sender"),
          QStringLiteral("user-not-spam suppresses it"));
    SpamHeuristics::Context inJunk = verified;
    inJunk.inJunkFolder = true;
    check(!fired(SpamHeuristics::score(headOnly(mail), inJunk), "junk-sender"),
          QStringLiteral("silent inside the junk folder"));

    // Nothing listed, nothing fires.
    check(!fired(SpamHeuristics::score(headOnly(mail), {}), "junk-sender"),
          QStringLiteral("an unlisted sender is untouched"));
}

void testEncodedHeaders()
{
    // "РayРal alert" — Cyrillic Р in a Latin word, base64-encoded as mail
    // software really sends it. The homoglyph rule must see through the coat.
    const SpamHeuristics::Score subj = SpamHeuristics::score(
        headOnly("Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
                 " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                 "From: Sender <s@x1z.test>\r\n"
                 "To: You <you@example.org>\r\n"
                 "Subject: =?UTF-8?B?0KBhedCgYWwgYWxlcnQ=?=\r\n"
                 "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                 "Message-ID: <w1@x1z.test>\r\n"),
        {});
    check(fired(subj, "subject-confusable"),
          QStringLiteral("an encoded-word homoglyph subject is seen (%1)").arg(hitList(subj)));

    // "PayPal" as an encoded display name from a domain that is not PayPal's.
    const SpamHeuristics::Score name = SpamHeuristics::score(
        headOnly("Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
                 " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                 "From: =?UTF-8?B?UGF5UGFs?= <billing@x1z.test>\r\n"
                 "To: You <you@example.org>\r\n"
                 "Subject: Account notice\r\n"
                 "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                 "Message-ID: <w2@x1z.test>\r\n"),
        {});
    check(fired(name, "brand-impersonation"),
          QStringLiteral("an encoded-word brand name is seen (%1)").arg(hitList(name)));

    // charset-mismatch, both directions. The raw form of an encoded word is
    // ASCII by construction, so before the fix the "decodes to plain ASCII"
    // test was vacuously true and the rule fired on genuinely Chinese mail.
    const char *gbAscii =
        "Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
        " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
        "From: Sender <s@x1z.test>\r\n"
        "To: You <you@example.org>\r\n"
        "Subject: =?gb2312?B?SGVsbG8gZnJpZW5k?=\r\n"
        "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
        "Message-ID: <w3@x1z.test>\r\n";
    check(fired(SpamHeuristics::score(headOnly(gbAscii), {}), "charset-mismatch"),
          QStringLiteral("gb2312 wrapping plain ASCII still fires"));
    const char *gbReal =
        "Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
        " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
        "From: Sender <s@x1z.test>\r\n"
        "To: You <you@example.org>\r\n"
        "Subject: =?gb2312?B?xOO6ww==?=\r\n"
        "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
        "Message-ID: <w4@x1z.test>\r\n";
    const SpamHeuristics::Score real = SpamHeuristics::score(headOnly(gbReal), {});
    check(!fired(real, "charset-mismatch"),
          QStringLiteral("a genuinely Chinese gb2312 subject does not (%1)").arg(hitList(real)));
    check(!fired(real, "subject-confusable"),
          QStringLiteral("...and its mojibake does not read as a homoglyph (%1)")
              .arg(hitList(real)));

    // cyrillic-script: decisive on a Cyrillic subject, decisive on a Cyrillic
    // sender name, and silent for Latin text however accented — the rule is a
    // script test, not a "foreign-looking" test, and Slovak diacritics are
    // exactly the mail this mailbox lives on.
    const SpamHeuristics::Score cyrSubj = SpamHeuristics::score(
        headOnly("Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
                 " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                 "From: Sender <s@x1z.test>\r\n"
                 "To: You <you@example.org>\r\n"
                 "Subject: =?UTF-8?B?0J/RgNC40LLQtdGC?=\r\n"
                 "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                 "Message-ID: <cy1@x1z.test>\r\n"),
        {});
    check(fired(cyrSubj, "cyrillic-script"),
          QStringLiteral("a Cyrillic subject fires cyrillic-script (%1)").arg(hitList(cyrSubj)));
    const SpamHeuristics::Score cyrName = SpamHeuristics::score(
        headOnly("Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
                 " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                 "From: =?UTF-8?B?0JjQstCw0L0g0J/QtdGC0YDQvtCy?= <s@x1z.test>\r\n"
                 "To: You <you@example.org>\r\n"
                 "Subject: Hello\r\n"
                 "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                 "Message-ID: <cy2@x1z.test>\r\n"),
        {});
    check(fired(cyrName, "cyrillic-script"),
          QStringLiteral("a Cyrillic sender name fires it too (%1)").arg(hitList(cyrName)));
    const SpamHeuristics::Score slovak = SpamHeuristics::score(
        headOnly("Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
                 " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                 "From: Sender <s@x1z.test>\r\n"
                 "To: You <you@example.org>\r\n"
                 "Subject: =?UTF-8?B?UG96dsOhbmthIG5hIHNjaMO0ZHp1?=\r\n"
                 "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                 "Message-ID: <cy3@x1z.test>\r\n"),
        {});
    check(!fired(slovak, "cyrillic-script"),
          QStringLiteral("accented Latin does not (%1)").arg(hitList(slovak)));

    // A Latin-glued Russian compound is not a homoglyph. "SMS-рассылка" is how
    // the language is written, and a whitespace-only word split read it as one
    // two-alphabet word — scoring ordinary Russian mail with the rule built for
    // "РayРal". The hyphen ends the word, so each half is single-script.
    const SpamHeuristics::Score compound = SpamHeuristics::score(
        headOnly("Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
                 " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                 "From: Sender <s@x1z.test>\r\n"
                 "To: You <you@example.org>\r\n"
                 "Subject: =?UTF-8?B?U01TLdGA0LDRgdGB0YvQu9C60LAg0YHQtdCz0L7QtNC90Y8=?=\r\n"
                 "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                 "Message-ID: <cy4@x1z.test>\r\n"),
        {});
    check(!fired(compound, "subject-confusable"),
          QStringLiteral("\"SMS-рассылка\" is not a homoglyph (%1)").arg(hitList(compound)));
    check(fired(compound, "cyrillic-script"),
          QStringLiteral("...but it is still Cyrillic (%1)").arg(hitList(compound)));
    check(detailOf(compound, "cyrillic-script").contains(QStringLiteral("written in Cyrillic")),
          QStringLiteral("...and is described as written, not disguised: \"%1\"")
              .arg(detailOf(compound, "cyrillic-script")));

    // The reverse: Latin text with Cyrillic look-alikes substituted in. Same
    // rule, same weight, opposite accusation — the sender's name here is real
    // spam seen in the wild, "WorkSpaCе PоrtalNоtificatiоn", where е and о are
    // Cyrillic. Calling that "written in Cyrillic" tells the user nothing.
    const SpamHeuristics::Score disguised = SpamHeuristics::score(
        headOnly("Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
                 " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                 "From: =?UTF-8?B?Tm90aWZpY2F0aW9uIC0gV29ya1NwYUPQtSBQ0L5ydGFsTtC+dGlmaWNhdGnQvm4=?="
                 " <noreply@x1z.test>\r\n"
                 "To: You <you@example.org>\r\n"
                 "Subject: Document Shared: FY2026 Remittance Review\r\n"
                 "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                 "Message-ID: <cy5@x1z.test>\r\n"),
        {});
    check(fired(disguised, "display-name-confusable"),
          QStringLiteral("a substituted homoglyph survives the narrower split (%1)")
              .arg(hitList(disguised)));
    check(detailOf(disguised, "cyrillic-script").contains(QStringLiteral("disguises")),
          QStringLiteral("...and cyrillic-script says so: \"%1\"")
              .arg(detailOf(disguised, "cyrillic-script")));

    // Domains get the same treatment, for the same reason. "it-услуги.рф"
    // (xn--it--lddzq5bpc.xn--p1ai) is a registered Russian domain joining a
    // Latin abbreviation to a Cyrillic noun with a hyphen — legal in a label
    // and common in that market. A homograph has no hyphen to hide behind.
    const SpamHeuristics::Score idn = SpamHeuristics::score(
        headOnly("Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
                 " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                 "From: Sender <info@xn--it--lddzq5bpc.xn--p1ai>\r\n"
                 "To: You <you@example.org>\r\n"
                 "Subject: Hello\r\n"
                 "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                 "Message-ID: <cy6@x1z.test>\r\n"),
        {});
    check(!fired(idn, "from-domain-confusable"),
          QStringLiteral("a hyphenated Latin/Cyrillic IDN is a domain, not a forgery (%1)")
              .arg(hitList(idn)));

    // "раypal.com" with Cyrillic р and а, as it travels: xn--ypal-43d9g.com.
    const SpamHeuristics::Score fake = SpamHeuristics::score(
        headOnly("Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
                 " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                 "From: Billing <billing@xn--ypal-43d9g.com>\r\n"
                 "To: You <you@example.org>\r\n"
                 "Subject: Account notice\r\n"
                 "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                 "Message-ID: <cy7@x1z.test>\r\n"),
        {});
    check(fired(fake, "from-domain-confusable"),
          QStringLiteral("...while a substituted domain label still is (%1)").arg(hitList(fake)));

    // Two encoded words joined across transport whitespace stay one word —
    // splitting mid-word is how long names travel, and a space inserted there
    // would hide the very word the rules examine.
    const SpamHeuristics::Score split = SpamHeuristics::score(
        headOnly("Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
                 " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                 "From: =?UTF-8?B?UGF5?= =?UTF-8?B?UGFsIHNlcnZpY2U=?= <b@x1z.test>\r\n"
                 "To: You <you@example.org>\r\n"
                 "Subject: Account notice\r\n"
                 "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                 "Message-ID: <w5@x1z.test>\r\n"),
        {});
    check(fired(split, "brand-impersonation"),
          QStringLiteral("a name split across two encoded words is rejoined (%1)")
              .arg(hitList(split)));
}

/// Click trackers: in list mail, "the text names one domain, the href another"
/// is how the mail was built, not a deception. Measured over a real inbox this
/// was 82% of all residual noise, against zero list-mail catches in junk.
void testListMailLinksAreExempt()
{
    SpamHeuristics::Message m;
    m.head = QByteArray(
        "Received: from mta.esp.test (mta.esp.test [198.51.100.4]) by mx.example.org;"
        " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
        "From: News <news@shop.test>\r\n"
        "To: You <you@example.org>\r\n"
        "Subject: This week\r\n"
        "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
        "List-Unsubscribe: <https://esp.test/u/1>\r\n"
        "Message-ID: <l1@esp.test>\r\n");
    m.html = QStringLiteral(
        "<a href=\"https://tr.esp-track.test/c/9\">www.gov.uk</a>"
        "<a href=\"https://facebook.assets.esp-track.test/i\">pic</a>");
    const SpamHeuristics::Score list = SpamHeuristics::score(m, {});
    check(!fired(list, "link-text-mismatch") && !fired(list, "url-brand-subdomain"),
          QStringLiteral("tracked links in list mail say nothing (%1)").arg(hitList(list)));

    // The same message without the list header is still judged.
    m.head = QByteArray(
        "Received: from mta.esp.test (mta.esp.test [198.51.100.4]) by mx.example.org;"
        " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
        "From: News <news@shop.test>\r\n"
        "To: You <you@example.org>\r\n"
        "Subject: This week\r\n"
        "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
        "Message-ID: <l2@esp.test>\r\n");
    const SpamHeuristics::Score bare = SpamHeuristics::score(m, {});
    check(fired(bare, "link-text-mismatch"),
          QStringLiteral("outside list mail the mismatch still fires (%1)").arg(hitList(bare)));

    // What the exemption must NOT cover: fake list headers buy nothing the
    // message was actually caught by.
    m.html = QStringLiteral("<form><input type=\"password\"></form>"
                            "<a href=\"https://paypal.com@evil.test/\">x</a>");
    m.head = QByteArray(
        "Received: from a.test (a.test [198.51.100.4]) by mx.example.org;"
        " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
        "From: X <x@evil.test>\r\n"
        "To: You <you@example.org>\r\n"
        "Subject: verify\r\n"
        "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
        "List-Unsubscribe: <https://evil.test/u>\r\n"
        "Message-ID: <l3@evil.test>\r\n");
    const SpamHeuristics::Score phish = SpamHeuristics::score(m, {});
    check(fired(phish, "html-password-form") && fired(phish, "url-credential-trick"),
          QStringLiteral("fake list headers do not exempt the real catches (%1)")
              .arg(hitList(phish)));

    // P2, pinned: Stripe's CDN belongs to Stripe even when the sender is a
    // customer of Stripe's (an invoice mail), and Microsoft's office domains
    // belong to the outlook/microsoft names.
    m.head = QByteArray(
        "Received: from mail.vendor.test (mail.vendor.test [198.51.100.5])"
        " by mx.example.org; Fri, 14 Aug 2026 09:00:01 +0000\r\n"
        "From: Billing <invoice@vendor.test>\r\n"
        "To: You <you@example.org>\r\n"
        "Subject: Your receipt\r\n"
        "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
        "Message-ID: <l4@vendor.test>\r\n");
    m.html = QStringLiteral(
        "<a href=\"https://stripe.assets.stripecdn.com/x\">receipt</a>"
        "<a href=\"https://outlook.cdn.office.net/y\">calendar</a>");
    const SpamHeuristics::Score vendors = SpamHeuristics::score(m, {});
    check(!fired(vendors, "url-brand-subdomain"),
          QStringLiteral("brand asset domains are the brand's (%1)").arg(hitList(vendors)));
}

// --- the body rules ------------------------------------------------------

void testBodyRules()
{
    SpamHeuristics::Message m;
    m.head = QByteArray(plainHead());
    m.html = QStringLiteral(
        "<html><body><p>Please sign in to keep your account:</p>"
        "<form action=\"https://harvest.test/p\">"
        "<input type=\"password\" name=\"p\"></form></body></html>");
    const SpamHeuristics::Score pw = SpamHeuristics::score(m, {});
    check(fired(pw, "html-password-form"),
          QStringLiteral("html-password-form fires (%1)").arg(hitList(pw)));

    m.html = QStringLiteral("<a href=\"https://paypal.com@evil.test/login\">Sign in</a>");
    const SpamHeuristics::Score cred = SpamHeuristics::score(m, {});
    check(fired(cred, "url-credential-trick"),
          QStringLiteral("url-credential-trick fires (%1)").arg(hitList(cred)));

    m.html = QStringLiteral("<a href=\"https://203.0.113.44/login\">Sign in</a>");
    const SpamHeuristics::Score ip = SpamHeuristics::score(m, {});
    check(fired(ip, "url-ip-host"), QStringLiteral("url-ip-host fires (%1)").arg(hitList(ip)));

    m.html = QStringLiteral(
        "<a href=\"https://paypal.com.account-check.test/verify\">Verify</a>");
    const SpamHeuristics::Score sub = SpamHeuristics::score(m, {});
    check(fired(sub, "url-brand-subdomain"),
          QStringLiteral("url-brand-subdomain fires (%1)").arg(hitList(sub)));

    m.html = QStringLiteral("<a href=\"https://bit.ly/3xYzQ\">Read more</a>");
    const SpamHeuristics::Score sh = SpamHeuristics::score(m, {});
    check(fired(sh, "url-shortener"), QStringLiteral("url-shortener fires (%1)").arg(hitList(sh)));

    m.html.clear();
    m.attachmentNames = {QStringLiteral("Invoice_2026.html")};
    const QString wasText = m.text;
    const SpamHeuristics::Score att = SpamHeuristics::score(m, {});
    check(fired(att, "html-attachment"),
          QStringLiteral("html-attachment fires (%1)").arg(hitList(att)));
    m.attachmentNames.clear();
    m.text = wasText;

    m.text = QStringLiteral("  ");
    m.html = QStringLiteral("<html><body>") + QString(600, QLatin1Char('x'))
        + QStringLiteral("</body></html>");
    const SpamHeuristics::Score div = SpamHeuristics::score(m, {});
    check(fired(div, "text-html-divergence"),
          QStringLiteral("text-html-divergence fires (%1)").arg(hitList(div)));
}

/// The rules added after measuring what sat unmarked in real junk folders:
/// cold outreach that authenticates, threads with itself and rotates names.
void testOutreachRules()
{
    const char *followUp =
        "Received: from out.whilesaas.test (out.whilesaas.test [198.51.100.9])"
        " by mx.example.org; Fri, 14 Aug 2026 09:00:01 +0000\r\n"
        "From: Evelyn <evelyn@whilesaas.test>\r\n"
        "To: You <you@example.org>\r\n"
        "Subject: Re: quick question\r\n"
        "In-Reply-To: <first@whilesaas.test>\r\n"
        "References: <first@whilesaas.test>\r\n"
        "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
        "Message-ID: <second@whilesaas.test>\r\n";

    // --- thread-reply / unanswered-follow-up -------------------------------
    SpamHeuristics::Context self;
    self.authPassed = true;
    self.followsOwnMailOnly = true;
    const SpamHeuristics::Score nudge = SpamHeuristics::score(headOnly(followUp), self);
    check(!fired(nudge, "thread-reply"),
          QStringLiteral("a thread of the sender's own mail earns no thread-reply credit (%1)")
              .arg(hitList(nudge)));
    check(fired(nudge, "unanswered-follow-up"),
          QStringLiteral("...and is scored as an unanswered follow-up"));
    check(nudge.verdict != SpamHeuristics::Verdict::Spam,
          QStringLiteral("...which cannot mark a message by itself (total %1)")
              .arg(nudge.total));

    SpamHeuristics::Context known = self;
    known.knownCorrespondent = true;
    known.authPassed = false; // not exempt, so the rule is actually reached
    check(!fired(SpamHeuristics::score(headOnly(followUp), known), "unanswered-follow-up"),
          QStringLiteral("someone you have written to may follow up"));

    SpamHeuristics::Context familiar = self;
    familiar.seenFromOrg = 400;
    familiar.daysKnownOrg = 400;
    check(!fired(SpamHeuristics::score(headOnly(followUp), familiar), "unanswered-follow-up"),
          QStringLiteral("...and so may a domain with a history here"));

    const QByteArray ticket = QByteArray(followUp) + "Auto-Submitted: auto-generated\r\n";
    check(!fired(SpamHeuristics::score({ticket, {}, {}}, self), "unanswered-follow-up"),
          QStringLiteral("a notification threading its own mail is not a follow-up"));
    const QByteArray list = QByteArray(followUp) + "List-Id: <dev.lists.test>\r\n";
    check(!fired(SpamHeuristics::score({list, {}, {}}, self), "unanswered-follow-up"),
          QStringLiteral("...and neither is a mailing list"));

    // --- junk-content-similar ---------------------------------------------
    const QString first = QStringLiteral(
        "Hi Daniel,\n\n"
        "I came across your company while researching agencies in Bratislava this week.\n"
        "We help teams like yours book thirty qualified meetings every single month.\n\n"
        "Our clients typically see results within the first 14 days of the campaign.\n"
        "Would you be open to a quick fifteen minute call sometime next Tuesday?\n\n"
        "You can see what we do at https://whilesaas.test/t/abc123 whenever you like.\n\n"
        "Best,\nEvelyn\n");
    QString second = first;
    second.replace(QStringLiteral("Hi Daniel,"), QStringLiteral("Hello Mr. Novak,"));
    second.replace(QStringLiteral("14 days"), QStringLiteral("21 days"));
    second.replace(QStringLiteral("abc123"), QStringLiteral("zzz999"));
    second.replace(QStringLiteral("Best,\nEvelyn"), QStringLiteral("Cheers,\nLeona"));
    const QStringList partsA = SpamHeuristics::contentParts(first);
    const QStringList partsB = SpamHeuristics::contentParts(second);
    check(partsA.size() >= SpamHeuristics::junkPartsMinimum,
          QStringLiteral("a template body yields sentence fingerprints (%1)")
              .arg(partsA.size()));
    check(SpamHeuristics::contentHash(first) != SpamHeuristics::contentHash(second),
          QStringLiteral("the re-sent template defeats the whole-body fingerprint"));
    check(partsA == partsB,
          QStringLiteral("...but its sentences are the same once names, numbers and links "
                         "are out of the way"));
    QString rewrapped = first;
    rewrapped.replace(QStringLiteral(" agencies in"), QStringLiteral("\nagencies in"));
    check(SpamHeuristics::contentParts(rewrapped) == partsA,
          QStringLiteral("...wherever the line wrap falls"));
    check(SpamHeuristics::contentParts(QStringLiteral("> ") + QString(first).replace(
              QStringLiteral("\n"), QStringLiteral("\n> "))).isEmpty(),
          QStringLiteral("quoted text is not fingerprinted"));
    check(SpamHeuristics::contentParts(QStringLiteral(
              "Thanks, see you on Thursday then. I will bring the contract with me."))
              .isEmpty(),
          QStringLiteral("a short note has no template to recognise"));
    check(SpamHeuristics::junkPartsSimilar(4, 5) && !SpamHeuristics::junkPartsSimilar(3, 3)
              && !SpamHeuristics::junkPartsSimilar(4, 12),
          QStringLiteral("similar means at least four sentences and most of the message"));

    SpamHeuristics::Message m;
    m.head = QByteArray(plainHead());
    SpamHeuristics::Context similar;
    similar.authPassed = true; // the -8 it has to survive
    similar.junkPartsTotal = 5;
    similar.junkPartsMatched = 4;
    const SpamHeuristics::Score near = SpamHeuristics::score(m, similar);
    check(fired(near, "junk-content-similar") && near.verdict == SpamHeuristics::Verdict::Spam,
          QStringLiteral("junk-content-similar marks an authenticated near-duplicate (%1)")
              .arg(hitList(near)));
    similar.junkContentMatch = true;
    const SpamHeuristics::Score both = SpamHeuristics::score(m, similar);
    check(fired(both, "junk-content-match") && !fired(both, "junk-content-similar"),
          QStringLiteral("an exact match is reported once, not twice"));

    // --- junk-sender-domain -------------------------------------------------
    SpamHeuristics::Context domain;
    domain.authInfo = QStringLiteral("mx.example.org; dmarc=pass header.from=sender.test");
    domain.authPassed = true;
    domain.junkDomainAddresses = 2;
    domain.junkDomainVerified = 2;
    const SpamHeuristics::Score dom = SpamHeuristics::score(headOnly(plainHead()), domain);
    check(fired(dom, "junk-sender-domain") && dom.verdict == SpamHeuristics::Verdict::Spam,
          QStringLiteral("two verified junked addresses condemn the domain (%1)")
              .arg(hitList(dom)));
    domain.junkDomainVerified = 0;
    check(!fired(SpamHeuristics::score(headOnly(plainHead()), domain), "junk-sender-domain"),
          QStringLiteral("unverified junkings spare mail that verifies as the domain's own"));
    domain.authInfo.clear();
    check(fired(SpamHeuristics::score(headOnly(plainHead()), domain), "junk-sender-domain"),
          QStringLiteral("...and count against mail that does not"));
    domain.junkDomainAddresses = 1;
    check(!fired(SpamHeuristics::score(headOnly(plainHead()), domain), "junk-sender-domain"),
          QStringLiteral("one junked address is not a domain"));
    SpamHeuristics::Context ownDomain;
    ownDomain.ownAddresses = {QStringLiteral("me@sender.test")};
    ownDomain.junkDomainAddresses = 5;
    check(!fired(SpamHeuristics::score(headOnly(plainHead()), ownDomain), "junk-sender-domain"),
          QStringLiteral("never for your own domain"));
    SpamHeuristics::Context freemail;
    freemail.junkDomainAddresses = 5;
    freemail.junkDomainVerified = 5;
    const SpamHeuristics::Score gmail = SpamHeuristics::score(
        headOnly("Received: from mail-x.google.com (mail-x.google.com [198.51.100.7])"
                 " by mx.example.org; Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                 "From: Jana <jana@gmail.com>\r\n"
                 "To: You <you@example.org>\r\n"
                 "Subject: Lunch\r\n"
                 "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                 "Message-ID: <a1@mail.gmail.com>\r\n"),
        freemail);
    check(!fired(gmail, "junk-sender-domain"),
          QStringLiteral("never for a freemail domain"));

    // --- gibberish-sender ---------------------------------------------------
    const QStringList generated = {
        QStringLiteral("xtuej2h7@wizcbwvz.com"), QStringLiteral("gypyy2y@bwibrg.com"),
        QStringLiteral("a87xwpvio@chestercountyhouses.com"),
        QStringLiteral("q01092583797@gmail.com"), QStringLiteral("c806476@fotofidelity.cz"),
        QStringLiteral("hello@wizcbwvz.com")};
    for (const QString &addr : generated) {
        check(SpamHeuristics::looksGenerated(addr),
              QStringLiteral("%1 looks machine-generated").arg(addr));
    }
    const QStringList chosen = {
        QStringLiteral("jana.novakova@firma.sk"), QStringLiteral("jana1987@gmail.com"),
        QStringLiteral("stvrtok@zmrzlina.sk"), QStringLiteral("info@angstrom.de"),
        QStringLiteral("no-reply@github.com"), QStringLiteral("leahroot001@gmail.com"),
        QStringLiteral("no-reply-sjkrmossia_yn1zdugdw3w@mail.sender.test"),
        QStringLiteral("bounce+a1b2c3d4e5@lists.sender.test"),
        QStringLiteral("objednavky@nay.sk"), QStringLiteral("support@3m.com"),
        QStringLiteral("peter.schwarzkopf@rhythm.co.uk"), QStringLiteral("tomas.krcmar@vsb.cz")};
    for (const QString &addr : chosen) {
        check(!SpamHeuristics::looksGenerated(addr),
              QStringLiteral("%1 is an address somebody chose").arg(addr));
    }
    const char *gibberishHead =
        "Received: from mta.wizcbwvz.test (mta.wizcbwvz.test [198.51.100.9])"
        " by mx.example.org; Fri, 14 Aug 2026 09:00:01 +0000\r\n"
        "From: Support <xtuej2h7@wizcbwvz.test>\r\n"
        "To: You <you@example.org>\r\n"
        "Subject: Your parcel\r\n"
        "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
        "Message-ID: <q1@wizcbwvz.test>\r\n";
    const SpamHeuristics::Score gib = SpamHeuristics::score(headOnly(gibberishHead), {});
    check(fired(gib, "gibberish-sender") && gib.verdict == SpamHeuristics::Verdict::Ham,
          QStringLiteral("gibberish-sender fires and decides nothing alone (%1)")
              .arg(hitList(gib)));
    const QByteArray gibList = QByteArray(gibberishHead) + "List-Id: <news.wizcbwvz.test>\r\n";
    check(!fired(SpamHeuristics::score({gibList, {}, {}}, {}), "gibberish-sender"),
          QStringLiteral("...and stays out of list mail"));

    // --- koi8-r ---------------------------------------------------------------
    check(SpamHeuristics::decodeHeaderWords(QStringLiteral("=?koi8-r?B?8NLJ18XU?="))
              == QString::fromUtf8("Привет"),
          QStringLiteral("a koi8-r encoded word decodes to Cyrillic"));
    const SpamHeuristics::Score koi = SpamHeuristics::score(
        headOnly("Received: from mail.sender.test (mail.sender.test [198.51.100.7])"
                 " by mx.example.org; Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                 "From: Sender <s@sender.test>\r\n"
                 "To: You <you@example.org>\r\n"
                 "Subject: =?KOI8-R?B?8NLJ18XU?=\r\n"
                 "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                 "Message-ID: <k1@sender.test>\r\n"),
        {});
    check(fired(koi, "cyrillic-script"),
          QStringLiteral("...so cyrillic-script sees a koi8-r subject (%1)").arg(hitList(koi)));
}

/// The link group must not let a message accumulate its way to a verdict: a
/// newsletter with hundreds of links is not hundreds of times as suspicious.
void testJunkContentMatch()
{
    // The fingerprint folds exactly what campaigns vary between sends --
    // whitespace and case -- and nothing else.
    const QString a = QStringLiteral("Act NOW to claim   your exclusive reward today!");
    const QString b = QStringLiteral("act now to claim your\nexclusive reward today!");
    check(!SpamHeuristics::contentHash(a).isEmpty()
              && SpamHeuristics::contentHash(a) == SpamHeuristics::contentHash(b),
          QStringLiteral("contentHash folds whitespace and case"));
    check(SpamHeuristics::contentHash(a)
              != SpamHeuristics::contentHash(QStringLiteral(
                  "Act NOW to claim your exclusive reward tomorrow!")),
          QStringLiteral("...and different text hashes differently"));
    // Short residue is boilerplate, not identity: it must never match.
    check(SpamHeuristics::contentHash(QStringLiteral("Sent from my iPhone")).isEmpty(),
          QStringLiteral("short text has no fingerprint"));
    check(SpamHeuristics::contentHash(QString()).isEmpty(),
          QStringLiteral("...and neither does an empty body"));

    SpamHeuristics::Message m;
    m.head = QByteArray(plainHead());
    SpamHeuristics::Context ctx;
    ctx.junkContentMatch = true;
    const SpamHeuristics::Score hitScore = SpamHeuristics::score(m, ctx);
    check(fired(hitScore, "junk-content-match"),
          QStringLiteral("junk-content-match fires (%1)").arg(hitList(hitScore)));
    check(hitScore.total >= SpamHeuristics::spamThreshold(),
          QStringLiteral("...decisively at the default threshold"));
    const SpamHeuristics::Score quiet = SpamHeuristics::score(m, {});
    check(!fired(quiet, "junk-content-match"),
          QStringLiteral("...and stays quiet without the match"));

    // Rule 0 outranks it: an authenticated known correspondent re-sending
    // once-junked text is a person, not a campaign.
    ctx.knownCorrespondent = true;
    ctx.authPassed = true;
    const SpamHeuristics::Score exempt = SpamHeuristics::score(m, ctx);
    check(exempt.exempt,
          QStringLiteral("the known-correspondent exemption still outranks it"));

    // The folder-name heuristic the backfill shares with the client.
    check(SpamHeuristics::folderNameLooksJunk(QStringLiteral("Spam"))
              && SpamHeuristics::folderNameLooksJunk(QStringLiteral("INBOX.Junk"))
              && SpamHeuristics::folderNameLooksJunk(QStringLiteral("Junk-E-Mail"))
              && SpamHeuristics::folderNameLooksJunk(QStringLiteral("nevy\u017eiadan\u00e1 po\u0161ta")),
          QStringLiteral("junk folder names are recognized, decorated and localized alike"));
    check(!SpamHeuristics::folderNameLooksJunk(QStringLiteral("INBOX"))
              && !SpamHeuristics::folderNameLooksJunk(QStringLiteral("Archive")),
          QStringLiteral("...and ordinary folders are not"));
}

void testLinkGroupIsCapped()
{
    SpamHeuristics::Message m;
    m.head = QByteArray(plainHead());
    QString html;
    for (int i = 0; i < 40; ++i) {
        html += QStringLiteral("<a href=\"https://paypal.com@evil%1.test/\">go</a>"
                               "<a href=\"https://203.0.113.%1/\">go</a>"
                               "<a href=\"https://bit.ly/x%1\">go</a>")
                    .arg(i);
    }
    m.html = html;
    const SpamHeuristics::Score s = SpamHeuristics::score(m, {});
    int linkTotal = 0;
    for (const SpamHeuristics::Hit &h : s.hits) {
        if (h.id.startsWith(QLatin1String("url-")) || h.id == QLatin1String("link-text-mismatch"))
            linkTotal += h.weight;
    }
    check(linkTotal <= 40,
          QStringLiteral("link group capped at 40, got %1 (%2)").arg(linkTotal).arg(hitList(s)));
}

// --- ham -----------------------------------------------------------------

/// The part of this file that must never be relaxed. Each of these is mail a
/// user wants, written the way the software that sends it really writes it.
void testHamStaysUnmarked()
{
    SpamHeuristics::Context ctx;
    ctx.ownAddresses = {QStringLiteral("you@example.org")};
    ctx.authPassed = true;

    struct Case {
        const char *what;
        const char *head;
    };
    const Case cases[] = {
        {"a marketing newsletter with a list header",
         "Received: from mta.bulk-sender.test (mta.bulk-sender.test [198.51.100.4])"
         " by mx.example.org; Fri, 14 Aug 2026 09:00:01 +0000\r\n"
         "Return-Path: <bounce-991@mta.bulk-sender.test>\r\n"
         "From: \"Shop News\" <news@shop.test>\r\n"
         "To: you@example.org\r\n"
         "Subject: Your August picks are here\r\n"
         "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
         "List-Id: <news.shop.test>\r\n"
         "List-Unsubscribe: <https://shop.test/u/991>\r\n"
         "Message-ID: <n1@shop.test>\r\n"},
        {"a code-hosting notification",
         "Received: from out.forge.test (out.forge.test [198.51.100.5])"
         " by mx.example.org; Fri, 14 Aug 2026 09:00:01 +0000\r\n"
         "Return-Path: <notifications@forge.test>\r\n"
         "From: \"Dana (via Forge)\" <notifications@forge.test>\r\n"
         "Reply-To: reply+abc@forge.test\r\n"
         "To: you@example.org\r\n"
         "Subject: Re: [proj/repo] Fix the parser (#412)\r\n"
         "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
         "List-Id: <proj.repo.forge.test>\r\n"
         "List-Unsubscribe: <https://forge.test/u>\r\n"
         "Message-ID: <n2@forge.test>\r\n"},
        {"a bank statement notice to a role address",
         "Received: from mx1.bank.test (mx1.bank.test [198.51.100.6])"
         " by mx.example.org; Fri, 14 Aug 2026 09:00:01 +0000\r\n"
         "Return-Path: <noreply@bank.test>\r\n"
         "From: \"Bank Alerts\" <alerts@bank.test>\r\n"
         "To: you@example.org\r\n"
         "Subject: Your statement is ready\r\n"
         "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
         "Message-ID: <n3@bank.test>\r\n"},
        {"a mailing-list post",
         "Received: from lists.project.test (lists.project.test [198.51.100.8])"
         " by mx.example.org; Fri, 14 Aug 2026 09:00:01 +0000\r\n"
         "Return-Path: <devel-bounces@lists.project.test>\r\n"
         "From: Contributor <contributor@personal.test>\r\n"
         "To: devel@lists.project.test\r\n"
         "Subject: [PATCH] tidy up the parser\r\n"
         "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
         "List-Id: <devel.lists.project.test>\r\n"
         "List-Unsubscribe: <https://lists.project.test/u>\r\n"
         "Message-ID: <n4@personal.test>\r\n"},
        {"a plain reply from a colleague",
         "Received: from mail.partner.test (mail.partner.test [198.51.100.3])"
         " by mx.example.org; Fri, 14 Aug 2026 09:00:01 +0000\r\n"
         "Return-Path: <colleague@partner.test>\r\n"
         "From: Colleague <colleague@partner.test>\r\n"
         "To: You <you@example.org>\r\n"
         "Subject: Re: Thursday\r\n"
         "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
         "Message-ID: <n5@partner.test>\r\n"},
    };

    // Twice: once with a passing authentication, and once with no verdict at
    // all. The second is the harder and the more common case — plenty of
    // servers stamp no Authentication-Results the client is willing to trust,
    // and mail through them must not be marked for the lack of it.
    SpamHeuristics::Context unauth = ctx;
    unauth.authPassed = false;
    for (const Case &c : cases) {
        for (const SpamHeuristics::Context &use : {ctx, unauth}) {
            const SpamHeuristics::Score s = SpamHeuristics::score(headOnly(c.head), use);
            check(s.total < SpamHeuristics::UnsureThreshold,
                  QStringLiteral("%1%2 scores %3, under %4 (%5)")
                      .arg(QLatin1String(c.what),
                           use.authPassed ? QString() : QStringLiteral(", unauthenticated"))
                      .arg(s.total)
                      .arg(SpamHeuristics::UnsureThreshold)
                      .arg(hitList(s)));
        }
    }

    // The newsletter again, this time with the body it really carries: a
    // hidden preheader, an image, and forty tracked links. Every one of those
    // is a textbook spam signal and none of them may cost it anything.
    SpamHeuristics::Message m;
    m.head = QByteArray(cases[0].head);
    m.text = QStringLiteral("Your August picks are here. View online: https://shop.test/v/991");
    m.html = QStringLiteral(
        "<div style=\"display:none;font-size:0\">Twenty new arrivals inside</div>"
        "<img src=\"https://cdn.shop.test/hero.jpg\">");
    for (int i = 0; i < 40; ++i) {
        m.html += QStringLiteral("<a href=\"https://click.shop.test/t/%1\">Item %1</a>"
                                 "<p>A short description of item %1 for the reader.</p>")
                      .arg(i);
    }
    const SpamHeuristics::Score full = SpamHeuristics::score(m, ctx);
    check(full.total < SpamHeuristics::UnsureThreshold,
          QStringLiteral("the newsletter with its body scores %1, under %2 (%3)")
              .arg(full.total)
              .arg(SpamHeuristics::UnsureThreshold)
              .arg(hitList(full)));
}

/// Rule 0 and the exemption path, which no other check here exercises.
void testKnownCorrespondentExemption()
{
    SpamHeuristics::Context ctx;
    ctx.knownCorrespondent = true;
    ctx.authPassed = true;
    const SpamHeuristics::Score s = SpamHeuristics::score(
        headOnly("From: Alice <alice@sender.test>\r\nSubject: hi\r\n"), ctx);
    check(s.exempt && s.verdict == SpamHeuristics::Verdict::Ham,
          QStringLiteral("an authenticated known correspondent is exempt (%1)")
              .arg(s.exemptReason));

    // Without a pass the correspondence is credit, not a verdict: anyone can
    // type an address the user has mailed, and a server that stamps no
    // Authentication-Results at all leaves nothing to revoke the old
    // unconditional exemption with.
    SpamHeuristics::Context unverified;
    unverified.knownCorrespondent = true;
    const SpamHeuristics::Score credit = SpamHeuristics::score(
        headOnly("Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
                 " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                 "From: Alice <alice@sender.test>\r\n"
                 "To: You <you@example.org>\r\n"
                 "Subject: hi\r\n"
                 "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                 "Message-ID: <k0@sender.test>\r\n"),
        unverified);
    check(!credit.exempt && fired(credit, "known-contact"),
          QStringLiteral("without a pass a known correspondent is credited, not exempt (%1)")
              .arg(hitList(credit)));
    check(credit.verdict == SpamHeuristics::Verdict::Ham,
          QStringLiteral("...and ordinary mail from them still lands as ham (total %1)")
              .arg(credit.total));

    // Unless the message failed authentication while claiming to be them.
    ctx.authPassed = false;
    ctx.authFailed = true;
    const SpamHeuristics::Score forged = SpamHeuristics::score(
        headOnly("Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
                 " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                 "From: Alice <alice@sender.test>\r\n"
                 "To: You <you@example.org>\r\n"
                 "Subject: urgent payment\r\n"
                 "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                 "Message-ID: <k1@sender.test>\r\n"),
        ctx);
    check(!forged.exempt && forged.verdict == SpamHeuristics::Verdict::Spam,
          QStringLiteral("a spoofed known contact is marked (total %1: %2)")
              .arg(forged.total)
              .arg(hitList(forged)));
}

/// The user's own address in the From line with nothing vouching for it: the
/// "I sent this from your account" extortion. Decisive at the header stage,
/// whether or not the user ever mailed themselves, and never argued down by
/// Rule 0 — which used to exempt exactly this message when the server stamped
/// no Authentication-Results at all.
void testOwnAddressSpoof()
{
    const char *selfMail =
        "Received: from [134.17.138.81] by mx104.nameserver.sk with esmtp (Exim 4.94.2)"
        " (envelope-from <you@example.org>) id 1x2YOt-001kAS-MW"
        " for you@example.org; Fri, 04 Sep 2026 20:12:35 +0200\r\n"
        "Received: from gnarzcp ([193.63.219.152]) by 26290.com with MailEnable ESMTP;"
        " Fri, 4 Sep 2026 21:12:29 +0300\r\n"
        "From: you@example.org\r\n"
        "To: you@example.org\r\n"
        "Subject: YOU GOT RECORDED!\r\n"
        "Date: Fri, 4 Sep 2026 21:12:29 +0300\r\n"
        "Message-ID: <315575.315575@26290.com>\r\n";

    SpamHeuristics::Context ctx;
    ctx.ownAddresses = {QStringLiteral("you@example.org")};
    ctx.knownCorrespondent = true; // the user has mailed themselves before
    const SpamHeuristics::Score s = SpamHeuristics::score(headOnly(selfMail), ctx);
    check(!s.exempt && fired(s, "own-address-unverified")
              && s.verdict == SpamHeuristics::Verdict::Spam,
          QStringLiteral("own address with no auth verdict is marked, not exempt (total %1: %2)")
              .arg(s.total)
              .arg(hitList(s)));
    check(!fired(s, "known-contact"),
          QStringLiteral("...and having mailed oneself earns no credit (%1)").arg(hitList(s)));

    // An outright failure is the same fact stated by the server.
    SpamHeuristics::Context failed = ctx;
    failed.authFailed = true;
    const SpamHeuristics::Score f = SpamHeuristics::score(headOnly(selfMail), failed);
    check(fired(f, "own-address-forged") && !fired(f, "known-contact-spoofed")
              && f.verdict == SpamHeuristics::Verdict::Spam,
          QStringLiteral("own address failing auth is own-address-forged alone (%1)")
              .arg(hitList(f)));

    // Mail the user really did send themselves passes at their own server.
    SpamHeuristics::Context genuine = ctx;
    genuine.authPassed = true;
    const SpamHeuristics::Score g = SpamHeuristics::score(headOnly(selfMail), genuine);
    check(g.exempt && g.verdict == SpamHeuristics::Verdict::Ham,
          QStringLiteral("authenticated self-mail is exempt (%1)").arg(g.exemptReason));
    SpamHeuristics::Context relayed = ctx;
    relayed.arcPassed = true;
    check(!fired(SpamHeuristics::score(headOnly(selfMail), relayed), "own-address-unverified"),
          QStringLiteral("arc=pass vouches for a relayed self-mail"));

    // The real shape of self-sent mail: a reply-all that CCs the user's own
    // address comes in through their own server's SMTP AUTH, which stamps
    // "auth=pass" and — having signed the message itself — no spf/dkim/dmarc
    // verdict at all. The server recording the login is the vouching the
    // rule asks for, so the message is exempt outright, not merely spared.
    SpamHeuristics::Context submitted = ctx;
    submitted.knownCorrespondent = false; // no correspondence needed
    submitted.authSubmitted = true;
    const SpamHeuristics::Score sub = SpamHeuristics::score(headOnly(selfMail), submitted);
    check(sub.exempt && sub.verdict == SpamHeuristics::Verdict::Ham
              && !fired(sub, "own-address-unverified"),
          QStringLiteral("auth=pass on own-address mail is exempt (%1: %2)")
              .arg(sub.exemptReason, hitList(sub)));
    // ...but only for the user's own address: a stranger who logged in to the
    // same provider is a stranger.
    SpamHeuristics::Context otherSubmitted;
    otherSubmitted.ownAddresses = {QStringLiteral("other@example.org")};
    otherSubmitted.authSubmitted = true;
    check(!SpamHeuristics::score(headOnly(selfMail), otherSubmitted).exempt,
          QStringLiteral("auth=pass exempts nobody but the user's own address"));
    // ...and a failure beside it still wins: the server logged someone in and
    // then found the From domain disowning the message.
    SpamHeuristics::Context submittedButFailed = submitted;
    submittedButFailed.authFailed = true;
    const SpamHeuristics::Score sf = SpamHeuristics::score(headOnly(selfMail), submittedButFailed);
    check(!sf.exempt && fired(sf, "own-address-forged"),
          QStringLiteral("auth=pass does not outrank an outright failure (%1)").arg(hitList(sf)));

    // A note to self written in Gmail's web interface: one stored message
    // under both labels, never delivered, so no Received line and no verdict.
    // Nothing a forger sends can arrive like that — the user's own server
    // stamps Received on everything it accepts.
    const char *noteToSelf =
        "MIME-Version: 1.0\r\n"
        "Date: Fri, 6 Nov 2026 15:24:10 +0100\r\n"
        "Message-ID: <CAK+abc123@mail.gmail.com>\r\n"
        "Subject: \r\n"
        "From: You <you@example.org>\r\n"
        "To: You <you@example.org>\r\n"
        "Content-Type: multipart/alternative; boundary=\"000000000000abc\"\r\n";
    SpamHeuristics::Context own;
    own.ownAddresses = {QStringLiteral("you@example.org")};
    const SpamHeuristics::Score note = SpamHeuristics::score(headOnly(noteToSelf), own);
    check(note.exempt && note.verdict == SpamHeuristics::Verdict::Ham
              && !fired(note, "own-address-unverified"),
          QStringLiteral("own-address mail with no Received line is exempt (%1: %2)")
              .arg(note.exemptReason, hitList(note)));
    SpamHeuristics::Context ownFailed = own;
    ownFailed.authFailed = true;
    check(!SpamHeuristics::score(headOnly(noteToSelf), ownFailed).exempt,
          QStringLiteral("...but not when the server recorded an authentication failure"));
    SpamHeuristics::Context notOwn;
    notOwn.ownAddresses = {QStringLiteral("other@example.org")};
    const SpamHeuristics::Score foreign = SpamHeuristics::score(headOnly(noteToSelf), notOwn);
    check(!foreign.exempt && fired(foreign, "no-received"),
          QStringLiteral("...and a stranger's mail with no Received line is still scored (%1)")
              .arg(hitList(foreign)));

    // Somebody else's address is not this rule's business.
    SpamHeuristics::Context stranger;
    stranger.ownAddresses = {QStringLiteral("other@example.org")};
    check(!fired(SpamHeuristics::score(headOnly(selfMail), stranger), "own-address-unverified"),
          QStringLiteral("the rule reads only the user's own addresses"));
}

/// The body half of the same scam: a wallet address and the pitch around it.
void testCryptoExtortion()
{
    SpamHeuristics::Message m;
    m.head = QByteArray(plainHead());
    m.text = QStringLiteral(
        "Some time ago, your device was infected with my private Trojan.\n"
        "I RECORDED YOU (through your camera)!\n"
        "All you need is $800 USD in Bitcoin, transferred to my wallet address.\n"
        "My Bitcoin wallet address is: 1DFN2R8w1Qos6Cwi4kp68ACZLSHHFeaRFq\n");
    const SpamHeuristics::Score s = SpamHeuristics::score(m, {});
    check(fired(s, "crypto-extortion") && s.verdict == SpamHeuristics::Verdict::Spam,
          QStringLiteral("wallet address plus extortion vocabulary is decisive (total %1: %2)")
              .arg(s.total)
              .arg(hitList(s)));

    // bech32 spelling, HTML body.
    m.text.clear();
    m.html = QStringLiteral("<p>Your webcam recorded everything. Pay to "
                            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq now.</p>");
    check(fired(SpamHeuristics::score(m, {}), "crypto-extortion"),
          QStringLiteral("bech32 address in HTML is read the same way"));

    // An address on its own is only a weak signal: exchanges quote them.
    m.html.clear();
    m.text = QStringLiteral("Your withdrawal to 1DFN2R8w1Qos6Cwi4kp68ACZLSHHFeaRFq is complete.");
    const SpamHeuristics::Score ex = SpamHeuristics::score(m, {});
    check(fired(ex, "crypto-wallet") && !fired(ex, "crypto-extortion")
              && ex.verdict == SpamHeuristics::Verdict::Ham,
          QStringLiteral("a bare wallet address is weak (total %1: %2)")
              .arg(ex.total)
              .arg(hitList(ex)));

    // Ordinary text with none of it.
    m.text = QStringLiteral("The camera you ordered has been recorded as shipped.");
    check(!fired(SpamHeuristics::score(m, {}), "crypto-wallet")
              && !fired(SpamHeuristics::score(m, {}), "crypto-extortion"),
          QStringLiteral("no wallet address, no rule"));
}

/// The tooltip's arithmetic. Every hit gets a row, the total gets a row, and
/// the number on the last row is the one the verdict was made from — a tooltip
/// that does not add up is worse than none, because it invites the reader to
/// trust a filter that is visibly confused.
void testExplanationRows()
{
    const SpamHeuristics::Score s = SpamHeuristics::score(
        headOnly("From: \"PayPal Service\" <billing@x1z.test>\r\n"
                 "Subject: Account limited\r\n"),
        {});
    const QStringList lines = s.explanation().split(QLatin1Char('\n'));
    check(lines.size() == s.hits.size() + 2,
          QStringLiteral("explanation has %1 lines for %2 hits (wanted %3)")
              .arg(lines.size())
              .arg(s.hits.size())
              .arg(s.hits.size() + 2));
    check(lines.constLast().contains(QString::number(s.total)),
          QStringLiteral("the last row carries the total %1: \"%2\"")
              .arg(s.total)
              .arg(lines.constLast()));
    check(SpamHeuristics::Score{}.explanation().isEmpty(),
          QStringLiteral("a score with nothing to explain explains nothing"));

    // Printed rather than asserted: the exact wording is not a contract, but
    // whoever changes a weight should see the tooltip they are changing.
    out << "\n--- the tooltip, as the message list shows it ---\n"
        << "Marked as spam because:\n"
        << s.explanation() << "\n\n";
}

} // namespace

void testUnfamiliarTld()
{
    // A mailbox that writes to .sk and .com and nowhere else.
    SpamHeuristics::Context ctx;
    ctx.familiarTlds = {QStringLiteral("sk"), QStringLiteral("com")};
    ctx.sentTldSample = 400;

    const char *fromHr =
        "Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
        " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
        "From: Marko <marko@shop.hr>\r\n"
        "To: You <you@example.org>\r\n"
        "Subject: Offer\r\n"
        "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
        "Message-ID: <u1@shop.hr>\r\n";
    const SpamHeuristics::Score foreign = SpamHeuristics::score(headOnly(fromHr), ctx);
    check(fired(foreign, "unfamiliar-tld"),
          QStringLiteral("unfamiliar-tld fires on a TLD you never write to (%1)")
              .arg(hitList(foreign)));
    // And on its own it decides nothing: not marked, not even shown as unsure.
    check(foreign.total < SpamHeuristics::UnsureThreshold,
          QStringLiteral("unfamiliar-tld cannot mark a message by itself (total %1)")
              .arg(foreign.total));

    // A TLD the user does write to says nothing at all.
    const SpamHeuristics::Score home = SpamHeuristics::score(
        headOnly("Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
                 " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
                 "From: Jano <jano@firma.sk>\r\n"
                 "To: You <you@example.org>\r\n"
                 "Subject: Offer\r\n"
                 "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
                 "Message-ID: <u2@firma.sk>\r\n"),
        ctx);
    check(!fired(home, "unfamiliar-tld"),
          QStringLiteral("unfamiliar-tld silent on a TLD you write to (%1)").arg(hitList(home)));

    // Too little sent mail to have a profile: the rule disables itself rather
    // than describe a fresh install's first week as the user's habits.
    SpamHeuristics::Context thin = ctx;
    thin.sentTldSample = 3;
    check(!fired(SpamHeuristics::score(headOnly(fromHr), thin), "unfamiliar-tld"),
          QStringLiteral("unfamiliar-tld silent without enough sent mail behind it"));

    // No profile at all — the caller filled nothing in — is the same.
    check(!fired(SpamHeuristics::score(headOnly(fromHr), {}), "unfamiliar-tld"),
          QStringLiteral("unfamiliar-tld silent with no profile"));

    // A domain with a real history here outranks the country it is in: the
    // familiarity rule has already answered the same question with evidence.
    SpamHeuristics::Context familiar = ctx;
    familiar.seenFromOrg = 40;
    familiar.daysKnownOrg = 200;
    const SpamHeuristics::Score old = SpamHeuristics::score(headOnly(fromHr), familiar);
    check(!fired(old, "unfamiliar-tld"),
          QStringLiteral("unfamiliar-tld silent on a domain you hear from (%1)")
              .arg(hitList(old)));

    // Rule 0 still comes first: someone the user has written to is not judged
    // on which country they are in.
    SpamHeuristics::Context correspondent = ctx;
    correspondent.knownCorrespondent = true;
    correspondent.authPassed = true;
    check(SpamHeuristics::score(headOnly(fromHr), correspondent).exempt,
          QStringLiteral("a known correspondent in an unusual TLD stays exempt"));
}

/// The weights are defaults, not constants: spamrules/<id> overrides one, and
/// 0 removes the rule from the score and from the tooltip alike.
void testRuleWeightOverrides()
{
    const char *shouting =
        "Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
        " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
        "From: Shop <news@shop.test>\r\n"
        "To: You <you@example.org>\r\n"
        "Subject: BUY NOW ONLY TODAY\r\n"
        "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
        "Message-ID: <w1@shop.test>\r\n";
    AdvancedConfig &cfg = AdvancedConfig::instance();

    const SpamHeuristics::Score stock = SpamHeuristics::score(headOnly(shouting), {});
    check(fired(stock, "subject-shouting") && stock.total == 6,
          QStringLiteral("subject-shouting is worth its schema default (%1)").arg(stock.total));

    check(cfg.save(QStringLiteral("[spamrules]\nsubject-shouting = 40\n")).isEmpty(),
          QStringLiteral("a rule weight saves"));
    const SpamHeuristics::Score raised = SpamHeuristics::score(headOnly(shouting), {});
    check(raised.total == 40,
          QStringLiteral("the configured weight is the one scored (%1)").arg(raised.total));

    check(cfg.save(QStringLiteral("[spamrules]\nsubject-shouting = 0\n")).isEmpty(),
          QStringLiteral("a rule turned off saves"));
    const SpamHeuristics::Score off = SpamHeuristics::score(headOnly(shouting), {});
    check(!fired(off, "subject-shouting") && off.total == 0,
          QStringLiteral("a rule set to 0 leaves the tooltip as well as the score (%1)")
              .arg(hitList(off)));

    // Back to stock, so nothing below inherits an edited weight.
    check(cfg.save(QString()).isEmpty(), QStringLiteral("the overrides clear again"));
    check(SpamHeuristics::score(headOnly(shouting), {}).total == 6,
          QStringLiteral("clearing the file restores the schema defaults"));
}

/// The hacked-website rules adapted from kawaiipantsu/spamassassin-rules:
/// script-origin headers, an ancient PHPMailer, and the random-token .php link.
void testHackedPhpShapes()
{
    const char *base =
        "Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
        " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
        "From: Shop <info@shop.test>\r\n"
        "To: You <you@example.org>\r\n"
        "Subject: Order\r\n"
        "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
        "Message-ID: <p1@shop.test>\r\n";

    const SpamHeuristics::Score evald = SpamHeuristics::score(
        headOnly(QByteArray(base)
                 + "X-PHP-Originating-Script: 33:eval()'d code\r\n"),
        {});
    check(fired(evald, "php-eval-source"),
          QStringLiteral("php-eval-source fires on eval()'d code (%1)").arg(hitList(evald)));

    const SpamHeuristics::Score wp = SpamHeuristics::score(
        headOnly(QByteArray(base)
                 + "X-PHP-Originating-Script: 1001:mailer.php\r\n"
                 + "X-Source-Dir: victim.test/public_html/wp-content/uploads\r\n"),
        {});
    check(fired(wp, "php-cms-origin") && !fired(wp, "php-script-origin"),
          QStringLiteral("a script in wp-content is the CMS rule, not the plain one "
                         "(%1)").arg(hitList(wp)));

    // Joomla spells its compromise differently: the path arrives in
    // X-Source-Args, and no X-PHP-Originating-Script need be present.
    const SpamHeuristics::Score joomla = SpamHeuristics::score(
        headOnly(QByteArray(base)
                 + "X-Source-Args: /usr/bin/php /home/victim/public_html/"
                   "components/com_contact/helpers/files.php\r\n"),
        {});
    check(fired(joomla, "php-cms-origin"),
          QStringLiteral("a Joomla component path is the CMS rule too (%1)")
              .arg(hitList(joomla)));

    const SpamHeuristics::Score plain = SpamHeuristics::score(
        headOnly(QByteArray(base) + "X-PHP-Originating-Script: 12:order.php\r\n"), {});
    check(fired(plain, "php-script-origin"),
          QStringLiteral("a bare PHP script origin fires the low rule (%1)")
              .arg(hitList(plain)));
    // The whole point of the low weight: a shop's PHP-sent receipt must stay ham.
    check(plain.total < SpamHeuristics::UnsureThreshold,
          QStringLiteral("a PHP-sent order mail alone stays unmarked (total %1)")
              .arg(plain.total));

    const SpamHeuristics::Score relic = SpamHeuristics::score(
        headOnly(QByteArray(base) + "X-Mailer: PHPMailer 5.2.9 (https://example.test)\r\n"),
        {});
    check(fired(relic, "vulnerable-mailer"),
          QStringLiteral("vulnerable-mailer fires on PHPMailer 5.x (%1)").arg(hitList(relic)));
    check(!fired(SpamHeuristics::score(
                     headOnly(QByteArray(base) + "X-Mailer: PHPMailer 6.9.1\r\n"), {}),
                 "vulnerable-mailer"),
          QStringLiteral("a current PHPMailer does not"));

    // The link: a .php endpoint fed three long letter-and-digit tokens.
    SpamHeuristics::Message hacked;
    hacked.head = QByteArray(base);
    hacked.html = QStringLiteral(
        "<p><a href=\"http://victim.test/wp/go.php?u=a1B2c3D4e5F6&c=9zY8xW7vU6t5&t=Qq1Ww2Ee3Rr4\">"
        "offer</a></p>");
    const SpamHeuristics::Score badLink = SpamHeuristics::score(hacked, {});
    check(fired(badLink, "hacked-php-url"),
          QStringLiteral("hacked-php-url fires on random-token .php links (%1)")
              .arg(hitList(badLink)));

    // Words are not tokens: an ordinary PHP shop link stays silent.
    SpamHeuristics::Message shop = hacked;
    shop.html = QStringLiteral(
        "<p><a href=\"http://shop.test/cart.php?utm_source=newsletter&utm_medium=email"
        "&utm_campaign=augustsale\">cart</a></p>");
    check(!fired(SpamHeuristics::score(shop, {}), "hacked-php-url"),
          QStringLiteral("hacked-php-url silent on word-valued parameters"));

    // And list mail is exempt wholesale, like the other link rules: click
    // trackers mint exactly these tokens.
    SpamHeuristics::Message list = hacked;
    list.head = QByteArray(base) + "List-Id: <deals.shop.test>\r\n"
        + "List-Unsubscribe: <mailto:leave@shop.test>\r\n";
    check(!fired(SpamHeuristics::score(list, {}), "hacked-php-url"),
          QStringLiteral("hacked-php-url silent in list mail"));

    // A compromised webroot mailing from the ACME challenge directory.
    const SpamHeuristics::Score acme = SpamHeuristics::score(
        headOnly(QByteArray(base)
                 + "X-Source-Args: /usr/bin/php /home/victim/public_html/"
                   ".well-known/pki-validation/m.php\r\n"),
        {});
    check(fired(acme, "php-cms-origin"),
          QStringLiteral("a script under /.well-known/ is a compromised webroot (%1)")
              .arg(hitList(acme)));

    // A link into WordPress's code tree, where no page for a reader lives.
    SpamHeuristics::Message wpLink;
    wpLink.head = QByteArray(base);
    wpLink.html = QStringLiteral(
        "<p><a href=\"http://victim.test/wp-includes/js/tmp/offer.html\">see</a></p>");
    check(fired(SpamHeuristics::score(wpLink, {}), "hacked-wordpress-link"),
          QStringLiteral("hacked-wordpress-link fires on a wp-includes link"));

    SpamHeuristics::Message wpPlugin = wpLink;
    wpPlugin.html = QStringLiteral(
        "<p><a href=\"http://victim.test/wp-content/plugins/seo/landing.php\">go</a></p>");
    check(fired(SpamHeuristics::score(wpPlugin, {}), "hacked-wordpress-link"),
          QStringLiteral("hacked-wordpress-link fires on a script under wp-content"));

    // The everyday case that must stay silent: a newsletter's image hosted
    // under wp-content/uploads.
    SpamHeuristics::Message wpMedia = wpLink;
    wpMedia.html = QStringLiteral(
        "<p><img src=\"http://shop.test/wp-content/uploads/2026/08/banner.jpg\"></p>");
    check(!fired(SpamHeuristics::score(wpMedia, {}), "hacked-wordpress-link"),
          QStringLiteral("hacked-wordpress-link silent on wp-content media"));
}

/// The Authentication-Results parsing the client feeds the scorer from. Lives
/// here since the compauth work moved it into spamheuristics.cpp — the ARC
/// exemption spent months dead because the old parser in mailclient.cpp never
/// extracted arc= and no test could see it.
void testAuthResultParsing()
{
    using namespace SpamHeuristics;

    // The M365 spoof shape: explicit methods inconclusive, compauth=fail.
    const QString spoofed = QStringLiteral(
        "mx.microsoft.com 1; spf=none (sender IP is 203.0.113.9)"
        " smtp.mailfrom=victim.test; dkim=none; dmarc=none action=none"
        " header.from=victim.test; compauth=fail reason=601");
    check(authResultsFailed(spoofed),
          QStringLiteral("compauth=fail counts as an authentication failure"));
    check(!authResultsPassed(spoofed),
          QStringLiteral("...and certainly not as a pass"));

    const QString implicit = QStringLiteral(
        "mx.microsoft.com 1; spf=pass smtp.mailfrom=shop.test; dkim=none;"
        " dmarc=bestguesspass; compauth=pass reason=109");
    check(authResultsPassed(implicit) && !authResultsFailed(implicit),
          QStringLiteral("compauth=pass counts as a pass"));

    // The mailing-list shape: dkim broke in transit, arc carries the verdict.
    const QString relayed = QStringLiteral(
        "mx.example.org; spf=fail smtp.mailfrom=list.test; dkim=fail"
        " header.d=member.test; arc=pass (as.1.list.test=pass)");
    check(authResultsFailed(relayed),
          QStringLiteral("the relay's dkim failure is still reported"));
    check(authResultsArcPassed(relayed),
          QStringLiteral("...and arc=pass is extracted alongside it (the bug this "
                         "test exists for)"));
    check(!authResultsPassed(relayed),
          QStringLiteral("arc=pass alone is not an authentication pass"));

    // A broken chain accuses nobody.
    check(!authResultsFailed(QStringLiteral("mx.example.org; arc=fail; spf=pass")),
          QStringLiteral("arc=fail is not an authentication failure"));

    // The submission shape: the user's own server took the message over SMTP
    // AUTH and stamped only that — no spf/dkim/dmarc, since it signed the
    // message itself. auth=pass is read on its own and nowhere else.
    const QString submitted = QStringLiteral("purelymail.com; auth=pass");
    check(authResultsSubmitted(submitted),
          QStringLiteral("auth=pass is extracted as a submission"));
    check(!authResultsPassed(submitted) && !authResultsFailed(submitted)
              && !authResultsArcPassed(submitted),
          QStringLiteral("...and is neither a pass, a failure nor arc"));
    check(!authResultsFailed(QStringLiteral("mx.example.org; auth=fail; spf=pass")),
          QStringLiteral("auth=fail accuses nobody — it is ordinary inbound mail"));

    // Sender-supplied text must not smuggle a verdict past the parser.
    const QString smuggled = QStringLiteral(
        "mx.example.org; spf=fail smtp.mailfrom=\"x; dkim=pass\" (comment; "
        "compauth=pass); dmarc=fail");
    check(authResultsFailed(smuggled) && !authResultsPassed(smuggled),
          QStringLiteral("verdicts inside quotes and comments are ignored"));

    // Per-method trust switches in advanced.conf. The badge in the viewer
    // filters by the same authMethodTrusted(), so distrusted is invisible too.
    AdvancedConfig &cfg = AdvancedConfig::instance();
    check(cfg.save(QStringLiteral("[spam]\ntrustCompauth = 0\n")).isEmpty(),
          QStringLiteral("trustCompauth saves"));
    const QString compauthOnlyPass = QStringLiteral(
        "mx.microsoft.com 1; spf=none; dkim=none; dmarc=none;"
        " compauth=pass reason=109");
    check(!authResultsFailed(spoofed) && !authResultsPassed(compauthOnlyPass),
          QStringLiteral("with trustCompauth off, compauth says nothing either way"));
    check(authResultsFailed(relayed),
          QStringLiteral("...while a dkim failure still counts"));

    check(cfg.save(QStringLiteral("[spam]\ntrustSpf = 0\n")).isEmpty(),
          QStringLiteral("trustSpf saves"));
    check(!authResultsFailed(QStringLiteral("mx.example.org; spf=fail; dkim=none")),
          QStringLiteral("with trustSpf off an SPF failure says nothing"));
    check(authResultsFailed(QStringLiteral("mx.example.org; spf=fail; dkim=fail")),
          QStringLiteral("...while DKIM keeps counting"));
    check(!authMethodTrusted(QStringLiteral("spf"))
              && authMethodTrusted(QStringLiteral("dkim")),
          QStringLiteral("the badge filter sees the same switches"));

    check(cfg.save(QStringLiteral("[spam]\ntrustArc = 0\n")).isEmpty(),
          QStringLiteral("trustArc saves"));
    check(!authResultsArcPassed(relayed),
          QStringLiteral("with trustArc off, arc=pass excuses nothing"));
    check(cfg.save(QString()).isEmpty(), QStringLiteral("...and the overrides clear"));

    // softfail is the domain hedging, not denying: its own function, never
    // authResultsFailed's business.
    const QString hedged = QStringLiteral("mx.example.org; spf=softfail; dkim=none");
    check(!authResultsFailed(hedged) && authResultsSoftFailed(hedged),
          QStringLiteral("softfail is soft, not a failure"));
    check(authResultsFailed(QStringLiteral("mx.example.org; spf=softfail; dmarc=fail")),
          QStringLiteral("...but a hard failure beside it still counts"));
}

/// The softfail rule: weaker than auth-fail, exempt-preserving, arc-suppressed.
void testSoftfailRule()
{
    const char *ordinary =
        "Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
        " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
        "From: Colleague <c@partner.test>\r\n"
        "To: You <you@example.org>\r\n"
        "Subject: Notes\r\n"
        "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
        "Message-ID: <sf1@partner.test>\r\n";

    SpamHeuristics::Context soft;
    soft.authSoftFailed = true;
    const SpamHeuristics::Score s = SpamHeuristics::score(headOnly(ordinary), soft);
    check(fired(s, "auth-softfail") && !fired(s, "auth-fail"),
          QStringLiteral("softfail scores its own rule, not auth-fail (%1)").arg(hitList(s)));
    check(s.total < SpamHeuristics::spamThreshold(),
          QStringLiteral("softfail alone cannot mark (total %1)").arg(s.total));

    // A known contact whose forwarded mail softfails (SPF) but passes DKIM
    // stays exempt — the case the split exists for.
    SpamHeuristics::Context knownSoft = soft;
    knownSoft.knownCorrespondent = true;
    knownSoft.authPassed = true;
    const SpamHeuristics::Score known = SpamHeuristics::score(headOnly(ordinary), knownSoft);
    check(known.exempt,
          QStringLiteral("a known contact's softfail keeps the exemption (total %1)")
              .arg(known.total));

    // And arc=pass explains a softfail exactly as it explains a failure.
    SpamHeuristics::Context relayedSoft = soft;
    relayedSoft.arcPassed = true;
    check(!fired(SpamHeuristics::score(headOnly(ordinary), relayedSoft), "auth-softfail"),
          QStringLiteral("arc=pass silences the softfail rule"));
}

/// Provider-specific upstream verdict headers, each another spelling of "the
/// server's filter decided". All feed the same upstream-* rules, so one
/// spamrules key governs the lot. The Received line below each header is what
/// lets addedInTransit() accept it as transit-added rather than sender-forged.
void testProviderUpstreamHeaders()
{
    const char *tail =
        "Received: from a.test (a.test [198.51.100.9]) by mx.example.org;"
        " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
        "From: Shop <news@shop.test>\r\n"
        "To: You <you@example.org>\r\n"
        "Subject: Offer\r\n"
        "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
        "Message-ID: <up1@shop.test>\r\n";

    const auto scored = [&](const char *header) {
        return SpamHeuristics::score(headOnly(QByteArray(header) + tail), {});
    };

    // Barracuda is SpamAssassin's format under its own name: score/required
    // read the same, including the decisive doubled-threshold case.
    const SpamHeuristics::Score barracuda =
        scored("X-Barracuda-Spam-Status: Yes, score=15.00 tests=MANY required=7.00\r\n");
    check(fired(barracuda, "upstream-spam-high"),
          QStringLiteral("Barracuda's status header scores like X-Spam-Status (%1)")
              .arg(hitList(barracuda)));

    const SpamHeuristics::Score proofpoint =
        scored("X-Proofpoint-Spam-Details: rule=spam policy=default score=99\r\n");
    check(fired(proofpoint, "upstream-spam"),
          QStringLiteral("Proofpoint's rule=spam is an upstream verdict (%1)")
              .arg(hitList(proofpoint)));
    check(!fired(scored("X-Proofpoint-Spam-Details: rule=notspam policy=default"
                        " score=30\r\n"),
                 "upstream-spam"),
          QStringLiteral("...and rule=notspam accuses nobody"));

    check(fired(scored("X-Yandex-Spam: 1\r\n"), "upstream-spam"),
          QStringLiteral("Yandex's flag counts"));
    check(fired(scored("X-Gm-Phishy: 1\r\n"), "upstream-spam"),
          QStringLiteral("Google Workspace's phishing flag counts"));
    check(!fired(scored("X-Gm-Spam: 0\r\n"), "upstream-spam"),
          QStringLiteral("a 0 flag accuses nobody"));

    check(fired(scored("X-UI-Filterresults: junk:10;V03:K0:abc\r\n"), "upstream-spam"),
          QStringLiteral("GMX's junk verdict counts"));
    check(!fired(scored("X-UI-Filterresults: notjunk:1;V03:K0:abc\r\n"), "upstream-spam"),
          QStringLiteral("...and notjunk accuses nobody"));

    // Forgery gate unchanged: the same header below every Received line — the
    // position only the sender writes into — is ignored.
    const SpamHeuristics::Score forged = SpamHeuristics::score(
        headOnly(QByteArray(tail) + "X-Yandex-Spam: 1\r\n"), {});
    check(!fired(forged, "upstream-spam"),
          QStringLiteral("a sender-written provider flag is ignored (%1)")
              .arg(hitList(forged)));
}

/// Before the Public Suffix List is seeded, deliberately: what the scorer does
/// with no list is what a fresh install does until the download lands, and
/// what an offline one does forever. The old fallback compared full host
/// names, so a shop's "https://packeta.sk" linking to www.packeta.sk scored
/// link-text-mismatch on an ordinary shipping notice. The fallback may only
/// ever under-report.
void testNoSuffixListFallback()
{
    SpamHeuristics::Message m;
    m.head = QByteArray(
        "Received: from mta.packeta.sk (mta.packeta.sk [198.51.100.4]) by mx.example.org;"
        " Fri, 14 Aug 2026 09:00:01 +0000\r\n"
        "From: Packeta <noreply@packeta.sk>\r\n"
        "Reply-To: Packeta <info@mail.packeta.sk>\r\n"
        "To: You <you@example.org>\r\n"
        "Subject: Your parcel\r\n"
        "Date: Fri, 14 Aug 2026 09:00:00 +0000\r\n"
        "Message-ID: <p1@packeta.sk>\r\n");
    m.html = QStringLiteral("<a href=\"https://www.packeta.sk/track/1\">https://packeta.sk</a>");
    const SpamHeuristics::Score s = SpamHeuristics::score(m, {});
    check(!fired(s, "link-text-mismatch") && !fired(s, "reply-to-mismatch"),
          QStringLiteral("without a suffix list, a www. host is its own domain (%1)")
              .arg(hitList(s)));
    check(SpamHeuristics::organizationalDomainOf(QStringLiteral("a@shop.example.co.uk"))
              == QStringLiteral("co.uk"),
          QStringLiteral("...and a two-part suffix over-merges rather than accusing"));
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    // A throwaway config location: testRuleWeightOverrides() writes
    // advanced.conf, and it must never be the one the user is running with.
    const QString sandbox = QDir::tempPath() + QStringLiteral("/mailove-spamheuristicstest");
    QDir(sandbox).removeRecursively();
    QDir().mkpath(sandbox);
    qputenv("XDG_CONFIG_HOME", sandbox.toUtf8());
    QCoreApplication::setOrganizationName(QStringLiteral("mailove"));
    QCoreApplication::setApplicationName(QStringLiteral("mailove"));

    testNoSuffixListFallback();

    // Enough of the list for every domain used below. Without it
    // organizationalDomain() returns the name unchanged, and every rule that
    // compares two organizations silently stops comparing anything.
    PublicSuffixList::instance().setRulesFromData(
        "// test rules\ncom\norg\nnet\ntest\nuk\nco.uk\nde\nsk\ncz\nme\nru\n");

    testBrandImpersonation();
    testFreemailShapes();
    testEnvelopeAndRouting();
    testSubjectTricks();
    testThreadReplyIsHam();
    testUnfamiliarTld();
    testMeasuredFalsePositives();
    testPlatformMailStaysQuiet();
    testJunkFolderIsDecisive();
    testEncodedHeaders();
    testListMailLinksAreExempt();
    testBodyRules();
    testJunkContentMatch();
    testOutreachRules();
    testJunkSender();
    testLinkGroupIsCapped();
    testHamStaysUnmarked();
    testKnownCorrespondentExemption();
    testOwnAddressSpoof();
    testCryptoExtortion();
    testExplanationRows();
    testRuleWeightOverrides();
    testHackedPhpShapes();
    testAuthResultParsing();
    testSoftfailRule();
    testProviderUpstreamHeaders();

    out << (failures == 0 ? "\nall checks passed\n"
                          : QStringLiteral("\n%1 check(s) failed\n").arg(failures));
    out.flush();
    return failures == 0 ? 0 : 1;
}
