// SPDX-FileCopyrightText: (c) 2027 Daniel Duris, dusoft@staznosti.sk
// SPDX-License-Identifier: LGPL-3.0-or-later

#include "traycontroller.h"

#include "advancedconfig.h"
#include "mailclient.h"

#include <QAction>
#include <QFileInfo>
#include <QGuiApplication>
#include <QIcon>
#include <QMenu>
#include <QPainter>
#include <QSystemTrayIcon>
#include <QWindow>

TrayController::TrayController(MailClient *client, QObject *parent)
    : QObject(parent)
    , m_client(client)
{
    connect(&AdvancedConfig::instance(), &AdvancedConfig::reloaded, this, &TrayController::apply);
    connect(m_client, &MailClient::inboxUnreadChanged, this, &TrayController::updateIcon);
    connect(m_client, &MailClient::newInboxMail, this, &TrayController::onNewMail);
    connect(m_client, &MailClient::raiseRequested, this, &TrayController::showWindow);
    apply();
}

TrayController::~TrayController()
{
    delete m_icon;
    delete m_menu;
}

void TrayController::setWindow(QWindow *window)
{
    m_window = window;
}

bool TrayController::active() const
{
    return m_icon && m_icon->isVisible();
}

bool TrayController::closeToTray() const
{
    return active() && AdvancedConfig::b("tray/closeToTray");
}

bool TrayController::minimizeToTray() const
{
    return active() && AdvancedConfig::b("tray/minimizeToTray");
}

void TrayController::showWindow()
{
    if (!m_window)
        return;
    if (m_window->visibility() == QWindow::Minimized || !m_window->isVisible())
        m_window->showNormal();
    m_window->raise();
    m_window->requestActivate();
}

void TrayController::hideWindow()
{
    if (m_window && active())
        m_window->hide();
}

void TrayController::apply()
{
    const bool want = AdvancedConfig::b("tray/enabled") && QSystemTrayIcon::isSystemTrayAvailable();
    if (!want) {
        if (m_icon) {
            // Never leave the window hidden with nothing to bring it back.
            if (m_window && !m_window->isVisible())
                showWindow();
            delete m_icon;
            m_icon = nullptr;
            delete m_menu;
            m_menu = nullptr;
        }
        Q_EMIT changed();
        return;
    }
    if (!m_icon) {
        m_menu = new QMenu;
        QAction *open = m_menu->addAction(QIcon::fromTheme(QStringLiteral("window")),
                                          QStringLiteral("Open Mailove"));
        connect(open, &QAction::triggered, this, &TrayController::showWindow);
        QAction *hide = m_menu->addAction(QIcon::fromTheme(QStringLiteral("window-minimize")),
                                          QStringLiteral("Hide"));
        connect(hide, &QAction::triggered, this, &TrayController::hideWindow);
        m_menu->addSeparator();
        QAction *quit = m_menu->addAction(QIcon::fromTheme(QStringLiteral("application-exit")),
                                          QStringLiteral("Quit"));
        connect(quit, &QAction::triggered, this, [this] {
            showWindow(); // a composer prompt, if any, needs a visible window
            Q_EMIT quitRequested();
        });
        m_icon = new QSystemTrayIcon;
        m_icon->setContextMenu(m_menu);
        connect(m_icon, &QSystemTrayIcon::activated, this,
                [this](QSystemTrayIcon::ActivationReason reason) {
            if (reason != QSystemTrayIcon::Trigger)
                return;
            if (m_window && m_window->isVisible() && m_window->isActive())
                hideWindow();
            else
                showWindow();
        });
        connect(m_icon, &QSystemTrayIcon::messageClicked, this, &TrayController::showWindow);
    }
    updateIcon();
    m_icon->show();
    Q_EMIT changed();
}

void TrayController::updateIcon()
{
    if (!m_icon)
        return;
    const QString configured = AdvancedConfig::s("tray/icon").trimmed();
    QIcon base;
    if (!configured.isEmpty())
        base = QFileInfo(configured).isAbsolute() ? QIcon(configured) : QIcon::fromTheme(configured);
    if (base.isNull())
        base = QGuiApplication::windowIcon();
    if (base.isNull())
        base = QIcon::fromTheme(QStringLiteral("mail-message"));

    const int unread = m_client->inboxUnread();
    // One line per account, the total on the last line.
    QStringList tip;
    const auto perAccount = m_client->inboxUnreadByAccount();
    if (perAccount.size() > 1) {
        for (const auto &[name, count] : perAccount)
            tip << QStringLiteral("%1: %2 unread").arg(name).arg(count);
    }
    tip << (unread > 0 ? QStringLiteral("Total: %1 unread").arg(unread)
                       : QStringLiteral("No unread mail"));
    m_icon->setToolTip(tip.join(u'\n'));
    if (unread <= 0 || !AdvancedConfig::b("tray/unreadCount")) {
        m_icon->setIcon(base);
        return;
    }
    // The count drawn into the icon: a tray has no badge of its own.
    QIcon badged;
    for (const int size : {16, 22, 24, 32, 48, 64}) {
        QPixmap pm = base.pixmap(size, size);
        if (pm.isNull())
            continue;
        QPainter p(&pm);
        p.setRenderHint(QPainter::Antialiasing);
        const QString text = unread > 99 ? QStringLiteral("99+") : QString::number(unread);
        // Small and tucked into the bottom-right corner, so the icon stays
        // recognizable: about half the icon's height, tight padding.
        QFont f = p.font();
        f.setBold(true);
        // One digit is large; two a size down; three ("99+") smaller still,
        // so the pill stays narrow.
        const int px = text.size() == 1 ? size * 5 / 8
                     : text.size() == 2 ? size / 2
                                        : size * 3 / 8;
        f.setPixelSize(qMax(7, px));
        p.setFont(f);
        const QFontMetrics fm(f);
        const qreal h = fm.capHeight() + qMax(2.0, size / 8.0);
        const qreal w = qMax(h, fm.horizontalAdvance(text) + h / 2.5);
        const QRectF badge(size - w, size - h, w, h);
        p.setPen(Qt::NoPen);
        p.setBrush(QColor(0xda, 0x44, 0x53));
        p.drawRoundedRect(badge, h / 2.0, h / 2.0);
        p.setPen(Qt::white);
        p.drawText(badge, Qt::AlignCenter, text);
        p.end();
        badged.addPixmap(pm);
    }
    m_icon->setIcon(badged.isNull() ? base : badged);
}

void TrayController::onNewMail(int count)
{
    if (!active() || !AdvancedConfig::b("tray/notifyNewMail"))
        return;
    m_icon->showMessage(QStringLiteral("New mail"),
                        count == 1 ? QStringLiteral("1 new message")
                                   : QStringLiteral("%1 new messages").arg(count),
                        QSystemTrayIcon::Information, 8000);
}
