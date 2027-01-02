// SPDX-FileCopyrightText: (c) 2027 Daniel Duris, dusoft@staznosti.sk
// SPDX-License-Identifier: LGPL-3.0-or-later

#pragma once

#include <QObject>
#include <QPointer>

class MailClient;
class QMenu;
class QSystemTrayIcon;
class QWindow;

/**
 * The system tray icon, driven by the [tray] keys of advanced.conf.
 *
 * tray/enabled off — the default — means no icon at all. Every key is read
 * live: a save shows, hides or redraws the icon on the spot. Exposed to QML
 * as Tray, whose closeToTray / minimizeToTray the main window asks before it
 * quits or minimizes; both are false whenever no icon is actually showing, so
 * the window can never hide somewhere it cannot be brought back from.
 */
class TrayController : public QObject
{
    Q_OBJECT
    Q_PROPERTY(bool closeToTray READ closeToTray NOTIFY changed)
    Q_PROPERTY(bool minimizeToTray READ minimizeToTray NOTIFY changed)
public:
    explicit TrayController(MailClient *client, QObject *parent = nullptr);
    ~TrayController() override;

    /// The main window, once QML has made it.
    void setWindow(QWindow *window);
    /// An icon is in the tray right now.
    bool active() const;
    bool closeToTray() const;
    bool minimizeToTray() const;

    Q_INVOKABLE void showWindow();
    Q_INVOKABLE void hideWindow();

Q_SIGNALS:
    void changed();
    /// Quit chosen from the tray menu: the window runs its own close path
    /// (unsaved composer prompt and all) with hiding to the tray bypassed.
    void quitRequested();

private:
    void apply();
    void updateIcon();
    void onNewMail(int count);

    MailClient *m_client;
    QPointer<QWindow> m_window;
    QSystemTrayIcon *m_icon = nullptr;
    QMenu *m_menu = nullptr;
};
