# Mailove

The fast, friendly KDE-first email client.

<img width="300" height="300" alt="org mailove Mailove" src="https://github.com/user-attachments/assets/67841075-7f20-4e41-a6ca-7814b1988757" />


(c) 2026 Daniel Duris, dusoft@staznosti.sk

## What it does

Security-minded KDE-first IMAP and JMAP mail client, blazing fast.

### General
- **IMAP, JMAP, Gmail/365 OAuth** - multiple accounts supported. IMAP against any server (SSL/TLS, STARTTLS, plain), password or OAuth 2 for Gmail and Microsoft 365; JMAP (RFC 8620/8621) discovers its own endpoints from the address and authenticates with an API token or a password.
- **Push or poll** - IMAP IDLE and JMAP EventSource both land as "something changed there"; what changed is then fetched the ordinary way. A timed refresh covers servers offering neither.
- **Multiple accounts** - all accounts synced - inbox first, then their other folders.
- **Local cache with full-text search** - headers, read bodies and folders in SQLite: folders open instantly, offline included. FTS5 (accent-folding) + a case-insensitive regex.
- **Spam handling** - around 50 heuristic rules, not just the `X-Spam-*` headers: impersonation, homograph and zero-width tricks, phishing links, password forms in the body, dangerous attachments etc. A red **!** marks Spam - mouseover lists every rule that fired - everything explained. Older spam is cleared out automatically.

### UI
- **Fast by design** - a 20 ms limit on the GUI thread, one frame: anything slower runs on a worker. Nothing ever snaps or stalls mid-scroll.
- **UX to taste** - Look and feel sets the layout (message preview below or beside the list), row density, background colour and tab or window to compose email; Message sorting by any column; Shortcuts rebinds every action; Color labels for messages; Change the date format, refresh interval, spam retention, cache limits and debug logging
- **Compose & send** - SMTP with rich text, pasted images, attachments, signature and resumable drafts.
- **Address autocomplete** - email address autosuggest as you type, most-used and most-recent first. Learned only from mail you send.
- **Attachments** - click to open, right-click to save. Stored zstd-compressed and deduplicated outside the database.
- **OpenPGP** - read and send signed and encrypted mail through GnuPG. Key manager, WKD discovery. Decrypted plaintext is never indexed, never cached, and is wiped from memory when the message closes.
- **Keyboard-first** - arrows, Page Up/Down, Home/End, Enter to open, Ctrl+W to close a tab, and the keyboard follows the folder you open.
- **Tabs** - Compose, Settings and opened messages are tabs. Ctrl+W closes; Compose can be set to open in a window if preferred.
- **Folders moving** - drag a folder onto another to reparent it, or onto the account name to move it to the top level. Rename from the context menu.
- **Copy as Markdown** - copy full messages or selection as Markdown easily
- **Sender images** - optional Gravatar avatars, **off by default**; Turn on with `avatars/enabled` in Advanced settings.
- **Advanced settings** - for power users. All configs missing from the Settings can be edited (sync pacing, connection counts, protocol timeouts, spam weights, cache thresholds, sender pictures) in text area with a searchable reference beside the editor. Out-of-range values are corrected, unknown keys ignored with a warning. Clearing the file restores stock behaviour.
- **Bulk send** - a hidden feature that helps users sending the same email individually to multiple recipients.

### Security & safety
- **Secure credential storage** - passwords and OAuth tokens in KWallet via Qt6Keychain. OAuth client secrets in Advanced settings are moved to the wallet and scrubbed.
- **Sandboxed message viewing** - HTML renders with JavaScript, plugins and local-file access off, off-the-record, and every remote request blocked until the per-message opt-in. Links open in the system browser.
- **Sender authentication verdicts** - DKIM, SPF, DMARC, COMPUAUTH verified, ARC chains validated, badges shown in the viewer and fed into the spam score. Explainer tooltips, easy to understand.

### Imports (MBOX)
- **Imported mail** - point it at a folder of mbox files and it imports as an offline account (Thunderbird, Evolution, KMail etc.). Subfolders become folder hierarchy, and Thunderbird's .sbd naming is understood. Add servers later to promote it to a live account.

## Screenshots
<img width="1920" height="1031" alt="image" src="https://github.com/user-attachments/assets/80519f81-1efb-4531-9a13-01a3fd873294" />
<img width="1050" height="747" alt="image" src="https://github.com/user-attachments/assets/4449da6f-183c-4a4d-a9ab-57ed4983a215" />
<img width="1915" height="1033" alt="image" src="https://github.com/user-attachments/assets/e32a511a-25c8-4731-ab15-5cf6dfaaa366" />
<img width="1915" height="1033" alt="image" src="https://github.com/user-attachments/assets/e430745d-6119-4a77-bb97-5bfe719a1f79" />
<img width="1920" height="1031" alt="image" src="https://github.com/user-attachments/assets/ab957822-6551-4bf4-ad98-372ef5f35434" />
<img width="1920" height="1031" alt="image" src="https://github.com/user-attachments/assets/00397a2d-8f02-4cbb-9bd6-bd394287ffac" />
<img width="1920" height="1031" alt="image" src="https://github.com/user-attachments/assets/c7e4a598-ee2a-4d28-ba63-6ede11d660e5" />
<img width="1920" height="1031" alt="image" src="https://github.com/user-attachments/assets/8ebd90b8-b2e8-4024-9c0e-f59bcec570b8" />


### Various states of email sender verification

Every email is validated using DKIM, SPF, DMARC, ARC (and COMPAUTH)

<img width="102" height="27" alt="encrypted" src="https://github.com/user-attachments/assets/cec80a7f-4427-40ba-9345-7ebac7cbced4" />
<img width="200" height="26" alt="dkim-wrong" src="https://github.com/user-attachments/assets/b332ff23-d715-4709-888e-aac250338927" />
<img width="255" height="27" alt="dkim-warn" src="https://github.com/user-attachments/assets/d1892e2b-5324-478a-b690-96896a53584e" />
<img width="289" height="24" alt="dkim-not" src="https://github.com/user-attachments/assets/dc654be7-f5c5-4be5-9cb6-825989114f23" />
<img width="258" height="31" alt="dkim-modified" src="https://github.com/user-attachments/assets/7cdd50eb-070c-4afa-88a3-dd7f5c0daadc" />
<img width="480" height="33" alt="arc2" src="https://github.com/user-attachments/assets/aed8c7b3-be6f-42b9-8820-ba1eb134a83f" />
<img width="332" height="34" alt="arc" src="https://github.com/user-attachments/assets/de5870bf-1165-4032-9f1d-0078c22304e3" />
<img width="514" height="29" alt="another" src="https://github.com/user-attachments/assets/04c61029-be4c-4be2-9be9-33e9f806f9ce" />
<img width="217" height="26" alt="all" src="https://github.com/user-attachments/assets/4cea9b5b-7131-4b75-a791-157c0b8ac52a" />


## Installation

Packaged as DEB, RPM packages and AppImage. Go to https://github.com/nekromoff/mailove/releases (open assets) to download.
AUR package available for Arch via: `yay -S mailove-git`

## Technology

| Layer | Choice |
|---|---|
| Language / toolkit | C++20, Qt 6.11 (QML/Quick) |
| UI framework | KDE Kirigami 6 + Kirigami Addons |
| IMAP | KPim6 KIMAP (async KJobs, no Akonadi) |
| MIME parsing/building | KPim6 KMime |
| SMTP | KPim6 KSMTP |
| HTML viewer | QtWebEngine (Quick), custom `mailove:` URL scheme + request interceptor |
| Storage | SQLite via Qt SQL (WAL), FTS5 for full-text indexing |
| Attachment store | content-addressed files, zstd-compressed and deduplicated |
| DKIM / ARC | verified in-process against OpenSSL (libcrypto), worker thread |
| OpenPGP | GpgME / QGpgME → GnuPG (optional, `MAILOVE_OPENPGP`) |
| Secrets | Qt6Keychain → KWallet / libsecret |
| Rich-text editing | QTextDocument/QTextCursor exposed to QML (`DocumentHandler`) |
| Build | CMake + Ninja |

Computer-assisted development was used in the process.

## Building

Debian / Ubuntu / KDE neon / KDE Linux and similar:

```bash
sudo apt install cmake ninja-build extra-cmake-modules qt6-webengine-dev \
  kf6-kmime-dev kpim6-kimap-dev kpim6-ksmtp-dev qtkeychain-qt6-dev \
  qt6-base-dev qt6-declarative-dev kf6-kirigami-dev kf6-kcolorscheme-dev \
  libgpgmepp-dev libqgpgmeqt6-dev libzstd-dev libsqlite3-dev
```

Fedora:

```bash
sudo dnf install cmake ninja-build extra-cmake-modules qt6-qtwebengine-devel \
  kf6-kmime-devel kimap-devel ksmtp-devel qtkeychain-qt6-devel \
  qt6-qtbase-devel qt6-qtdeclarative-devel kf6-kirigami-devel kf6-kcolorscheme-devel \
  gpgmepp-devel qgpgme-qt6-devel libzstd-devel sqlite-devel
```

openSUSE Tumbleweed:

```bash
sudo zypper install cmake ninja extra-cmake-modules qt6-webenginequick-devel \
  kf6-kmime-devel kimap-devel ksmtp-devel qtkeychain-qt6-devel \
  qt6-base-devel qt6-declarative-devel kf6-kirigami-devel kf6-kcolorscheme-devel \
  gpgmepp-devel qgpgmeqt6-devel libzstd-devel sqlite3-devel
```

Then:

```bash
cmake -B build -G Ninja
cmake --build build
./build/mailove
```

OpenPGP is on by default and degrades gracefully: without GpgME the build drops
it, and without gnupg at runtime the Encryption settings say so and no gpg
process is ever spawned. `cmake -B build -DMAILOVE_OPENPGP=OFF` leaves it out
outright.

`build/tests/viewertest` is a headless end-to-end test of the sandboxed viewer pipeline (scheme registration, handler, render).

Packages are built from the same tree and land in the project root, named with
the version from `project()`:

```bash
cmake --build build --target package-deb       # mailove_<version>_<arch>.deb
cmake --build build --target package-rpm       # mailove-<version>-1.<arch>.rpm
cmake --build build --target package-appimage  # Mailove-<version>-x86_64.AppImage
cmake --build build --target packages          # all three
```

Library dependencies are soname-based; the QML and icon packages are named for
both Fedora and openSUSE via rich dependencies. The AppImage needs
`qt6-wayland` on the build host to bundle the Wayland platform plugin, and
downloads linuxdeploy into `tools/` on first run.

## Data locations

- Message cache: `~/.local/share/mailove/mailove/mailove.db`
- Settings: `~/.config/mailove/mailove.conf` (no secrets)
- Advanced settings: `~/.config/mailove/advanced.conf` (no secrets)
- Passwords and OAuth refresh tokens: KWallet, service `mailove`

## Status

Working and in daily use. Multiple accounts, OAuth for Gmail and Microsoft 365, imported offline archives, and caches into the tens of gigabytes.
