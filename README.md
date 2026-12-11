# TOTP

This is a GNOME Shell extension to generate TOTP (Time-based OTP) and HOTP (counter-based
OTP) authentication codes (such as the ones used by Google, Facebook, Github, Steam, etc).

![screenshot](screenshot.png)


## Security

The OTP secret is stored in the [GNOME
Keyring](https://wiki.gnome.org/Projects/GnomeKeyring), in a separate collection called
"OTP". For improved security, users can lock this collection with its own password.

During normal usage, the extension will load the specific OTP secret (unlocking the
Keyring if necessary), copy the authentication code to the clipboard, and immediately wipe
the OTP secret from memory.

In the preferences window, sensitive data (the `otpauth://` URIs) are automatically
erased from the clipboard after a few seconds (30 by default).


## Installing from GNOME Shell Extensions website

The extension can be obtained from the [GNOME Shell Extensions
website](https://extensions.gnome.org/extension/6793/totp/).


## Installing from sources

Prerequisites:

  - [make](https://www.gnu.org/software/make/)

  - [jq](https://stedolan.github.io/jq/)

  - glib2-devel (Fedora) or glib2.0-common (Mageia) or libgio-2.0-dev-bin (Ubuntu):
    whatever is the package that provides the `glib-compile-resources` tool.

Run:

    make install


## Importing and exporting URIs

It's possible to import and export OTP secrets that conform to [Google's Key URI
Format](https://github.com/google/google-authenticator/wiki/Key-Uri-Format). This format
is compatible with applications like Google Authenticator, FreeOTP, Authy, etc.


## Scanning QR codes

It's possible to scan QR codes from a camera and from the clipboard, if you have the
[ZBar](https://zbar.sourceforge.net/) package installed. In some distros (like Debian and
Ubuntu) the package is named `zbar-tools`.


## Exporting QR code

It's possible to export the OTP secret as a QR code to be scanned into other devices, if
you have the [qrencode](https://fukuchi.org/works/qrencode/) package installed.


## Importing Steam Guard secret

You can generate Steam Guard Mobile Authenticator codes, by importing the "shared secret"
from your Android phone.

See the [Steam Guard](steam.md) document for more details.


## Importing from other authenticator apps

*Import secrets…* accepts:

  - a **Yandex ID export file** — the JSON array written by the app's "Export to file";
  - the JSON export of **other apps** (Avast Passwords, Authenticator Pro, andOTP-like
    files): the tree is searched for objects carrying a base32 secret, so tokens stored
    next to other data (as Avast Passwords does) are picked up while plain passwords are
    ignored;
  - **CSV** files with a header row (`name`, `secret`, `issuer`, `digits`, `period`);
  - a plain list of `otpauth://` URIs.

Counter-based (HOTP) entries are skipped, because their counter would be wrong after a
migration. Entries that need a PIN (the old Yandex scheme) ask for it during import and
are skipped if the PIN is not provided. Entries that cannot be imported are listed with
the reason instead of being dropped silently.

**Avanpost Authenticator** needs a word of caution. Its QR code for the *Avanpost
Authenticator* method is a binding request: the TOTP secret is issued by the server when
that app completes the binding, so the QR carries an empty `secret` and cannot be used by
any third-party authenticator. Avanpost has a separate **software TOTP** method whose
binding QR is a standard `otpauth://` URI with a secret — that one imports normally. Ask
your administrator for a software-TOTP binding if you want the codes in this extension.

The file can be opened with the folder button in the import dialog, or pasted as text.


## Yandex ID

This extension also reads the `otpauth://yaotp/...` entries that [Yandex
ID](https://id.yandex.ru) (formerly Yandex.Key) exports. Yandex has used two different
schemes under that name — one of them a plain RFC 6238, the other a proprietary
letters-plus-PIN construction — and the extension handles both, choosing between them
automatically by default.

See the [Yandex OTP](yaotp.md) document for more details.


## Related extensions

When using this extension on a laptop, it's a good idea to also install [Keyring
Autolock](https://extensions.gnome.org/extension/6846/keyring-autolock/). It will ensure
your Keyring gets locked after a period of time, so you never forget to keep your OTP
secrets protected.
