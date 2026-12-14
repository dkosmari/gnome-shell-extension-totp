# Yandex OTP (YAOTP)

[Yandex ID](https://id.yandex.ru) (formerly Yandex.Key) exports its entries as
`otpauth://yaotp/...` URIs. The extension supports them in both flavours Yandex has used.


## The two schemes

Yandex ID exports two different things under the same `yaotp` scheme:

 - **new (digits)** — plain RFC 6238 over the whole exported secret: SHA-1, a 6-digit
   code, a 30 s period, no PIN. This is what the Yandex ID app shows for the account
   itself.

 - **old (letters)** — a proprietary scheme, not RFC 6238: the key is
   `SHA-256(pin || secret)`, the HMAC-SHA-256 output is truncated to 64 bits, and the code
   consists of lowercase letters (`a`..`z`). This is the scheme implemented by
   [KeeYaOtp](https://github.com/norblik/KeeYaOtp),
   [libcotp](https://github.com/paolostivanin/libcotp) and
   [Aegis](https://github.com/beemdevelopment/Aegis).

The export's own parameters do not tell the two apart — an entry carrying
`chars=alpha&length=6` was observed showing a 6-digit code — so the scheme is a setting.


## Setting the scheme

The entry dialog has **Yandex scheme** with three choices:

 - `Auto` — guess from the shape of the secret (see below);
 - `Letters (old, with PIN)`;
 - `Digits (new)`.

`Auto` is the default and is right in almost every case. A `scheme=` parameter in the URI
overrides the setting, so an imported entry keeps whatever the export declared.


## How `Auto` guesses

| secret | length | treated as |
| --- | --- | --- |
| key only, from a QR code | 16 bytes | letters |
| key + PIN length + checksum, the checksum verifies | 18 bytes | letters |
| the form the ID file export produces, the checksum does not verify | 18 bytes | digits |
| key + user id + PIN length + 13-bit checksum, the checksum verifies | 26 bytes and longer | letters |
| key + user id + PIN length + 13-bit checksum, the checksum does not verify | 26 bytes and longer | digits |
| any other length | | digits |

The 18-byte form produced by the file export is the one whose checksum does not verify,
which is why it is read as digits. A secret whose checksum fails is refused when the
letters scheme is asked for explicitly — better an error than codes that never match.


## The PIN

The old scheme needs the PIN Yandex asks for when you set the account up. Yandex never
exports it, so the extension asks for it **during import**, and asks again with the reason
when the length is wrong.

The PIN is stored inside the encrypted secret value, not as an item attribute: attributes
can be listed without unlocking the collection, and the PIN is half of the key. Entries
written by earlier versions of the extension, which kept the PIN in an attribute, keep
working and are migrated to the new place on the next edit.


## Importing

*Import secrets…* takes a Yandex ID export file as it comes — the JSON array written by
the app's *Export to file*. See
[Importing from other authenticator apps](README.md#importing-from-other-authenticator-apps)
for the other accepted formats.


## Tests

The scheme is checked against the published Aegis test vectors, and the keyring path is
covered end to end. Tests live in `tests/` and run directly, for example:

    gjs -m tests/yaotp_test.js

`tests/yaotp_scheme_search.js` is a diagnostic script rather than a test: given a code the
app is showing right now, it walks the plausible key derivations, algorithms and
truncations and reports which of them produce that code. It is what the two schemes above
were established with.
