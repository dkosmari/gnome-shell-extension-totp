/*  yaotp_keyring_test.js
 * Copyright (C) 2026  Alexey Vostrikov
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* End-to-end YAOTP check through the keyring: writing, reading, PIN, deletion.
 * Temporary items are removed at the end. */

import system from 'system';

import Gio from 'gi://Gio';
import Secret from 'gi://Secret';

import * as SecretUtils from '../secretUtils.js';
import YaOTP from '../yaotp.js';

Gio._promisify(Secret, 'password_clear', 'password_clear_finish');
Gio._promisify(Secret, 'password_lookup', 'password_lookup_finish');
Gio._promisify(Secret, 'password_search', 'password_search_finish');
Gio._promisify(Secret, 'password_store', 'password_store_finish');

// A schema without the pin attribute: the PIN has to travel inside the secret.
const SCHEMA = new Secret.Schema('org.gnome.shell.extensions.totp',
                                 Secret.SchemaFlags.NONE,
                                 {
                                     type      : Secret.SchemaAttributeType.STRING,
                                     issuer    : Secret.SchemaAttributeType.STRING,
                                     name      : Secret.SchemaAttributeType.STRING,
                                     digits    : Secret.SchemaAttributeType.INTEGER,
                                     period    : Secret.SchemaAttributeType.INTEGER,
                                     scheme    : Secret.SchemaAttributeType.STRING,
                                     algorithm : Secret.SchemaAttributeType.STRING
                                 });

// A schema with the legacy pin attribute, for the compatibility check.
const LEGACY_SCHEMA = new Secret.Schema('org.gnome.shell.extensions.totp',
                                        Secret.SchemaFlags.NONE,
                                        {
                                            type      : Secret.SchemaAttributeType.STRING,
                                            issuer    : Secret.SchemaAttributeType.STRING,
                                            name      : Secret.SchemaAttributeType.STRING,
                                            digits    : Secret.SchemaAttributeType.INTEGER,
                                            period    : Secret.SchemaAttributeType.INTEGER,
                                            pin       : Secret.SchemaAttributeType.STRING,
                                            scheme    : Secret.SchemaAttributeType.STRING,
                                            algorithm : Secret.SchemaAttributeType.STRING
                                        });

const SECRET = 'LA2V6KMCGYMWWVEW64RNP3JA3IAAAAAAHTSG4HRZPI';
const STAMP = Math.floor(Date.now() / 1000);

let failures = 0;
function check(name, got, expected) {
    const ok = JSON.stringify(got) === JSON.stringify(expected);
    if (!ok)
        ++failures;
    print(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : `: got ${JSON.stringify(got)}, expected ${JSON.stringify(expected)}`}`);
}

const created = [];

async function lookup(name) {
    const items = (await SecretUtils.getOTPItems())
          .filter(i => i.get_attributes().name == name);
    if (!items.length)
        return null;
    const otp = new YaOTP(items[0].get_attributes());
    otp.set_secret_value(await SecretUtils.getSecret(otp));
    return { otp: otp, attrs: items[0].get_attributes() };
}

try {
    // ---------- 1. The PIN is stored inside the value ----------
    const name1 = `yaotp-a-${STAMP}`;
    const source = new YaOTP({ secret: SECRET, pin: '7586', digits: 8,
                               scheme: 'alpha', name: name1, issuer: 'YandexTest' });
    await SecretUtils.createOTPItem(source, 801);
    created.push(name1);

    const back = await lookup(name1);
    check('the entry was found', !!back, true);
    check('the PIN is NOT in the attributes', 'pin' in back.attrs, false);
    check('the PIN came back from the value', back.otp.pin, '7586');
    check('the secret came back', back.otp.secret, SECRET);
    check('a code is produced', back.otp.code(1581064020), 'oactmacq');
    check('the scheme', back.otp.resolved_scheme, 'alpha');

    // ---------- 2. The new scheme: no PIN needed ----------
    const name2 = `yaotp-b-${STAMP}`;
    const digit = new YaOTP({ secret: 'OTPIGD4VRG7AVUDSII24FMESNSWZK', digits: 6,
                              scheme: 'digit', name: name2, issuer: 'YandexTest' });
    await SecretUtils.createOTPItem(digit, 802);
    created.push(name2);

    const back2 = await lookup(name2);
    check('the new scheme: the PIN is empty', back2.otp.pin, '');
    check('the new scheme: no PIN required', back2.otp.needs_pin(), false);
    check('the new scheme: the code', back2.otp.code(1764000000), '191379');

    // ---------- 3. Compatibility: an old entry with the PIN in its attributes ----------
    const name3 = `yaotp-legacy-${STAMP}`;
    await Secret.password_store(LEGACY_SCHEMA,
                                {
                                    type: 'YAOTP', issuer: 'YandexTest', name: name3,
                                    digits: '8', period: '30', pin: '7586',
                                    scheme: 'alpha', algorithm: 'SHA-256'
                                },
                                '/org/freedesktop/secrets/collection/OTP',
                                `800:YandexTest:${name3}`, SECRET, null);
    created.push(name3);

    const back3 = await lookup(name3);
    check('the old entry: the PIN comes from the attribute', back3.otp.pin, '7586');
    check('the old entry: a code is produced', back3.otp.code(1581064020), 'oactmacq');

    // ---------- 4. An edit moves the PIN into the value and drops the attribute ----------
    const edited = new YaOTP({ secret: SECRET, pin: '4321', digits: 8,
                               scheme: 'alpha', name: name3, issuer: 'YandexTest' });
    await SecretUtils.updateOTPItem(back3.otp, edited);
    const after = await lookup(name3);
    check('after the edit: the PIN comes from the value', after.otp.pin, '4321');
    check('after the edit: there is no pin attribute', 'pin' in after.attrs, false);
}
catch (e) {
    print('ERROR: ' + e.message);
    print(e.stack);
    ++failures;
}
finally {
    for (const name of created) {
        try {
            const found = await lookup(name);
            if (found)
                await SecretUtils.removeOTPItem(new YaOTP(found.attrs));
        }
        catch (e) {
            print(`could not remove ${name}: ${e.message}`);
            ++failures;
        }
    }
    const left = (await SecretUtils.getOTPItems())
          .filter(i => created.includes(i.get_attributes().name));
    check('the temporary entries are gone', left.length, 0);
}

print(`\nTotal: ${failures == 0 ? 'all checks passed' : failures + ' failure(s)'}`);
system.exit(failures ? 1 : 0);
