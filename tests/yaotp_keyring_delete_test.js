/*  yaotp_keyring_delete_test.js
 * Copyright (C) 2026  Alexey Vostrikov
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Deleting a YAOTP entry: the ordinary case, attributes that drifted on disk, and a
 * missing entry. Temporary items are removed at the end. */

import system from 'system';

import Secret from 'gi://Secret';

import * as SecretUtils from '../secretUtils.js';
import YaOTP from '../yaotp.js';

const SECRET = 'OTPIGD4VRG7AVUDSII24FMESNSWZK';

let failures = 0;
function check(name, got, expected) {
    const ok = got === expected;
    if (!ok)
        ++failures;
    print(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : `: got ${JSON.stringify(got)}, expected ${JSON.stringify(expected)}`}`);
}

async function present(name) {
    const items = await SecretUtils.getOTPItems();
    return items.filter(i => i.get_attributes().name == name).length;
}

function make(name) {
    return new YaOTP({ secret: SECRET, digits: 6, scheme: 'digit',
                       name: name, issuer: 'Yandex' });
}

const stamp = Math.floor(Date.now() / 1000);

// 1. The ordinary deletion.
const plain_name = `del-plain-${stamp}`;
await SecretUtils.createOTPItem(make(plain_name), 771);
check('the entry was created', await present(plain_name), 1);
check('deletion returned true',
      await SecretUtils.removeOTPItem(make(plain_name)), true);
check('the entry is gone', await present(plain_name), 0);

// 2. Drifted attributes: an algorithm from an earlier version of the extension is still on
//    disk, while the object the caller holds computes differently. This used to produce
//    "Failed to remove secret".
const drift_name = `del-drift-${stamp}`;
const victim = make(drift_name);
await SecretUtils.createOTPItem(victim, 772);

const items = (await SecretUtils.getOTPItems())
      .filter(i => i.get_attributes().name == drift_name);
check('the entry for the drift case was found', items.length, 1);
// replace the attributes on disk with "stale" ones
const stale = items[0].get_attributes();
stale.algorithm = 'SHA-256';
stale.digits = '8';
stale.scheme = 'alpha';
stale.pin = '0000';
check('the attributes on disk were changed',
      await items[0].set_attributes(SecretUtils.schemaFor ? SecretUtils.schemaFor(victim)
                                     : new Secret.Schema('org.gnome.shell.extensions.totp',
                                                         Secret.SchemaFlags.NONE,
                                                         {
                                                             type: Secret.SchemaAttributeType.STRING,
                                                             issuer: Secret.SchemaAttributeType.STRING,
                                                             name: Secret.SchemaAttributeType.STRING,
                                                             digits: Secret.SchemaAttributeType.INTEGER,
                                                             period: Secret.SchemaAttributeType.INTEGER,
                                                             pin: Secret.SchemaAttributeType.STRING,
                                                             scheme: Secret.SchemaAttributeType.STRING,
                                                             algorithm: Secret.SchemaAttributeType.STRING
                                                         }),
                                         stale, null), true);
check('deletion with drifted attributes', await SecretUtils.removeOTPItem(make(drift_name)), true);
check('the drifted entry is gone', await present(drift_name), 0);

// 3. A missing entry: removeOTPItem honestly returns false, so the caller shows an error
//    instead of pretending the removal happened.
check('deleting a missing entry -> false',
      await SecretUtils.removeOTPItem(make(`no-such-${stamp}`)), false);

print(`\nTotal: ${failures == 0 ? 'all checks passed' : failures + ' failure(s)'}`);
system.exit(failures ? 1 : 0);
