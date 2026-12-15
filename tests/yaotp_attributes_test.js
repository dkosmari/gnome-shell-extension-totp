/*  yaotp_attributes_test.js
 * Copyright (C) 2026  Alexey Vostrikov
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Checks the "libsecret attributes -> object -> code" path the way indicator.js and
 * prefs.js do it (without touching the keyring). */

import system from 'system';

import YaOTP from '../yaotp.js';

let failures = 0;
function check(name, got, expected) {
    const ok = got === expected;
    if (!ok)
        ++failures;
    print(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : `: got ${JSON.stringify(got)}, expected ${JSON.stringify(expected)}`}`);
}

// libsecret hands every attribute back as a string.
const attributes = {
    type: 'YAOTP',
    issuer: 'Yandex',
    name: 'Alexey',
    digits: '8',
    period: '30',
    pin: '7586',
    scheme: 'alpha',
    algorithm: 'SHA-256',
    secret: 'LA2V6KMCGYMWWVEW64RNP3JA3IAAAAAAHTSG4HRZPI',
};

// An entry without the scheme attribute (written by an earlier version of the extension)
// has to work through auto-detection.
const legacy_attributes = { ...attributes };
delete legacy_attributes.scheme;

const otp = new YaOTP(attributes);

// fields()/code() wipe the secret on purpose (as in otp.js), so the fields are taken
// before the code is computed.
const fields = otp.fields_non_destructive();

check('code from attributes', otp.code(1581064020), 'oactmacq');
check('type', otp.type, 'YAOTP');
check('time-based (period present)', otp.period, 30);
check('secret wiped after the code was handed out', /^A+$/.test(otp.secret), true);
check('round-trip: secret', fields.secret, attributes.secret);
check('round-trip: pin', fields.pin, '7586');
check('round-trip: scheme', fields.scheme, 'alpha');
check('round-trip: digits', fields.digits, '8');
check('round-trip: algorithm', fields.algorithm, 'SHA-256');

check('an old entry without scheme still reads',
      new YaOTP(legacy_attributes).code(1581064020), 'oactmacq');

// Rebuilding from the fields (as when an entry is edited).
const again = new YaOTP(fields);
check('code after the round-trip', again.code(1581090810), 'wemdwrix');

// The code must follow time. Every code() call wipes the secret, so each check builds a
// fresh object.
function code_at(t) {
    return new YaOTP(attributes).code(t);
}
const t1 = 1581064020;
check('the next period gives a different code', code_at(t1) !== code_at(t1 + 30), true);
check('the same period repeats the code', code_at(t1), 'oactmacq');

print(`\nTotal: ${failures == 0 ? 'all checks passed' : failures + ' failure(s)'}`);
if (failures)
    system.exit(1);
