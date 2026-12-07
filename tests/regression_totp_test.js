/*  regression_totp_test.js
 * Copyright (C) 2026  Alexey Vostrikov
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Regression: existing entries (TOTP/HOTP) still read and produce codes after YAOTP was
 * added. Changes nothing. */

import system from 'system';

import * as SecretUtils from '../secretUtils.js';
import TOTP from '../totp.js';
import HOTP from '../hotp.js';
import YaOTP from '../yaotp.js';

let failures = 0;
const items = await SecretUtils.getOTPItems();
print(`entries found: ${items.length}`);

for (const item of items) {
    const attrs = item.get_attributes();
    const label = item.get_label();
    const type = attrs.type;

    let otp = null;
    if (type == 'TOTP')
        otp = new TOTP(attrs);
    else if (type == 'HOTP')
        otp = new HOTP(attrs);
    else if (type == 'YAOTP')
        otp = new YaOTP(attrs);

    if (!otp) {
        print(`FAIL  unknown type ${type}: ${label}`);
        ++failures;
        continue;
    }

    try {
        otp.secret = await SecretUtils.getSecret(otp);
        let code;
        if (type == 'HOTP')
            code = '(HOTP, counter left untouched)';
        else
            code = otp.code();
        print(`PASS  ${type.padEnd(5)} ${label} -> ${code}`);
    }
    catch (e) {
        print(`FAIL  ${type} ${label}: ${e.message}`);
        ++failures;
    }
}

print(`\nTotal: ${failures == 0 ? 'all entries are fine' : failures + ' problem(s)'}`);
system.exit(failures ? 1 : 0);
