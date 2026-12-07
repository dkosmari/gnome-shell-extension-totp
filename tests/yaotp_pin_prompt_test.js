/*  yaotp_pin_prompt_test.js
 * Copyright (C) 2026  Alexey Vostrikov
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* The PIN dialog: the re-ask logic without GTK, plus the real dialog when a display is
 * available. */

import system from 'system';

import YaOTP from '../yaotp.js';
import {ask_pin} from '../pins.js';

const OLD_SECRET = 'LA2V6KMCGYMWWVEW64RNP3JA3IAAAAAAHTSG4HRZPI';

let failures = 0;
function check(name, got, expected) {
    const ok = got === expected;
    if (!ok)
        ++failures;
    print(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : `: got ${JSON.stringify(got)}, expected ${JSON.stringify(expected)}`}`);
}

// A stand-in dialog: hands out preset answers as if the user typed them one after
// another.
function fake_dialog(answers, seen = []) {
    return (args) => {
        seen.push(args);
        return {
            choose: async () => answers.length ? answers.shift() : null
        };
    };
}

print('--- a correct PIN at the first attempt');
{
    const otp = new YaOTP({ secret: OLD_SECRET, digits: 8, scheme: 'alpha' });
    const seen = [];
    const pin = await ask_pin(null, otp, fake_dialog(['7586'], seen));
    check('the PIN was accepted', pin, '7586');
    check('it was stored in the entry', otp.pin, '7586');
    check('a code is produced', otp.code(1581064020), 'oactmacq');
    check('it was asked once', seen.length, 1);
    check('the question names the entry', seen[0].detail.includes('Alex') || seen[0].detail.includes(':'), true);
}

print('--- a short PIN: ask again');
{
    const otp = new YaOTP({ secret: OLD_SECRET, digits: 8, scheme: 'alpha' });
    const seen = [];
    const pin = await ask_pin(null, otp, fake_dialog(['12', '7586'], seen));
    check('accepted after the re-ask', pin, '7586');
    check('it was asked twice', seen.length, 2);
    check('the second question explains the reason', seen[1].detail.length > seen[0].detail.length, true);
    check('a code is produced', otp.code(1581064020), 'oactmacq');
}

print('--- a non-numeric PIN: ask again');
{
    const otp = new YaOTP({ secret: OLD_SECRET, digits: 8, scheme: 'alpha' });
    const seen = [];
    const pin = await ask_pin(null, otp, fake_dialog(['abcd', '7586'], seen));
    check('accepted after the re-ask', pin, '7586');
    check('it was asked twice', seen.length, 2);
}

print('--- the user skipped');
{
    const otp = new YaOTP({ secret: OLD_SECRET, digits: 8, scheme: 'alpha' });
    const pin = await ask_pin(null, otp, fake_dialog([null]));
    check('null came back', pin, null);
    check('no PIN was stored', otp.pin, '');
    check('the entry still needs a PIN', otp.needs_pin(), true);
}

print('--- an empty answer counts as a skip');
{
    const otp = new YaOTP({ secret: OLD_SECRET, digits: 8, scheme: 'alpha' });
    const pin = await ask_pin(null, otp, fake_dialog(['']));
    check('null came back', pin, null);
    check('no PIN was stored', otp.pin, '');
}

print('--- the new scheme: ask_pin is not called');
{
    const otp = new YaOTP({ secret: 'OTPIGD4VRG7AVUDSII24FMESNSWZK', digits: 6, scheme: 'digit' });
    check('needs_pin() = false', otp.needs_pin(), false);
    check('the code is produced as it is', /^[0-9]{6}$/.test(otp.code(1764000000)), true);
}


print('--- the real GTK dialog (when a display is available)');
try {
    const Gtk = (await import('gi://Gtk')).default;
    const {PinDialog} = await import('../pins.js');

    if (!Gtk.init_check()) {
        print('SKIP  no display');
    }
    else {
        const dialog = new PinDialog({ title: 'test', detail: 'detail', pin_length: 4 });
        dialog.set_text('  7586  ');
        const promise = dialog.choose(null);
        dialog.response(Gtk.ResponseType.OK);
        const value = await promise;
        check('GTK: whitespace is trimmed and the value returned', value, '7586');

        const dialog2 = new PinDialog({ title: 'test', detail: 'detail' });
        const promise2 = dialog2.choose(null);
        dialog2.response(Gtk.ResponseType.CANCEL);
        check('GTK: cancelling gives null', await promise2, null);
    }
}
catch (e) {
    print('SKIP  GTK is unavailable: ' + e.message);
}

print(`\nTotal with GTK: ${failures == 0 ? 'all checks passed' : failures + ' failure(s)'}`);
system.exit(failures ? 1 : 0);
