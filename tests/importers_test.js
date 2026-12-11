/*  importers_test.js
 * Copyright (C) 2026  Alexey Vostrikov
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Import from different backups: Yandex, Avast Passwords, CSV, a list of URIs. */

import system from 'system';

import {extract_uris, dedupe, otp_from_uri} from '../importers.js';
import TOTP from '../totp.js';
import HOTP from '../hotp.js';
import YaOTP from '../yaotp.js';

function uri2OTP(uri) {
    try { return new TOTP({ uri: uri }); }
    catch (e1) { try { return new HOTP({ uri: uri }); } catch (e2) { return new YaOTP({ uri: uri }); } }
}

let failures = 0;
function check(name, got, expected) {
    const ok = JSON.stringify(got) === JSON.stringify(expected);
    if (!ok)
        ++failures;
    print(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : `: got ${JSON.stringify(got)}, expected ${JSON.stringify(expected)}`}`);
}

const T = 1764000000;

// ---------- 1. Yandex: the file as it comes ----------
print('--- Yandex ID: JSON with techInfo');
const yandex = JSON.stringify([
    { name: 'Gosuslugi', secret: 'Q4TIG4QTJJZ66U3DBDJWVVOJP3AFVK6O',
      techInfo: 'otpauth://totp/Gosuslugi?secret=Q4TIG4QTJJZ66U3DBDJWVVOJP3AFVK6O&issuer=%D0%93%D0%BE%D1%81%D1%83%D1%81%D0%BB%D1%83%D0%B3%D0%B8' },
    { name: 'Alexey-Vostrikov', secret: 'OTPIGD4VRG7AVUDSII24FMESNSWZK',
      techInfo: 'otpauth://yaotp/Alexey-Vostrikov?length=6&pin_length=4&secret=OTPIGD4VRG7AVUDSII24FMESNSWZK' },
]);
let uris = extract_uris(yandex);
check('yandex: two entries', uris.length, 2);
check('yandex: the yaotp URI survived', uris[1].startsWith('otpauth://yaotp/'), true);

// ---------- 2. Avast Passwords: OTP tokens inside a general JSON ----------
print('--- Avast Passwords: tokens inside a general export');
const avast = JSON.stringify({
    logins: [
        { name: 'Mail', loginName: 'a@b.c', pwd: 'x', url: 'https://mail.example' },
        { name: 'Bank', loginName: 'user', pwd: 'y' }
    ],
    otpTokens: [
        { name: 'GitHub', secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP', issuer: 'GitHub' },
        { name: 'Google', otpSecret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
          serviceProvider: 'Google', digits: 6, period: 30 }
    ]
});
uris = extract_uris(avast);
check('avast: 2 tokens found (passwords left alone)', uris.length, 2);
const objs = uris.map(uri2OTP);
check('avast: the first one is TOTP', objs[0].type, 'TOTP');
check('avast: issuer', objs[0].issuer, 'GitHub');
check('avast: the name', objs[0].name, 'GitHub');
check('avast: a code is produced', /^[0-9]{6}$/.test(objs[0].code(T)), true);

// ---------- 3. Nesting and different field names ----------
print('--- nested containers and field synonyms');
const nested = JSON.stringify({
    data: { items: [ { kind: 'totp', label: 'AWS', account: 'root',
                       sharedSecret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
                       digits: 6, period: 30, algorithm: 'SHA256' } ] }
});
uris = extract_uris(nested);
check('nested: found', uris.length, 1);
check('nested: the SHA256 algorithm', uris[0].includes('algorithm=SHA256'), true);
check('nested: the label', decodeURIComponent(uris[0].split('/totp/')[1].split('?')[0]), 'AWS:root');

// ---------- 4. HOTP is not imported ----------
print('--- HOTP is skipped (its counter does not survive a migration)');
const hotp = JSON.stringify({
    otpTokens: [ { name: 'Old', secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', type: 'hotp' } ],
    hotpTokens: [ { name: 'Old2', secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ' } ]
});
check('hotp skipped', extract_uris(hotp).length, 0);

// ---------- 5. A plain password export yields no entries ----------
print('--- a password export without OTP yields nothing');
const passwords = JSON.stringify({ logins: [
    { name: 'site', loginName: 'user', pwd: 'secret-password-123456789012345' },
    { name: 'site2', loginName: 'user2', pwd: 'Q4TIG4QTJJZ66U3DBDJWVVOJP3AFVK6O' }
]});
check('passwords are not taken for secrets', extract_uris(passwords).length, 0);

// ---------- 6. CSV ----------
print('--- CSV with a header row');
const csv = [
    'name,issuer,secret,digits,period',
    'alice@example.com,Example,JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP,6,30',
    'bob@example.com,Other,GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ,8,60'
].join('\n');
uris = extract_uris(csv);
check('csv: two entries', uris.length, 2);
check('csv: 8 digits in the second one', uris[1].includes('digits=8'), true);
check('csv: the period in the second one', uris[1].includes('period=60'), true);
check('csv: a code is produced', /^[0-9]{6}$/.test(uri2OTP(uris[0]).code(T)), true);

// ---------- 7. URIs only, with duplicates ----------
print('--- a list of URIs with duplicates');
const dupes = [
    'otpauth://totp/A?secret=JBSWY3DPEHPK3PXP',
    'otpauth://totp/A?secret=JBSWY3DPEHPK3PXP&created_at=1700000000',
    'otpauth://totp/B?secret=GEZDGNBVGY3TQOJQ'
].join('\n');
check('duplicates collapsed', extract_uris(dupes).length, 2);

// ---------- 8. Junk ----------
print('--- junk does not break the import');
check('an empty string', extract_uris('').length, 0);
check('arbitrary text', extract_uris('hello world').length, 0);
check('broken JSON', extract_uris('[{"name":').length, 0);

// ---------- 9. otp_from_uri: an empty URI creates no entry ----------
print('--- URI validation on import');
{
    const ott = otp_from_uri('otpauth://totp/Mozilla:a%40b.c?secret=NBCVO6BSHBVWG42JMVZDO4KJMRHEQQLU&issuer=Mozilla');
    check('a usable URI is parsed', [ott.type, ott.issuer], ['TOTP', 'Mozilla']);
    check('a code is produced', /^[0-9]{6}$/.test(ott.code(T)), true);

    const bad = [
        ['an empty string', ''],
        ['undefined', undefined],
        ['not a URI', 'hello'],
        ['a URI without a secret', 'otpauth://totp/Name?issuer=X'],
        ['an unknown type', 'otpauth://motp/Name?secret=NBCVO6BSHBVWG42JMVZDO4KJMRHEQQLU'],
    ];
    for (const [label, value] of bad) {
        let threw = false;
        try { otp_from_uri(value); } catch (e) { threw = true; }
        check(`${label} is refused`, threw, true);
    }

    const ya = otp_from_uri('otpauth://yaotp/X?length=6&secret=OTPIGD4VRG7AVUDSII24FMESNSWZK');
    check('yaotp through otp_from_uri', ya.type, 'YAOTP');

    // An Avanpost Authenticator binding: the server issues the secret, so the QR has
    // none.
    const avanpost = 'otpauth://totp/https://fam.example.ru:user?algorithm=SHA1&digits=6'
        + '&issuer=https%3A%2F%2Ffam.example.ru&period=30&secret='
        + '&userId=3805166f&transactionId=efad7e8d&randomBind=abc&randomUnbind=def'
        + '&idpId=e2b3d955&enc=SHA1';
    let avanpost_error = '';
    try { otp_from_uri(avanpost); } catch (e) { avanpost_error = e.message; }
    check('Avanpost: refused with an explanation', avanpost_error.includes('Avanpost'), true);
    check('Avanpost: the software TOTP method is mentioned', avanpost_error.includes('software TOTP'), true);

    // An empty secret with no Avanpost marks gets its own message.
    let empty_error = '';
    try { otp_from_uri('otpauth://totp/X?secret=&issuer=Y'); } catch (e) { empty_error = e.message; }
    check('an empty secret: its own message', empty_error.includes('empty'), true);
}

print(`\nTotal: ${failures == 0 ? 'all checks passed' : failures + ' failure(s)'}`);
if (failures)
    system.exit(1);
