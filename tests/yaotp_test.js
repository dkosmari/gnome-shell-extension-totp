/*  yaotp_test.js
 * Copyright (C) 2026  Alexey Vostrikov
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Checks yaotp.js: both schemes, the old(alpha)/new(digit) switch, auto-detection from
 * the shape of the secret, and a real Yandex export. */

import system from 'system';

import YaOTP, {detect_scheme, parse_secret,
               SCHEME_OLD, SCHEME_NEW} from '../yaotp.js';

const VECTORS = [
    { pin: '5239', secret: '6SB2IKNM6OBZPAVBVTOHDKS4FAAAAAAADFUTQMBTRY',
      time: 1641559648, digits: 8, expected: 'umozdicq' },
    { pin: '7586', secret: 'LA2V6KMCGYMWWVEW64RNP3JA3IAAAAAAHTSG4HRZPI',
      time: 1581064020, digits: 8, expected: 'oactmacq' },
    { pin: '7586', secret: 'LA2V6KMCGYMWWVEW64RNP3JA3IAAAAAAHTSG4HRZPI',
      time: 1581090810, digits: 8, expected: 'wemdwrix' },
    { pin: '5210481216086702', secret: 'JBGSAU4G7IEZG6OY4UAXX62JU4AAAAAAHTSG4HXU3M',
      time: 1581091469, digits: 8, expected: 'dfrpywob' },
    { pin: '5210481216086702', secret: 'JBGSAU4G7IEZG6OY4UAXX62JU4AAAAAAHTSG4HXU3M',
      time: 1581093059, digits: 8, expected: 'vunyprpd' },
];

// A secret from the Yandex ID file export (18 bytes, the CRC does not verify): this is
// plain RFC 6238 over the whole secret, a numeric code.
const NEW_SECRET = 'OTPIGD4VRG7AVUDSII24FMESNSWZK';
const NEW_TIME = 1764000000;
// The value was computed by an independent implementation (Python hmac/hashlib).
const NEW_EXPECTED = '191379';

const OLD_SECRET = 'LA2V6KMCGYMWWVEW64RNP3JA3IAAAAAAHTSG4HRZPI';

let failures = 0;
function check(name, got, expected) {
    const ok = got === expected;
    if (!ok)
        ++failures;
    print(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok ? '' : `: got ${JSON.stringify(got)}, expected ${JSON.stringify(expected)}`}`);
}

print('--- the old scheme (letters + PIN): Aegis test vectors');
for (const v of VECTORS) {
    const otp = new YaOTP({ secret: v.secret, pin: v.pin, digits: v.digits,
                            scheme: SCHEME_OLD });
    check(`pin=${v.pin} t=${v.time}`, otp.code(v.time), v.expected);
}

print('--- auto-detection from the shape of the secret');
check('26 bytes with a valid CRC -> alpha', detect_scheme(OLD_SECRET), SCHEME_OLD);
check('18 bytes with a broken CRC -> digit', detect_scheme(NEW_SECRET), SCHEME_NEW);
check('16 bytes from a QR code (26 characters) -> alpha',
      detect_scheme('GEZDGNBVGY3TQOJQGEZDGNBVGY'), SCHEME_OLD);

let threw = false;
try { detect_scheme('GEZDGNBV'); } catch (e) { threw = true; }
check('a too short secret is refused', threw, true);

let threw_crc = false;
try { parse_secret('AA2V6KMCGYMWWVEW64RNP3JA3IAAAAAAHTSG4HRZPI', SCHEME_OLD); }
catch (e) { threw_crc = true; }
check('a broken CRC in a 26-byte secret (alpha asked for explicitly) is refused', threw_crc, true);

print('--- the new scheme (digits): the code spans the whole secret');
const new_otp = new YaOTP({ secret: NEW_SECRET, digits: 6, scheme: SCHEME_NEW });
check('the code matches an independent computation', new_otp.code(NEW_TIME), NEW_EXPECTED);
check('the code is digits only', /^[0-9]{6}$/.test(new_otp.code(NEW_TIME)), true);
check('the default algorithm is SHA-1',
      new YaOTP({ secret: NEW_SECRET, scheme: SCHEME_NEW }).algorithm, 'SHA-1');

print('--- the PIN: not needed by the new scheme, required by the old one');
const auto_new = new YaOTP({ secret: NEW_SECRET, digits: 6 });
check('the new scheme was detected automatically', auto_new.resolved_scheme, SCHEME_NEW);
check('the new scheme works without a PIN', auto_new.code(NEW_TIME), NEW_EXPECTED);
check('the new scheme needs no PIN on import', auto_new.needs_pin(), false);

const old_without_pin = new YaOTP({ secret: OLD_SECRET, digits: 8, scheme: SCHEME_OLD });
let pin_error = '';
try { old_without_pin.code(1581064020); } catch (e) { pin_error = e.message; }
check('the old scheme without a PIN reports a PIN error', pin_error.includes('PIN'), true);
check('the old scheme needs a PIN on import', old_without_pin.needs_pin(), true);

// Once the PIN is entered the prompt is gone and the code is produced.
const old_with_pin = new YaOTP({ secret: OLD_SECRET, digits: 8, scheme: SCHEME_OLD });
old_with_pin.pin = '7586';
check('after the PIN is entered the prompt is cleared', old_with_pin.needs_pin(), false);
check('the code after the PIN is entered', old_with_pin.code(1581064020), 'oactmacq');

// A PIN of the wrong length fails the check (the dialog asks again).
const bad_pin = new YaOTP({ secret: OLD_SECRET, digits: 8, scheme: SCHEME_OLD });
bad_pin.pin = '12';
let bad_error = '';
try { bad_pin.check_pin(); } catch (e) { bad_error = e.message; }
check('a short PIN is refused', bad_error.length > 0, true);

const letters_pin = new YaOTP({ secret: OLD_SECRET, digits: 8, scheme: SCHEME_OLD });
letters_pin.pin = 'abcd';
let letters_error = '';
try { letters_pin.check_pin(); } catch (e) { letters_error = e.message; }
check('a non-numeric PIN is refused', letters_error.length > 0, true);

print('--- the old(alpha)/new(digit) switch on one and the same secret');
const as_old = new YaOTP({ secret: NEW_SECRET, pin: '1234', digits: 8, scheme: SCHEME_OLD });
const as_new = new YaOTP({ secret: NEW_SECRET, digits: 6, scheme: SCHEME_NEW });
const old_code = as_old.code(NEW_TIME);
const new_code = as_new.code(NEW_TIME);
print(`  old(alpha) = ${old_code}, new(digit) = ${new_code}`);
check('the codes differ', old_code !== new_code, true);
check('new gives 6 digits', /^[0-9]{6}$/.test(new_code), true);
check('old gives 8 letters', /^[a-z]{8}$/.test(old_code), true);
check('switching the scheme changes the result',
      new YaOTP({ secret: NEW_SECRET, pin: '1234', digits: 8,
                  scheme: SCHEME_OLD }).code(NEW_TIME) !== new_code, true);

print('--- parsing a URI from an export file');
const yandex_uri = 'otpauth://yaotp/Alexey-Vostrikov?chars=alpha' +
    '&is_2fa=true&is_pin_saved_by_user=false&length=6' +
    '&name=%D0%90%D0%BB%D0%B5%D0%BA%D1%81%D0%B5%D0%B9+%D0%92%D0%BE%D1%81%D1%82%D1%80%D0%B8%D0%BA%D0%BE%D0%B2' +
    '&pin_length=4&secret=' + NEW_SECRET + '&uid=32197447' +
    '&created_at=1707840280&creation_type=with_qr';
const imported = new YaOTP({ uri: yandex_uri });
check('the scheme: digit (the CRC does not verify)', imported.resolved_scheme, SCHEME_NEW);
check('the default issuer', imported.issuer, 'Yandex');
// The name arrives percent-encoded UTF-8, so this also covers the decoding path.
check('the name comes from the name parameter', imported.name, 'Алексей Востриков');
check('the code length comes from length', imported.digits, 6);
check('the secret is there', imported.secret, NEW_SECRET);
check('the code matches the app', imported.code(NEW_TIME), NEW_EXPECTED);

print('--- an explicit switch overrides auto-detection');
check('scheme=alpha in the URI',
      new YaOTP({ uri: yandex_uri.replace('secret=', 'scheme=alpha&secret=') })
          .resolved_scheme, SCHEME_OLD);
check('scheme=digit in the URI',
      new YaOTP({ uri: yandex_uri.replace('secret=', 'scheme=digit&secret=') })
          .resolved_scheme, SCHEME_NEW);

print('--- round-trip through a URI and through the fields');
const rt = new YaOTP({ secret: OLD_SECRET, pin: '7586', digits: 8,
                       scheme: SCHEME_OLD, name: 'Alex', issuer: 'Yandex' });
const rt_uri = rt.uri();
print(`  ${rt_uri}`);
const rt_back = new YaOTP({ uri: rt_uri });
check('round-trip: the code', rt_back.code(1581064020), 'oactmacq');
check('round-trip: the PIN', rt_back.pin, '7586');
check('round-trip: the scheme', rt_back.scheme, SCHEME_OLD);

const fields = new YaOTP({ secret: NEW_SECRET, digits: 6,
                           scheme: SCHEME_NEW }).fields_non_destructive();
check('fields: scheme', fields.scheme, SCHEME_NEW);
check('fields: the pin is empty', fields.pin, '');
check('from the fields: the code', new YaOTP(fields).code(NEW_TIME), NEW_EXPECTED);

print(`\nTotal: ${failures == 0 ? 'all checks passed' : failures + ' failure(s)'}`);
if (failures)
    system.exit(1);
