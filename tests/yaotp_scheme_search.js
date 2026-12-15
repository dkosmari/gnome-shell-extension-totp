/*  yaotp_scheme_search.js
 * Copyright (C) 2026  Alexey Vostrikov
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* Works out which scheme a Yandex ID code really uses, from a code the app is showing.
 *
 * Usage:
 *   gjs -m tests/yaotp_scheme_search.js <file-with-URI> [--now <unix-time>]
 *
 * The script asks for the PIN and for the code the app shows right now, then walks the
 * possibilities: key derivations (with and without the PIN), SHA-256/SHA-1, 64- and
 * 31-bit truncation, decimal and base-26 codes, periods of 30 and 60 seconds, with a
 * time window (a phone clock can drift).
 *
 * --now and --code allow a self-check against the published vectors.
 */

import GLib from "gi://GLib";
import system from "system";

import * as Base32 from '../base32.js';


function read_line(prompt) {
    printerr(prompt);
    const ch = GLib.IOChannel.unix_new(0);
    const [status, line] = ch.read_line();
    if (status != 1 || line === null)
        throw new Error('input interrupted');
    return line.replace(/[\r\n]+$/, '');
}


function hex_to_bytes(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; ++i)
        out[i] = parseInt(hex.substring(2 * i, 2 * i + 2), 16);
    return out;
}


function sha256(bytes) {
    return hex_to_bytes(GLib.compute_checksum_for_bytes(GLib.ChecksumType.SHA256, bytes));
}


function hmac(algo, key, data) {
    const hex = GLib.compute_hmac_for_bytes(algo, key, data);
    return hex_to_bytes(hex);
}


function counter_bytes(counter) {
    const out = new Uint8Array(8);
    let v = BigInt(counter);
    for (let i = 7; i >= 0; --i) {
        out[i] = Number(v & 0xffn);
        v >>= 8n;
    }
    return out;
}


// The 64-bit dynamic truncation: offset = mac[31] & 0x0f, 8 bytes, top bit cleared.
// For a short MAC (SHA-1, 20 bytes) the slice can run past the end — then null.
function truncate64(mac) {
    const offset = mac[mac.length - 1] & 0x0f;
    if (offset + 8 > mac.length)
        return null;
    let value = 0n;
    for (let i = 0; i < 8; ++i)
        value = (value << 8n) | BigInt(mac[offset + i]);
    return value & 0x7fffffffffffffffn;
}


// The 31-bit dynamic truncation from RFC 4226 (needs 4 bytes from the offset, else null).
function truncate31(mac) {
    const offset = mac[mac.length - 1] & 0x0f;
    if (offset + 4 > mac.length)
        return null;
    const view = new DataView(mac.buffer, mac.byteOffset, mac.byteLength);
    return BigInt(view.getUint32(offset) & 0x7fffffff);
}


const ALPHABET = 'abcdefghijklmnopqrstuvwxyz';


function base26(value, digits) {
    let v = value;
    let out = '';
    for (let i = 0; i < digits; ++i) {
        out = ALPHABET[Number(v % 26n)] + out;
        v /= 26n;
    }
    return out;
}


function decimal(value, digits) {
    const mod = 10n ** BigInt(digits);
    return (value % mod).toString().padStart(digits, '0');
}


function key_candidates(secret_bytes, pin_text, pin_length) {
    const pin = new TextEncoder().encode(pin_text);
    const key16 = secret_bytes.subarray(0, 16);
    const list = [];

    const with_pin = new Uint8Array(pin.length + 16);
    with_pin.set(pin, 0);
    with_pin.set(key16, pin.length);

    const hash = sha256(with_pin);
    list.push({ name: `SHA256(pin||key) [pin=${pin.length}]`, bytes: hash });
    if (hash[0] == 0)
        list.push({ name: `SHA256(pin||key) without the leading zero byte (31)`, bytes: hash.subarray(1) });

    // Variants without the PIN: the secret is the key.
    list.push({ name: 'key without the PIN (16)', bytes: key16 });
    list.push({ name: 'the whole secret as the key', bytes: secret_bytes });

    // The PIN as UTF-16 and salted with the secret.
    const pin16 = new Uint8Array(pin_text.length * 2);
    for (let i = 0; i < pin_text.length; ++i) {
        pin16[2 * i] = pin_text.charCodeAt(i) & 0xff;
        pin16[2 * i + 1] = 0;
    }
    const with_pin16 = new Uint8Array(pin16.length + 16);
    with_pin16.set(pin16, 0);
    with_pin16.set(key16, pin16.length);
    list.push({ name: 'SHA256(pin-utf16||key)', bytes: sha256(with_pin16) });

    return list;
}


function parse_uri(uri) {
    const at = uri.indexOf('?');
    const query = at >= 0 ? uri.substring(at + 1) : '';
    const params = {};
    for (const entry of query.split('&')) {
        const eq = entry.indexOf('=');
        if (eq > 0)
            params[entry.substring(0, eq)] = decodeURIComponent(entry.substring(eq + 1));
    }
    return params;
}


function main() {
    const args = ARGV;
    const positional = args.filter(a => !a.startsWith('--'));
    let uri_file = positional[0];
    let now = Math.trunc(new Date().getTime() / 1000);
    let given_code = null;
    let pin_override = null;

    for (let i = 0; i < args.length; ++i) {
        if (args[i] == '--now')
            now = parseInt(args[i + 1]);
        if (args[i] == '--code')
            given_code = args[i + 1];
        if (args[i] == '--pin')
            pin_override = args[i + 1];
    }

    let uri;
    if (uri_file) {
        const [ok, contents] = GLib.file_get_contents(uri_file);
        if (!ok)
            throw new Error(`cannot read ${uri_file}`);
        uri = new TextDecoder().decode(contents).trim().split('\n')[0];
    }
    else {
        uri = read_line('URI otpauth://yaotp/...: ');
    }

    const params = parse_uri(uri);
    const secret_bytes = Base32.decode(params.secret.replace(/\s/g, ''), false);
    print(`secret: ${params.secret} (${secret_bytes.length} bytes), export: ` +
          `chars=${params.chars || '-'} length=${params.length || '-'} ` +
          `pin_length=${params.pin_length || '-'}`);

    const pin = pin_override !== null ? pin_override : read_line('PIN from the app: ');
    const raw_code = given_code === null
          ? read_line('The code the app shows right now: ')
          : given_code;
    // The app may show the code with a space in the middle.
    const app_code = raw_code.replace(/[\s-]/g, '');

    print(`time: ${now}, app code: ${app_code}\n`);

    const keys = key_candidates(secret_bytes, pin, params.pin_length);
    const algos = [
        ['SHA-256', GLib.ChecksumType.SHA256],
        ['SHA-1', GLib.ChecksumType.SHA1],
    ];
    const periods = [30, 60, 15];

    let matches = [];
    for (const key of keys) {
        for (const [algo_name, algo] of algos) {
            for (const period of periods) {
                const base = Math.trunc(now / period);
                for (let delta = -10; delta <= 10; ++delta) {
                    const counter = base + delta;
                    if (counter < 0)
                        continue;
                    const mac = hmac(algo, key.bytes, counter_bytes(counter));
                    const v64 = truncate64(mac);
                    const v31 = truncate31(mac);

                    const candidates = [];
                    if (v64 !== null) {
                        candidates.push(
                            [`base26/8 (the KeeYaOtp reference)`, base26(v64, 8)],
                            [`base26/6`, base26(v64, 6)],
                            [`base26/8, the last 6`, base26(v64, 8).slice(-6)],
                            [`decimal/6 from 64 bits`, decimal(v64, 6)],
                            [`decimal/8 from 64 bits`, decimal(v64, 8)]);
                    }
                    if (v31 !== null) {
                        candidates.push(
                            [`decimal/6 from 31 bits (RFC 4226)`, decimal(v31, 6)],
                            [`decimal/8 from 31 bits`, decimal(v31, 8)]);
                    }

                    for (const [scheme, code] of candidates) {
                        if (code.toLowerCase() == app_code.toLowerCase())
                            matches.push({ scheme, algo: algo_name, period, delta, key: key.name, code });
                    }
                }
            }
        }
    }

    if (!matches.length) {
        print('NO MATCH. The variants tried:');
        for (const key of keys)
            print(`  key: ${key.name} (${key.bytes.length} bytes)`);
        print('  algorithms: SHA-256, SHA-1; periods: 30/60/15 s; window +/-10 periods');
        print('  codes: base26/8, base26/6, decimal 6/8 from 64- and 31-bit truncation');

        // Diagnostics: what each variant produces right now.
        print('\nOur codes for the current epoch (for a visual comparison):');
        const key = keys[0];
        for (const [algo_name, algo] of algos) {
            for (const period of periods) {
                const counter = Math.trunc(now / period);
                const mac = hmac(algo, key.bytes, counter_bytes(counter));
                const v64 = truncate64(mac);
                const v31 = truncate31(mac);
                const parts = [];
                if (v64 !== null)
                    parts.push(`base26/8=${base26(v64, 8)}`,
                               `base26/6=${base26(v64, 6)}`,
                               `decimal/6=${decimal(v64, 6)}`);
                if (v31 !== null)
                    parts.push(`decimal/6-31bit=${decimal(v31, 6)}`);
                print(`  ${algo_name} period ${period}: ` + parts.join('  '));
            }
        }
        return 1;
    }

    print('MATCHES (all of them produce the app code):');
    for (const m of matches)
        print(`  ${m.scheme} | ${m.algo} | period ${m.period} | shift ${m.delta} | key: ${m.key}`);
    return 0;
}


const status = main();
if (status)
    system.exit(status);
