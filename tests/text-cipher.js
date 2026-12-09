/*
 * tests/text-cipher.js — offline test for libVES.prototype.encryptText / decryptText.
 *
 * Needs no VES account and makes no network request (fetch is stubbed to
 * throw): it loads the built node bundle and calls encryptText / decryptText
 * on libVES.prototype, which need no authenticated instance.
 *
 *   node build.js && node tests/text-cipher.js
 *
 * In a browser it loads after libVES-base.js, libVES.Util.js,
 * libVES.Cipher.js and jstest.inc.js, then runs with vestest.runSelected().
 *
 * encryptText used to encrypt every message under the secret's own key and IV,
 * so two messages under one secret shared an AES-GCM nonce: one known opentext
 * gave away the others, and the GCM authentication key with them. cipherText
 * is now "<seed>.<ctext>", the IV being SHA-256(IV || seed) truncated to the
 * IV size. The legacy "<ctext>" (the secret's IV as is) still decrypts.
 *
 * Both formats are cross-checked against an independent implementation in
 * this file, on raw WebCrypto: AES-256-GCM over [pad][opentext][pad zero
 * bytes], padded to a multiple of 32 bytes (AES256GCMp).
 */

if (typeof window === 'undefined') (function () {
    const fs = require('fs');
    const path = require('path');

    const LIB_DIR = path.resolve(__dirname, '..');
    const PKG = path.join(LIB_DIR, 'libVES.node.js');
    if (!fs.existsSync(PKG)) throw new Error('missing ' + PKG
        + ' — build the node package first: (cd ' + LIB_DIR + ' && node build.js).');

    if (typeof crypto === 'undefined') global.crypto = require('crypto').webcrypto;
    // libVES talks to the network only through fetch(): refuse it outright.
    global.fetch = function (url) { throw new Error('offline test, refusing fetch(' + url + ')'); };
    global.libVES = require(PKG);
    eval.call(global, fs.readFileSync(path.join(__dirname, 'jstest.inc.js'), 'utf8'));
})();

var VES = libVES.prototype;
var subtle = crypto.subtle;

function b64w(buf) {
    var b = new Uint8Array(buf), s = '';
    for (var i = 0; i < b.byteLength; i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function unb64w(s) {
    var bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4));
    var b = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i);
    return b;
}

// The secret's key and IV bytes, from "AES256GCMp.<b64w>".
function secretParts(secret) {
    var raw = unb64w(secret.split('.')[1]);
    return { key: raw.slice(0, 32), iv: raw.slice(32, 44) };
}

// Independent AES256GCMp: [pad][opentext][pad zero bytes], a multiple of 32 bytes.
function padText(text) {
    var buf = new TextEncoder().encode(text);
    var pad = 32 - (buf.byteLength % 32) - 1;
    var bufp = new Uint8Array(buf.byteLength + pad + 1);
    bufp[0] = pad;
    bufp.set(buf, 1);
    return bufp;
}
function gcmEncrypt(key, iv, text) {
    return subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']).then(function (k) {
        return subtle.encrypt({ name: 'AES-GCM', iv: iv }, k, padText(text));
    });
}
function seededIV(iv, seed) {
    var buf = new Uint8Array(iv.byteLength + seed.byteLength);
    buf.set(iv, 0);
    buf.set(seed, iv.byteLength);
    return subtle.digest('SHA-256', buf).then(function (sha) { return new Uint8Array(sha).slice(0, 12); });
}
function legacyEncrypt(secret, text) {
    var p = secretParts(secret);
    return gcmEncrypt(p.key, p.iv, text).then(b64w);
}
function seededEncrypt(secret, seed, text) {
    var p = secretParts(secret);
    return seededIV(p.iv, seed).then(function (iv) {
        return gcmEncrypt(p.key, iv, text);
    }).then(function (ct) { return b64w(seed) + '.' + b64w(ct); });
}

function expectReject(p, what) {
    return p.then(function (s) {
        throw new Error(what + ' decrypted to ' + JSON.stringify(s));
    }, function () {});
}

// Flip one bit of the byte at offset i of a b64w string.
function flipByte(s, i) {
    var b = unb64w(s);
    b[i] ^= 1;
    return b64w(b);
}

var TEXT = 'Attack at dawn — T-text-cipher ✓';

vestest.register('text-cipher', function (t) {
    var secret;
    t.head('encryptText / decryptText');
    return t.run('newSecret gives an AES256GCMp secret', function () {
        return VES.newSecret().then(function (s) {
            secret = s;
            if (!/^AES256GCMp\.[A-Za-z0-9_-]+$/.test(s)) throw new Error('secret ' + s);
        });
    }).then(function () {
        return t.run('round trip', function () {
            return VES.encryptText(TEXT, secret).then(function (ct) {
                if (ct.split('.').length !== 2) throw new Error('cipherText is not <seed>.<ctext>: ' + ct);
                return VES.decryptText(ct, secret);
            }).then(function (s) {
                if (s !== TEXT) throw new Error('decrypted ' + JSON.stringify(s));
            });
        });
    }).then(function () {
        return t.run('round trip, empty text', function () {
            return VES.encryptText('', secret).then(function (ct) {
                return VES.decryptText(ct, secret);
            }).then(function (s) {
                if (s !== '') throw new Error('decrypted ' + JSON.stringify(s));
            });
        });
    }).then(function () {
        return t.run('the same text twice gives different seeds and ciphertexts', function () {
            return Promise.all([VES.encryptText(TEXT, secret), VES.encryptText(TEXT, secret)]).then(function (cts) {
                var a = cts[0].split('.'), b = cts[1].split('.');
                if (a[0] === b[0]) throw new Error('seed repeated: ' + a[0]);
                if (a[1] === b[1]) throw new Error('ciphertext repeated');
            });
        });
    }).then(function () {
        // The reported attack: with a shared nonce, ct1 ^ ct2 == pt1 ^ pt2, so a
        // known pt1 reveals pt2. Two same-length messages must not show that.
        return t.run('known opentext does not reveal another message', function () {
            var t1 = 'known opentext, 31 bytes long..', t2 = 'secret opentext, 31 bytes long.';
            return Promise.all([VES.encryptText(t1, secret), VES.encryptText(t2, secret)]).then(function (cts) {
                var c1 = unb64w(cts[0].split('.')[1]), c2 = unb64w(cts[1].split('.')[1]);
                var p1 = padText(t1), p2 = padText(t2);
                for (var i = 0; i < p1.byteLength; i++) {
                    if ((c1[i] ^ c2[i]) !== (p1[i] ^ p2[i])) return;
                }
                throw new Error('ct1 ^ ct2 == pt1 ^ pt2: the nonce is shared');
            });
        });
    }).then(function () {
        return t.run('padding hides the length within 32 bytes', function () {
            return Promise.all([VES.encryptText('x', secret), VES.encryptText('x'.repeat(31), secret),
                VES.encryptText('x'.repeat(32), secret)]).then(function (cts) {
                var l = cts.map(function (ct) { return unb64w(ct.split('.')[1]).byteLength; });
                if (l[0] !== 48 || l[1] !== 48 || l[2] !== 80) throw new Error('lengths ' + l.join(' '));
            });
        });
    }).then(function () {
        return t.run('matches the independent seeded format', function () {
            var seed;
            return VES.encryptText(TEXT, secret).then(function (ct) {
                seed = unb64w(ct.split('.')[0]);
                if (seed.byteLength !== 16) throw new Error('seed is ' + seed.byteLength + ' bytes');
                return seededEncrypt(secret, seed, TEXT).then(function (ref) {
                    if (ref !== ct) throw new Error('libVES ' + ct + '\n  independent ' + ref);
                });
            });
        });
    }).then(function () {
        return t.run('decrypts the independent seeded format', function () {
            var seed = crypto.getRandomValues(new Uint8Array(16));
            return seededEncrypt(secret, seed, TEXT).then(function (ct) {
                return VES.decryptText(ct, secret);
            }).then(function (s) {
                if (s !== TEXT) throw new Error('decrypted ' + JSON.stringify(s));
            });
        });
    }).then(function () {
        // What encryptText returned before the seed: the cipher on the secret's IV as is.
        return t.run('the independent legacy format matches the unseeded AES256GCMp cipher', function () {
            return VES.secretToCipher(secret).then(function (ci) {
                return ci.encrypt(libVES.Util.StringToByteArray(TEXT), true);
            }).then(function (buf) {
                return legacyEncrypt(secret, TEXT).then(function (ref) {
                    if (ref !== b64w(buf)) throw new Error('libVES ' + b64w(buf) + '\n  independent ' + ref);
                });
            });
        });
    }).then(function () {
        return t.run('decrypts the legacy format (no seed)', function () {
            return legacyEncrypt(secret, TEXT).then(function (ct) {
                if (ct.indexOf('.') >= 0) throw new Error('legacy ciphertext has a dot');
                return VES.decryptText(ct, secret);
            }).then(function (s) {
                if (s !== TEXT) throw new Error('decrypted ' + JSON.stringify(s));
            });
        });
    }).then(function () {
        return t.run('rejects a changed ciphertext, seed, or a dropped seed', function () {
            return VES.encryptText(TEXT, secret).then(function (ct) {
                var c = ct.split('.');
                return expectReject(VES.decryptText(c[0] + '.' + flipByte(c[1], 5), secret), 'changed ciphertext').then(function () {
                    return expectReject(VES.decryptText(flipByte(c[0], 0) + '.' + c[1], secret), 'changed seed');
                }).then(function () {
                    return expectReject(VES.decryptText(c[1], secret), 'seed dropped');
                });
            });
        });
    }).then(function () {
        return t.run('rejects a malformed cipherText', function () {
            return VES.encryptText(TEXT, secret).then(function (ct) {
                return expectReject(VES.decryptText(ct + '.AAAA', secret), 'three parts').then(function () {
                    return expectReject(VES.decryptText('.' + ct.split('.')[1], secret), 'empty seed');
                });
            });
        });
    }).then(function () {
        return t.run('rejects another secret', function () {
            return Promise.all([VES.encryptText(TEXT, secret), VES.newSecret()]).then(function (r) {
                return expectReject(VES.decryptText(r[0], r[1]), 'other secret');
            });
        });
    });
});

if (typeof window === 'undefined' && require.main === module) {
    vestest.runSelected(null, {}, null).then(function (counts) {
        process.exit(counts && counts.fail ? 1 : 0);
    }).catch(function (e) { console.error(e); process.exit(2); });
}
