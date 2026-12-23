'use strict';
/** Makes an authority nobody knows and a certificate for license.test and localhost. Written for each test run, so no key lies in git. */
const crypto = require('node:crypto');

const der = (tag, ...parts) => {
  const body = Buffer.concat(parts);
  const n = body.length;
  return Buffer.concat([Buffer.from(n < 128 ? [tag, n] : n < 256 ? [tag, 0x81, n] : [tag, 0x82, n >> 8, n & 255]), body]);
};
const seq = (...parts) => der(0x30, ...parts);
const oid = (hex) => der(0x06, Buffer.from(hex, 'hex'));
const name = (text) => seq(der(0x31, seq(oid('550403'), der(0x0c, Buffer.from(text)))));
const time = (ms) => der(0x17, Buffer.from(`${new Date(ms).toISOString().replace(/[-:T]/g, '').slice(2, 14)}Z`));
const TRUE = der(0x01, Buffer.of(255));
const ECDSA = seq(oid('2a8648ce3d040302'));

function issue(subject, key, issuer, issuerKey, extensions) {
  const body = seq(der(0xa0, der(0x02, Buffer.of(2))), der(0x02, Buffer.concat([Buffer.of(1), crypto.randomBytes(8)])), ECDSA, name(issuer),
    seq(time(Date.now() - 86400e3), time(Date.now() + 2 * 86400e3)), name(subject), key.publicKey.export({ format: 'der', type: 'spki' }), der(0xa3, seq(...extensions)));
  const raw = seq(body, ECDSA, der(0x03, Buffer.of(0), crypto.sign('sha256', body, issuerKey.privateKey)));
  return `-----BEGIN CERTIFICATE-----\n${raw.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
}

function certificates() {
  const [ca, leaf] = [0, 0].map(() => crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }));
  const isCa = (yes) => seq(oid('551d13'), TRUE, der(0x04, seq(...(yes ? [TRUE] : []))));
  const names = seq(oid('551d11'), der(0x04, seq(...['license.test', 'localhost'].map((n) => der(0x82, Buffer.from(n))))));
  return {
    ca: issue('Muster company CA', ca, 'Muster company CA', ca, [isCa(true)]),
    tls: { cert: issue('license.test', leaf, 'Muster company CA', ca, [isCa(false), names]), key: leaf.privateKey.export({ format: 'pem', type: 'pkcs8' }) },
  };
}

module.exports = { certificates };
