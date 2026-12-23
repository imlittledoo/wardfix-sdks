'use strict';
/**
 * Wardfix SDK for Node.js and the main process of Electron. Protocol wardfix/v1.
 * How to use it: README.md. Every method is described in index.d.ts.
 */
if (typeof process === 'undefined' || !process.versions?.node) {
  throw new Error('The Wardfix SDK needs Node.js or the main process of Electron. It does not run in a web page.');
}
const { reasonOf: _inside, ...errors } = require('./lib/errors');
const { Client } = require('./lib/client');

module.exports = { Client, ...errors };
