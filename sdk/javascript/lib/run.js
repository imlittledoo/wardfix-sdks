'use strict';
const { execFile } = require('node:child_process');

/** What a small program of the system prints, or "" if it is not there, fails or takes longer than 5 seconds. */
const run = (file, args) => new Promise((resolve) => {
  try {
    execFile(file, args, { timeout: 5000, windowsHide: true, maxBuffer: 1024 * 1024 }, (error, stdout) => resolve(error ? '' : stdout));
  } catch {
    resolve('');
  }
});

module.exports = { run };
