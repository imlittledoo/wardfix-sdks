'use strict';
/**
 * The clock of the computer, in Unix seconds. Everything that depends on the date asks here, so that the tests can move it.
 * Not reachable through the package: `exports` in package.json names only the public part.
 */
const clock = {
  offset: 0,
  now: () => Math.floor(Date.now() / 1000 + clock.offset),
};

module.exports = clock;
