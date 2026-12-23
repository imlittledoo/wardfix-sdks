'use strict';
/**
 * A complete, runnable program: sign in, show notices and updates, keep access while it is valid, end cleanly.
 *
 *     node example.js
 *
 * It expects sdk-config.json from your application's page in the dashboard in this folder. In a program of your own write
 * `require('wardfix-sdk')` or `import ... from 'wardfix-sdk'` instead of `require('./index.js')`.
 */
const readline = require('node:readline/promises');
const {
  Client, AuthError, IntegrityError, MaintenanceError, NetworkError, RateLimitedError, SDKError, UpdateError, UpdateRequiredError,
} = require('./index.js');

const VERSION = '1.0.0'; // the version of YOUR program; compared with "Minimum version" in the dashboard

const terminal = readline.createInterface({ input: process.stdin, output: process.stdout });
const ask = async (question) => (await terminal.question(question)).trim();
const say = console.log;

/** Access ended while the program was running: banned, expired, offline for too long. */
function onInvalid(reason) {
  say(`\nAccess ended: ${reason}`);
  process.exit(1); // save the work of the user here first
}

/** Security notices are plain text. In a window use textContent, never innerHTML. */
async function showNotices(client) {
  try {
    for (const notice of await client.notices('en')) {
      say(`\n*** ${notice.subject} ***\n${notice.body}`);
      await client.noticeShown(notice);
    }
  } catch (error) {
    if (error instanceof IntegrityError || !(error instanceof SDKError)) throw error;
    // everything else: they come again at the next start
  }
}

/** Works without a sign-in too, so that a customer whose license ran out still gets a security fix. */
async function offerUpdate(client) {
  try {
    const update = await client.checkUpdate();
    if (update === null) return;
    say(`\nVersion ${update.version} is available${update.security ? ' and closes a security flaw' : ''}.`);
    if (!update.canDownload || await ask('Download it now? (y/n) ') !== 'y') return;
    const file = await client.downloadUpdate(update, { onProgress: (done, total) => process.stdout.write(`\r${Math.floor((done / total) * 100)} %`) });
    await client.verifyFile(file, update); // once more, right before your program starts it
    say(`\nDownloaded and checked: ${file}`); // starting it is up to your program; the SDK never does that
  } catch (error) {
    if (error instanceof UpdateError) {
      if (error.code !== 'NO_RELEASE_KEY') say(`The update was refused: ${error.message}`); // that code: you have not set up signed releases yet
    } else if (error instanceof IntegrityError || !(error instanceof SDKError)) {
      throw error;
    } // everything else: no connection or too many requests, try again another time
  }
}

/** Says what went wrong in words a person can use. Returns the exit status. */
async function explain(error, client) {
  if (error instanceof IntegrityError) {
    // A fake server, a proxy that opens connections, or a changed answer. Never try again by yourself and never let the user in.
    say('The answer did not come from the real license server.');
    return 3;
  }
  if (error instanceof UpdateRequiredError) {
    say('Please update:', error.message);
    await offerUpdate(client);
    return 2;
  }
  if (error instanceof MaintenanceError || error instanceof RateLimitedError) {
    say(error.message, error instanceof RateLimitedError ? `Try again in ${error.retryAfter} seconds.` : '');
    return 2;
  }
  if (error instanceof AuthError) {
    say(error.message); // the text comes from your dashboard
    if (error.code === 'SUBSCRIPTION_EXPIRED') {
      await showNotices(client);
      await offerUpdate(client);
    }
    return 1;
  }
  if (error instanceof NetworkError) {
    say('The license server cannot be reached.', error.offline === 'clock_turned_back' ? 'Check the date of this computer.' : 'Check your connection.');
    return 3;
  }
  if (error instanceof SDKError) {
    say(error.message); // wrong settings, for example no sdk-config.json
    return 3;
  }
  throw error; // a mistake in the program itself
}

async function run(client) {
  const user = await client.license(await ask('License key: '));
  say(`\nWelcome, ${user.username} - access level ${user.level}`);
  if (user.offline) {
    say(`No connection. This works for another ${Math.floor(client.offlineStatus().secondsLeft / 86400)} days.`);
  } else {
    await showNotices(client);
    await offerUpdate(client);
  }
  // ---------------- your program starts here ----------------
  // The license is checked again about every 60 seconds, and onInvalid is called when access ends.
  await ask('\nRunning. Press Enter to quit. ');
}

async function main() {
  let client;
  try {
    client = await Client.open({ version: VERSION, onInvalid });
    await run(client);
    return 0;
  } catch (error) {
    return await explain(error, client).catch((second) => explain(second, client));
  } finally {
    terminal.close();
    await client?.close(); // signs out, which frees the place of this user at once
  }
}

main().then((status) => { process.exitCode = status; });
