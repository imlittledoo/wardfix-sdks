<?php
/**
 * A complete small program with real error handling: `php example.php [license key]`.
 * Needs sdk-config.json from your product's page in the dashboard next to this file.
 *
 * UNVERIFIED: never run (no PHP on the computer it was written on).
 */
declare(strict_types=1);

require_once __DIR__ . '/src/Wardfix.php';

use Wardfix\AuthError;
use Wardfix\Client;
use Wardfix\NetworkError;
use Wardfix\SDKError;
use Wardfix\UpdateError;

const MY_VERSION = '1.0.0'; // the version of YOUR program

try {
    $client = new Client(version: MY_VERSION);
} catch (SDKError $e) {
    fwrite(STDERR, "The program is not set up right: {$e->getMessage()}\n");
    exit(2);
}

// 1. Sign in. Without a connection the offline pass of this computer stands in, if the company allows offline use.
if (isset($argv[1])) {
    $key = $argv[1];
} else {
    echo 'License key: ';
    $key = trim((string) fgets(STDIN));
}
try {
    $user = $client->license($key);
} catch (AuthError $e) {
    fwrite(STDERR, $e->getMessage() . "\n");          // the text comes from your dashboard
    exit(1);
} catch (NetworkError $e) {
    $why = $e->offline === 'clock_turned_back' ? ' Check the date of this computer.' : '';
    fwrite(STDERR, "The license server cannot be reached.$why\n");
    exit(1);
} catch (SDKError $e) {
    fwrite(STDERR, "The answer of the license server is not genuine.\n"); // IntegrityError, SessionExpiredError
    exit(1);
}
echo "Welcome, {$user->username}. Access level {$user->level}" . ($user->offline ? ' (offline)' : '') . ".\n";

// 2. PHP has no heartbeat. Call check() yourself whenever you want to know whether access still holds.
try {
    $client->check();
} catch (AuthError $e) {
    fwrite(STDERR, "Access ended: {$e->code}\n");
    exit(1);
} catch (SDKError) {
    // nobody answered and the pass does not help: decide yourself how long your program goes on
}

// 3. Security notices. Show them as PLAIN TEXT (htmlspecialchars in a web page), never as HTML.
try {
    foreach ($client->notices('en') as $notice) {
        echo "\n[{$notice->severity}] {$notice->subject}\n{$notice->body}\n";
        $client->noticeShown($notice);
    }
} catch (SDKError) {
    // notices can wait for the next start
}

// 4. Updates. A refused update is an error, not "no update": somebody may be holding a fix back.
try {
    $update = $client->checkUpdate();
    if ($update === null) {
        echo "This is the newest version.\n";
    } elseif (!$update->canDownload()) {
        echo "Version {$update->version} is out; {$update->downloadRefused}.\n";
    } else {
        $path = $client->downloadUpdate($update, null, function (int $done, int $total) {
            fwrite(STDERR, sprintf("\r%d%%", intdiv($done * 100, max(1, $total))));
        });
        $client->verifyFile($path, $update); // right before you start it
        echo "\nVersion {$update->version} is ready: $path\nThe SDK never starts it. Your program decides.\n";
    }
} catch (UpdateError $e) {
    fwrite(STDERR, "The update cannot be trusted or fetched: {$e->getMessage()}\n");
} catch (SDKError $e) {
    fwrite(STDERR, "Checking for updates failed. Try again later.\n");
}

// 5. The session ends with the script by itself; close() does it now.
$client->close();
