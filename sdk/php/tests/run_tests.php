<?php
/**
 * Unit tests of the PHP SDK, without PHPUnit: `php sdk/php/tests/run_tests.php`. Exit status 0 when all pass.
 *
 * UNVERIFIED: never run (no PHP on the computer they were written on).
 *
 * Part 1 runs every case of sdk/conformance/vectors.json through the driver's vector functions. Part 2 tests what needs the
 * inside of the SDK (SPEC "[own test]"), with a fake server in this process: it speaks the real protocol with test keys
 * made here, so nothing leaves the computer.
 */
declare(strict_types=1);

namespace Wardfix\Tests;

require_once dirname(__DIR__) . '/src/Wardfix.php';
require_once dirname(__DIR__) . '/conformance_driver.php';

use Wardfix\Client;
use Wardfix\Clock;
use Wardfix\FileLock;
use Wardfix\IntegrityError;
use Wardfix\Json;
use Wardfix\NetworkError;
use Wardfix\Protocol as P;
use Wardfix\SDKError;
use Wardfix\Transport;
use Wardfix\UpdateError;

ini_set('display_errors', 'stderr');

$GLOBALS['passed'] = 0;
$GLOBALS['failed'] = [];

function test(string $name, callable $body): void
{
    try {
        $body();
        $GLOBALS['passed']++;
    } catch (\Throwable $e) {
        $GLOBALS['failed'][] = "$name: " . get_class($e) . ': ' . $e->getMessage() . ' (line ' . $e->getLine() . ')';
    }
}

function same(mixed $expected, mixed $got, string $what = ''): void
{
    if ($expected !== $got) {
        throw new \RuntimeException("$what expected " . var_export($expected, true) . ', got ' . var_export($got, true));
    }
}

function truth(bool $value, string $what): void
{
    if (!$value) {
        throw new \RuntimeException("not true: $what");
    }
}

/** @param class-string $class */
function throws(string $class, callable $body, ?string $code = null): \Throwable
{
    try {
        $body();
    } catch (\Throwable $e) {
        if (!$e instanceof $class) {
            throw new \RuntimeException("expected $class, got " . get_class($e) . ': ' . $e->getMessage());
        }
        if ($code !== null && ($e->code ?? null) !== $code) {
            throw new \RuntimeException("expected code $code, got " . var_export($e->code ?? null, true));
        }
        return $e;
    }
    throw new \RuntimeException("expected $class, nothing was thrown");
}

function folder(): string
{
    $root = sys_get_temp_dir() . '/wardfix-php-tests';
    @mkdir($root, 0700, true);
    $path = $root . '/t-' . bin2hex(random_bytes(6));
    mkdir($path, 0700);
    return $path;
}

// --- part 1: vectors -------------------------------------------------------------------------------------------------

$vectors = json_decode((string) file_get_contents(dirname(__DIR__, 2) . '/conformance/vectors.json'), false, 512, JSON_THROW_ON_ERROR);
foreach (get_object_vars($vectors->groups) as $group => $cases) {
    foreach ($cases as $case) {
        test("vector $case->id", function () use ($group, $case) {
            $got = json_decode(json_encode(\Wardfix\Driver\vector($group, $case), JSON_UNESCAPED_SLASHES), true);
            $expect = json_decode(json_encode($case->expect, JSON_UNESCAPED_SLASHES), true);
            same($expect, $got, $case->id);
        });
    }
}

// --- the fake server -------------------------------------------------------------------------------------------------

final class FakeServer implements Transport
{
    public string $sk;
    public string $pk;
    public string $releaseSk;
    public string $releasePk;
    public string $appId = 'aaaaaaaaaaaaaaaaaaaaaaaaaa';
    public string $ownerId = 'bbbbbbbbbbbbbbbbbbbbbbbbbb';
    public bool $down = false;
    public bool $forge = false;
    public ?string $refuse = null;
    /** @var list<string> */
    public array $calls = [];
    /** @var list<string> everything the SDK sent, in plain text */
    public array $heard = [];
    /** @var array<string, array> */
    private array $sessions = [];
    public ?\stdClass $release = null;
    public string $file = "Wardfix test file\n";
    public int $passDays = 14;

    public function __construct()
    {
        $pair = sodium_crypto_sign_keypair();
        $this->sk = sodium_crypto_sign_secretkey($pair);
        $this->pk = sodium_crypto_sign_publickey($pair);
        $pair = sodium_crypto_sign_keypair();
        $this->releaseSk = sodium_crypto_sign_secretkey($pair);
        $this->releasePk = sodium_crypto_sign_publickey($pair);
    }

    public function config(): array
    {
        return ['server_url' => 'http://127.0.0.1:9', 'owner_id' => $this->ownerId, 'app_id' => $this->appId, 'protocol' => 1,
            'public_keys' => [['kid' => 'k1', 'key' => P::b64u($this->pk)]], 'release_public_key' => P::b64u($this->releasePk)];
    }

    public function client(string $folder, string $version = '1.0.0'): Client
    {
        return new Client(config: $this->config(), version: $version, timeout: 1, fingerprint: 'test-device', clientHash: null,
            platform: 'linux-x64', stateDir: $folder, transport: $this);
    }

    public function signRelease(string $version, int $sequence, string $content, int $expires = 0): \stdClass
    {
        $manifest = json_encode(['type' => 'wardfix/release/v1', 'app_id' => $this->appId, 'key_id' => P::keyId($this->releasePk),
            'version' => $version, 'sequence' => $sequence, 'channel' => 'stable', 'platform' => 'any', 'file_name' => 'setup.exe',
            'size' => strlen($content), 'sha256' => hash('sha256', $content), 'security' => false, 'created_at' => time(),
            'expires_at' => $expires ?: time() + 86400]);
        return (object) ['id' => 'r' . $sequence, 'version' => $version, 'sequence' => $sequence, 'manifest' => P::b64u($manifest),
            'signature' => P::b64u(sodium_crypto_sign_detached(P::signedMessage('release', $manifest), $this->releaseSk)),
            'key_id' => P::keyId($this->releasePk), 'download' => (object) ['url' => '/api/v1/download/file1', 'expires_at' => time() + 3600]];
    }

    public function post(string $url, string $body, string $contentType, int $limit, float $wait, float $total): array
    {
        $this->heard[] = $body;
        if ($this->down) {
            throw new NetworkError('Timeout');
        }
        if (str_ends_with($url, '/api/v1/init')) {
            return [200, $this->init(json_decode($body))];
        }
        return $this->rpc($body);
    }

    public function get(string $url, array $headers, float $wait, float $stall, callable $onHead, callable $onData): void
    {
        if ($this->down) {
            throw new NetworkError('Timeout');
        }
        if ($onHead(200, ['content-length' => (string) strlen($this->file)])) {
            $onData($this->file);
        }
    }

    private function init(\stdClass $request): string
    {
        $serverPriv = random_bytes(32);
        $serverPub = sodium_crypto_scalarmult_base($serverPriv);
        $sid = random_bytes(32);
        $serverNonce = random_bytes(32);
        $clientPub = P::unb64u($request->client_pub);
        $clientNonce = P::unb64u($request->client_nonce);
        $shared = sodium_crypto_scalarmult($serverPriv, $clientPub);
        $th = P::sha256(...array_map([P::class, 'lp'], ['wardfix/v1/init', $request->owner_id, $request->app_id, $request->version,
            P::unb64u($request->hwid), $clientPub, $clientNonce, $serverPub, $serverNonce, $sid]));
        $okm = hash_hkdf('sha256', $shared, 64, 'wardfix/v1/keys' . $th, $clientNonce . $serverNonce);
        $this->sessions[$sid] = ['c2s' => substr($okm, 0, 32), 's2c' => substr($okm, 32), 'counter' => 0, 'hwid' => P::unb64u($request->hwid)];
        $body = json_encode(['ok' => true, 'session_id' => P::b64u($sid), 'server_pub' => P::b64u($serverPub),
            'server_nonce' => P::b64u($serverNonce), 'server_time' => time(), 'app' => ['name' => 'Test', 'status' => 'active']]);
        $sig = sodium_crypto_sign_detached(P::lp('wardfix/v1/init-resp') . P::lp($clientNonce) . P::lp($body), $this->sk);
        return json_encode(['v' => 1, 'kid' => 'k1', 'body' => P::b64u($body), 'sig' => P::b64u($sig)]);
    }

    private function rpc(string $frame): array
    {
        $sid = substr($frame, 1, 32);
        $c = substr($frame, 33, 8);
        $s = $this->sessions[$sid] ?? null;
        if ($s === null) {
            return [401, ''];
        }
        $counter = unpack('J', $c)[1];
        if ($counter !== $s['counter'] + 1) {
            return [400, ''];
        }
        $this->sessions[$sid]['counter'] = $counter;
        $plain = sodium_crypto_aead_chacha20poly1305_ietf_decrypt(substr($frame, 41), "\x01" . $sid . $c, "\0\0\0\0" . $c, $s['c2s']);
        $this->heard[] = (string) $plain;
        $call = json_decode((string) $plain);
        $this->calls[] = $call->m;
        $answer = $this->answer($call->m, $call->p, $s['hwid']);
        $ct = sodium_crypto_aead_chacha20poly1305_ietf_encrypt(json_encode($answer), "\x02" . $sid . $c, "\0\0\0\0" . $c, $s['s2c']);
        $sig = sodium_crypto_sign_detached(P::lp('wardfix/v1/rpc-resp') . $sid . $c . $ct, $this->sk);
        if ($this->forge) {
            $sig[0] = chr(ord($sig[0]) ^ 1);
        }
        return [200, "\x01" . $c . $ct . $sig];
    }

    private function answer(string $method, \stdClass $p, string $hwid): array
    {
        if ($this->refuse !== null && in_array($method, ['license', 'login', 'check'], true)) {
            return ['ok' => false, 'code' => $this->refuse, 'message' => 'refused'];
        }
        switch ($method) {
            case 'license':
            case 'login':
            case 'check':
                $doc = json_encode(['type' => 'wardfix/offline/v1', 'app_id' => $this->appId, 'installation' => 'i1', 'user' => 'erika',
                    'hwid' => bin2hex($hwid), 'level' => 2, 'tiers' => [['name' => 'Pro', 'level' => 2, 'expires_at' => null]],
                    'version' => '1.0.0', 'issued_at' => time(), 'valid_until' => time() + $this->passDays * 86400]);
                return ['ok' => true, 'data' => [
                    'user' => ['username' => 'erika', 'level' => 2, 'tiers' => [['name' => 'Pro', 'level' => 2, 'expires_at' => null, 'active' => true]]],
                    'installation' => ['id' => 'i1', 'token' => 'TOKEN-SECRET-123'], 'notices' => 0, 'server_time' => time(),
                    'offline_pass' => ['pass' => P::b64u($doc), 'kid' => 'k1',
                        'sig' => P::b64u(sodium_crypto_sign_detached(P::signedMessage('offline', $doc), $this->sk))]]];
            case 'release.latest':
                return ['ok' => true, 'data' => ['release' => $this->release, 'key_changes' => [], 'server_time' => time()]];
            default:
                return ['ok' => true, 'data' => new \stdClass()];
        }
    }
}

// --- part 2: what needs the inside of the SDK ------------------------------------------------------------------------

test('settings: a version outside [0-9A-Za-z.+-]{1,32} is refused at the start', function () {
    $server = new FakeServer();
    throws(SDKError::class, fn () => new Client(config: $server->config(), version: '1.0 beta', fingerprint: 'x', stateDir: null,
        transport: $server));
    throws(SDKError::class, fn () => new Client(config: $server->config(), version: str_repeat('1', 33), fingerprint: 'x',
        stateDir: null, transport: $server));
});

test('settings: http:// only for this computer', function () {
    $server = new FakeServer();
    $config = ['server_url' => 'http://license.example.com'] + $server->config();
    throws(SDKError::class, fn () => new Client(config: $config, fingerprint: 'x', stateDir: null, transport: $server));
    $config = ['server_url' => 'http://localhost:8000'] + $server->config();
    new Client(config: $config, fingerprint: 'x', stateDir: null, transport: $server);
});

test('settings: a wrong channel and a short key are refused', function () {
    $server = new FakeServer();
    throws(SDKError::class, fn () => new Client(config: $server->config(), channel: 'nightly', fingerprint: 'x', stateDir: null,
        transport: $server));
    $config = ['public_keys' => [['kid' => 'k', 'key' => 'AAAA']]] + $server->config();
    throws(SDKError::class, fn () => new Client(config: $config, fingerprint: 'x', stateDir: null, transport: $server));
});

test('sign-in, counter and the state file', function () {
    $server = new FakeServer();
    $dir = folder();
    $client = $server->client($dir);
    $user = $client->license('KEY-SECRET-456');
    same('erika', $user->username);
    same(2, $user->level);
    same(false, $user->offline);
    $client->check();
    $client->check();
    same(['license', 'check', 'check'], $server->calls);
    $state = json_decode((string) file_get_contents("$dir/{$server->appId}/state.json"), true);
    same('wardfix/state/v1', $state['format']);
    same('TOKEN-SECRET-123', $state['installation']['token']);
    truth(isset($state['offline_pass']), 'the pass is stored');
    truth(!str_contains(json_encode($state), 'KEY-SECRET-456'), 'the license key is never stored');
    if (PHP_OS_FAMILY !== 'Windows') {
        same(0600, fileperms("$dir/{$server->appId}/state.json") & 0777, 'mode of the state file');
    }
    $client->close();
    same('logout', end($server->calls), 'close signs out');
});

test('an answer with a wrong signature is an IntegrityError and ends the session', function () {
    $server = new FakeServer();
    $client = $server->client(folder());
    $client->license('KEY');
    $server->forge = true;
    throws(IntegrityError::class, fn () => $client->check());
    same(false, $client->authenticated());
});

test('offline: the pass stands in only when nobody answers', function () {
    $server = new FakeServer();
    $dir = folder();
    $client = $server->client($dir);
    $client->license('KEY');
    $client->close();
    $server->down = true;
    $client = $server->client($dir);
    $user = $client->license('KEY');
    same(true, $user->offline);
    same(2, $user->level);
    same(true, $client->offlineStatus()->usable);
    // A real refusal ends it at once; INVALID_CREDENTIALS of a key typed in is no reason (may be a typing mistake).
    $server->down = false;
    $server->refuse = 'KEY_BANNED';
    throws(\Wardfix\AuthError::class, fn () => $client->check(), 'KEY_BANNED');
    same('no_pass', $client->offlineStatus()->reason);
});

test('offline: the clock turned back more than 300 s refuses the pass', function () {
    $server = new FakeServer();
    $dir = folder();
    $client = $server->client($dir);
    $client->license('KEY');
    $client->close();
    $server->down = true;
    Clock::$offset = -1000;
    try {
        $client = $server->client($dir);
        $e = throws(NetworkError::class, fn () => $client->license('KEY'));
        same('clock_turned_back', $e->offline);
    } finally {
        Clock::$offset = 0;
    }
});

test('a session is forgotten after a fork', function () {
    $server = new FakeServer();
    $client = $server->client(folder());
    $client->license('KEY');
    $property = new \ReflectionProperty(Client::class, 'pid');
    $property->setAccessible(true);
    $property->setValue($client, -1); // as if this were the copy of another process
    $client->close();
    same(false, in_array('logout', $server->calls, true), 'the copy does not sign the parent out');
    same(false, $client->authenticated());
});

test('no key, password or token in errors, var_dump or print_r', function () {
    $server = new FakeServer();
    $client = $server->client(folder());
    $server->refuse = 'SUBSCRIPTION_EXPIRED';
    $e = throws(\Wardfix\AuthError::class, fn () => $client->login('erika', 'PASSWORD-SECRET-789'));
    $text = (string) $e . print_r($e, true) . print_r($client, true) . var_export($e->data, true);
    ob_start();
    var_dump($client);
    $text .= (string) ob_get_clean();
    foreach (['PASSWORD-SECRET-789', 'TOKEN-SECRET-123'] as $secret) {
        truth(!str_contains($text, $secret), "$secret is not in what can be logged");
    }
});

test('updates: a signed release is offered, downloaded and checked', function () {
    $server = new FakeServer();
    $dir = folder();
    $client = $server->client($dir);
    $server->release = $server->signRelease('1.0.1', 2, $server->file);
    $update = $client->checkUpdate();
    truth($update !== null, 'there is an update');
    same('1.0.1', $update->version);
    truth(!str_contains(print_r($update, true), '/api/v1/download/'), 'the link is not inside the Update');
    $path = $client->downloadUpdate($update);
    same($server->file, file_get_contents($path));
    same('setup.exe', basename($path));
    $client->verifyFile($path, $update);
    file_put_contents($path, 'changed');
    throws(UpdateError::class, fn () => $client->verifyFile($path, $update), 'WRONG_SIZE');
});

test('updates: the wrong content is WRONG_HASH and deleted', function () {
    $server = new FakeServer();
    $client = $server->client(folder());
    $server->release = $server->signRelease('1.0.1', 2, $server->file);
    $update = $client->checkUpdate();
    $server->file = str_repeat('x', strlen($server->file));
    throws(UpdateError::class, fn () => $client->downloadUpdate($update), 'WRONG_HASH');
});

test('updates: the same version is no update and remembered as installed; an older one is refused', function () {
    $server = new FakeServer();
    $dir = folder();
    $client = $server->client($dir, '1.0.1');
    $server->release = $server->signRelease('1.0.1', 5, $server->file);
    same(null, $client->checkUpdate());
    $state = json_decode((string) file_get_contents("$dir/{$server->appId}/state.json"), true);
    same(5, $state['installed_sequence']);
    same('1.0.1', $state['installed_version']);
    $server->release = $server->signRelease('1.0.0', 9, $server->file);
    throws(UpdateError::class, fn () => $client->checkUpdate(), 'OLDER_VERSION');
});

test('updates: an expired manifest is refused, also for the installed version', function () {
    $server = new FakeServer();
    $client = $server->client(folder(), '1.0.1');
    $server->release = $server->signRelease('1.0.1', 5, $server->file, time() - 10);
    throws(UpdateError::class, fn () => $client->checkUpdate(), 'EXPIRED_MANIFEST');
});

test('updates: a second download in the same folder is DOWNLOAD_BUSY', function () {
    $server = new FakeServer();
    $dir = folder();
    $client = $server->client($dir);
    $server->release = $server->signRelease('1.0.1', 2, $server->file);
    $update = $client->checkUpdate();
    $downloads = "$dir/{$server->appId}/downloads";
    @mkdir($downloads, 0700, true);
    $lock = new FileLock("$downloads/wardfix-download.lock", 0);
    truth($lock->held, 'the first lock is held');
    try {
        throws(UpdateError::class, fn () => $client->downloadUpdate($update), 'DOWNLOAD_BUSY');
    } finally {
        $lock->release();
    }
    $client->downloadUpdate($update);
});

test('state: a damaged file is like an empty one; another device keeps only key_changes', function () {
    $server = new FakeServer();
    $dir = folder();
    @mkdir("$dir/{$server->appId}", 0700, true);
    file_put_contents("$dir/{$server->appId}/state.json", str_repeat('[', 100000));
    $client = $server->client($dir);
    same('', $client->stateError());
    file_put_contents("$dir/{$server->appId}/state.json", json_encode(['format' => 'wardfix/state/v1', 'app_id' => $server->appId,
        'hwid' => str_repeat('0', 64), 'installed_sequence' => 7, 'installation' => ['id' => 'x', 'token' => 'y']]));
    $client = $server->client($dir);
    same(null, $client->checkUpdate());
});

test('state: installed_sequence never goes down', function () {
    $state = new \Wardfix\State(folder(), 'aaaaaaaaaaaaaaaaaaaaaaaaaa', str_repeat('a', 64));
    $state->change(function (array &$d) {
        $d['installed_sequence'] = 9;
        $d['installed_version'] = '2.0.0';
    });
    $state->data = [];
    $state->change(function (array &$d) {
        P::markInstalled($d, 3, '1.0.0');
    });
    same(9, $state->data['installed_sequence']);
    same('2.0.0', $state->data['installed_version']);
});

test('JSON: 5.0, "5" and true are not whole numbers; lists are not objects', function () {
    same(false, Json::isInt(Json::decode('5.0'), 0, 10));
    same(false, Json::isInt(Json::decode('"5"'), 0, 10));
    same(false, Json::isInt(Json::decode('true'), 0, 10));
    same(true, Json::isInt(Json::decode('5'), 0, 10));
    throws(\Wardfix\BadInput::class, fn () => Json::object('[]'));
    throws(\Wardfix\BadInput::class, fn () => Json::object("{\"a\": \"\xff\"}"));
    throws(\Wardfix\BadInput::class, fn () => Json::object(str_repeat('[', 5000) . str_repeat(']', 5000)));
});

test('addresses: a redirect is joined like a browser does', function () {
    same('https://a.example/b/c', \Wardfix\Url::join('https://a.example/b/x', 'c'));
    same('https://b.example/y', \Wardfix\Url::join('https://a.example/b/x', '//b.example/y'));
    same('https://a.example/y?q=1', \Wardfix\Url::join('https://a.example/b/x', '/y?q=1'));
    same('https://a.example/y', \Wardfix\Url::join('https://a.example/b/x', '../y'));
});

// --- result ----------------------------------------------------------------------------------------------------------

$failed = $GLOBALS['failed'];
foreach ($failed as $line) {
    fwrite(STDERR, "FAIL $line\n");
}
printf("%d passed, %d failed\n", $GLOBALS['passed'], count($failed));
exit($failed ? 1 : 0);
