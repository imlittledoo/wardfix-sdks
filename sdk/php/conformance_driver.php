<?php
/**
 * The small program through which sdk/conformance/run.py drives this SDK. Commands and answers: sdk/SPEC.md, section 15.
 * One JSON object per line in, one per line out. Only for tests: it moves the SDK's clock and speaks about its insides.
 *
 *     python sdk/conformance/run.py --command "php sdk/php/conformance_driver.php"
 *
 * UNVERIFIED: never run (no PHP on the computer it was written on).
 */
declare(strict_types=1);

namespace Wardfix\Driver;

require_once __DIR__ . '/src/Wardfix.php';

use Wardfix\BadInput;
use Wardfix\Client;
use Wardfix\Clock;
use Wardfix\Json;
use Wardfix\Protocol as P;
use Wardfix\SDKError;
use Wardfix\UpdateError;

/** `download`, `verify_file` or `report` without an update from `check_update`. */
final class NoUpdate extends SDKError
{
}

function h(mixed $hex): string
{
    $bytes = is_string($hex) ? hex2bin($hex) : false;
    if ($bytes === false) {
        throw new \InvalidArgumentException('not hex');
    }
    return $bytes;
}

/** @return array<string, string> */
function pinned(\stdClass $keys): array
{
    $out = [];
    foreach (get_object_vars($keys) as $kid => $key) {
        $out[(string) $kid] = P::unb64u($key);
    }
    return $out;
}

// --- vectors ---------------------------------------------------------------------------------------------------------

function vector(string $group, \stdClass $c): array
{
    try {
        switch ($group) {
            case 'base64url':
                try {
                    return ['hex' => bin2hex(P::unb64u($c->text))];
                } catch (BadInput) {
                    return ['error' => 'INVALID'];
                }
            case 'device_id':
                return ['hwid' => bin2hex(P::computeHwid($c->app_id, h($c->raw_fingerprint_hex)))];
            case 'version_order':
                return ['older' => P::versionOlder($c->a, $c->b)];
            case 'file_name':
                return ['allowed' => P::safeFileName($c->name)];
            case 'download_address':
                [$address, $own] = P::downloadAddress($c->server_url, $c->url);
                return ['address' => $address, 'own' => $own];
            case 'file':
                $path = tempnam(sys_get_temp_dir(), 'wardfix-vector-');
                try {
                    file_put_contents($path, P::unb64u($c->content_b64u));
                    return ['result' => P::fileProblem($path, $c->size, $c->sha256) ?? 'ok'];
                } finally {
                    @unlink($path);
                }
            case 'handshake':
                [$sess, $data] = P::finishHandshake($c->answer_utf8, pinned($c->public_keys), $c->owner_id, $c->app_id, $c->version,
                    h($c->hwid), h($c->client_private), h($c->client_nonce));
                if ($sess === null) {
                    $code = Json::get($data, 'code');
                    return ['ok' => false, 'code' => Json::has($data, 'code') ? $code : 'ERROR'];
                }
                return ['ok' => true, 'k_c2s' => bin2hex($sess->kC2s), 'k_s2c' => bin2hex($sess->kS2c), 'session_id' => bin2hex($sess->id),
                    'server_time' => Json::get($data, 'server_time')];
            case 'call_request':
                return ['frame' => bin2hex(P::encodeRequest(h($c->k_c2s), h($c->session_id), $c->counter, $c->plaintext_utf8))];
            case 'call_answer':
                return ['plaintext_utf8' => P::decodeResponse(h($c->frame), h($c->k_s2c), P::unb64u($c->public_key), h($c->session_id),
                    $c->counter)];
            case 'key_changes':
                return ['key_id' => P::keyId(P::followKeyChanges($c->app_id, P::unb64u($c->built_in), $c->changes)[0])];
            case 'release':
                $answer = $c->answer;
                [$key] = P::currentReleaseKey($c->app_id, P::unb64u($c->built_in), [],
                    Json::has($answer, 'key_changes') ? $answer->key_changes : []);
                if (Json::get($answer, 'release') === null) {
                    return ['result' => 'none'];
                }
                return ['result' => P::checkRelease($answer->release, $key, $c->app_id, $c->platform, $c->channel, $c->version,
                    $c->highest_installed, $c->now, $c->installed_version)[0]];
            case 'offline_pass':
                [$reason, $doc] = P::openPass($c->answer, pinned($c->public_keys), $c->app_id, $c->hwid);
                $level = 0;
                if ($doc !== null) {
                    [$reason, $level] = P::judgePass($doc, $c->now, $c->latest_seen);
                }
                return ['reason' => $reason, 'level' => $level];
            default:
                return ['error' => 'UNSUPPORTED'];
        }
    } catch (UpdateError $e) {
        return ['error' => $e->code];
    } catch (SDKError $e) {
        return ['error' => (new \ReflectionClass($e))->getShortName()];
    }
}

// --- the live part ---------------------------------------------------------------------------------------------------

final class Driver
{
    private ?Client $client = null;
    private ?\Wardfix\Update $update = null;
    /** @var array<string, \Wardfix\Notice> */
    private array $notices = [];

    public function hello(\stdClass $a): array
    {
        return ['sdk' => 'php', 'sdk_version' => \Wardfix\SDK_VERSION, 'language' => PHP_VERSION, 'platform' => \Wardfix\Device::platform(),
            'missing' => ['heartbeat']];
    }

    public function vector(\stdClass $a): array
    {
        return vector($a->group, $a->case);
    }

    public function start(\stdClass $a): array
    {
        $this->close($a);
        Clock::$offset = (int) (Json::get($a, 'clock_offset') ?? 0);
        $this->update = null;
        $this->client = new Client(
            config: (array) Json::toArray($a->config),
            version: $a->version,
            timeout: (float) (Json::get($a, 'timeout') ?? 5),
            fingerprint: h($a->fingerprint_hex),
            clientHash: null,
            platform: Json::get($a, 'platform') ?? 'windows-x64',
            channel: Json::get($a, 'channel'),
            stateDir: Json::get($a, 'state_dir'),
        );
        return ['hwid' => $this->client->hwid()];
    }

    public function clock(\stdClass $a): \stdClass
    {
        Clock::$offset = (int) $a->offset;
        return new \stdClass();
    }

    private function user(\Wardfix\UserInfo $u): array
    {
        return ['username' => $u->username, 'level' => $u->level, 'offline' => $u->offline];
    }

    public function license(\stdClass $a): array
    {
        return $this->user($this->client->license($a->key));
    }

    public function login(\stdClass $a): array
    {
        return $this->user($this->client->login($a->username, $a->password));
    }

    public function register(\stdClass $a): array
    {
        return $this->user($this->client->register($a->username, $a->password, Json::get($a, 'key')));
    }

    public function check(\stdClass $a): array
    {
        return $this->user($this->client->check());
    }

    public function status(\stdClass $a): array
    {
        $c = $this->client;
        $o = $c->offlineStatus();
        return ['authenticated' => $c->authenticated(), 'offline' => $c->offline(), 'notices_waiting' => $c->noticesWaiting,
            'latest' => $c->latest, 'invalid' => [], 'state_ok' => $c->stateError() === '',
            'pass' => ['usable' => $o->usable, 'reason' => $o->reason, 'seconds_left' => $o->secondsLeft, 'level' => $o->level]];
    }

    public function check_update(\stdClass $a): array
    {
        $this->update = null;
        $u = $this->update = $this->client->checkUpdate(Json::get($a, 'key'));
        return ['update' => $u === null ? null : ['id' => $u->id, 'version' => $u->version, 'sequence' => $u->sequence,
            'security' => $u->security, 'file_name' => $u->fileName, 'size' => $u->size, 'sha256' => $u->sha256,
            'download_refused' => $u->downloadRefused]];
    }

    public function download(\stdClass $a): array
    {
        if ($this->update === null) {
            throw new NoUpdate();
        }
        return ['path' => $this->client->downloadUpdate($this->update, Json::get($a, 'folder'))];
    }

    public function verify_file(\stdClass $a): \stdClass
    {
        if ($this->update === null) {
            throw new NoUpdate();
        }
        $this->client->verifyFile($a->path, $this->update);
        return new \stdClass();
    }

    public function report(\stdClass $a): array
    {
        if ($this->update === null) {
            throw new NoUpdate();
        }
        return ['delivered' => $this->client->reportUpdate($this->update, $a->state, (string) (Json::get($a, 'detail') ?? ''))];
    }

    public function list_notices(\stdClass $a): array
    {
        $found = $this->client->notices((string) (Json::get($a, 'language') ?? 'en'));
        $this->notices = [];
        $out = [];
        foreach ($found as $n) {
            $this->notices[$n->id] = $n;
            $out[] = ['id' => $n->id, 'created_at' => $n->createdAt, 'severity' => $n->severity, 'exploited' => $n->exploited,
                'subject' => $n->subject, 'body' => $n->body, 'versions' => $n->versions, 'fixed_in' => $n->fixedIn,
                'release_id' => $n->releaseId];
        }
        return ['notices' => $out];
    }

    public function notice_shown(\stdClass $a): \stdClass
    {
        $this->client->noticeShown($this->notices[$a->notice]);
        return new \stdClass();
    }

    public function forget(\stdClass $a): \stdClass
    {
        $this->client->forget();
        return new \stdClass();
    }

    public function logout(\stdClass $a): \stdClass
    {
        $this->client->logout();
        return new \stdClass();
    }

    public function close(\stdClass $a): \stdClass
    {
        if ($this->client !== null) {
            $this->client->close();
            $this->client = null;
        }
        return new \stdClass();
    }
}

const COMMANDS = ['hello', 'vector', 'start', 'clock', 'license', 'login', 'register', 'check', 'status', 'check_update', 'download',
    'verify_file', 'report', 'list_notices', 'notice_shown', 'forget', 'logout', 'close'];

function answer(Driver $driver, string $line): array
{
    $request = json_decode($line, false, 512, JSON_THROW_ON_ERROR);
    $number = Json::get($request, 'id');
    $command = Json::get($request, 'cmd') ?? '';
    if (!in_array($command, COMMANDS, true)) {
        return ['id' => $number, 'ok' => false, 'error' => ['name' => 'UnknownCommand']];
    }
    try {
        return ['id' => $number, 'ok' => true, 'result' => $driver->{$command}($request)];
    } catch (SDKError $e) {
        $error = ['name' => (new \ReflectionClass($e))->getShortName()];
        // Exception has a protected $code of its own: only the SDK's own public fields are read.
        if (($e instanceof \Wardfix\AuthError || $e instanceof UpdateError) && $e->code) {
            $error['code'] = $e->code;
        }
        if ($e instanceof \Wardfix\NetworkError && $e->offline !== '') {
            $error['offline'] = $e->offline;
        }
        if ($e instanceof \Wardfix\RateLimitedError && $e->retryAfter) {
            $error['retry_after'] = $e->retryAfter;
        }
        return ['id' => $number, 'ok' => false, 'error' => $error];
    } catch (\Throwable $e) {
        // the runner shall see that something else than an SDK error came out
        return ['id' => $number, 'ok' => false, 'error' => ['name' => 'Unexpected ' . (new \ReflectionClass($e))->getShortName()]];
    }
}

function main(): void
{
    ini_set('display_errors', 'stderr'); // standard output carries only answers
    $driver = new Driver();
    while (($line = fgets(STDIN)) !== false) {
        if (trim($line) === '') {
            continue;
        }
        try {
            $out = answer($driver, $line);
        } catch (\Throwable $e) {
            $out = ['id' => null, 'ok' => false, 'error' => ['name' => 'Unexpected ' . (new \ReflectionClass($e))->getShortName()]];
        }
        fwrite(STDOUT, json_encode($out, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PRESERVE_ZERO_FRACTION) . "\n");
        fflush(STDOUT);
    }
    $driver->close(new \stdClass());
}

if (PHP_SAPI === 'cli' && realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) {
    main();
}
