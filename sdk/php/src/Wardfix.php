<?php
/**
 * Wardfix client SDK for PHP, protocol `wardfix/v1`. Rules: sdk/SPEC.md.
 *
 * UNVERIFIED: this file has never been run. There was no PHP on the computer it was written on. See README.md.
 *
 * Needs PHP 8.1 or later, 64-bit, with ext-sodium, ext-curl, ext-json and ext-mbstring.
 *
 *     require 'path/to/sdk/php/src/Wardfix.php';
 *     $client = new \Wardfix\Client(version: '1.0.0');     // reads sdk-config.json next to the src folder
 *     try {
 *         $user = $client->license($key);
 *     } catch (\Wardfix\AuthError $error) {
 *         exit($error->getMessage());                        // the text of the company
 *     }
 *
 * PHP has no background threads, so there is no heartbeat: call `check()` yourself, e.g. once per request. The session is
 * closed at the end of the request (shutdown function); between requests only the state file is kept.
 */
declare(strict_types=1);

namespace Wardfix;

const SDK_VERSION = '1.0.0';
const PROTO = 'wardfix/v1';

// --- errors (SPEC section 16) ----------------------------------------------------------------------------------------

/** Base of every error of this SDK; also wrong settings. Its stack trace carries no arguments (no keys, no passwords). */
class SDKError extends \Exception
{
    public function __construct(string $message = '')
    {
        parent::__construct($message);
        self::withoutArguments($this);
    }

    /** @internal Removes the arguments from the stack trace: they can be license keys or passwords. */
    public static function withoutArguments(\Throwable $error): void
    {
        try {
            $property = new \ReflectionProperty(\Exception::class, 'trace');
            $property->setAccessible(true);
            $trace = $property->getValue($error);
            foreach ($trace as $i => $frame) {
                unset($trace[$i]['args']);
            }
            $property->setValue($error, $trace);
        } catch (\Throwable) {
            // nothing to do: zend.exception_ignore_args may be on anyway
        }
    }
}

/** The real server refused. `code` is its code, the message is the text of the company (show it), `data` the details. */
class AuthError extends SDKError
{
    /** @var string */
    public $code;
    /** @var array<string, mixed> */
    public array $data;
    /** @internal */
    public bool $handled = false;
    /** @internal the same as `data`, as it was read */
    public ?\stdClass $raw;

    public function __construct(string $code, string $message = '', ?\stdClass $data = null)
    {
        parent::__construct($message !== '' ? $message : $code);
        $this->code = $code;
        $this->raw = $data;
        $this->data = $data === null ? [] : (array) Json::toArray($data);
    }
}

/** Codes RATE_LIMITED and BLOCKED. `retryAfter` in seconds. */
class RateLimitedError extends AuthError
{
    public int $retryAfter;

    public function __construct(string $message = '', int $retryAfter = 0, string $code = 'RATE_LIMITED')
    {
        $data = new \stdClass();
        $data->retry_after = $retryAfter;
        parent::__construct($code, $message, $data);
        $this->retryAfter = $retryAfter;
    }
}

/** This version is no longer let in. `downloadUrl` comes from the server and is NOT signed by the company. */
class UpdateRequiredError extends AuthError
{
    public string $downloadUrl;

    public function __construct(string $message = '', string $downloadUrl = '')
    {
        $data = new \stdClass();
        $data->download_url = $downloadUrl;
        parent::__construct('UPDATE_REQUIRED', $message, $data);
        $this->downloadUrl = $downloadUrl;
    }
}

class MaintenanceError extends AuthError
{
    public function __construct(string $message = '')
    {
        parent::__construct('MAINTENANCE', $message);
    }
}

/** An answer that is not genuine. Never repeated by the SDK; never go on as if it were fine. */
class IntegrityError extends SDKError
{
}

/** The session is over and could not be renewed. */
class SessionExpiredError extends SDKError
{
}

/** Nobody answered, or not in the right form. After a sign-in or `check`, `offline` says why the offline pass did not help. */
class NetworkError extends SDKError
{
    public string $offline = '';
}

/** An update was refused or could not be fetched. Never treat it as "no update": somebody may be holding a fix back. */
class UpdateError extends SDKError
{
    private const MESSAGES = [
        'NO_RELEASE_KEY' => 'This program was built without a release key, so it cannot check updates.',
        'BAD_KEY_CHANGE' => 'A change of the release key is not genuine.',
        'BAD_RELEASE' => 'The description of the update is damaged.',
        'WRONG_KEY' => 'The update is not signed with the current release key.',
        'BAD_SIGNATURE' => 'The signature of the update is not genuine.',
        'WRONG_PRODUCT' => 'The update belongs to another product.',
        'WRONG_PLATFORM' => 'The update is for another system.',
        'WRONG_CHANNEL' => 'The update is from a channel this program does not follow.',
        'WRONG_VERSION' => 'The update is not the version it claims to be.',
        'BAD_FILE_NAME' => 'The file name of the update is not allowed.',
        'EXPIRED_MANIFEST' => 'The signature of the update has run out. Check the date of this computer, or ask the maker of this program.',
        'OLDER_VERSION' => 'The update is older than what is installed.',
        'LOGIN_REQUIRED' => 'Sign in to download this update.',
        'LICENSE_EXPIRED' => 'This update needs a running license.',
        'BAD_LINK' => 'The download address is not allowed.',
        'LINK_EXPIRED' => 'The download is not available any more. Check for updates again.',
        'DOWNLOAD_BUSY' => 'Another copy of this program is downloading at the moment.',
        'DOWNLOAD_TOO_SLOW' => 'The download was too slow and was stopped.',
        'WRONG_SIZE' => 'The downloaded file has the wrong size. It was deleted.',
        'WRONG_HASH' => 'The downloaded file is not the signed one. It was deleted.',
        'DISK_FULL' => 'There is not enough free space for the update.',
        'CANNOT_WRITE' => 'The update could not be saved.',
    ];

    /** @var string */
    public $code;

    public function __construct(string $code)
    {
        parent::__construct($code . ': ' . (self::MESSAGES[$code] ?? $code));
        $this->code = $code;
    }
}

/** @internal Input that does not have the right form. Not an SDKError: it never leaves the SDK. */
final class BadInput extends \RuntimeException
{
}

/** @internal A problem with the disk. `full`: there is no space left. */
final class DiskProblem extends \RuntimeException
{
    public function __construct(public readonly bool $full = false)
    {
        parent::__construct($full ? 'DISK_FULL' : 'CANNOT_WRITE');
    }
}

// --- data ------------------------------------------------------------------------------------------------------------

final class TierInfo
{
    public function __construct(
        public readonly string $name,
        public readonly int $level,
        public readonly ?int $expiresAt,
        public readonly bool $active,
    ) {
    }
}

final class UserInfo
{
    /** @param list<TierInfo> $tiers */
    public function __construct(
        public readonly string $username,
        public readonly int $level,
        public readonly array $tiers,
        public readonly ?int $createdAt,
        public readonly ?int $lastLogin,
        /** True: read from the offline pass, because the server could not be reached. */
        public readonly bool $offline = false,
    ) {
    }

    public function tier(string $name): ?TierInfo
    {
        foreach ($this->tiers as $tier) {
            if ($tier->name === $name) {
                return $tier;
            }
        }
        return null;
    }

    public function hasLevel(int $level): bool
    {
        return $this->level >= $level;
    }

    /** @internal */
    public static function fromJson(mixed $d): self
    {
        if (!$d instanceof \stdClass) {
            throw new BadInput('user');
        }
        $tiers = [];
        $list = Json::get($d, 'tiers') ?? [];
        if (!is_array($list)) {
            throw new BadInput('tiers');
        }
        foreach ($list as $t) {
            if (!$t instanceof \stdClass) {
                throw new BadInput('tier');
            }
            $expires = Json::get($t, 'expires_at');
            $tiers[] = new TierInfo(Json::text(Json::get($t, 'name') ?? ''), Json::whole(Json::get($t, 'level') ?? 0),
                is_int($expires) ? $expires : null, Json::truthy(Json::get($t, 'active')));
        }
        $created = Json::get($d, 'created_at');
        $last = Json::get($d, 'last_login');
        return new self(Json::text(Json::get($d, 'username') ?? ''), Json::whole(Json::get($d, 'level') ?? 0), $tiers,
            is_int($created) ? $created : null, is_int($last) ? $last : null);
    }
}

/** What the server says about the product. `downloadUrl` and `message` are NOT signed by the company. */
final class AppInfo
{
    public function __construct(
        public readonly string $name,
        public readonly string $status,
        public readonly string $latestVersion,
        public readonly string $minVersion,
        public readonly string $downloadUrl,
        public readonly string $message,
    ) {
    }
}

final class ProxyResponse
{
    public function __construct(public readonly int $status, public readonly string $contentType, public readonly string $body)
    {
    }

    public function json(): mixed
    {
        return json_decode($this->body, true, 512, JSON_THROW_ON_ERROR);
    }

    public function __debugInfo(): array
    {
        return ['status' => $this->status, 'contentType' => $this->contentType, 'body' => strlen($this->body) . ' bytes'];
    }
}

final class OfflineStatus
{
    public function __construct(
        public readonly bool $usable,
        /** "valid", "no_pass", "expired", "clock_turned_back", ... */
        public readonly string $reason,
        public readonly ?int $until,
        public readonly int $secondsLeft,
        public readonly int $level,
    ) {
    }
}

final class SupportInfo
{
    public function __construct(public readonly ?int $endsAt, public readonly bool $ended)
    {
    }
}

/** A message of the company about a security flaw. `subject` and `body` are plain text: NEVER show them as HTML. */
final class Notice
{
    /** @param list<string> $versions */
    public function __construct(
        public readonly string $id,
        public readonly int $createdAt,
        public readonly string $severity,
        public readonly bool $exploited,
        public readonly string $subject,
        public readonly string $body,
        public readonly array $versions,
        public readonly string $fixedIn,
        public readonly string $releaseId,
    ) {
    }
}

/** A newer version whose signature was checked. `notes` and `publishedAt` are not covered by that signature. */
final class Update
{
    public function __construct(
        public readonly string $id,
        public readonly string $version,
        public readonly int $sequence,
        public readonly string $channel,
        public readonly bool $security,
        public readonly string $fileName,
        public readonly int $size,
        public readonly string $sha256,
        public readonly int $expiresAt,
        public readonly string $notes,
        public readonly ?int $publishedAt,
        /** "", "LOGIN_REQUIRED" or "LICENSE_EXPIRED" */
        public readonly string $downloadRefused = '',
    ) {
    }

    public function canDownload(): bool
    {
        return $this->downloadRefused === '';
    }
}

// --- small helpers ---------------------------------------------------------------------------------------------------

/** @internal The clock everything that depends on the date asks. Tests move it. */
final class Clock
{
    public static int $offset = 0;

    public static function now(): int
    {
        return time() + self::$offset;
    }

    public static function mono(): float
    {
        return hrtime(true) / 1e9;
    }
}

/** @internal Strict JSON: objects stay \stdClass, lists stay arrays, so the two can be told apart. */
final class Json
{
    public static function decode(string $raw): mixed
    {
        if (!mb_check_encoding($raw, 'UTF-8')) {
            throw new BadInput('not UTF-8');
        }
        try {
            return json_decode($raw, false, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new BadInput('not JSON');
        }
    }

    public static function object(string $raw): \stdClass
    {
        $value = self::decode($raw);
        if (!$value instanceof \stdClass) {
            throw new BadInput('not an object');
        }
        return $value;
    }

    public static function encode(mixed $value, int $flags = 0): string
    {
        try {
            return json_encode($value, JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION | JSON_THROW_ON_ERROR | $flags);
        } catch (\JsonException) {
            throw new SDKError('a text is not valid UTF-8');
        }
    }

    public static function has(mixed $o, string $name): bool
    {
        return $o instanceof \stdClass && property_exists($o, $name);
    }

    public static function get(mixed $o, string $name): mixed
    {
        return $o instanceof \stdClass && property_exists($o, $name) ? $o->{$name} : null;
    }

    /** \stdClass to arrays, all the way down. */
    public static function toArray(mixed $value): mixed
    {
        if ($value instanceof \stdClass) {
            $value = get_object_vars($value);
        }
        if (is_array($value)) {
            foreach ($value as $k => $v) {
                $value[$k] = self::toArray($v);
            }
        }
        return $value;
    }

    /** Like Python's bool(): empty objects, lists and texts are false. */
    public static function truthy(mixed $v): bool
    {
        if ($v instanceof \stdClass) {
            return count(get_object_vars($v)) > 0;
        }
        if (is_string($v)) {
            return $v !== '';
        }
        return (bool) $v;
    }

    public static function isInt(mixed $v, int $low, int $high): bool
    {
        return is_int($v) && $v >= $low && $v <= $high;
    }

    public static function text(mixed $v): string
    {
        if (is_string($v)) {
            return $v;
        }
        if (is_int($v) || is_float($v)) {
            return (string) $v;
        }
        if (is_bool($v)) {
            return $v ? 'True' : 'False';
        }
        throw new BadInput('not text');
    }

    public static function whole(mixed $v): int
    {
        if (is_int($v)) {
            return $v;
        }
        if (is_bool($v)) {
            return (int) $v;
        }
        if (is_float($v) && is_finite($v) && abs($v) < 9.0e15) {
            return (int) $v;
        }
        if (is_string($v) && preg_match('/\A\s*[+-]?[0-9]{1,18}\s*\z/', $v)) {
            return (int) trim($v);
        }
        throw new BadInput('not a whole number');
    }
}

/** @internal Splitting and joining addresses the way Python's urllib.parse does, as far as the rules need. */
final class Url
{
    /** @return array{scheme: string, netloc: string, host: string, port: ?int} */
    public static function split(string $url): array
    {
        $scheme = '';
        $rest = $url;
        if (preg_match('/\A([A-Za-z][A-Za-z0-9+.\-]*):(.*)\z/s', $url, $m)) {
            $scheme = strtolower($m[1]);
            $rest = $m[2];
        }
        $netloc = '';
        if (str_starts_with($rest, '//')) {
            $length = strcspn($rest, '/?#', 2);
            $netloc = substr($rest, 2, $length);
        }
        $hostPort = $netloc;
        $at = strrpos($hostPort, '@');
        if ($at !== false) {
            $hostPort = substr($hostPort, $at + 1);
        }
        if (str_starts_with($hostPort, '[')) {
            $end = strpos($hostPort, ']');
            if ($end === false) {
                throw new BadInput('invalid IPv6 address');
            }
            $host = substr($hostPort, 1, $end - 1);
            $after = substr($hostPort, $end + 1);
            $portText = str_starts_with($after, ':') ? substr($after, 1) : '';
        } else {
            if (str_contains($hostPort, ']')) {
                throw new BadInput('invalid IPv6 address');
            }
            $colon = strpos($hostPort, ':');
            $host = $colon === false ? $hostPort : substr($hostPort, 0, $colon);
            $portText = $colon === false ? '' : substr($hostPort, $colon + 1);
        }
        $port = null;
        if ($portText !== '') {
            if (!preg_match('/\A[0-9]+\z/', $portText) || strlen(ltrim($portText, '0')) > 5 || (int) $portText > 65535) {
                throw new BadInput('invalid port');
            }
            $port = (int) $portText;
        }
        return ['scheme' => $scheme, 'netloc' => $netloc, 'host' => strtolower($host), 'port' => $port];
    }

    /** RFC 3986, section 5.2. */
    public static function join(string $base, string $ref): string
    {
        $b = self::parts($base);
        $r = self::parts($ref);
        if ($r['scheme'] !== null) {
            $t = $r;
            $t['path'] = self::removeDots($r['path']);
        } else {
            $t = ['scheme' => $b['scheme'], 'fragment' => $r['fragment']];
            if ($r['authority'] !== null) {
                $t += ['authority' => $r['authority'], 'path' => self::removeDots($r['path']), 'query' => $r['query']];
            } elseif ($r['path'] === '') {
                $t += ['authority' => $b['authority'], 'path' => $b['path'], 'query' => $r['query'] ?? $b['query']];
            } else {
                if (str_starts_with($r['path'], '/')) {
                    $path = $r['path'];
                } elseif ($b['authority'] !== null && $b['path'] === '') {
                    $path = '/' . $r['path'];
                } else {
                    $cut = strrpos($b['path'], '/');
                    $path = ($cut === false ? '' : substr($b['path'], 0, $cut + 1)) . $r['path'];
                }
                $t += ['authority' => $b['authority'], 'path' => self::removeDots($path), 'query' => $r['query']];
            }
        }
        $out = $t['scheme'] !== null ? $t['scheme'] . ':' : '';
        if ($t['authority'] !== null) {
            $out .= '//' . $t['authority'];
        }
        $out .= $t['path'];
        if ($t['query'] !== null) {
            $out .= '?' . $t['query'];
        }
        if ($t['fragment'] !== null) {
            $out .= '#' . $t['fragment'];
        }
        return $out;
    }

    /** @return array{scheme: ?string, authority: ?string, path: string, query: ?string, fragment: ?string} */
    private static function parts(string $url): array
    {
        preg_match('~\A(?:([A-Za-z][A-Za-z0-9+.\-]*):)?(?://([^/?#]*))?([^?#]*)(?:\?([^#]*))?(?:#(.*))?\z~s', $url, $m,
            PREG_UNMATCHED_AS_NULL);
        return ['scheme' => $m[1] ?? null, 'authority' => $m[2] ?? null, 'path' => $m[3] ?? '', 'query' => $m[4] ?? null,
            'fragment' => $m[5] ?? null];
    }

    private static function removeDots(string $path): string
    {
        $out = [];
        while ($path !== '') {
            if (str_starts_with($path, '../')) {
                $path = substr($path, 3);
            } elseif (str_starts_with($path, './')) {
                $path = substr($path, 2);
            } elseif (str_starts_with($path, '/./')) {
                $path = substr($path, 2);
            } elseif ($path === '/.') {
                $path = '/';
            } elseif (str_starts_with($path, '/../')) {
                $path = substr($path, 3);
                array_pop($out);
            } elseif ($path === '/..') {
                $path = '/';
                array_pop($out);
            } elseif ($path === '.' || $path === '..') {
                $path = '';
            } else {
                $next = strpos($path, '/', 1);
                $segment = $next === false ? $path : substr($path, 0, $next);
                $out[] = $segment;
                $path = $next === false ? '' : substr($path, $next);
            }
        }
        return implode('', $out);
    }

    public static function isLocal(?string $host): bool
    {
        return in_array($host, ['localhost', '127.0.0.1', '::1'], true);
    }
}

// --- protocol (SPEC sections 2, 4, 6, 7, 9, 10, 11) --------------------------------------------------------------------

/** @internal The pure functions behind the test vectors. Not part of the public interface. */
final class Protocol
{
    public const MAX_SIGNED = 4096;
    public const MAX_PASS = 65536;
    public const MAX_KEY_CHANGES = 100;
    public const MAX_SEQUENCE = 2000000000;
    public const MAX_SIZE = 9007199254740991; // 2^53 - 1
    public const MAX_TIME = 1099511627776;    // 2^40
    public const CLOCK_TOLERANCE = 300;
    public const VERSION = '/\A[0-9A-Za-z.+\-]{1,32}\z/';
    public const PLATFORM = '/\A[0-9A-Za-z._\-]{1,32}\z/';
    public const SHA256 = '/\A[0-9a-f]{64}\z/';
    public const ID = '/\A[a-z2-7]{26}\z/';
    /** The order of the Ed25519 group, little-endian. */
    private const L = "\xed\xd3\xf5\x5c\x1a\x63\x12\x58\xd6\x9c\xf7\xa2\xde\xf9\xde\x14"
        . "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x10";

    public static function b64u(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    public static function unb64u(mixed $text): string
    {
        if (!is_string($text) || strlen($text) % 4 === 1 || !preg_match('/\A[A-Za-z0-9_\-]*\z/', $text)) {
            throw new BadInput('invalid base64url');
        }
        $padded = strtr($text, '-_', '+/') . str_repeat('=', (4 - strlen($text) % 4) % 4);
        $data = base64_decode($padded, true);
        if ($data === false || self::b64u($data) !== $text) {
            throw new BadInput('non-canonical base64url');
        }
        return $data;
    }

    public static function lp(string $data): string
    {
        return pack('N', strlen($data)) . $data;
    }

    public static function u64(int $n): string
    {
        return pack('J', $n);
    }

    public static function sha256(string ...$parts): string
    {
        return hash('sha256', implode('', $parts), true);
    }

    public static function signedMessage(string $kind, string $body): string
    {
        return self::lp(PROTO . '/' . $kind) . self::lp($body);
    }

    public static function computeHwid(string $appId, string $rawFingerprint): string
    {
        return self::sha256(self::lp(PROTO . '/hwid'), self::lp($appId), self::lp($rawFingerprint));
    }

    public static function keyId(string $publicKey): string
    {
        return substr(self::b64u(self::sha256($publicKey)), 0, 16);
    }

    /** Ed25519 with the check of the second half done here: libraries differ exactly there. */
    public static function verified(string $publicKey, string $signature, string $message): bool
    {
        if (strlen($publicKey) !== 32 || strlen($signature) !== 64) {
            return false;
        }
        $s = substr($signature, 32);
        for ($i = 31; $i >= 0; $i--) {
            $a = ord($s[$i]);
            $b = ord(self::L[$i]);
            if ($a < $b) {
                break;
            }
            if ($a > $b || $i === 0) {
                return false; // not below the group order
            }
        }
        try {
            return sodium_crypto_sign_verify_detached($signature, $message, $publicKey);
        } catch (\Throwable) {
            return false;
        }
    }

    private static function nonce(int $counter): string
    {
        return "\x00\x00\x00\x00" . self::u64($counter);
    }

    public static function encodeRequest(string $kC2s, string $sessionId, int $counter, string $plaintext): string
    {
        $c = self::u64($counter);
        return "\x01" . $sessionId . $c
            . sodium_crypto_aead_chacha20poly1305_ietf_encrypt($plaintext, "\x01" . $sessionId . $c, self::nonce($counter), $kC2s);
    }

    public static function decodeResponse(string $frame, string $kS2c, string $publicKey, string $sessionId, int $counter): string
    {
        if (strlen($frame) < 1 + 8 + 16 + 64 || $frame[0] !== "\x01") {
            throw new IntegrityError('malformed response frame');
        }
        $c = substr($frame, 1, 8);
        if ($c !== self::u64($counter)) {
            throw new IntegrityError('response counter mismatch');
        }
        $ct = substr($frame, 9, -64);
        $sig = substr($frame, -64);
        if (!self::verified($publicKey, $sig, self::lp(PROTO . '/rpc-resp') . $sessionId . $c . $ct)) {
            throw new IntegrityError('invalid response signature');
        }
        try {
            $plain = sodium_crypto_aead_chacha20poly1305_ietf_decrypt($ct, "\x02" . $sessionId . $c, self::nonce($counter), $kS2c);
        } catch (\Throwable) {
            $plain = false;
        }
        if ($plain === false) {
            throw new IntegrityError('response decryption failed');
        }
        return $plain;
    }

    /**
     * [session, body] for a handshake answer, or [null, body] for a refusal the server signed. IntegrityError otherwise.
     * @param array<string, string> $publicKeys kid => 32 bytes
     * @return array{0: ?Session, 1: \stdClass}
     */
    public static function finishHandshake(string $content, array $publicKeys, string $ownerId, string $appId, string $version,
                                           string $hwid, string $private, string $clientNonce): array
    {
        try {
            $env = Json::object($content);
            if (!Json::has($env, 'kid') || !Json::has($env, 'body') || !Json::has($env, 'sig')) {
                throw new BadInput('missing');
            }
            $kid = $env->kid;
            $body = self::unb64u($env->body);
            $sig = self::unb64u($env->sig);
            if (Json::get($env, 'v') !== 1) {
                throw new BadInput('v');
            }
        } catch (BadInput) {
            throw new IntegrityError('malformed init response');
        }
        $pub = is_string($kid) && array_key_exists($kid, $publicKeys) ? $publicKeys[$kid] : null;
        if ($pub === null) {
            throw new IntegrityError('init response signed with an unknown key');
        }
        if (!self::verified($pub, $sig, self::lp(PROTO . '/init-resp') . self::lp($clientNonce) . self::lp($body))) {
            throw new IntegrityError('invalid init signature');
        }
        try {
            $data = Json::object($body);
            if (Json::get($data, 'ok') !== true) {
                return [null, $data];
            }
            foreach (['session_id', 'server_pub', 'server_nonce', 'app'] as $name) {
                if (!Json::has($data, $name)) {
                    throw new BadInput($name);
                }
            }
            $sessionId = self::unb64u($data->session_id);
            $serverPub = self::unb64u($data->server_pub);
            $serverNonce = self::unb64u($data->server_nonce);
            if (strlen($sessionId) !== 32 || strlen($serverPub) !== 32 || strlen($serverNonce) !== 32 || !$data->app instanceof \stdClass) {
                throw new BadInput('lengths');
            }
        } catch (BadInput) {
            throw new IntegrityError('malformed init body');
        }
        try {
            $shared = sodium_crypto_scalarmult($private, $serverPub);
        } catch (\Throwable) {
            throw new IntegrityError('invalid server key'); // libsodium refuses an all-zero result itself
        }
        if ($shared === str_repeat("\x00", 32)) {
            throw new IntegrityError('invalid server key');
        }
        $clientPub = sodium_crypto_scalarmult_base($private);
        $th = self::sha256(...array_map([self::class, 'lp'], [PROTO . '/init', $ownerId, $appId, $version, $hwid, $clientPub,
            $clientNonce, $serverPub, $serverNonce, $sessionId]));
        $okm = hash_hkdf('sha256', $shared, 64, PROTO . '/keys' . $th, $clientNonce . $serverNonce);
        return [new Session($sessionId, substr($okm, 0, 32), substr($okm, 32), $pub), $data];
    }

    /** @return array{0: string, 1: string} */
    private static function signedPair(mixed $body, mixed $signature, int $limit): array
    {
        $raw = self::unb64u($body);
        $sig = self::unb64u($signature);
        if (strlen($raw) < 1 || strlen($raw) > $limit || strlen($sig) !== 64) {
            throw new BadInput('wrong length');
        }
        return [$raw, $sig];
    }

    private static function isText(mixed $value, string $pattern): bool
    {
        return is_string($value) && preg_match($pattern, $value) === 1;
    }

    public static function safeFileName(mixed $name): bool
    {
        if (!is_string($name) || $name === '' || !mb_check_encoding($name, 'UTF-8')) {
            return false; // a half surrogate cannot be in valid UTF-8
        }
        $bad = '/[\/\\\\:*?"<>|\x00-\x1f\x{7f}-\x{9f}\x{ad}\x{61c}\x{200b}-\x{200f}\x{2028}-\x{202e}\x{2060}-\x{206f}\x{feff}]/u';
        if (preg_match($bad, $name) !== 0) {
            return false;
        }
        if (strlen($name) > 255 || str_contains(' .', $name[0]) || str_contains(' .', $name[strlen($name) - 1])) {
            return false;
        }
        return preg_match('/\A(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\..*)?\z/iu', $name) !== 1;
    }

    /** @return list<string> the numbers before the first "-" or "+", as digits without leading zeros */
    private static function versionNumbers(string $version): array
    {
        $numbers = [];
        $core = substr($version, 0, strcspn($version, '-+'));
        foreach (explode('.', $core) as $part) {
            $digits = substr($part, 0, strspn($part, '0123456789'));
            $digits = ltrim($digits, '0');
            $numbers[] = $digits === '' ? '0' : $digits;
        }
        while (count($numbers) > 1 && end($numbers) === '0') {
            array_pop($numbers);
        }
        return $numbers;
    }

    private static function compareNumber(string $a, string $b): int
    {
        return strlen($a) <=> strlen($b) ?: strcmp($a, $b) <=> 0;
    }

    public static function versionOlder(string $a, string $b): bool
    {
        $x = self::versionNumbers($a);
        $y = self::versionNumbers($b);
        $n = min(count($x), count($y));
        for ($i = 0; $i < $n; $i++) {
            $c = self::compareNumber($x[$i], $y[$i]);
            if ($c !== 0) {
                return $c < 0;
            }
        }
        return count($x) < count($y);
    }

    /** The newer of two versions; '' stands for none. */
    public static function newerVersion(string $a, string $b): string
    {
        if ($a === '' || $b === '') {
            return $a !== '' ? $a : $b;
        }
        return self::versionOlder($a, $b) ? $b : $a;
    }

    /** Neither the number nor the version installed ever goes down. @param array<string, mixed> $d */
    public static function markInstalled(array &$d, int $sequence, string $version): void
    {
        $d['installed_sequence'] = max($sequence, $d['installed_sequence'] ?? 0);
        if (self::isText($version, self::VERSION)) {
            $d['installed_version'] = self::newerVersion($d['installed_version'] ?? '', $version);
        }
    }

    /**
     * [the release key that counts now, the statements that lead to it]. Only the last key counts.
     * @return array{0: string, 1: list<array{statement: string, signature: string}>}
     */
    public static function followKeyChanges(string $appId, string $builtIn, mixed $changes): array
    {
        if (!is_array($changes) || !array_is_list($changes) || count($changes) > self::MAX_KEY_CHANGES) {
            throw new UpdateError('BAD_KEY_CHANGE');
        }
        $current = $builtIn;
        $seen = [$builtIn => true];
        $used = [];
        foreach ($changes as $change) {
            $new = '';
            try {
                if (!$change instanceof \stdClass || !Json::has($change, 'statement') || !Json::has($change, 'signature')) {
                    throw new BadInput('entry');
                }
                [$raw, $signature] = self::signedPair($change->statement, $change->signature, self::MAX_SIGNED);
                $data = Json::object($raw);
                if (Json::get($data, 'old_key_id') !== self::keyId($current)) {
                    continue; // a change from before this program was built, or of a key it never had
                }
                foreach (['new_public_key', 'type', 'app_id', 'new_key_id'] as $name) {
                    if (!Json::has($data, $name)) {
                        throw new BadInput($name);
                    }
                }
                $new = self::unb64u($data->new_public_key);
                $genuine = self::verified($current, $signature, self::signedMessage('release-key', $raw))
                    && $data->type === 'wardfix/release-key/v1' && $data->app_id === $appId
                    && strlen($new) === 32 && $data->new_key_id === self::keyId($new) && !isset($seen[$new]);
            } catch (BadInput) {
                $genuine = false;
            }
            if (!$genuine) {
                throw new UpdateError('BAD_KEY_CHANGE');
            }
            $current = $new;
            $seen[$new] = true;
            $used[] = ['statement' => $change->statement, 'signature' => $change->signature];
        }
        return [$current, $used];
    }

    /**
     * [the key that counts now, the statements to keep]. `$known` were kept earlier and go first.
     * @param list<array{statement: string, signature: string}> $known
     * @return array{0: string, 1: list<array{statement: string, signature: string}>}
     */
    public static function currentReleaseKey(string $appId, string $builtIn, array $known, mixed $received): array
    {
        if ($builtIn === '') {
            throw new UpdateError('NO_RELEASE_KEY');
        }
        try {
            [$current] = self::followKeyChanges($appId, $builtIn, array_map(fn ($c) => (object) $c, $known));
        } catch (UpdateError) {
            [$current, $known] = [$builtIn, []]; // the file on the disk was damaged; the server sends them again
        }
        [$current, $new] = self::followKeyChanges($appId, $current, $received);
        return [$current, array_slice(array_merge($known, $new), -self::MAX_KEY_CHANGES)];
    }

    /** ["update" or "current", manifest] for the `release` part of an answer; UpdateError for everything else. */
    public static function checkRelease(mixed $offer, string $releaseKey, string $appId, string $platform, string $channel,
                                        string $version, int $highestInstalled, int $now, string $installedVersion = ''): array
    {
        if (!$offer instanceof \stdClass) {
            throw new UpdateError('BAD_RELEASE');
        }
        try {
            [$raw, $signature] = self::signedPair(Json::get($offer, 'manifest'), Json::get($offer, 'signature'), self::MAX_SIGNED);
        } catch (BadInput) {
            throw new UpdateError('BAD_RELEASE');
        }
        if (Json::get($offer, 'key_id') !== self::keyId($releaseKey)) {
            throw new UpdateError('WRONG_KEY');
        }
        if (!self::verified($releaseKey, $signature, self::signedMessage('release', $raw))) {
            throw new UpdateError('BAD_SIGNATURE');
        }
        try {
            $m = Json::object($raw);
        } catch (BadInput) {
            throw new UpdateError('BAD_RELEASE');
        }
        $rules = [
            'type' => fn ($v) => $v === 'wardfix/release/v1',
            'app_id' => 'is_string',
            'key_id' => 'is_string',
            'version' => fn ($v) => self::isText($v, self::VERSION),
            'sequence' => fn ($v) => Json::isInt($v, 1, self::MAX_SEQUENCE),
            'channel' => fn ($v) => $v === 'stable' || $v === 'beta',
            'platform' => 'is_string',
            'file_name' => 'is_string',
            'size' => fn ($v) => Json::isInt($v, 1, self::MAX_SIZE),
            'sha256' => fn ($v) => self::isText($v, self::SHA256),
            'security' => 'is_bool',
            'created_at' => fn ($v) => Json::isInt($v, 1, self::MAX_TIME),
            'expires_at' => fn ($v) => Json::isInt($v, 1, self::MAX_TIME),
        ];
        foreach ($rules as $name => $rule) {
            if (!Json::has($m, $name) || !$rule($m->{$name})) {
                throw new UpdateError('BAD_RELEASE');
            }
        }
        $checks = [
            [$m->key_id !== self::keyId($releaseKey), 'WRONG_KEY'],
            [$m->app_id !== $appId, 'WRONG_PRODUCT'],
            [$m->platform !== $platform && $m->platform !== 'any', 'WRONG_PLATFORM'],
            [$m->channel === 'beta' && $channel !== 'beta', 'WRONG_CHANNEL'],
            [$m->version !== Json::get($offer, 'version'), 'WRONG_VERSION'],
            [!self::safeFileName($m->file_name), 'BAD_FILE_NAME'],
            // Also when this version is installed already: an old answer may be hiding a newer release.
            [$m->expires_at <= $now, 'EXPIRED_MANIFEST'],
        ];
        foreach ($checks as [$wrong, $code]) {
            if ($wrong) {
                throw new UpdateError($code);
            }
        }
        if ($m->version === $version) {
            return ['current', $m];
        }
        // The version decides, against this program and against the newest version this computer ever installed. The signed
        // number decides only between equally old versions, and only when the installed number is known (SPEC rule 13).
        $floor = $installedVersion !== '' && self::versionOlder($version, $installedVersion) ? $installedVersion : $version;
        if (self::versionOlder($m->version, $floor)
            || (!self::versionOlder($floor, $m->version) && ($highestInstalled < 1 || $m->sequence < $highestInstalled))) {
            throw new UpdateError('OLDER_VERSION');
        }
        return ['update', $m];
    }

    /** @return array{0: string, 1: bool} [full address, is it on the license server]; UpdateError BAD_LINK otherwise */
    public static function downloadAddress(string $serverUrl, mixed $url): array
    {
        if (is_string($url) && preg_match('/\A\/api\/v1\/download\/[A-Za-z0-9._\-]{1,300}\z/', $url)) {
            return [$serverUrl . $url, true];
        }
        return [self::externalAddress($serverUrl, $url), false];
    }

    /** https:// anywhere. http:// only on this computer, and only while the license server is on this computer too. */
    public static function externalAddress(string $serverUrl, mixed $url): string
    {
        try {
            if (!is_string($url) || strlen($url) > 4096 || !preg_match('/\A[!-~]+\z/', $url) || str_contains($url, '\\')) {
                throw new BadInput('form');
            }
            $parts = Url::split($url);
            $server = Url::split($serverUrl);
            $local = $parts['scheme'] === 'http' && $server['scheme'] === 'http' && Url::isLocal($parts['host'])
                && Url::isLocal($server['host']);
            if (!($parts['scheme'] === 'https' || $local) || $parts['host'] === '' || str_contains($parts['netloc'], '@')
                || $parts['port'] === 0) {
                throw new BadInput('address');
            }
        } catch (BadInput) {
            throw new UpdateError('BAD_LINK');
        }
        return $url;
    }

    /**
     * ["valid", document] for a genuine pass of this product and device, otherwise [reason, null]. No dates yet.
     * @param array<string, string> $publicKeys
     * @return array{0: string, 1: ?\stdClass}
     */
    public static function openPass(mixed $answer, array $publicKeys, string $appId, string $hwid): array
    {
        if (is_array($answer) && !array_is_list($answer)) {
            $answer = (object) $answer; // from the state file
        }
        if (!$answer instanceof \stdClass) {
            return ['no_pass', null];
        }
        try {
            [$raw, $signature] = self::signedPair(Json::get($answer, 'pass'), Json::get($answer, 'sig'), self::MAX_PASS);
        } catch (BadInput) {
            return ['malformed', null];
        }
        $kid = Json::get($answer, 'kid');
        if (!is_string($kid) || !array_key_exists($kid, $publicKeys)) {
            return ['unknown_key', null];
        }
        if (!self::verified($publicKeys[$kid], $signature, self::signedMessage('offline', $raw))) {
            return ['bad_signature', null];
        }
        try {
            $doc = Json::object($raw);
            $sound = Json::get($doc, 'type') === 'wardfix/offline/v1' && is_string(Json::get($doc, 'app_id'))
                && is_string(Json::get($doc, 'hwid')) && is_string(Json::get($doc, 'user')) && is_array(Json::get($doc, 'tiers'))
                && Json::isInt(Json::get($doc, 'issued_at'), 1, self::MAX_TIME)
                && Json::isInt(Json::get($doc, 'valid_until'), 1, self::MAX_TIME);
            if ($sound) {
                foreach ($doc->tiers as $t) {
                    $sound = $sound && Json::has($t, 'name') && Json::has($t, 'level') && Json::has($t, 'expires_at')
                        && is_string($t->name) && Json::isInt($t->level, -2147483648, 2147483647)
                        && ($t->expires_at === null || Json::isInt($t->expires_at, 0, self::MAX_TIME));
                }
            }
        } catch (BadInput) {
            $sound = false;
        }
        if (!$sound) {
            return ['malformed', null];
        }
        if ($doc->app_id !== $appId) {
            return ['wrong_product', null];
        }
        if ($doc->hwid !== $hwid) {
            return ['wrong_device', null];
        }
        return ['valid', $doc];
    }

    /** @return array{0: string, 1: int} [reason, access level] of an opened pass at this moment */
    public static function judgePass(\stdClass $doc, int $now, ?int $latestSeen): array
    {
        if ($now < max($doc->issued_at, $latestSeen ?? 0) - self::CLOCK_TOLERANCE) {
            return ['clock_turned_back', 0];
        }
        if ($now >= $doc->valid_until) {
            return ['expired', 0];
        }
        $levels = [];
        foreach ($doc->tiers as $t) {
            if ($t->expires_at === null || $t->expires_at > $now) {
                $levels[] = $t->level;
            }
        }
        return ['valid', $levels ? max($levels) : 0];
    }

    /** null when the file on the disk is the signed one, otherwise WRONG_SIZE or WRONG_HASH. Reads it from the disk. */
    public static function fileProblem(string $path, int $size, string $sha256): ?string
    {
        $fh = @fopen($path, 'rb');
        if ($fh === false || is_dir($path)) {
            if ($fh !== false) {
                fclose($fh);
            }
            return 'WRONG_SIZE';
        }
        $hash = hash_init('sha256');
        $have = 0;
        try {
            while (!feof($fh)) {
                $block = fread($fh, 1 << 20);
                if ($block === false) {
                    return 'WRONG_SIZE';
                }
                $have += strlen($block);
                if ($have > $size) {
                    break;
                }
                hash_update($hash, $block);
            }
        } finally {
            fclose($fh);
        }
        if ($have !== $size) {
            return 'WRONG_SIZE';
        }
        return hash_final($hash) === $sha256 ? null : 'WRONG_HASH';
    }

    /** Text to show: no control or reversing characters, whatever the server sends. */
    public static function plain(mixed $value): string
    {
        if (!is_string($value) || !mb_check_encoding($value, 'UTF-8')) {
            return '';
        }
        return (string) preg_replace('/[\x00-\x08\x0b-\x1f\x{7f}-\x{9f}\x{61c}\x{200e}\x{200f}\x{2028}-\x{202e}\x{2066}-\x{2069}]/u',
            '', $value);
    }
}

/** @internal One session with the server. */
final class Session
{
    public int $counter = 0;
    public bool $signedIn = false;
    public float $opened;
    public int $pid;

    public function __construct(public string $id, public string $kC2s, public string $kS2c, public string $pub)
    {
        $this->opened = Clock::mono();
        $this->pid = (int) getmypid();
    }

    public function __debugInfo(): array
    {
        return ['counter' => $this->counter, 'signedIn' => $this->signedIn];
    }
}

// --- files -----------------------------------------------------------------------------------------------------------

/** @internal */
final class Files
{
    public static function isAbsolute(string $path): bool
    {
        return str_starts_with($path, '/') || str_starts_with($path, '\\') || preg_match('/\A[A-Za-z]:[\\\\\/]/', $path) === 1;
    }

    public static function join(string ...$parts): string
    {
        return implode(DIRECTORY_SEPARATOR, $parts);
    }

    /** On Windows a virus scanner or a second copy can hold a file for a moment. */
    public static function patiently(callable $action): bool
    {
        foreach ([0.02, 0.05, 0.1, 0.2, 0.4, 0.23, 0] as $pause) {
            if ($action()) {
                return true;
            }
            if ($pause === 0 || PHP_OS_FAMILY !== 'Windows') {
                return false;
            }
            usleep((int) ($pause * 1e6));
        }
        return false;
    }

    public static function delete(string $path): void
    {
        if (file_exists($path) || is_link($path)) {
            self::patiently(fn () => @unlink($path));
        }
    }

    public static function removeTree(string $path): void
    {
        if (is_link($path) || !is_dir($path)) {
            self::delete($path);
            return;
        }
        foreach (@scandir($path) ?: [] as $name) {
            if ($name !== '.' && $name !== '..') {
                self::removeTree($path . DIRECTORY_SEPARATOR . $name);
            }
        }
        @rmdir($path);
    }

    public static function makeFolder(string $path): void
    {
        if (!is_dir($path) && !@mkdir($path, 0700, true) && !is_dir($path)) {
            throw new DiskProblem(false);
        }
    }

    public static function size(string $path): int
    {
        clearstatcache(true, $path);
        $stat = @lstat($path);
        return $stat === false ? 0 : (int) $stat['size'];
    }
}

/**
 * @internal A lock between processes that the system gives back when the process dies (flock: LockFileEx on Windows).
 * A lock inside this process as well, because some systems give a process its own lock twice.
 */
final class FileLock
{
    /** @var array<string, true> */
    private static array $mine = [];
    /** @var resource|null */
    private $fh = null;
    public bool $held = false;

    public function __construct(private string $path, float $wait)
    {
        $fh = @fopen($path, 'c+b');
        if ($fh === false) {
            return;
        }
        $this->fh = $fh;
        $this->path = realpath($path) ?: $path; // one name for the lock inside this process
        $path = $this->path;
        $giveUp = Clock::mono() + $wait;
        while (true) {
            if (!isset(self::$mine[$path]) && @flock($fh, LOCK_EX | LOCK_NB)) {
                self::$mine[$path] = true;
                $this->held = true;
                return;
            }
            if (Clock::mono() >= $giveUp) {
                return;
            }
            usleep(50000);
        }
    }

    public function release(): void
    {
        if ($this->fh !== null) {
            if ($this->held) {
                @flock($this->fh, LOCK_UN);
                unset(self::$mine[$this->path]);
                $this->held = false;
            }
            @fclose($this->fh);
            $this->fh = null;
        }
    }

    public function __destruct()
    {
        $this->release();
    }
}

/**
 * @internal One small JSON file per product, user and computer (SPEC section 13). A problem with the disk never stops the
 * program: then the values live in memory, and `error` says why.
 */
final class State
{
    public const FORMAT = 'wardfix/state/v1';
    private const MAX = 1048576;
    public ?string $folder;
    public string $error = '';
    /** @var array<string, mixed> */
    public array $data;

    public function __construct(?string $folder, private string $appId, private string $hwid)
    {
        $this->folder = $folder !== null && $folder !== '' && preg_match('/\A[A-Za-z0-9_\-]{1,64}\z/', $appId)
            ? Files::join($folder, $appId) : null;
        $this->data = $this->read() ?? [];
    }

    public function path(): string
    {
        return Files::join($this->folder ?? '', 'state.json');
    }

    /** @return ?array<string, string> */
    private static function strings(mixed $value, array $names, int $limit): ?array
    {
        if (!$value instanceof \stdClass) {
            return null;
        }
        $out = [];
        foreach ($names as $name) {
            $v = Json::get($value, $name);
            if (!is_string($v) || mb_strlen($v, 'UTF-8') > $limit) {
                return null;
            }
            $out[$name] = $v;
        }
        return $out;
    }

    /** Only what has the right shape. The file belongs to the user, so it can contain anything. */
    private function clean(\stdClass $raw): array
    {
        if (Json::get($raw, 'format') !== self::FORMAT || Json::get($raw, 'app_id') !== $this->appId) {
            return [];
        }
        $out = [];
        $changes = Json::get($raw, 'key_changes');
        if (is_array($changes) && count($changes) <= Protocol::MAX_KEY_CHANGES && $changes) {
            $kept = array_map(fn ($c) => self::strings($c, ['statement', 'signature'], 6000), $changes);
            if (!in_array(null, $kept, true)) {
                $out['key_changes'] = array_values($kept);
            }
        }
        if (Json::get($raw, 'hwid') !== $this->hwid) {
            return $out; // copied from another computer: only what proves itself is of use here
        }
        foreach ([['installation', ['id', 'token'], 120], ['offline_pass', ['pass', 'sig', 'kid'], 100000],
                     ['report', ['release_id', 'state', 'detail'], 200]] as [$name, $fields, $limit]) {
            $value = self::strings(Json::get($raw, $name), $fields, $limit);
            if ($value !== null) {
                $out[$name] = $value;
            }
        }
        $update = Json::get($raw, 'update');
        if ($update instanceof \stdClass && Json::isInt(Json::get($update, 'sequence'), 1, Protocol::MAX_SEQUENCE)) {
            $value = self::strings($update, ['release_id', 'version'], 64);
            if ($value !== null) {
                $out['update'] = $value + ['sequence' => $update->sequence];
            }
        }
        foreach ([['latest_seen', Protocol::MAX_TIME], ['installed_sequence', Protocol::MAX_SEQUENCE]] as [$name, $high]) {
            if (Json::isInt(Json::get($raw, $name), 1, $high)) {
                $out[$name] = $raw->{$name};
            }
        }
        $installed = Json::get($raw, 'installed_version');
        if (is_string($installed) && preg_match(Protocol::VERSION, $installed)) {
            $out['installed_version'] = $installed;
        }
        return $out;
    }

    /** @return ?array<string, mixed> null: no file, or one that cannot be used */
    private function read(): ?array
    {
        if ($this->folder === null) {
            return null;
        }
        $path = $this->path();
        clearstatcache(true, $path);
        if (!file_exists($path)) {
            return null;
        }
        $fh = null;
        Files::patiently(function () use ($path, &$fh) {
            $fh = @fopen($path, 'rb');
            return $fh !== false;
        });
        if (!is_resource($fh)) {
            $this->error = 'PermissionError';
            return null;
        }
        $raw = '';
        while (!feof($fh) && strlen($raw) <= self::MAX) {
            $block = fread($fh, 65536);
            if ($block === false) {
                break;
            }
            $raw .= $block;
        }
        fclose($fh);
        if (strlen($raw) > self::MAX) {
            return null;
        }
        try {
            return $this->clean(Json::object($raw));
        } catch (BadInput) {
            return null; // damaged: start again
        }
    }

    /** Complete or not at all: a new file under another name, flushed to the disk, then put in place. */
    private function write(array $data): void
    {
        $text = Json::encode(['format' => self::FORMAT, 'app_id' => $this->appId, 'hwid' => $this->hwid] + $data,
            JSON_PRETTY_PRINT);
        $part = $this->path() . '.' . getmypid() . '-' . bin2hex(random_bytes(4)) . '.tmp';
        $fh = @fopen($part, 'xb');
        if ($fh === false) {
            throw new DiskProblem(false);
        }
        @chmod($part, 0600);
        $written = @fwrite($fh, $text);
        $ok = $written === strlen($text) && @fflush($fh) && @fsync($fh);
        @fclose($fh);
        if (!$ok) {
            Files::delete($part);
            $free = @disk_free_space(dirname($part));
            throw new DiskProblem($free !== false && $free < strlen($text));
        }
        if (!Files::patiently(fn () => @rename($part, $this->path()))) {
            Files::delete($part);
            throw new DiskProblem(false);
        }
    }

    /** Read again, edit, write: a second copy of the program may have written in the meantime. */
    public function change(callable $edit): void
    {
        $memory = $this->data;
        if ($this->folder === null) {
            $data = $memory;
            $edit($data);
            $this->data = $data;
            return;
        }
        try {
            Files::makeFolder($this->folder);
            $lock = new FileLock(Files::join($this->folder, 'state.lock'), 2.0); // not held after 2 s: go on without it
            try {
                $disk = $this->read();
                $data = $disk ?? $memory;
                $highest = max($memory['installed_sequence'] ?? 0, $data['installed_sequence'] ?? 0);
                if ($highest) {
                    $data['installed_sequence'] = $highest; // never goes down
                }
                $newest = Protocol::newerVersion($memory['installed_version'] ?? '', $data['installed_version'] ?? '');
                if ($newest !== '') {
                    $data['installed_version'] = $newest; // neither does this
                }
                $edit($data);
                if ($disk === null || $data != $disk) {
                    $this->write($data);
                }
            } finally {
                $lock->release();
            }
            $this->error = '';
        } catch (DiskProblem $problem) {
            $this->error = $problem->full ? 'DiskFull' : 'CannotWrite';
            $data = $memory;
            $edit($data);
        }
        $this->data = $data;
    }
}

// --- device ----------------------------------------------------------------------------------------------------------

/** @internal SPEC section 4. */
final class Device
{
    /** Output of a program, or null. Never through a shell. */
    private static function run(array $command, float $limit): ?string
    {
        if (!function_exists('proc_open')) {
            return null;
        }
        $null = PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null';
        $process = @proc_open($command, [0 => ['file', $null, 'r'], 1 => ['pipe', 'w'], 2 => ['file', $null, 'w']], $pipes);
        if (!is_resource($process)) {
            return null;
        }
        $out = '';
        $giveUp = Clock::mono() + $limit;
        if (PHP_OS_FAMILY !== 'Windows') {
            stream_set_blocking($pipes[1], false);
            while (!feof($pipes[1]) && Clock::mono() < $giveUp) {
                $read = [$pipes[1]];
                $write = $except = null;
                if (@stream_select($read, $write, $except, 0, 200000)) {
                    $out .= (string) fread($pipes[1], 65536);
                }
            }
            if (!feof($pipes[1])) {
                @proc_terminate($process);
            }
        } else {
            $out = (string) stream_get_contents($pipes[1]); // pipes cannot wait with a limit on Windows; reg and vol are quick
        }
        fclose($pipes[1]);
        proc_close($process);
        return $out;
    }

    private static function regValue(string $key, string $name): ?string
    {
        $out = self::run(['reg', 'query', $key, '/v', $name, '/reg:64'], 5);
        if ($out !== null && preg_match('/^\s*' . preg_quote($name, '/') . '\s+REG_\w+\s+(.*?)\r?$/mi', $out, $m)) {
            return $m[1];
        }
        return null;
    }

    /** @return list<string> */
    private static function windows(): array
    {
        $parts = [];
        $guid = self::regValue('HKLM\SOFTWARE\Microsoft\Cryptography', 'MachineGuid');
        if ($guid !== null) {
            $parts[] = 'guid:' . $guid;
            foreach (['Identifier', 'ProcessorNameString'] as $name) {
                $value = self::regValue('HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0', $name);
                if ($value !== null) {
                    $parts[] = "cpu:$name:" . trim($value);
                }
            }
        }
        $drive = getenv('SystemDrive') ?: 'C:';
        $out = self::run(['cmd', '/d', '/c', 'vol', $drive], 5);
        if ($out !== null && preg_match('/\b([0-9A-F]{4})-([0-9A-F]{4})\b/', $out, $m)) {
            $parts[] = 'vol:' . strtolower($m[1] . $m[2]);
        }
        return $parts;
    }

    /** @return list<string> */
    private static function linux(): array
    {
        $parts = [];
        foreach (['/etc/machine-id', '/var/lib/dbus/machine-id', '/sys/class/dmi/id/product_uuid'] as $path) {
            $v = @file_get_contents($path);
            if ($v === false) {
                continue;
            }
            $v = trim((string) preg_replace('/[\x80-\xff]/', '', $v), " \t\n\r\x0B\x0C\x1C\x1D\x1E\x1F");
            if ($v !== '') {
                $parts[] = "$path:$v";
            }
        }
        return $parts;
    }

    /** @return list<string> */
    private static function mac(): array
    {
        $out = self::run(['/usr/sbin/ioreg', '-rd1', '-c', 'IOPlatformExpertDevice'], 5) ?? '';
        foreach (explode("\n", $out) as $line) {
            if (str_contains($line, 'IOPlatformUUID') && str_contains($line, '=')) {
                return ['mac:' . trim(trim(explode('=', $line, 2)[1]), '"')];
            }
        }
        return [];
    }

    /** The MAC address of a network card. Can differ from what other SDKs find; see README. */
    private static function node(): string
    {
        foreach (glob('/sys/class/net/*/address') ?: [] as $file) {
            $mac = strtolower(str_replace(':', '', trim((string) @file_get_contents($file))));
            if (preg_match('/\A[0-9a-f]{12}\z/', $mac) && $mac !== '000000000000') {
                return $mac;
            }
        }
        $random = random_bytes(6);
        $random[0] = chr(ord($random[0]) | 1); // like Python: a random number with the multicast bit
        return bin2hex($random);
    }

    public static function rawFingerprint(): string
    {
        $parts = match (PHP_OS_FAMILY) {
            'Windows' => self::windows(),
            'Darwin' => self::mac(),
            default => self::linux(),
        };
        if (!$parts) {
            $parts = ['node:' . self::node()];
        }
        return implode('|', $parts);
    }

    /** The system this process runs as. */
    public static function platform(): string
    {
        $machine = strtolower(php_uname('m'));
        $bits = PHP_INT_SIZE * 8;
        if (PHP_OS_FAMILY === 'Windows') {
            if ($bits === 32) {
                return 'windows-x86';
            }
            return match (true) {
                str_contains($machine, 'arm64') || str_contains($machine, 'aarch64') => 'windows-arm64',
                in_array($machine, ['amd64', 'x86_64', 'x64'], true) => 'windows-x64',
                default => 'other',
            };
        }
        $system = ['Linux' => 'linux', 'Darwin' => 'macos'][PHP_OS_FAMILY] ?? null;
        $kind = ['x86_64' => 'x64', 'amd64' => 'x64', 'aarch64' => 'arm64', 'arm64' => 'arm64'][$machine] ?? null;
        return $system !== null && $kind !== null && $bits === 64 ? "$system-$kind" : 'other';
    }
}

// --- network ---------------------------------------------------------------------------------------------------------

/** @internal How the SDK reaches servers. The tests put a fake one in. */
interface Transport
{
    /**
     * One POST. `$wait` limits each wait, `$total` the whole call including the name lookup. NetworkError when it fails.
     * @return array{0: int, 1: string} [HTTP status, body]
     */
    public function post(string $url, string $body, string $contentType, int $limit, float $wait, float $total): array;

    /**
     * One GET that streams. `$onHead(int $status, array $headers): bool` comes first (header names in small letters),
     * then `$onData(string $block): bool`. Returning false stops the transfer without an error. No redirects are followed.
     * An exception from a callback ends the transfer and reaches the caller.
     */
    public function get(string $url, array $headers, float $wait, float $stall, callable $onHead, callable $onData): void;
}

/** @internal Transport through ext-curl. */
final class CurlTransport implements Transport
{
    public function __construct(private ?string $proxy, private ?string $caFile)
    {
        if ($caFile !== null && !is_readable($caFile)) {
            throw new SDKError('ca_file is not a readable file with certificates');
        }
    }

    public function post(string $url, string $body, string $contentType, int $limit, float $wait, float $total): array
    {
        $status = 0;
        $answer = '';
        $tooLarge = false;
        $this->run('POST', $url, ['Content-Type: ' . $contentType], $body, $wait, $total, $wait,
            function (int $code) use (&$status) {
                $status = $code;
                return true;
            },
            function (string $block) use (&$answer, &$tooLarge, $limit) {
                if (strlen($answer) + strlen($block) > $limit) {
                    $tooLarge = true;
                    return false;
                }
                $answer .= $block;
                return true;
            });
        if ($tooLarge) {
            throw new NetworkError('the answer is too large');
        }
        return [$status, $answer];
    }

    public function get(string $url, array $headers, float $wait, float $stall, callable $onHead, callable $onData): void
    {
        $this->run('GET', $url, $headers, null, $wait, 0, $stall, $onHead, $onData);
    }

    private function run(string $method, string $url, array $headers, ?string $body, float $wait, float $total, float $stall,
                         callable $onHead, callable $onData): void
    {
        $ch = curl_init();
        if ($ch === false) {
            throw new NetworkError('the HTTP library could not start');
        }
        $host = '';
        try {
            $host = Url::split($url)['host'];
        } catch (BadInput) {
        }
        $status = 0;
        $head = [];
        $headDone = false;
        $stopped = false;
        $fault = null;
        $options = [
            CURLOPT_URL => $url,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_NOSIGNAL => true,
            CURLOPT_CONNECTTIMEOUT_MS => (int) ceil($wait * 1000),
            CURLOPT_TIMEOUT_MS => (int) ceil($total * 1000),
            CURLOPT_LOW_SPEED_LIMIT => 1,
            CURLOPT_LOW_SPEED_TIME => max(1, (int) ceil($stall)),
            CURLOPT_HTTPHEADER => array_merge(['Accept-Encoding: identity', 'Expect:'], $headers),
            CURLOPT_HEADERFUNCTION => function ($ch, string $line) use (&$status, &$head, &$headDone, &$stopped, &$fault, $onHead) {
                $n = strlen($line);
                try {
                    $text = rtrim($line, "\r\n");
                    if (preg_match('#\AHTTP/\S+\s+([0-9]{3})#', $text, $m)) {
                        $status = (int) $m[1];
                        $head = [];
                    } elseif ($text === '') {
                        if ($status >= 200) {
                            $headDone = true;
                            if (!$onHead($status, $head)) {
                                $stopped = true;
                                return -1;
                            }
                        }
                    } elseif (($colon = strpos($text, ':')) !== false) {
                        $head[strtolower(trim(substr($text, 0, $colon)))] = trim(substr($text, $colon + 1));
                    }
                    return $n;
                } catch (\Throwable $e) {
                    $fault = $e;
                    $stopped = true;
                    return -1;
                }
            },
            CURLOPT_WRITEFUNCTION => function ($ch, string $block) use (&$stopped, &$fault, $onData) {
                try {
                    if (!$onData($block)) {
                        $stopped = true;
                        return 0;
                    }
                    return strlen($block);
                } catch (\Throwable $e) {
                    $fault = $e;
                    $stopped = true;
                    return 0;
                }
            },
        ];
        if (defined('CURLOPT_PROTOCOLS_STR')) {
            $options[CURLOPT_PROTOCOLS_STR] = 'http,https';
        } else {
            $options[CURLOPT_PROTOCOLS] = CURLPROTO_HTTP | CURLPROTO_HTTPS;
        }
        if ($method === 'POST') {
            $options[CURLOPT_POST] = true;
            $options[CURLOPT_POSTFIELDS] = $body ?? '';
        } else {
            $options[CURLOPT_HTTPGET] = true;
        }
        // localhost, 127.0.0.1 and ::1 never through a proxy. "system": libcurl reads http_proxy, https_proxy, no_proxy.
        if (Url::isLocal($host) || $this->proxy === null) {
            $options[CURLOPT_PROXY] = '';
        } elseif ($this->proxy !== 'system') {
            $options[CURLOPT_PROXY] = $this->proxy;
        }
        if (PHP_OS_FAMILY === 'Windows' && defined('CURLSSLOPT_NATIVE_CA')) {
            $options[CURLOPT_SSL_OPTIONS] = CURLSSLOPT_NATIVE_CA; // the certificates of the system, plus CAINFO below
        }
        if ($this->caFile !== null) {
            $this->addCertificates($options);
        }
        curl_setopt_array($ch, $options);
        $ok = curl_exec($ch);
        $errno = curl_errno($ch);
        curl_close($ch);
        if ($fault !== null) {
            throw $fault;
        }
        if ($stopped) {
            return;
        }
        if ($ok === false || $errno !== 0) {
            // Only the number: the text of the library can contain the address, and a download address is a private link.
            throw new NetworkError($errno === 28 ? 'Timeout' : "HTTP library error $errno");
        }
        if (!$headDone) {
            throw new NetworkError('no answer');
        }
    }

    /** The file of the program in addition to the certificates of the system. */
    private function addCertificates(array &$options): void
    {
        $extra = (string) @file_get_contents((string) $this->caFile);
        if (PHP_OS_FAMILY !== 'Windows' && defined('CURLOPT_CAINFO_BLOB')) {
            $locations = function_exists('openssl_get_cert_locations') ? openssl_get_cert_locations() : [];
            $system = '';
            foreach ([ini_get('curl.cainfo') ?: '', $locations['default_cert_file'] ?? ''] as $file) {
                if ($file !== '' && is_readable($file)) {
                    $system = (string) @file_get_contents($file);
                    break;
                }
            }
            $options[CURLOPT_CAINFO_BLOB] = $system . "\n" . $extra;
        } else {
            $options[CURLOPT_CAINFO] = $this->caFile;
        }
        if (PHP_OS_FAMILY !== 'Windows' && function_exists('openssl_get_cert_locations')) {
            $dir = openssl_get_cert_locations()['default_cert_dir'] ?? '';
            if ($dir !== '' && is_dir($dir)) {
                $options[CURLOPT_CAPATH] = $dir;
            }
        }
    }
}

// --- client ----------------------------------------------------------------------------------------------------------

/**
 * The Wardfix client. One per request is the usual way in PHP.
 *
 * There is no heartbeat in PHP: call `check()` yourself when you want to know whether access still holds. The session is
 * closed when the request ends (a shutdown function), so it does not count against the customer's limit afterwards.
 */
final class Client
{
    private const SMALL = 4194304;     // bytes of an ordinary answer
    private const LARGE = 734003200;   // an answer that carries a payload
    private const STALL = 30;          // seconds a download may bring nothing
    private const SLOWEST = 16384;     // bytes a second a download must reach on average, after 10 minutes of grace
    private const NO_VERDICT = ['BUSY', 'INTERNAL_ERROR'];
    private const PASS_STAYS = ['BUSY', 'INTERNAL_ERROR', 'RATE_LIMITED', 'MAINTENANCE', 'UPDATE_REQUIRED', 'SESSION_LIMIT',
        'LIMIT_REACHED', 'INVALID_PARAMS', 'INVALID_REQUEST', 'UNKNOWN_METHOD', 'ALREADY_AUTHENTICATED', 'NOT_AUTHENTICATED'];
    private const MAY_BE_A_TYPO = ['INVALID_CREDENTIALS', 'BLOCKED', 'KEY_USED', 'KEY_EXPIRED', 'KEY_REQUIRED', 'USERNAME_TAKEN',
        'REGISTRATION_CLOSED'];

    /** @var array<int, \WeakReference<Client>> */
    private static array $open = [];
    private static bool $shutdownRegistered = false;
    private static ?\WeakMap $offers = null;

    public readonly string $platform;
    public readonly string $channel;
    /** As of the last answer. */
    public int $noticesWaiting = 0;
    /** ["version", "sequence", "security"] of the last `check`: a hint, not verified. */
    public ?array $latest = null;
    public ?SupportInfo $support = null;

    private string $server;
    private string $ownerId;
    private string $appId;
    /** @var array<string, string> */
    private array $keys;
    private string $releaseKey;
    private string $version;
    private float $timeout;
    private string $hwid;
    private ?string $clientHash;
    private Transport $http;
    private State $state;
    private ?\Closure $logger;
    private int $pid;
    private ?Session $sess = null;
    private ?Session $side = null;
    /** @var ?array{0: string, 1: string, 2?: string} */
    private ?array $creds = null;
    private bool $credsAccepted = false;
    private ?string $typedName = null;
    private ?int $serverTime = null;
    private ?int $latestSeen = null;
    private ?UserInfo $user = null;
    private ?AppInfo $app = null;
    private bool $offline = false;
    private ?\stdClass $heldFix = null;
    private ?\stdClass $pass = null;
    /** @var ?array{pass: string, sig: string, kid: string} */
    private ?array $passAnswer = null;

    /**
     * @param ?array $config      the dashboard's sdk-config.json as an array; null reads sdk-config.json next to the src folder
     * @param string $version     the version of YOUR program
     * @param float $timeout      seconds for one wait; a whole call gets three times that
     * @param ?string $fingerprint your own raw device fingerprint instead of the one of SPEC section 4
     * @param ?string $clientHash  hex SHA-256 of the program file; "auto" hashes the entry script, null sends none
     * @param ?string $platform    e.g. "linux-x64"; found out by itself if left out
     * @param ?string $channel     "stable" or "beta"; taken from the configuration if left out
     * @param ?string $stateDir    folder of the state file; "auto" is the usual place of the system, null keeps it in memory
     * @param ?string $proxy       "system" (http_proxy etc.), null for none, or the address of one
     * @param ?string $caFile      extra certificates (PEM) to trust, for a company network
     * @param ?callable $logger    fn(string $level, string $message): warnings of the SDK. They never contain secrets
     * @param ?Transport $transport @internal for tests
     */
    public function __construct(
        ?array $config = null,
        string $version = '1.0.0',
        float $timeout = 10,
        #[\SensitiveParameter] ?string $fingerprint = null,
        ?string $clientHash = 'auto',
        ?string $platform = null,
        ?string $channel = null,
        ?string $stateDir = 'auto',
        ?string $proxy = 'system',
        ?string $caFile = null,
        ?callable $logger = null,
        ?Transport $transport = null,
    ) {
        if (PHP_INT_SIZE < 8) {
            throw new SDKError('the Wardfix SDK needs 64-bit PHP: times, sizes and counters do not fit into 32 bits');
        }
        $missing = array_filter(['sodium', 'json', 'mbstring'], fn ($e) => !extension_loaded($e));
        if ($transport === null && !extension_loaded('curl')) {
            $missing[] = 'curl';
        }
        if ($missing) {
            throw new SDKError('the Wardfix SDK needs these PHP extensions: ' . implode(', ', $missing));
        }
        $config ??= self::loadConfig(dirname(__DIR__) . DIRECTORY_SEPARATOR . 'sdk-config.json');
        $override = trim((string) ($config['domain'] ?? ''));
        if ($override === '') {
            $override = trim((string) getenv('WARDFIX_DOMAIN'));
        }
        if ($override !== '') {
            $config['server_url'] = self::serverUrl($override);
        }
        try {
            if (!isset($config['server_url'], $config['owner_id'], $config['app_id'], $config['public_keys'])
                || !is_array($config['public_keys'])) {
                throw new BadInput('missing');
            }
            $this->server = rtrim(Json::text($config['server_url']), '/');
            $this->ownerId = Json::text($config['owner_id']);
            $this->appId = Json::text($config['app_id']);
            $this->keys = [];
            foreach ($config['public_keys'] as $k) {
                if (!is_array($k) || !isset($k['kid'], $k['key'])) {
                    throw new BadInput('key');
                }
                $this->keys[Json::text($k['kid'])] = Protocol::unb64u(Json::text($k['key']));
            }
        } catch (BadInput) {
            throw new SDKError('invalid config: server_url, owner_id, app_id and public_keys are required');
        }
        $protocol = $config['protocol'] ?? 1;
        if (!(is_int($protocol) || (is_string($protocol) && ctype_digit($protocol))) || (int) $protocol !== 1) {
            throw new SDKError('unsupported protocol version');
        }
        if (!$this->keys || array_filter($this->keys, fn ($v) => strlen($v) !== 32)) {
            throw new SDKError('invalid config: public_keys must contain Ed25519 keys');
        }
        try {
            $this->releaseKey = Protocol::unb64u((string) ($config['release_public_key'] ?? ''));
        } catch (BadInput) {
            $this->releaseKey = '?';
        }
        if (strlen($this->releaseKey) !== 0 && strlen($this->releaseKey) !== 32) {
            throw new SDKError('invalid config: release_public_key must be an Ed25519 public key');
        }
        try {
            $parts = Url::split($this->server);
        } catch (BadInput) {
            $parts = ['scheme' => '', 'host' => ''];
        }
        if ($parts['scheme'] !== 'https' && !($parts['scheme'] === 'http' && Url::isLocal($parts['host']))) {
            throw new SDKError('server_url must use https://');
        }
        if (!preg_match(Protocol::VERSION, $version)) {
            throw new SDKError('version may contain letters, digits, dots, plus and minus, at most 32 characters');
        }
        $this->platform = $platform ?? Device::platform();
        if (!preg_match(Protocol::PLATFORM, $this->platform)) {
            throw new SDKError('platform must be a name such as windows-x64');
        }
        $this->channel = ($channel !== null && $channel !== '') ? $channel : (string) (($config['channel'] ?? '') ?: 'stable');
        if ($this->channel !== 'stable' && $this->channel !== 'beta') {
            throw new SDKError('channel must be stable or beta');
        }
        $this->version = $version;
        $this->timeout = $timeout > 0 ? $timeout : 10;
        $this->logger = $logger === null ? null : \Closure::fromCallable($logger);
        $this->hwid = Protocol::computeHwid($this->appId, $fingerprint ?? Device::rawFingerprint());
        $this->clientHash = $clientHash === 'auto' ? self::defaultClientHash() : $clientHash;
        $this->http = $transport ?? new CurlTransport($proxy, $caFile);
        $this->pid = (int) getmypid();
        $this->state = new State($stateDir === 'auto' ? self::defaultStateFolder() : $stateDir, $this->appId, bin2hex($this->hwid));
        $this->loadPass();
        $this->noticeInstalledUpdate();
        self::$offers ??= new \WeakMap();
        self::$open[spl_object_id($this)] = \WeakReference::create($this);
        if (!self::$shutdownRegistered) {
            self::$shutdownRegistered = true;
            register_shutdown_function([self::class, 'endAll']);
        }
    }

    /** Build a client from the dashboard's sdk-config.json. Takes every named argument of the constructor. */
    public static function fromFile(string $path = 'sdk-config.json', mixed ...$options): self
    {
        return new self(self::loadConfig($path), ...$options);
    }

    public static function loadConfig(string $path): array
    {
        $text = @file_get_contents($path);
        if ($text === false) {
            throw new SDKError("cannot read $path");
        }
        $config = json_decode($text, true);
        if (!is_array($config) || array_is_list($config) && $config !== []) {
            throw new SDKError("$path must contain a JSON object");
        }
        return $config;
    }

    /** "license.example.com" -> "https://license.example.com"; plain http only on this computer. */
    private static function serverUrl(string $domain): string
    {
        $domain = rtrim(trim($domain), '/');
        if (str_contains($domain, '://')) {
            return $domain;
        }
        try {
            $local = Url::isLocal(Url::split('//' . $domain)['host']);
        } catch (BadInput) {
            $local = false;
        }
        return ($local ? 'http://' : 'https://') . $domain;
    }

    private static function defaultStateFolder(): ?string
    {
        $override = trim((string) getenv('WARDFIX_STATE_DIR'));
        if ($override !== '') {
            return $override;
        }
        $home = (string) (getenv('HOME') ?: (PHP_OS_FAMILY === 'Windows' ? getenv('USERPROFILE') : '') ?: '');
        $home = Files::isAbsolute($home) ? $home : '';
        if (PHP_OS_FAMILY === 'Windows') {
            $base = (string) getenv('LOCALAPPDATA') ?: ($home !== '' ? Files::join($home, 'AppData', 'Local') : '');
            return Files::isAbsolute($base) ? Files::join($base, 'Wardfix') : null;
        }
        if (PHP_OS_FAMILY === 'Darwin') {
            return $home !== '' ? Files::join($home, 'Library', 'Application Support', 'Wardfix') : null;
        }
        $base = (string) getenv('XDG_STATE_HOME');
        if (!Files::isAbsolute($base)) {
            $base = $home !== '' ? Files::join($home, '.local', 'state') : '';
        }
        return $base !== '' ? Files::join($base, 'wardfix') : null;
    }

    private static function defaultClientHash(): ?string
    {
        $main = get_included_files()[0] ?? '';
        if ($main === '' || !is_file($main)) {
            return null;
        }
        $hash = @hash_file('sha256', $main);
        return $hash === false ? null : $hash;
    }

    /** @internal The end of the request: sign out every client that is still signed in. */
    public static function endAll(): void
    {
        foreach (self::$open as $ref) {
            $client = $ref->get();
            if ($client !== null) {
                try {
                    $client->endSession();
                } catch (\Throwable) {
                    // the host program never suffers
                }
            }
        }
    }

    public function __destruct()
    {
        try {
            $this->endSession();
        } catch (\Throwable) {
        }
        unset(self::$open[spl_object_id($this)]);
    }

    public function __debugInfo(): array
    {
        return ['platform' => $this->platform, 'channel' => $this->channel, 'authenticated' => $this->authenticated(),
            'offline' => $this->offline, 'hwid' => $this->hwid()];
    }

    public function __serialize(): array
    {
        throw new SDKError('a Wardfix client cannot be serialized: make a new one in each request');
    }

    public function __clone()
    {
        throw new SDKError('a Wardfix client cannot be copied');
    }

    // -- properties --

    public function user(): ?UserInfo
    {
        return $this->user;
    }

    public function app(): ?AppInfo
    {
        return $this->app;
    }

    /** This device's ID as hex, the same value the dashboard shows. */
    public function hwid(): string
    {
        return bin2hex($this->hwid);
    }

    /** Unix time of the last signed answer, or null. Compare tier ends with this, not with the clock of the computer. */
    public function serverTime(): ?int
    {
        return $this->serverTime;
    }

    /** Somebody is signed in, or the offline pass stands in for that. */
    public function authenticated(): bool
    {
        return $this->user !== null && ($this->sess !== null || $this->offline);
    }

    /** True while the program runs on its offline pass. */
    public function offline(): bool
    {
        return $this->offline;
    }

    /** Why the state file could not be read or written the last time, or "". The program works all the same. */
    public function stateError(): string
    {
        return $this->state->error;
    }

    // -- transport --

    private function warn(string $level, string $message): void
    {
        if ($this->logger !== null) {
            try {
                ($this->logger)($level, $message);
            } catch (\Throwable) {
            }
        }
    }

    /** @return array{0: int, 1: string} */
    private function post(string $path, string $data, string $contentType, int $limit = self::SMALL, ?float $total = null): array
    {
        return $this->http->post($this->server . $path, $data, $contentType, $limit, $this->timeout, $total ?? 3 * $this->timeout);
    }

    /** After a fork the copy forgets all sessions: two processes would use the same nonces. */
    private function forkCheck(): void
    {
        $pid = (int) getmypid();
        if ($pid !== $this->pid) {
            $this->pid = $pid;
            $this->side = null;
            $this->destroy();
        }
    }

    private function destroy(): void
    {
        $this->sess = null;
        $this->user = null;
        $this->offline = false;
    }

    // -- handshake --

    /** Run the signed handshake and open a session. Sign-ins do this on demand. */
    public function init(): AppInfo
    {
        $this->forkCheck();
        $this->destroy();
        $this->open();
        return $this->app;
    }

    private function open(): void
    {
        $this->sess = null;
        $this->sess = $this->handshake(false);
    }

    private function handshake(bool $update): Session
    {
        $private = random_bytes(32);
        $clientNonce = random_bytes(32);
        $request = ['v' => 1, 'owner_id' => $this->ownerId, 'app_id' => $this->appId, 'version' => $this->version,
            'hwid' => Protocol::b64u($this->hwid), 'client_pub' => Protocol::b64u(sodium_crypto_scalarmult_base($private)),
            'client_nonce' => Protocol::b64u($clientNonce), 'kids' => array_slice(array_map('strval', array_keys($this->keys)), 0, 16)];
        if ($update) {
            $request['update'] = true;
        }
        [$status, $content] = $this->post('/api/v1/init', Json::encode($request), 'application/json');
        if ($status !== 200) {
            throw new NetworkError("init failed with HTTP $status");
        }
        [$sess, $data] = Protocol::finishHandshake($content, $this->keys, $this->ownerId, $this->appId, $this->version, $this->hwid,
            $private, $clientNonce);
        sodium_memzero($private);
        if ($sess === null) {
            self::raiseFor($data);
        }
        $app = $data->app;
        $field = fn (string $n) => is_scalar(Json::get($app, $n)) ? Json::text(Json::get($app, $n)) : '';
        $this->app = new AppInfo($field('name'), $field('status'), $field('latest_version'), $field('min_version'),
            $field('download_url'), $field('message'));
        $this->sawServerTime(Json::get($data, 'server_time'));
        return $sess;
    }

    private static function raiseFor(\stdClass $data): never
    {
        $code = Json::get($data, 'code');
        $code = is_string($code) ? $code : 'ERROR';
        $message = Json::get($data, 'message');
        $message = is_string($message) ? $message : '';
        $extra = Json::get($data, 'data');
        $extra = $extra instanceof \stdClass ? $extra : $data;
        if ($code === 'RATE_LIMITED' || $code === 'BLOCKED') {
            $wait = Json::get($extra, 'retry_after');
            throw new RateLimitedError($message, Json::isInt($wait, 0, Protocol::MAX_TIME) ? $wait : 0, $code);
        }
        if ($code === 'UPDATE_REQUIRED') {
            $url = Json::get($extra, 'download_url');
            throw new UpdateRequiredError($message, is_string($url) ? $url : '');
        }
        if ($code === 'MAINTENANCE') {
            throw new MaintenanceError($message);
        }
        throw new AuthError($code, $message, $extra);
    }

    // -- RPC (SPEC section 7) --

    /** One call on `$sess`. SessionExpiredError and IntegrityError mean that this session must not be used again. */
    private function exchange(Session $sess, string $method, array $params, ?float $total = null): \stdClass
    {
        $counter = ++$sess->counter; // grows for every request, also after an error: it is the nonce
        $frame = Protocol::encodeRequest($sess->kC2s, $sess->id, $counter, Json::encode(['m' => $method, 'p' => (object) $params]));
        if ($method === 'payload.get') {
            [$status, $content] = $this->post('/api/v1/rpc', $frame, 'application/octet-stream', self::LARGE, max(600, 3 * $this->timeout));
        } else {
            [$status, $content] = $this->post('/api/v1/rpc', $frame, 'application/octet-stream', self::SMALL, $total);
        }
        if ($status === 401 || $status === 409) {
            throw new SessionExpiredError("session rejected (HTTP $status)");
        }
        if ($status === 400) {
            throw new IntegrityError('server rejected the request frame (tampered in transit?)');
        }
        if ($status !== 200) {
            throw new NetworkError("rpc failed with HTTP $status");
        }
        $plain = Protocol::decodeResponse($content, $sess->kS2c, $sess->pub, $sess->id, $counter);
        try {
            $result = Json::object($plain);
        } catch (BadInput) {
            throw new IntegrityError('malformed response');
        }
        if (!Json::has($result, 'ok')) {
            throw new IntegrityError('malformed response');
        }
        return $result;
    }

    private function rpcOnce(string $method, array $params, ?float $total = null): \stdClass
    {
        $this->forkCheck();
        if ($this->sess === null) {
            throw new SessionExpiredError('no session: call init() first');
        }
        try {
            return $this->exchange($this->sess, $method, $params, $total);
        } catch (SessionExpiredError | IntegrityError $e) {
            $this->destroy();
            throw $e;
        }
    }

    private function dataOf(\stdClass $result): \stdClass
    {
        $data = Json::get($result, 'data');
        $data = $data instanceof \stdClass ? $data : new \stdClass();
        if (Json::get($result, 'ok') !== true) {
            $refusal = new \stdClass();
            $refusal->code = Json::get($result, 'code');
            $refusal->message = Json::get($result, 'message');
            $refusal->data = $data;
            self::raiseFor($refusal);
        }
        return $data;
    }

    private function rpc(string $method, array $params = [], bool $retry = true): \stdClass
    {
        $this->forkCheck();
        if ($this->creds !== null && $this->sess !== null && !$this->sess->signedIn) {
            $this->sess = null; // a sign-in did not come to an end in it, so for this call it is worth nothing
        }
        try {
            $result = $this->rpcOnce($method, $params);
        } catch (SessionExpiredError $e) {
            if (!$retry || $this->creds === null) {
                throw $e;
            }
            $this->reauthenticate();
            $result = $this->rpcOnce($method, $params);
        }
        return $this->dataOf($result);
    }

    private function signInCall(): array
    {
        $creds = $this->creds;
        return $creds[0] === 'login' ? ['login', ['username' => $creds[1], 'password' => $creds[2]]] : ['license', ['key' => $creds[1]]];
    }

    private function reauthenticate(): void
    {
        $creds = $this->creds;
        $typed = !$this->credsAccepted;
        $this->sess = null;
        if (!$this->offline) {
            $this->user = null;
        }
        [$method, $params] = $this->signInCall();
        try {
            $this->signIn($method, $params, $creds, $typed);
        } catch (NetworkError $e) {
            throw $e; // whoever was offline before still is: nothing new was learned
        } catch (SDKError $e) {
            $code = $e instanceof AuthError ? $e->code : '';
            if (!in_array($code, ['BUSY', 'INTERNAL_ERROR', 'RATE_LIMITED'], true)) {
                $this->destroy();
            }
            throw $e;
        }
    }

    /** One sign-in at the server. `$typed`: a person just entered these details, so they may be wrong. */
    private function signIn(string $method, array $params, array $creds, bool $typed): void
    {
        $params['platform'] = $this->platform;
        if ($this->clientHash) {
            $params['client_hash'] = $this->clientHash;
        }
        try {
            if ($this->sess === null) {
                $this->open();
            }
            try {
                $data = $this->dataOf($this->rpcOnce($method, $params));
            } catch (SessionExpiredError $e) {
                // The server drops a session without sign-in after 60 s, e.g. while the user looks for the key.
                if (!$typed) {
                    throw $e;
                }
                $this->open();
                $data = $this->dataOf($this->rpcOnce($method, $params));
            }
        } catch (NetworkError $e) {
            $this->sess = null; // the server may have signed the user in and only the answer was lost
            throw $e;
        } catch (AuthError $e) {
            $this->refused($e, $typed);
            throw $e;
        }
        $this->sess->signedIn = true;
        $this->absorb($data);
        $this->creds = $creds;
        $this->credsAccepted = true;
    }

    private function auth(string $method, array $params, array $creds): UserInfo
    {
        $this->forkCheck();
        foreach ($params as $value) {
            if (is_string($value) && !mb_check_encoding($value, 'UTF-8')) {
                throw new SDKError('user name, password and key must be UTF-8 text');
            }
        }
        if ($this->offline || $this->sess === null) {
            $this->destroy(); // somebody new may be signing in
        }
        $before = $this->typedName;
        $this->typedName = $creds[0] === 'login' ? $creds[1] : null;
        try {
            $this->signIn($method, $params, $creds, true);
        } catch (NetworkError | AuthError $e) {
            // A new account needs the server. Everybody else may go on with the pass, and only when nobody answered.
            if ($method === 'register' || !$this->continueOffline($e)) {
                $this->typedName = $before; // whoever was signed in still is
                throw $e;
            }
            $this->creds = $creds;
            $this->credsAccepted = false; // tried again at the next check
        }
        $user = $this->user;
        if (!$this->offline) {
            $this->sendReport();
        }
        return $user;
    }

    // -- what an answer changes --

    private function sawServerTime(mixed $value): void
    {
        if (Json::isInt($value, 1, Protocol::MAX_TIME)) {
            $this->serverTime = $value;
            $this->latestSeen = $value; // signed and fresh, so it also puts right a clock that once ran ahead
        }
    }

    /** Take over the answer to a successful sign-in or `check`. */
    private function absorb(\stdClass $data): void
    {
        try {
            $user = UserInfo::fromJson(Json::get($data, 'user'));
        } catch (BadInput | \TypeError) {
            $this->destroy();
            throw new IntegrityError('malformed answer');
        }
        $this->user = $user;
        $this->offline = false;
        $this->heldFix = null;
        $this->sawServerTime(Json::get($data, 'server_time'));
        if (Json::has($data, 'latest')) {
            $latest = $data->latest;
            $this->latest = $latest instanceof \stdClass ? ['version' => Json::get($latest, 'version'),
                'sequence' => Json::get($latest, 'sequence'), 'security' => Json::get($latest, 'security')] : null;
        }
        $this->absorbInstallation($data);
        [$reason, $doc] = Protocol::openPass(Json::get($data, 'offline_pass'), $this->keys, $this->appId, $this->hwid());
        $this->pass = $doc;
        $this->passAnswer = $doc ? ['pass' => $data->offline_pass->pass, 'sig' => $data->offline_pass->sig,
            'kid' => $data->offline_pass->kid] : null;
        if ($doc) {
            $this->sawServerTime(max($doc->issued_at, $this->serverTime ?? 0));
        } elseif ($reason !== 'no_pass') {
            $this->warn('warning', "the server sent an offline pass that cannot be used: $reason");
        }
        $this->savePass();
    }

    private function absorbInstallation(\stdClass $data): void
    {
        $inst = Json::get($data, 'installation');
        $id = Json::get($inst, 'id');
        $token = Json::get($inst, 'token');
        $waiting = Json::get($data, 'notices');
        $this->noticesWaiting = Json::isInt($waiting, 0, 2147483648) ? $waiting : 0;
        if (is_string($id) && is_string($token) && mb_strlen($id) <= 120 && mb_strlen($token) <= 120) {
            $value = ['id' => $id, 'token' => $token];
            if ($value !== ($this->state->data['installation'] ?? null)) {
                $this->state->change(function (array &$d) use ($value) {
                    $d['installation'] = $value;
                });
            }
        }
    }

    /** The real server said no. A pass must not outlive that, unless the answer was about something else. */
    private function refused(AuthError $e, bool $typed): void
    {
        if ($e->handled) {
            return;
        }
        $e->handled = true;
        if ($e->code === 'SUBSCRIPTION_EXPIRED' && $e->raw !== null) {
            $fix = Json::get($e->raw, 'security_release');
            $this->heldFix = $fix instanceof \stdClass ? $fix : null;
            $this->absorbInstallation($e->raw);
        }
        if (!in_array($e->code, self::PASS_STAYS, true) && !($typed && in_array($e->code, self::MAY_BE_A_TYPO, true))) {
            $this->dropPass();
        }
        // The installation token and a download link have no place in an exception that a program may log.
        unset($e->data['installation'], $e->data['security_release']);
        if ($e->raw !== null) {
            $raw = clone $e->raw;
            unset($raw->installation, $raw->security_release);
            $e->raw = $raw;
        }
    }

    // -- offline (SPEC section 9) --

    private function loadPass(): void
    {
        $this->latestSeen = $this->state->data['latest_seen'] ?? null;
        $answer = $this->state->data['offline_pass'] ?? null;
        [, $this->pass] = Protocol::openPass($answer, $this->keys, $this->appId, $this->hwid());
        $this->passAnswer = $this->pass ? $answer : null;
    }

    /** Every check brings a new pass. The disk gets one an hour, or when something else than the dates changed. */
    private function savePass(bool $always = false): void
    {
        $stored = $this->state->data;
        $old = $stored['offline_pass'] ?? null;
        if ($this->passAnswer === null) {
            if ($old !== null) {
                $this->dropPass();
            }
            return;
        }
        $answer = $this->passAnswer;
        $seen = $this->latestSeen;
        if (!$always && $old !== null) {
            [, $doc] = Protocol::openPass($old, $this->keys, $this->appId, $this->hwid());
            $rest = function (\stdClass $d): array {
                $a = (array) Json::toArray($d);
                unset($a['issued_at'], $a['valid_until']);
                return $a;
            };
            if ($doc && $rest($doc) == $rest($this->pass) && $this->pass->issued_at - $doc->issued_at >= 0
                && $this->pass->issued_at - $doc->issued_at < 3600 && $doc->valid_until <= $this->pass->valid_until
                && ($stored['latest_seen'] ?? 0) <= ($seen ?? 0)) {
                return;
            }
        }
        if ($old !== $answer || ($stored['latest_seen'] ?? null) !== $seen) {
            $this->state->change(function (array &$d) use ($answer, $seen) {
                $d['offline_pass'] = $answer;
                if ($seen === null) {
                    unset($d['latest_seen']);
                } else {
                    $d['latest_seen'] = $seen;
                }
            });
        }
    }

    private function dropPass(): void
    {
        $this->pass = null;
        $this->passAnswer = null;
        if (isset($this->state->data['offline_pass'])) {
            $this->state->change(function (array &$d) {
                unset($d['offline_pass']);
            });
        }
    }

    /** Whether this program could go on without a connection, and for how long. Asks nobody. */
    public function offlineStatus(): OfflineStatus
    {
        if ($this->pass === null) {
            return new OfflineStatus(false, 'no_pass', null, 0, 0);
        }
        $now = Clock::now();
        $until = $this->pass->valid_until;
        [$reason, $level] = Protocol::judgePass($this->pass, $now, $this->latestSeen);
        return new OfflineStatus($reason === 'valid', $reason, $until, $reason === 'valid' ? $until - $now : 0, $level);
    }

    /** After `$e`, go on with the offline pass if there is one. False: `$e` stands. */
    private function continueOffline(SDKError $e): bool
    {
        if (!$e instanceof NetworkError && !($e instanceof AuthError && in_array($e->code, self::NO_VERDICT, true))) {
            return false;
        }
        $status = $this->offlineStatus();
        if ($e instanceof NetworkError) {
            $e->offline = $status->usable ? '' : $status->reason;
        }
        $doc = $this->pass;
        // The name can be compared here. A password or a key cannot be checked without the server.
        if (!$status->usable || $doc === null
            || ($this->typedName !== null && mb_strtolower($this->typedName, 'UTF-8') !== mb_strtolower($doc->user, 'UTF-8'))) {
            if ($e instanceof NetworkError && $status->usable) {
                $e->offline = 'other_user';
            }
            return false;
        }
        $now = Clock::now();
        $tiers = array_map(fn ($t) => new TierInfo($t->name, $t->level, $t->expires_at,
            $t->expires_at === null || $t->expires_at > $now), $doc->tiers);
        $this->user = new UserInfo($doc->user, $status->level, $tiers, null, null, true);
        $this->offline = true;
        if ($now > ($this->latestSeen ?? 0)) {
            $this->latestSeen = $now;
            if ($now - ($this->state->data['latest_seen'] ?? 0) >= Protocol::CLOCK_TOLERANCE) {
                $this->state->change(function (array &$d) use ($now) {
                    $d['latest_seen'] = $now;
                });
            }
        }
        return true;
    }

    /** Remove the offline pass, the installation token and the waiting report from this computer. */
    public function forget(): void
    {
        $this->pass = null;
        $this->passAnswer = null;
        $this->state->change(function (array &$d) {
            unset($d['offline_pass'], $d['installation'], $d['report']);
        });
    }

    // -- public API --

    /** Create an account. `$key` is needed in the key mode of the product. */
    public function register(string $username, #[\SensitiveParameter] string $password, #[\SensitiveParameter] ?string $key = null): UserInfo
    {
        $params = ['username' => $username, 'password' => $password];
        if ($key !== null && $key !== '') {
            $params['key'] = $key;
        }
        return $this->auth('register', $params, ['login', $username, $password]);
    }

    /** Sign in. Without a connection the offline pass of the same account stands in; the password cannot be checked then. */
    public function login(string $username, #[\SensitiveParameter] string $password): UserInfo
    {
        return $this->auth('login', ['username' => $username, 'password' => $password], ['login', $username, $password]);
    }

    /** Sign in with a license key alone. Without a connection the offline pass of this device stands in. */
    public function license(#[\SensitiveParameter] string $key): UserInfo
    {
        return $this->auth('license', ['key' => $key], ['license', $key]);
    }

    /** Add another key's tier and time to the user who is signed in. */
    public function redeem(#[\SensitiveParameter] string $key): UserInfo
    {
        $data = $this->rpc('redeem', ['key' => $key]);
        try {
            $this->user = UserInfo::fromJson(Json::get($data, 'user'));
        } catch (BadInput | \TypeError) {
            throw new IntegrityError('malformed answer');
        }
        return $this->user;
    }

    /** Check access now. PHP has no heartbeat: call this yourself, e.g. once per request. */
    public function check(): UserInfo
    {
        try {
            $this->absorb($this->rpc('check', ['platform' => $this->platform]));
        } catch (NetworkError | AuthError $e) {
            if ($e instanceof AuthError) {
                $this->refused($e, false);
            }
            if ($this->creds === null || !$this->continueOffline($e)) {
                throw $e;
            }
        }
        return $this->user;
    }

    public function getVar(string $name): string
    {
        $value = Json::get($this->rpc('var.get', ['name' => $name]), 'value');
        return is_scalar($value) ? Json::text($value) : '';
    }

    public function getUserVar(string $name): string
    {
        $value = Json::get($this->rpc('uservar.get', ['name' => $name]), 'value');
        return is_scalar($value) ? Json::text($value) : '';
    }

    public function setUserVar(string $name, string $value): void
    {
        $this->rpc('uservar.set', ['name' => $name, 'value' => $value]);
    }

    /**
     * A protected file, decrypted, in memory. It is protected on its way but NOT signed with your release key: whoever
     * controls the server can change it. Never run it as code (no eval, no include) unless you trust the server with that.
     */
    public function getPayload(string $name): string
    {
        $data = Json::get($this->rpc('payload.get', ['name' => $name]), 'data');
        $bytes = is_string($data) ? base64_decode($data, true) : false;
        if ($bytes === false) {
            throw new IntegrityError('malformed payload');
        }
        return $bytes;
    }

    /** Call one of your proxy endpoints through the server. */
    public function call(string $name, array $params = []): ProxyResponse
    {
        $data = $this->rpc('proxy.call', ['name' => $name, 'params' => (object) $params]);
        $body = Json::get($data, 'body') ?? '';
        $bytes = is_string($body) ? base64_decode($body, true) : false;
        if ($bytes === false) {
            throw new IntegrityError('malformed proxy response');
        }
        $status = Json::get($data, 'status');
        $type = Json::get($data, 'content_type');
        return new ProxyResponse(is_int($status) ? $status : 0, is_string($type) ? $type : '', $bytes);
    }

    /** One line (at most 256 characters) in the event log of the product. */
    public function log(string $message): void
    {
        $this->rpc('log', ['message' => mb_substr(mb_scrub($message, 'UTF-8'), 0, 256, 'UTF-8')]);
    }

    /** Ban this user and device for good, if the product allows it. There is no undo from the program. */
    public function selfban(string $reason = ''): void
    {
        $this->rpc('selfban', ['reason' => mb_substr(mb_scrub($reason, 'UTF-8'), 0, 256, 'UTF-8')], false);
        $this->dropPass();
        $this->destroy();
        $this->creds = null;
    }

    /** End the session now. The offline pass stays; call `forget()` as well when a person signs out for good. */
    public function logout(): void
    {
        try {
            if ($this->sess !== null && $this->sess->signedIn) {
                $this->rpc('logout', [], false);
            }
        } finally {
            $this->destroy();
            $this->creds = null;
        }
    }

    /** Best-effort sign-out that never raises and does not wait long. */
    private function endSession(): void
    {
        if ((int) getmypid() !== $this->pid) {
            $this->forkCheck(); // the session belongs to the parent process
            return;
        }
        $limit = $this->timeout;
        try {
            if ($this->sess !== null && $this->sess->signedIn && $this->user !== null) {
                $this->savePass(true);
                $this->timeout = min($this->timeout, 3);
                $this->rpcOnce('logout', [], 4);
            }
        } catch (SDKError) {
        } finally {
            $this->timeout = $limit;
            $this->destroy();
        }
    }

    /** Sign out if needed. Called by itself at the end of the request. */
    public function close(): void
    {
        $this->endSession();
        $this->side = null;
        $this->creds = null;
    }

    // -- updates and notices: also without a sign-in --

    /** A call that also works before a sign-in: the signed-in session if there is one, otherwise a side session. */
    private function openCall(string $method, array $params): \stdClass
    {
        $this->forkCheck();
        if ($this->sess !== null && $this->user !== null && !$this->offline) {
            try {
                return $this->dataOf($this->rpcOnce($method, $params));
            } catch (SessionExpiredError) {
                // the next check signs in again; this call goes on without
            }
        }
        $token = $this->state->data['installation']['token'] ?? null;
        if ($token) {
            $params['installation'] = $token;
        }
        $result = null;
        foreach ([false, true] as $fresh) {
            if ($fresh || $this->side === null || Clock::mono() - $this->side->opened > 50) { // it lives for 60 s
                $this->side = null;
                $this->side = $this->handshake(true);
            }
            try {
                $result = $this->exchange($this->side, $method, $params);
                break;
            } catch (SessionExpiredError | IntegrityError $e) {
                $this->side = null;
                if ($fresh || $e instanceof IntegrityError) {
                    throw $e;
                }
            }
        }
        if (Json::get($result, 'code') === 'INSTALLATION_UNKNOWN') {
            $this->state->change(function (array &$d) {
                unset($d['installation']);
            });
        }
        return $this->dataOf($result);
    }

    /** The whole check of one release, with the clock and the numbers of this moment. */
    private function judge(mixed $offer, mixed $changes): array
    {
        $known = $this->state->data['key_changes'] ?? [];
        [$current, $keep] = Protocol::currentReleaseKey($this->appId, $this->releaseKey, $known, $changes);
        if ($keep != $known) { // kept before the release is looked at: it is often still signed with the old key
            $this->state->change(function (array &$d) use ($keep) {
                $d['key_changes'] = $keep;
            });
        }
        if ($offer === null) {
            return ['none', null];
        }
        [$result, $m] = Protocol::checkRelease($offer, $current, $this->appId, $this->platform, $this->channel, $this->version,
            $this->state->data['installed_sequence'] ?? 0, max(Clock::now(), $this->serverTime ?? 0),
            $this->state->data['installed_version'] ?? '');
        if ($result === 'current') {
            $this->rememberInstalled($m->sequence, $m->version);
        }
        return [$result, $m];
    }

    private function rememberInstalled(int $sequence, string $version = ''): void
    {
        $d = $this->state->data;
        if ($sequence > ($d['installed_sequence'] ?? 0)
            || Protocol::newerVersion($d['installed_version'] ?? '', $version) !== ($d['installed_version'] ?? null)) {
            $this->state->change(function (array &$d) use ($sequence, $version) {
                Protocol::markInstalled($d, $sequence, $version);
            });
        }
    }

    /**
     * The newest release for this computer if it is newer than this program, otherwise null. Works without a sign-in.
     * `$key` is a license key somebody typed in. UpdateError when an update cannot be trusted: that is NOT "no update".
     */
    public function checkUpdate(#[\SensitiveParameter] ?string $key = null): ?Update
    {
        $params = ['platform' => $this->platform, 'channel' => $this->channel];
        if ($key !== null && $key !== '') {
            $params['key'] = $key;
        }
        $data = $this->openCall('release.latest', $params);
        $this->sawServerTime(Json::get($data, 'server_time'));
        $support = Json::get($data, 'support');
        if ($support instanceof \stdClass) {
            $ends = Json::get($support, 'ends_at');
            $this->support = new SupportInfo(Json::isInt($ends, 0, Protocol::MAX_TIME) ? $ends : null, Json::get($support, 'ended') === true);
        }
        $offer = Json::get($data, 'release');
        $changes = Json::has($data, 'key_changes') ? $data->key_changes : [];
        [$result, $m] = $this->judge($offer, $changes);
        $held = $this->heldFix;
        if ($held !== null && $result !== 'current' && !($offer instanceof \stdClass && Json::truthy(Json::get($offer, 'download')))) {
            // The license ran out and the newest release is not free. The refused sign-in named a security fix that is.
            [$heldResult, $heldManifest] = $this->judge($held, $changes);
            if ($heldResult === 'update') {
                [$offer, $result, $m] = [$held, $heldResult, $heldManifest];
            }
        }
        $this->sendReport();
        return $result === 'update' ? $this->asUpdate($offer, $m) : null;
    }

    private function asUpdate(\stdClass $offer, \stdClass $m): Update
    {
        $published = Json::get($offer, 'published_at');
        $refused = Json::get($offer, 'download') instanceof \stdClass ? ''
            : (Json::get($offer, 'download_refused') === 'LICENSE_EXPIRED' ? 'LICENSE_EXPIRED' : 'LOGIN_REQUIRED');
        $id = Json::get($offer, 'id');
        $update = new Update(is_scalar($id) ? Json::text($id) : '', $m->version, $m->sequence, $m->channel, $m->security, $m->file_name,
            $m->size, $m->sha256, $m->expires_at, Protocol::plain(Json::get($offer, 'notes')),
            Json::isInt($published, 0, Protocol::MAX_TIME) ? $published : null, $refused);
        self::$offers[$update] = $offer; // holds the download link, which is private: not inside the Update
        return $update;
    }

    private function offerOf(Update $update): \stdClass
    {
        $offer = self::$offers[$update] ?? null;
        if (!$offer instanceof \stdClass) {
            throw new UpdateError('BAD_RELEASE');
        }
        return $offer;
    }

    /**
     * Fetch the file, check size and SHA-256, and return its path. It does not run, install or unpack anything.
     * `$progress(int $done, int $total)` is called now and then; an exception from it stops the download and reaches you.
     */
    public function downloadUpdate(Update $update, ?string $folder = null, ?callable $progress = null): string
    {
        [, $m] = $this->judge($this->offerOf($update), []);
        if ($update->downloadRefused !== '') {
            throw new UpdateError($update->downloadRefused);
        }
        if ($folder === null || $folder === '') {
            if ($this->state->folder !== null) {
                $folder = Files::join($this->state->folder, 'downloads');
            } else {
                $folder = Files::join(sys_get_temp_dir(), 'wardfix-' . bin2hex(random_bytes(8)));
            }
        }
        if (!Files::isAbsolute($folder)) {
            $folder = Files::join((string) getcwd(), $folder);
        }
        $name = $m->sequence . '-' . substr($m->sha256, 0, 16);
        $final = Files::join($folder, $name, $m->file_name);
        $part = Files::join($folder, $name . '.part');
        try {
            Files::makeFolder($folder);
            $lock = new FileLock(Files::join($folder, 'wardfix-download.lock'), 0);
            try {
                if (!$lock->held) {
                    throw new UpdateError('DOWNLOAD_BUSY');
                }
                if (Protocol::fileProblem($final, $m->size, $m->sha256) !== null) {
                    Files::delete($final);
                    $this->fetch($update, $m, $part, $progress);
                    Files::makeFolder(dirname($final));
                    if (!Files::patiently(fn () => @rename($part, $final))) {
                        throw new DiskProblem(false);
                    }
                }
                self::tidy($folder, $name);
            } finally {
                $lock->release();
            }
        } catch (UpdateError $e) {
            if ($e->code === 'WRONG_SIZE' || $e->code === 'WRONG_HASH') {
                $this->report($update->id, 'failed', $e->code);
            }
            throw $e;
        } catch (DiskProblem $e) {
            throw new UpdateError($e->full ? 'DISK_FULL' : 'CANNOT_WRITE');
        }
        $this->state->change(function (array &$d) use ($update, $m) {
            $d['update'] = ['release_id' => $update->id, 'version' => $m->version, 'sequence' => $m->sequence];
        });
        $this->report($update->id, 'downloaded', '');
        return $final;
    }

    /** Remove what earlier updates left behind. Only names this SDK makes. */
    private static function tidy(string $folder, string $keep): void
    {
        foreach (@scandir($folder) ?: [] as $name) {
            if (preg_match('/\A[0-9]{1,10}-[0-9a-f]{16}(\.part)?\z/', $name) && str_replace('.part', '', $name) !== $keep) {
                $path = Files::join($folder, $name);
                str_ends_with($name, '.part') ? Files::delete($path) : Files::removeTree($path);
            }
        }
    }

    /** Bring `$part` to the signed size and content, or raise and leave at most a piece that can be continued. */
    private function fetch(Update $update, \stdClass $m, string $part, ?callable $progress): void
    {
        $refreshed = false;
        while (true) {
            $have = Files::size($part);
            if ($have > $m->size) {
                Files::delete($part);
                $have = 0;
            }
            try {
                if ($have < $m->size) {
                    $this->stream($this->offerOf($update), $m, $part, $have, $progress);
                }
            } catch (UpdateError $e) {
                if ($e->code !== 'LINK_EXPIRED' || $refreshed) {
                    throw $e;
                }
                $refreshed = true;
                $this->refreshLink($update, $m);
                continue;
            }
            $problem = Protocol::fileProblem($part, $m->size, $m->sha256);
            if ($problem === null) {
                return;
            }
            Files::delete($part);
            if (!$have) {
                throw new UpdateError($problem);
            }
            // The piece from an earlier attempt was bad. Once more from the start; then the answer counts.
        }
    }

    private function refreshLink(Update $update, \stdClass $m): void
    {
        $fresh = $this->checkUpdate();
        if ($fresh === null || $fresh->sha256 !== $m->sha256 || !$fresh->canDownload()) {
            throw new UpdateError('LINK_EXPIRED');
        }
        self::$offers[$update] = self::$offers[$fresh];
    }

    private function stream(\stdClass $offer, \stdClass $m, string $part, int $have, ?callable $progress): void
    {
        $size = $m->size;
        $download = Json::get($offer, 'download');
        [$url, $own] = Protocol::downloadAddress($this->server, Json::get($download, 'url'));
        $headers = $have ? ["Range: bytes=$have-"] : [];
        $fh = null;
        $over = false;
        $giveUp = 0.0;
        try {
            for ($hop = 0; ; $hop++) {
                if ($hop > 5) {
                    throw new UpdateError('BAD_LINK');
                }
                $location = null;
                $this->http->get($url, $headers, $this->timeout, self::STALL,
                    function (int $status, array $head) use (&$location, &$have, &$fh, &$giveUp, $part, $size) {
                        if (in_array($status, [301, 302, 303, 307, 308], true)) {
                            $location = $head['location'] ?? '';
                            return false;
                        }
                        if ($status === 206) {
                            $span = preg_match('/\Abytes ([0-9]{1,18})-[0-9]{1,18}\/([0-9]{1,18})\z/', $head['content-range'] ?? '', $s);
                            if (!$have || !$span || (int) $s[1] !== $have || (int) $s[2] !== $size) {
                                Files::delete($part);
                                throw new NetworkError('the server sent another part of the file');
                            }
                        } elseif ($status === 200) {
                            $have = 0;
                        } elseif ($status === 416) {
                            Files::delete($part);
                            throw new NetworkError('the download cannot be continued; try again');
                        } elseif ($status === 404 || $status === 410) {
                            throw new UpdateError('LINK_EXPIRED');
                        } elseif ($status === 429) {
                            $wait = $head['retry-after'] ?? '';
                            throw new RateLimitedError('Too many downloads. Try again later.',
                                preg_match('/\A[0-9]{1,9}\z/', $wait) ? (int) $wait : 0);
                        } else {
                            throw new NetworkError("download failed with HTTP $status");
                        }
                        $length = $head['content-length'] ?? '';
                        if (preg_match('/\A[0-9]{1,18}\z/', $length) && $have + (int) $length !== $size) {
                            Files::delete($part);
                            throw new UpdateError('WRONG_SIZE');
                        }
                        $free = @disk_free_space(dirname($part));
                        if ($free !== false && $free < $size - $have) {
                            throw new UpdateError('DISK_FULL');
                        }
                        if (!$have) {
                            Files::delete($part);
                        }
                        $fh = @fopen($part, $have ? 'ab' : 'xb');
                        if ($fh === false) {
                            $fh = null;
                            throw new DiskProblem(false);
                        }
                        @chmod($part, 0600);
                        $giveUp = Clock::mono() + 600 + ($size - $have) / self::SLOWEST;
                        return true;
                    },
                    function (string $block) use (&$have, &$fh, &$over, &$giveUp, $part, $size, $progress) {
                        $have += strlen($block);
                        if ($have > $size) {
                            $over = true;
                            return false;
                        }
                        if (@fwrite($fh, $block) !== strlen($block)) {
                            $free = @disk_free_space(dirname($part));
                            throw new DiskProblem($free !== false && $free < strlen($block) + 65536);
                        }
                        if ($progress !== null) {
                            $progress($have, $size);
                        }
                        if (Clock::mono() > $giveUp) {
                            throw new UpdateError('DOWNLOAD_TOO_SLOW');
                        }
                        return true;
                    });
                if ($location === null) {
                    break;
                }
                if ($own) {
                    throw new UpdateError('BAD_LINK'); // the license server sends the file itself
                }
                // Other servers may send us on, also to another host: no secret goes along, and the signature decides.
                $url = Protocol::externalAddress($this->server, Url::join($url, $location));
            }
            if ($fh === null) {
                throw new NetworkError('the download brought nothing');
            }
            $flushed = @fflush($fh) && @fsync($fh);
            @fclose($fh);
            $fh = null;
            if (!$flushed) {
                throw new DiskProblem(false);
            }
            if ($over) {
                Files::delete($part);
                throw new UpdateError('WRONG_SIZE');
            }
            if ($have < $size) {
                throw new NetworkError('the download was cut short');
            }
        } catch (DiskProblem $e) {
            if ($fh !== null) {
                @fclose($fh);
                $fh = null;
            }
            if ($e->full) {
                Files::delete($part);
            }
            throw $e;
        } finally {
            if ($fh !== null) {
                @fclose($fh); // the piece stays and can be continued
            }
        }
    }

    /** Check a downloaded file again, right before you start it. UpdateError when it is not the signed one. */
    public function verifyFile(string $path, Update $update): void
    {
        [, $m] = $this->judge($this->offerOf($update), []);
        $problem = Protocol::fileProblem($path, $m->size, $m->sha256);
        if ($problem !== null) {
            throw new UpdateError($problem);
        }
    }

    /**
     * Tell the company what became of an update: "downloaded", "installed" or "failed". `$detail`: short, no personal data.
     * False: not delivered yet; the SDK tries again at the next contact.
     */
    public function reportUpdate(Update $update, string $state, string $detail = ''): bool
    {
        if (!in_array($state, ['downloaded', 'installed', 'failed'], true)) {
            throw new \InvalidArgumentException('state must be downloaded, installed or failed');
        }
        if ($state === 'installed') {
            $this->rememberInstalled($update->sequence, $update->version);
            $this->state->change(function (array &$d) {
                unset($d['update']);
            });
        }
        return $this->report($update->id, $state, $detail);
    }

    private function report(string $releaseId, string $state, string $detail): bool
    {
        $report = ['release_id' => $releaseId, 'state' => $state, 'detail' => mb_substr(mb_scrub($detail, 'UTF-8'), 0, 200, 'UTF-8')];
        $this->state->change(function (array &$d) use ($report) {
            $d['report'] = $report;
        });
        return $this->sendReport();
    }

    /** Deliver the waiting report. Never raises: a lost report must not stop an update or a sign-in. */
    private function sendReport(): bool
    {
        $report = $this->state->data['report'] ?? null;
        if ($report === null) {
            return true;
        }
        try {
            $this->openCall('update.result', $report);
        } catch (AuthError $e) {
            if (in_array($e->code, ['BUSY', 'INTERNAL_ERROR', 'RATE_LIMITED', 'BLOCKED', 'INSTALLATION_UNKNOWN', 'MAINTENANCE'], true)) {
                return false;
            }
        } catch (SDKError) {
            return false;
        }
        $this->state->change(function (array &$d) use ($report) {
            if (($d['report'] ?? null) == $report) {
                unset($d['report']);
            }
        });
        return true;
    }

    /** The version that was downloaded is the one that runs now: the installation worked. */
    private function noticeInstalledUpdate(): void
    {
        $update = $this->state->data['update'] ?? null;
        if ($update !== null && $update['version'] === $this->version) {
            $this->state->change(function (array &$d) use ($update) {
                Protocol::markInstalled($d, $update['sequence'], $update['version']);
                $d['report'] = ['release_id' => $update['release_id'], 'state' => 'installed', 'detail' => ''];
                unset($d['update']);
            });
        }
    }

    /** Security notices for this installation, oldest first. Show each one as PLAIN TEXT, then call `noticeShown`. */
    public function notices(string $language = 'en'): array
    {
        $found = Json::get($this->openCall('notice.list', ['language' => mb_substr(mb_scrub($language, 'UTF-8'), 0, 16, 'UTF-8')]), 'notices');
        $out = [];
        foreach (is_array($found) ? $found : [] as $n) {
            $id = Json::get($n, 'id');
            if (!$n instanceof \stdClass || !is_string($id) || !preg_match(Protocol::ID, $id)) {
                continue;
            }
            $versions = Json::get($n, 'versions');
            $created = Json::get($n, 'created_at');
            $out[] = new Notice($id, Json::isInt($created, 0, Protocol::MAX_TIME) ? $created : 0, Protocol::plain(Json::get($n, 'severity')),
                Json::get($n, 'exploited') === true, Protocol::plain(Json::get($n, 'subject')), Protocol::plain(Json::get($n, 'body')),
                is_array($versions) ? array_map([Protocol::class, 'plain'], $versions) : [], Protocol::plain(Json::get($n, 'fixed_in')),
                Protocol::plain(Json::get($n, 'release_id')));
        }
        return $out;
    }

    /** The person has seen this notice. */
    public function noticeShown(Notice $notice): void
    {
        $this->openCall('notice.shown', ['id' => $notice->id]);
        $this->noticesWaiting = max(0, $this->noticesWaiting - 1);
    }
}
