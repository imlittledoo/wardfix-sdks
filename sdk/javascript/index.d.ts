/// <reference types="node" />

/**
 * Wardfix SDK for Node.js and the main process of Electron.
 *
 * ```js
 * const { Client, AuthError } = require('wardfix-sdk'); // or: import { Client, AuthError } from 'wardfix-sdk'
 * const client = await Client.open({ version: '1.0.0' });
 * const user = await client.license(key);
 * ```
 *
 * All times are Unix times in seconds. All waiting times in the options are milliseconds.
 */

/** The content of `sdk-config.json` from the dashboard. Public values only. Never load it from the server at run time. */
export interface Config {
  /** `https://...`. `http://` only for `localhost`, `127.0.0.1` and `::1`. */
  server_url?: string;
  /** Replaces `server_url`: `"license.example.com"`. The environment variable `WARDFIX_DOMAIN` does the same if this is empty. */
  domain?: string;
  owner_id: string;
  app_id: string;
  protocol?: 1 | number;
  /** The keys of the license server. No other is ever trusted. */
  public_keys: ReadonlyArray<{ readonly kid: string; readonly key: string }>;
  /** The key of the company. Without it every update check fails with `NO_RELEASE_KEY`. */
  release_public_key?: string | null;
  channel?: Channel | string | null;
}

export type Channel = 'stable' | 'beta';

export interface Options {
  /** The version of YOUR program: letters, digits, dots, plus and minus, at most 32 characters. */
  version: string;
  /** The settings, or the path of `sdk-config.json`. Default: that file in the folder of the SDK. */
  config?: Config | string;
  /** Which file an update must have, for example `"windows-x64"`. Default: the system this process runs as. */
  platform?: string;
  /** Default: the one of the settings, otherwise `"stable"`. */
  channel?: Channel;
  /** Longest wait for a connection or for the next data. A whole call takes at most three times as long. Default 10000. */
  timeoutMs?: number;
  /** Time between two checks in the background. 0: none, then call `check` yourself. Default 60000. */
  heartbeatMs?: number;
  /** Folder for the state file. `null`: only in memory, then nothing works offline after a restart. Default: the usual folder of the system. */
  stateDir?: string | null;
  /** Your own fingerprint of the computer instead of the usual one. */
  fingerprint?: string | Uint8Array;
  /** SHA-256 (hex) of your program for the check in the dashboard. Default: the program file. `null`: send none. */
  clientHash?: string | null;
  /** `"system"` (default), `null` for a direct connection, or `"http://user:password@proxy:8080"`. */
  proxy?: 'system' | (string & {}) | null;
  /** A file with more certificates to trust (PEM), for a company network. Those of the system are trusted already. */
  caFile?: string;
  /**
   * Access ended while the program was running. `reason` is the code of the refusal, `"NETWORK"`, `"OFFLINE_EXPIRED"`,
   * `"CLOCK_TURNED_BACK"`, `"IntegrityError"` or `"SessionExpiredError"`. Default: ends the process with status 1.
   */
  onInvalid?: (reason: string) => void | Promise<void>;
}

export interface Tier {
  readonly name: string;
  readonly level: number;
  /** `null`: without end. */
  readonly expiresAt: number | null;
  readonly active: boolean;
}

export interface User {
  readonly username: string;
  /** The highest level among the active tiers. */
  readonly level: number;
  readonly tiers: readonly Tier[];
  readonly createdAt: number | null;
  readonly lastLogin: number | null;
  /** true: read from the offline pass, because nobody answered. */
  readonly offline: boolean;
  /** The tier with this name. */
  tier(name: string): Tier | undefined;
  hasLevel(level: number): boolean;
}

/** What the server says about your product. */
export interface AppInfo {
  readonly name: string;
  readonly status: string;
  readonly latestVersion: string;
  readonly minVersion: string;
  readonly downloadUrl: string;
  readonly message: string;
}

export interface OfflineStatus {
  usable: boolean;
  /** `"valid"`, `"no_pass"`, `"expired"` or `"clock_turned_back"` (then say: check the date of this computer). */
  reason: string;
  /** When the pass ends. */
  until: number | null;
  /** 0 unless it is usable. */
  secondsLeft: number;
  level: number;
}

/** A newer version whose signature was checked. `notes` and `publishedAt` are not covered by that signature. */
export interface Update {
  readonly id: string;
  readonly version: string;
  readonly sequence: number;
  readonly channel: Channel;
  /** It closes a security flaw. */
  readonly security: boolean;
  readonly fileName: string;
  readonly size: number;
  readonly sha256: string;
  readonly expiresAt: number;
  /** Plain text. Never show it as HTML. */
  readonly notes: string;
  readonly publishedAt: number | null;
  readonly downloadRefused: '' | 'LOGIN_REQUIRED' | 'LICENSE_EXPIRED';
  readonly canDownload: boolean;
}

/** A message from the company about a security flaw. */
export interface Notice {
  id: string;
  createdAt: number;
  severity: string;
  /** The flaw is being used by attackers. */
  exploited: boolean;
  /** Plain text. Never show it as HTML. */
  subject: string;
  /** Plain text. Never show it as HTML. */
  body: string;
  /** The versions with the flaw. */
  versions: string[];
  fixedIn: string;
  releaseId: string;
}

export interface ProxyResponse {
  readonly status: number;
  readonly contentType: string;
  readonly body: Buffer;
  text(): string;
  json(): any;
}

export interface DownloadOptions {
  /** Default: `downloads` next to the state file. The file gets a folder of its own in it. */
  folder?: string;
  /** Called now and then, and waited for if it returns a promise. An error from it stops the download and reaches you. */
  onProgress?: (done: number, total: number) => unknown;
  /** Stops the download. What is there already is used by the next attempt. */
  signal?: AbortSignal;
}

/**
 * One customer on one computer. Calls run one after the other; a second one waits for the first.
 *
 * Every method that returns a promise can reject with an {@link SDKError}. An open client does not keep the process alive.
 */
export class Client {
  private constructor();

  /** Checks the settings and reads the state file. Sends nothing. Rejects with {@link SDKError} when the settings are wrong. */
  static open(options: Options): Promise<Client>;

  /** Who is signed in, also while offline. */
  readonly user: User | null;
  /** Somebody is signed in, or the offline pass stands in for that. */
  readonly authenticated: boolean;
  /** The program runs on its offline pass. */
  readonly offline: boolean;
  /** Known after the first contact. */
  readonly app: AppInfo | null;
  /** The ID of this device, as the dashboard shows it. */
  readonly hwid: string;
  readonly platform: string;
  readonly channel: Channel;
  /** The last signed time of the server. Compare end dates with this and not with the clock of the computer. */
  readonly serverTime: number | null;
  /** How many security notices wait, as of the last answer. */
  readonly noticesWaiting: number;
  /** Not checked, only a hint that `checkUpdate` is worth a call. */
  readonly latest: { readonly version: string; readonly sequence: number; readonly security: boolean } | null;
  /** Until when the company supports this product, as of the last `checkUpdate`. */
  readonly support: { readonly endsAt: number | null; readonly ended: boolean } | null;
  /** Why the state file could not be used the last time (`"EACCES"`), or `""`. The program works all the same, but forgets the pass when it ends. */
  readonly stateError: string;

  /** Signs in with a license key alone. Without a connection the offline pass of this computer stands in. */
  license(key: string): Promise<User>;
  /** Signs in to an account. Without a connection the pass of the same account stands in; then nobody can check the password. */
  login(username: string, password: string): Promise<User>;
  /** Makes an account and signs in. Always needs the server. */
  register(username: string, password: string, key?: string): Promise<User>;
  /** Adds another key to the signed-in user. */
  redeem(key: string): Promise<User>;
  /** Checks access now. The heartbeat does this by itself. */
  check(): Promise<User>;

  getVar(name: string): Promise<string>;
  getUserVar(name: string): Promise<string>;
  setUserVar(name: string, value: string): Promise<void>;
  /** A file for this user, decrypted, in memory. */
  getPayload(name: string): Promise<Buffer>;
  /** Calls one of your own services through the server. */
  call(name: string, params?: Record<string, unknown>): Promise<ProxyResponse>;
  /** Writes one line (at most 256 characters) to the log of your product. No personal data. */
  log(message: string): Promise<void>;
  /** Bans this user and device for good, if the product allows it. */
  selfban(reason?: string): Promise<void>;

  /** How long the program could go on without a connection. Asks nobody. */
  offlineStatus(): OfflineStatus;
  /** Removes the offline pass and the installation token from this computer, for example when somebody signs out of a shared one. */
  forget(): Promise<void>;
  /** Signs out. The offline pass stays; use `forget` as well when a person signs out for good. */
  logout(): Promise<void>;
  /**
   * Signs out and ends everything. Never rejects, and waits a few seconds at most. Call it before your program ends:
   * after `process.exit()` or a signal nothing can be sent any more, and the session counts until the server closes it.
   */
  close(): Promise<void>;
  [Symbol.asyncDispose](): Promise<void>;

  /**
   * The newest version if it is newer than this program, otherwise `null`. Works without a sign-in. `key`: a license key
   * somebody typed, for a computer that never signed in. An {@link UpdateError} is not "no update": show it.
   */
  checkUpdate(key?: string): Promise<Update | null>;
  /** Fetches the file and resolves to its path once size, SHA-256 and signature are right. Never starts, installs or unpacks it. */
  downloadUpdate(update: Update, options?: DownloadOptions): Promise<string>;
  /** Checks a file again. Call it right before you start the installer. */
  verifyFile(path: string, update: Update): Promise<void>;
  /**
   * Says what became of an update. `"downloaded"` and `"installed"` are reported by the SDK itself; call this when your
   * installer failed. `detail`: at most 200 characters, no personal data. Resolves to false if it is sent later.
   */
  reportUpdate(update: Update, state: 'downloaded' | 'installed' | 'failed', detail?: string): Promise<boolean>;

  /** Security notices for this installation, oldest first. */
  notices(language?: 'en' | 'fr' | (string & {})): Promise<Notice[]>;
  /** Call this after a person has seen the notice. */
  noticeShown(notice: Pick<Notice, 'id'>): Promise<void>;
}

/** Base class of every error of this SDK. Used directly for wrong settings. */
export class SDKError extends Error {}

/** Nobody answered, or not in the right form for HTTP. */
export class NetworkError extends SDKError {
  /** After a sign-in or `check`: why the offline pass did not help (`"no_pass"`, `"expired"`, `"clock_turned_back"`, `"other_user"`, ...). Otherwise `""`. */
  offline: string;
}

/** The answer is not genuine. Never repeat by yourself, and never go on as if it were fine. */
export class IntegrityError extends SDKError {}

/** The session is over and could not be renewed. */
export class SessionExpiredError extends SDKError {}

/** The real server refused. `message` is the text of the company: show it. */
export class AuthError extends SDKError {
  /** For example `"SUBSCRIPTION_EXPIRED"`. New codes can come at any time. */
  code: string;
  data: Record<string, unknown>;
}

/** The codes `RATE_LIMITED` and `BLOCKED`. */
export class RateLimitedError extends AuthError {
  /** Seconds. */
  retryAfter: number;
}

/** This version is below the minimum version. `checkUpdate` still works. */
export class UpdateRequiredError extends AuthError {
  downloadUrl: string;
}

export class MaintenanceError extends AuthError {}

/** An update was refused or could not be fetched. Show it: somebody may be holding a fix back. */
export class UpdateError extends SDKError {
  code: 'NO_RELEASE_KEY' | 'BAD_KEY_CHANGE' | 'BAD_RELEASE' | 'WRONG_KEY' | 'BAD_SIGNATURE' | 'WRONG_PRODUCT' | 'WRONG_PLATFORM' | 'WRONG_CHANNEL'
    | 'WRONG_VERSION' | 'BAD_FILE_NAME' | 'EXPIRED_MANIFEST' | 'OLDER_VERSION' | 'LOGIN_REQUIRED' | 'LICENSE_EXPIRED' | 'BAD_LINK' | 'LINK_EXPIRED'
    | 'DOWNLOAD_BUSY' | 'DOWNLOAD_TOO_SLOW' | 'WRONG_SIZE' | 'WRONG_HASH' | 'DISK_FULL' | 'CANNOT_WRITE';
}
