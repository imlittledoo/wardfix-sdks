'use strict';
/** The errors of the SDK. Names, codes and meaning: sdk/SPEC.md, section 16. */

/** Base class of every error of this SDK. Used directly for wrong settings. */
class SDKError extends Error {}

/** Nobody answered, or not in the right form for HTTP. */
class NetworkError extends SDKError {
  constructor(message) {
    super(message);
    /** After a sign-in or `check`: why the offline pass did not help ("no_pass", "expired", ...). Otherwise "". */
    this.offline = '';
  }
}

/** The answer is not genuine: forged, changed, repeated or out of order. Never go on as if it were fine. */
class IntegrityError extends SDKError {}

/** The session is over and could not be renewed. */
class SessionExpiredError extends SDKError {}

/** The real server refused. `message` is the text of the company, `code` one of the documented codes. */
class AuthError extends SDKError {
  constructor(code, message = '', data = {}) {
    super(message || code);
    this.code = code;
    this.data = data;
  }
}

/** Too many attempts. */
class RateLimitedError extends AuthError {
  constructor(code, message, data, retryAfter) {
    super(code, message, data);
    /** Seconds to wait. */
    this.retryAfter = retryAfter;
  }
}

/** This version of the program is below the minimum version. */
class UpdateRequiredError extends AuthError {
  constructor(message, data, downloadUrl) {
    super('UPDATE_REQUIRED', message, data);
    this.downloadUrl = downloadUrl;
  }
}

/** The company paused the product. */
class MaintenanceError extends AuthError {
  constructor(message, data) {
    super('MAINTENANCE', message, data);
  }
}

const UPDATE_MESSAGES = {
  NO_RELEASE_KEY: 'This program was built without a release key, so it cannot check updates.',
  BAD_KEY_CHANGE: 'A change of the release key is not genuine.',
  BAD_RELEASE: 'The description of the update is damaged.',
  WRONG_KEY: 'The update is not signed with the current release key.',
  BAD_SIGNATURE: 'The signature of the update is not genuine.',
  WRONG_PRODUCT: 'The update belongs to another product.',
  WRONG_PLATFORM: 'The update is for another system.',
  WRONG_CHANNEL: 'The update is from a channel this program does not follow.',
  WRONG_VERSION: 'The update is not the version it claims to be.',
  BAD_FILE_NAME: 'The file name of the update is not allowed.',
  EXPIRED_MANIFEST: 'The signature of the update has run out. Check the date of this computer, or ask the maker of this program.',
  OLDER_VERSION: 'The update is older than what is installed.',
  LOGIN_REQUIRED: 'Sign in to download this update.',
  LICENSE_EXPIRED: 'This update needs a running license.',
  BAD_LINK: 'The download address is not allowed.',
  LINK_EXPIRED: 'The download is not available any more. Check for updates again.',
  DOWNLOAD_BUSY: 'Another copy of this program is downloading at the moment.',
  DOWNLOAD_TOO_SLOW: 'The download was too slow and was stopped.',
  WRONG_SIZE: 'The file has the wrong size.',
  WRONG_HASH: 'The file is not the signed one.',
  DISK_FULL: 'There is not enough free space for the update.',
  CANNOT_WRITE: 'The update could not be saved.',
};

/** An update was refused or could not be fetched. Never treat this as "no update": somebody may be holding a fix back. */
class UpdateError extends SDKError {
  constructor(code) {
    super(UPDATE_MESSAGES[code]);
    this.code = code;
  }
}

const errors = {
  SDKError, NetworkError, IntegrityError, SessionExpiredError, AuthError, RateLimitedError, UpdateRequiredError, MaintenanceError, UpdateError,
};
// The names are written down here, so that a tool that shortens class names does not change them.
for (const [name, type] of Object.entries(errors)) {
  Object.defineProperty(type.prototype, 'name', { value: name, configurable: true, writable: true });
}

/** What may be said about an error of Node: its code or its type. Its text can contain an address with a token in it. */
function reasonOf(error) {
  for (const text of [error?.code, error?.name]) {
    if (typeof text === 'string' && /^\w{1,60}$/.test(text)) return text;
  }
  return 'unknown error';
}

module.exports = { ...errors, reasonOf };
