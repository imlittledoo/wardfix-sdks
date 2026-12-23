//! Errors, SPEC section 16. Their text never holds a key, a password, a token, a pass or a download link.

use serde_json::{Map, Value};
use std::fmt;

/// Every error of the SDK. [`Error::name`] gives the name SPEC.md uses.
#[derive(Debug, Clone)]
pub enum Error {
    /// `SDKError`: wrong settings, or a wrong use of the SDK.
    Sdk(String),
    /// `NetworkError`: nobody answered, or not in the right form for HTTP. `offline` says why the offline pass did not
    /// help ("no_pass", "expired", "clock_turned_back", "other_user", ...); it is empty for other calls.
    Network { message: String, offline: String },
    /// `IntegrityError`: the answer is not genuine. Never repeat by yourself, never go on as if it were fine.
    Integrity(String),
    /// `SessionExpiredError`: the session is over and could not be renewed.
    SessionExpired(String),
    /// `AuthError` and its kinds: the real server refused.
    Auth(AuthError),
    /// `UpdateError`: an update was refused or could not be fetched. Never treat this as "no update".
    Update(UpdateError),
}

/// The real server refused. `message` is the text of the company: show it.
#[derive(Debug, Clone)]
pub struct AuthError {
    pub code: String,
    pub message: String,
    pub data: Map<String, Value>,
    /// Seconds to wait, for `RATE_LIMITED` and `BLOCKED` (`RateLimitedError`).
    pub retry_after: i64,
    /// For `UPDATE_REQUIRED`: what the server says. It is not signed by the company: a program that opens it trusts the server.
    pub download_url: String,
    pub(crate) handled: bool,
}

#[derive(Debug, Clone)]
pub struct UpdateError {
    pub code: String,
    pub message: &'static str,
}

impl AuthError {
    pub(crate) fn new(code: &str, message: &str, data: Map<String, Value>) -> Self {
        AuthError { code: code.into(), message: message.into(), data, retry_after: 0, download_url: String::new(), handled: false }
    }

    /// `AuthError`, `RateLimitedError`, `UpdateRequiredError` or `MaintenanceError`.
    pub fn name(&self) -> &'static str {
        match self.code.as_str() {
            "RATE_LIMITED" | "BLOCKED" => "RateLimitedError",
            "UPDATE_REQUIRED" => "UpdateRequiredError",
            "MAINTENANCE" => "MaintenanceError",
            _ => "AuthError",
        }
    }
}

fn update_message(code: &str) -> &'static str {
    match code {
        "NO_RELEASE_KEY" => "This program was built without a release key, so it cannot check updates.",
        "BAD_KEY_CHANGE" => "A change of the release key is not genuine.",
        "BAD_RELEASE" => "The description of the update is damaged.",
        "WRONG_KEY" => "The update is not signed with the current release key.",
        "BAD_SIGNATURE" => "The signature of the update is not genuine.",
        "WRONG_PRODUCT" => "The update belongs to another product.",
        "WRONG_PLATFORM" => "The update is for another system.",
        "WRONG_CHANNEL" => "The update is from a channel this program does not follow.",
        "WRONG_VERSION" => "The update is not the version it claims to be.",
        "BAD_FILE_NAME" => "The file name of the update is not allowed.",
        "EXPIRED_MANIFEST" => "The signature of the update has run out. Check the date of this computer, or ask the maker of this program.",
        "OLDER_VERSION" => "The update is older than what is installed.",
        "LOGIN_REQUIRED" => "Sign in to download this update.",
        "LICENSE_EXPIRED" => "This update needs a running license.",
        "BAD_LINK" => "The download address is not allowed.",
        "LINK_EXPIRED" => "The download is not available any more. Check for updates again.",
        "DOWNLOAD_BUSY" => "Another copy of this program is downloading at the moment.",
        "DOWNLOAD_TOO_SLOW" => "The download was too slow and was stopped.",
        "WRONG_SIZE" => "The downloaded file has the wrong size. It was deleted.",
        "WRONG_HASH" => "The downloaded file is not the signed one. It was deleted.",
        "DISK_FULL" => "There is not enough free space for the update.",
        "CANNOT_WRITE" => "The update could not be saved.",
        _ => "The update was refused.",
    }
}

impl Error {
    pub(crate) fn update(code: &str) -> Error {
        Error::Update(UpdateError { code: code.to_string(), message: update_message(code) })
    }

    pub(crate) fn network(message: impl Into<String>) -> Error {
        Error::Network { message: message.into(), offline: String::new() }
    }

    /// The name of the error in SPEC.md, section 16.
    pub fn name(&self) -> &'static str {
        match self {
            Error::Sdk(_) => "SDKError",
            Error::Network { .. } => "NetworkError",
            Error::Integrity(_) => "IntegrityError",
            Error::SessionExpired(_) => "SessionExpiredError",
            Error::Auth(a) => a.name(),
            Error::Update(_) => "UpdateError",
        }
    }

    /// The code of an `AuthError` or `UpdateError`, otherwise "".
    pub fn code(&self) -> &str {
        match self {
            Error::Auth(a) => &a.code,
            Error::Update(u) => &u.code,
            _ => "",
        }
    }

    /// Why the offline pass did not help, for a `NetworkError` of a sign-in or `check`; otherwise "".
    pub fn offline(&self) -> &str {
        match self {
            Error::Network { offline, .. } => offline,
            _ => "",
        }
    }

    /// Seconds to wait for a `RateLimitedError`, otherwise 0.
    pub fn retry_after(&self) -> i64 {
        match self {
            Error::Auth(a) => a.retry_after,
            _ => 0,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Sdk(m) | Error::Integrity(m) | Error::SessionExpired(m) => write!(f, "{}: {m}", self.name()),
            Error::Network { message, offline } if offline.is_empty() => write!(f, "NetworkError: {message}"),
            Error::Network { message, offline } => write!(f, "NetworkError: {message} (offline pass: {offline})"),
            Error::Auth(a) if a.message.is_empty() => write!(f, "{}: {}", a.name(), a.code),
            Error::Auth(a) => write!(f, "{}: {}: {}", a.name(), a.code, a.message),
            Error::Update(u) => write!(f, "UpdateError: {}: {}", u.code, u.message),
        }
    }
}

impl std::error::Error for Error {}
