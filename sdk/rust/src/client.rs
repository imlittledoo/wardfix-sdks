//! The client: sessions, sign-in, heartbeat, offline pass, updates, notices and reports (SPEC sections 6 to 13).

use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, TryLockError, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::device::{detect_platform, disk_full, free_space, raw_fingerprint};
use crate::error::{AuthError, Error};
use crate::net::{content_length, Net, Proxy, LARGE, SMALL};
use crate::protocol::*;
use crate::state::{self, default_state_folder, delete, get_int, get_text, make_dirs, mark_installed, patiently, private_options, strings_of,
                   FileLock, State};
use crate::now;

const NO_VERDICT: [&str; 2] = ["BUSY", "INTERNAL_ERROR"];
/// Refusals that say nothing about whether this customer may use the program: the offline pass stays.
const PASS_STAYS: [&str; 12] = ["BUSY", "INTERNAL_ERROR", "RATE_LIMITED", "MAINTENANCE", "UPDATE_REQUIRED", "SESSION_LIMIT", "LIMIT_REACHED",
                                "INVALID_PARAMS", "INVALID_REQUEST", "UNKNOWN_METHOD", "ALREADY_AUTHENTICATED", "NOT_AUTHENTICATED"];
/// These may be about a typing mistake. They count only when the same details were accepted before.
const MAY_BE_A_TYPO: [&str; 7] = ["INVALID_CREDENTIALS", "BLOCKED", "KEY_USED", "KEY_EXPIRED", "KEY_REQUIRED", "USERNAME_TAKEN", "REGISTRATION_CLOSED"];
const SLOWEST: u64 = 16 * 1024;
const BLOCK: usize = 64 * 1024;

// --- what the program gets ----------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct Tier {
    pub name: String,
    pub level: i64,
    pub expires_at: Option<i64>,
    pub active: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct UserInfo {
    pub username: String,
    pub level: i64,
    pub tiers: Vec<Tier>,
    pub created_at: Option<i64>,
    pub last_login: Option<i64>,
    /// True: read from the offline pass, because the server could not be reached.
    pub offline: bool,
}

impl UserInfo {
    /// True when the user's level reaches `level`. Mirrors the server's check; keep what is worth protecting on the server.
    pub fn has_level(&self, level: i64) -> bool {
        self.level >= level
    }
}

/// What the server says about the product. `download_url`, `min_version` and `message` are not signed by the company: a
/// program that shows or opens `download_url` trusts the server.
#[derive(Debug, Clone, Default)]
pub struct AppInfo {
    pub name: String,
    pub status: String,
    pub latest_version: String,
    pub min_version: String,
    pub download_url: String,
    pub message: String,
}

/// How long this program could go on without a connection, starting now.
#[derive(Debug, Clone, PartialEq)]
pub struct OfflineStatus {
    pub usable: bool,
    /// "valid", "no_pass", "expired", "clock_turned_back", ...
    pub reason: String,
    pub until: Option<i64>,
    pub seconds_left: i64,
    pub level: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SupportInfo {
    pub ends_at: Option<i64>,
    pub ended: bool,
}

/// A message from the company about a security flaw. `subject` and `body` are plain text: never show them as HTML.
#[derive(Debug, Clone, PartialEq)]
pub struct Notice {
    pub id: String,
    pub created_at: i64,
    pub severity: String,
    pub exploited: bool,
    pub subject: String,
    pub body: String,
    pub versions: Vec<String>,
    pub fixed_in: String,
    pub release_id: String,
}

/// A newer version whose signature was checked. `notes` and `published_at` are not covered by that signature.
#[derive(Clone)]
pub struct Update {
    pub id: String,
    pub version: String,
    pub sequence: i64,
    pub channel: String,
    pub security: bool,
    pub file_name: String,
    pub size: i64,
    pub sha256: String,
    pub expires_at: i64,
    pub notes: String,
    pub published_at: Option<i64>,
    /// "", "LOGIN_REQUIRED" or "LICENSE_EXPIRED"
    pub download_refused: String,
    offer: Value, // holds the download link, which is private
}

impl Update {
    pub fn can_download(&self) -> bool {
        self.download_refused.is_empty()
    }
}

impl std::fmt::Debug for Update {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Update")
            .field("id", &self.id)
            .field("version", &self.version)
            .field("sequence", &self.sequence)
            .field("security", &self.security)
            .field("file_name", &self.file_name)
            .field("size", &self.size)
            .field("download_refused", &self.download_refused)
            .finish_non_exhaustive()
    }
}

/// An answer of a proxy endpoint.
#[derive(Debug, Clone)]
pub struct ProxyResponse {
    pub status: i64,
    pub content_type: String,
    pub body: Vec<u8>,
}

/// Where the state file lives.
#[derive(Debug, Clone, Default)]
pub enum StateDir {
    /// The usual folder of the system (SPEC 13), or `WARDFIX_STATE_DIR`.
    #[default]
    Auto,
    /// Nothing on the disk: then nothing works offline after a restart.
    Memory,
    Path(PathBuf),
}

/// The SHA-256 of the program file, sent with each sign-in.
#[derive(Debug, Clone, Default)]
pub enum ClientHash {
    /// Of the running executable, if it can be read.
    #[default]
    Auto,
    None,
    Hex(String),
}

/// What the program adds to the settings of the dashboard.
pub struct Options {
    /// The version of this program, `[0-9A-Za-z.+-]{1,32}`.
    pub version: String,
    /// Which file an update must have, e.g. "windows-x64". Found out by itself if None.
    pub platform: Option<String>,
    /// "stable" or "beta". Taken from the settings if None.
    pub channel: Option<String>,
    pub state_dir: StateDir,
    /// The program's own raw fingerprint, instead of the one of SPEC section 4.
    pub fingerprint: Option<Vec<u8>>,
    pub timeout: Duration,
    /// Zero: no heartbeat.
    pub heartbeat_interval: Duration,
    /// Called once with the reason when access ends while the program runs. Without one the process ends with status 1.
    pub on_invalid: Option<Box<dyn FnMut(&str) + Send>>,
    pub client_hash: ClientHash,
    pub proxy: Proxy,
    /// Extra certificates (PEM) to trust, for a company network. The system's own are trusted already.
    pub ca_file: Option<PathBuf>,
}

impl Options {
    pub fn new(version: &str) -> Options {
        Options {
            version: version.to_string(),
            platform: None,
            channel: None,
            state_dir: StateDir::Auto,
            fingerprint: None,
            timeout: Duration::from_secs(10),
            heartbeat_interval: Duration::from_secs(60),
            on_invalid: None,
            client_hash: ClientHash::Auto,
            proxy: Proxy::System,
            ca_file: None,
        }
    }
}

/// Read the dashboard's `sdk-config.json`.
pub fn load_config(path: impl AsRef<Path>) -> Result<Value, Error> {
    let text = fs::read(path.as_ref()).map_err(|e| Error::Sdk(format!("cannot read the settings: {:?}", e.kind())))?;
    match serde_json::from_slice::<Value>(&text) {
        Ok(v @ Value::Object(_)) => Ok(v),
        Ok(_) => Err(Error::Sdk("the settings must be a JSON object".into())),
        Err(_) => Err(Error::Sdk("the settings are not valid JSON".into())),
    }
}

fn server_url_of(domain: &str) -> String {
    let domain = domain.trim().trim_end_matches('/');
    if domain.contains("://") {
        return domain.to_string();
    }
    let local = is_local(split_url(&format!("//{domain}")).host.as_deref());
    format!("{}{domain}", if local { "http://" } else { "https://" })
}

// --- inside ----------------------------------------------------------------------------------------------------------

#[derive(Clone)]
enum Creds {
    Login(String, String),
    License(String),
}

struct Session {
    keys: Keys,
    counter: u64,
    signed_in: bool,
    opened: Instant,
}

struct Core {
    server: String,
    owner_id: String,
    app_id: String,
    keys: Vec<(String, Vec<u8>)>,
    release_key: Vec<u8>,
    version: String,
    platform: String,
    channel: String,
    timeout: Duration,
    hwid: [u8; 32],
    hwid_hex: String,
    client_hash: Option<String>,
    net: Arc<Net>,
    pid: u32,
    sess: Option<Session>,
    side: Option<Session>,
    creds: Option<Creds>,
    creds_accepted: bool,
    typed_name: Option<String>,
    server_time: Option<i64>,
    user: Option<UserInfo>,
    app: Option<AppInfo>,
    offline: bool,
    held_fix: Option<Value>,
    notices_waiting: i64,
    latest: Option<Value>,
    support: Option<SupportInfo>,
    state: State,
    pass: Option<Obj>,
    pass_answer: Option<Value>,
    latest_seen: Option<i64>,
}

struct Stop {
    flag: Mutex<bool>,
    cv: Condvar,
}

impl Stop {
    fn set(&self) {
        *self.flag.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.cv.notify_all();
    }
    fn is_set(&self) -> bool {
        *self.flag.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// True when stopped within `seconds`.
    fn wait(&self, seconds: f64) -> bool {
        let give_up = Instant::now() + Duration::from_secs_f64(seconds.max(0.0));
        let mut stopped = self.flag.lock().unwrap_or_else(|e| e.into_inner());
        while !*stopped {
            let left = give_up.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            stopped = self.cv.wait_timeout(stopped, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        true
    }
}

struct Heartbeat {
    stop: Arc<Stop>,
    handle: JoinHandle<()>,
}

struct Shared {
    core: Mutex<Core>,
    on_invalid: Mutex<Box<dyn FnMut(&str) + Send>>,
    hb: Mutex<Option<Heartbeat>>,
    interval: f64,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn integrity(what: &str) -> Error {
    Error::Integrity(what.to_string())
}

fn str_of(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

fn user_from(v: Option<&Value>) -> Option<UserInfo> {
    let d = v?.as_object()?;
    let int_or_zero = |v: Option<&Value>| match v {
        None => Some(0),
        Some(v) => v.as_i64(),
    };
    let tiers = match d.get("tiers") {
        None => Vec::new(),
        Some(Value::Array(list)) => list
            .iter()
            .map(|t| {
                let t = t.as_object()?;
                Some(Tier {
                    name: str_of(t.get("name")),
                    level: int_or_zero(t.get("level"))?,
                    expires_at: t.get("expires_at").and_then(|v| v.as_i64()),
                    active: truthy(t.get("active")),
                })
            })
            .collect::<Option<Vec<_>>>()?,
        _ => return None,
    };
    Some(UserInfo {
        username: str_of(d.get("username")),
        level: int_or_zero(d.get("level"))?,
        tiers,
        created_at: d.get("created_at").and_then(|v| v.as_i64()),
        last_login: d.get("last_login").and_then(|v| v.as_i64()),
        offline: false,
    })
}

/// One call on `sess`. SessionExpiredError and IntegrityError mean that this session must not be used again.
fn exchange(net: &Net, server: &str, sess: &mut Session, method: &str, params: &Obj, total: Option<Duration>) -> Result<Obj, Error> {
    sess.counter += 1;
    let counter = sess.counter;
    let plain = serde_json::to_vec(&json!({"m": method, "p": params})).map_err(|_| Error::Sdk("parameters cannot be sent".into()))?;
    let frame = encode_request(&sess.keys.k_c2s, &sess.keys.session_id, counter, &plain);
    let t = net.timeout();
    let (limit, total) = if method == "payload.get" { (LARGE, (3 * t).max(Duration::from_secs(600))) } else { (SMALL, total.unwrap_or(3 * t)) };
    let resp = net.post(&format!("{server}/api/v1/rpc"), frame, "application/octet-stream", limit, total)?;
    match resp.status {
        200 => {}
        401 | 409 => return Err(Error::SessionExpired(format!("session rejected (HTTP {})", resp.status))),
        400 => return Err(integrity("server rejected the request frame (changed on the way?)")),
        s => return Err(Error::network(format!("rpc failed with HTTP {s}"))),
    }
    let plain = decode_response(&resp.body, &sess.keys.k_s2c, &sess.keys.public_key, &sess.keys.session_id, counter)?;
    let result = json_object(&plain).ok_or_else(|| integrity("malformed response"))?;
    if !result.contains_key("ok") {
        return Err(integrity("malformed response"));
    }
    Ok(result)
}

fn raise_for(data: &Obj) -> Error {
    let code = match data.get("code") {
        None | Some(Value::Null) => "ERROR".to_string(),
        Some(v) => str_of(Some(v)),
    };
    let message = str_of(data.get("message"));
    let mut extra = match data.get("data") {
        Some(Value::Object(d)) => d.clone(),
        _ => data.clone(),
    };
    let mut e = AuthError::new(&code, &message, Obj::new());
    match code.as_str() {
        "RATE_LIMITED" | "BLOCKED" => e.retry_after = int_in(extra.get("retry_after"), 0, MAX_TIME).unwrap_or(0),
        "UPDATE_REQUIRED" => e.download_url = str_of(extra.get("download_url")),
        _ => {}
    }
    // Kept for `_refused`, and removed there: the installation token and a download link have no place in an error.
    e.data = std::mem::take(&mut extra);
    Error::Auth(e)
}

fn scrub(e: &mut AuthError) {
    e.data.remove("installation");
    e.data.remove("security_release");
}

impl Core {
    fn check_fork(&mut self) {
        // After a fork the copy must forget all sessions: two processes would use the same nonces (SPEC 7).
        if self.pid != std::process::id() {
            self.pid = std::process::id();
            self.side = None;
            self.destroy();
        }
    }

    fn destroy(&mut self) {
        self.sess = None;
        self.user = None;
        self.offline = false;
    }

    fn handshake(&mut self, update: bool) -> Result<Session, Error> {
        let private = x25519_dalek::StaticSecret::random_from_rng(rand_core::OsRng);
        let client_pub = x25519_dalek::PublicKey::from(&private);
        let mut client_nonce = [0u8; 32];
        state::getrandom(&mut client_nonce);
        let kids: Vec<&str> = self.keys.iter().take(16).map(|(k, _)| k.as_str()).collect();
        let mut req = json!({"v": 1, "owner_id": self.owner_id, "app_id": self.app_id, "version": self.version,
                             "hwid": b64u(&self.hwid), "client_pub": b64u(client_pub.as_bytes()),
                             "client_nonce": b64u(&client_nonce), "kids": kids});
        if update {
            req["update"] = Value::Bool(true);
        }
        let body = serde_json::to_vec(&req).unwrap_or_default();
        let resp = self.net.post(&format!("{}/api/v1/init", self.server), body, "application/json", SMALL, 3 * self.timeout)?;
        if resp.status != 200 {
            return Err(Error::network(format!("init failed with HTTP {}", resp.status)));
        }
        let (keys, data) = match finish_handshake(&resp.body, &self.keys, &self.owner_id, &self.app_id, &self.version, &self.hwid, &private,
                                                  &client_nonce)? {
            Handshake::Open(k, d) => (k, d),
            Handshake::Refused(d) => {
                let mut e = raise_for(&d);
                if let Error::Auth(a) = &mut e {
                    scrub(a);
                }
                return Err(e);
            }
        };
        let app = data.get("app").and_then(|a| a.as_object()).cloned().unwrap_or_default();
        let s = |n: &str| str_of(app.get(n));
        self.app = Some(AppInfo { name: s("name"), status: s("status"), latest_version: s("latest_version"), min_version: s("min_version"),
                                  download_url: s("download_url"), message: s("message") });
        self.saw_server_time(data.get("server_time"));
        Ok(Session { keys, counter: 0, signed_in: false, opened: Instant::now() })
    }

    fn open(&mut self) -> Result<(), Error> {
        self.sess = None;
        self.sess = Some(self.handshake(false)?);
        Ok(())
    }

    fn rpc_once(&mut self, method: &str, params: &Obj, total: Option<Duration>) -> Result<Obj, Error> {
        self.check_fork();
        let Some(sess) = self.sess.as_mut() else { return Err(Error::SessionExpired("no session".into())) };
        let r = exchange(&self.net, &self.server, sess, method, params, total);
        if matches!(r, Err(Error::SessionExpired(_)) | Err(Error::Integrity(_))) {
            self.destroy();
        }
        r
    }

    fn data_of(&self, result: Obj) -> Result<Obj, Error> {
        let data = match result.get("data") {
            Some(Value::Object(d)) => d.clone(),
            _ => Obj::new(),
        };
        if result.get("ok") != Some(&Value::Bool(true)) {
            let mut wrapped = Obj::new();
            wrapped.insert("code".into(), result.get("code").cloned().unwrap_or(Value::Null));
            wrapped.insert("message".into(), result.get("message").cloned().unwrap_or(Value::Null));
            wrapped.insert("data".into(), Value::Object(data));
            return Err(raise_for(&wrapped));
        }
        Ok(data)
    }

    fn rpc(&mut self, method: &str, params: Obj, retry: bool) -> Result<Obj, Error> {
        if self.creds.is_some() && self.sess.as_ref().map(|s| !s.signed_in).unwrap_or(false) {
            self.sess = None; // a sign-in did not come to an end in it, so for this call it is worth nothing
        }
        let result = match self.rpc_once(method, &params, None) {
            Err(Error::SessionExpired(m)) => {
                if !retry || self.creds.is_none() {
                    return Err(Error::SessionExpired(m));
                }
                self.reauthenticate()?;
                self.rpc_once(method, &params, None)?
            }
            other => other?,
        };
        let r = self.data_of(result);
        if let Err(Error::Auth(a)) = r {
            let mut a = a;
            scrub(&mut a);
            return Err(Error::Auth(a));
        }
        r
    }

    fn reauthenticate(&mut self) -> Result<(), Error> {
        let creds = self.creds.clone().expect("only called with details");
        let typed = !self.creds_accepted;
        self.sess = None;
        if !self.offline {
            self.user = None;
        }
        let (method, params) = match &creds {
            Creds::Login(u, p) => ("login", json!({"username": u, "password": p})),
            Creds::License(k) => ("license", json!({"key": k})),
        };
        let params = params.as_object().cloned().unwrap();
        match self.sign_in(method, params, creds, typed) {
            Ok(()) => Ok(()),
            Err(e @ Error::Network { .. }) => Err(e), // whoever was offline before still is: nothing new was learned
            Err(e) => {
                let code = e.code();
                if !(NO_VERDICT.contains(&code) || code == "RATE_LIMITED") {
                    self.destroy();
                }
                Err(e)
            }
        }
    }

    /// One sign-in at the server. `typed`: a person just entered these details, so they may be wrong.
    fn sign_in(&mut self, method: &str, mut params: Obj, creds: Creds, typed: bool) -> Result<(), Error> {
        params.insert("platform".into(), self.platform.clone().into());
        if let Some(h) = &self.client_hash {
            params.insert("client_hash".into(), h.clone().into());
        }
        let attempt = (|| -> Result<Obj, Error> {
            if self.sess.is_none() {
                self.open()?;
            }
            match self.rpc_once(method, &params, None) {
                Ok(r) => self.data_of(r),
                // The server drops a session without sign-in after 60 s, e.g. while the user looks for the key.
                Err(Error::SessionExpired(_)) if typed => {
                    self.open()?;
                    let r = self.rpc_once(method, &params, None)?;
                    self.data_of(r)
                }
                Err(e) => Err(e),
            }
        })();
        let data = match attempt {
            Ok(d) => d,
            Err(e @ Error::Network { .. }) => {
                self.sess = None; // the server may have signed the user in and only the answer was lost: nobody can tell
                return Err(e);
            }
            Err(Error::Auth(mut a)) => {
                self.refused(&mut a, typed);
                return Err(Error::Auth(a));
            }
            Err(e) => return Err(e),
        };
        if let Some(s) = self.sess.as_mut() {
            s.signed_in = true;
        }
        self.absorb(&data)?;
        self.creds = Some(creds);
        self.creds_accepted = true;
        Ok(())
    }

    fn auth(&mut self, method: &str, params: Obj, creds: Creds) -> Result<UserInfo, Error> {
        self.check_fork();
        if self.offline || self.sess.is_none() {
            self.destroy(); // somebody new may be signing in
        }
        let before = self.typed_name.clone();
        self.typed_name = match &creds {
            Creds::Login(u, _) => Some(u.clone()),
            Creds::License(_) => None,
        };
        match self.sign_in(method, params, creds.clone(), true) {
            Ok(()) => {}
            Err(mut e @ (Error::Network { .. } | Error::Auth(_))) => {
                // A new account needs the server. Everybody else may go on with the pass, and only when nobody answered.
                if method == "register" || !self.continue_offline(&mut e) {
                    self.typed_name = before; // whoever was signed in still is
                    return Err(e);
                }
                self.creds = Some(creds);
                self.creds_accepted = false; // tried again at every heartbeat
            }
            Err(e) => return Err(e),
        }
        let user = self.user.clone().ok_or_else(|| integrity("malformed answer"))?;
        if !self.offline {
            self.send_report();
        }
        Ok(user)
    }

    // -- what an answer changes --

    fn saw_server_time(&mut self, value: Option<&Value>) {
        if let Some(v) = int_in(value, 1, MAX_TIME) {
            self.server_time = Some(v);
            self.latest_seen = Some(v); // signed and fresh, so it also puts right a clock that once ran ahead
        }
    }

    /// Take over the answer to a successful sign-in or `check`.
    fn absorb(&mut self, data: &Obj) -> Result<(), Error> {
        let Some(user) = user_from(data.get("user")) else {
            self.destroy();
            return Err(integrity("malformed answer"));
        };
        self.user = Some(user);
        self.offline = false;
        self.held_fix = None;
        self.saw_server_time(data.get("server_time"));
        if let Some(latest) = data.get("latest") {
            self.latest = latest.as_object().map(|l| json!({"version": l.get("version"), "sequence": l.get("sequence"), "security": l.get("security")}));
        }
        self.absorb_installation(data);
        let (reason, doc) = open_pass(data.get("offline_pass"), &self.keys, &self.app_id, &self.hwid_hex);
        self.pass_answer = if doc.is_some() { data.get("offline_pass").cloned() } else { None };
        if let Some(d) = &doc {
            let issued = int_in(d.get("issued_at"), 1, MAX_TIME).unwrap_or(0);
            let t = issued.max(self.server_time.unwrap_or(0));
            self.saw_server_time(Some(&Value::from(t)));
        } else if reason != "no_pass" {
            log::warn!("the server sent an offline pass that cannot be used: {reason}");
        }
        self.pass = doc;
        self.save_pass(false);
        Ok(())
    }

    fn absorb_installation(&mut self, data: &Obj) {
        let inst = strings_of(data.get("installation"), &["id", "token"], 120);
        self.notices_waiting = int_in(data.get("notices"), 0, 1 << 31).unwrap_or(0);
        if let Some(inst) = inst {
            if self.state.data.get("installation") != Some(&inst) {
                self.state.change(|d| {
                    d.insert("installation".into(), inst.clone());
                });
            }
        }
    }

    /// The real server said no. A pass must not outlive that, unless the answer was about something else.
    fn refused(&mut self, e: &mut AuthError, typed: bool) {
        if e.handled {
            return;
        }
        e.handled = true;
        if e.code == "SUBSCRIPTION_EXPIRED" {
            self.held_fix = e.data.get("security_release").filter(|f| f.is_object()).cloned();
            let data = e.data.clone();
            self.absorb_installation(&data);
        }
        let code = e.code.as_str();
        if !PASS_STAYS.contains(&code) && !(typed && MAY_BE_A_TYPO.contains(&code)) {
            self.drop_pass();
        }
        scrub(e); // programs log errors
    }

    // -- offline --

    fn load_pass(&mut self) {
        self.latest_seen = self.state.data.get("latest_seen").and_then(|v| v.as_i64());
        let answer = self.state.data.get("offline_pass").cloned();
        let (_, doc) = open_pass(answer.as_ref(), &self.keys, &self.app_id, &self.hwid_hex);
        self.pass_answer = if doc.is_some() { answer } else { None };
        self.pass = doc;
    }

    /// Every check brings a new pass. The disk gets one an hour, or when something else than the dates changed.
    fn save_pass(&mut self, always: bool) {
        let old = self.state.data.get("offline_pass").cloned();
        let Some(pa) = self.pass_answer.clone() else {
            if old.is_some() {
                self.drop_pass();
            }
            return;
        };
        let answer = json!({"pass": pa.get("pass"), "sig": pa.get("sig"), "kid": pa.get("kid")});
        let seen = self.latest_seen;
        let stored_seen = self.state.data.get("latest_seen").and_then(|v| v.as_i64());
        if !always {
            if let (Some(old), Some(cur)) = (&old, &self.pass) {
                if let (_, Some(doc)) = open_pass(Some(old), &self.keys, &self.app_id, &self.hwid_hex) {
                    let rest = |d: &Obj| d.iter().filter(|(k, _)| *k != "issued_at" && *k != "valid_until").map(|(k, v)| (k.clone(), v.clone())).collect::<Obj>();
                    let n = |d: &Obj, k: &str| d.get(k).and_then(|v| v.as_i64()).unwrap_or(0);
                    let step = n(cur, "issued_at") - n(&doc, "issued_at");
                    if rest(&doc) == rest(cur) && (0..3600).contains(&step) && n(&doc, "valid_until") <= n(cur, "valid_until")
                        && stored_seen.unwrap_or(0) <= seen.unwrap_or(0)
                    {
                        return;
                    }
                }
            }
        }
        if old.as_ref() != Some(&answer) || stored_seen != seen {
            self.state.change(|d| {
                d.insert("offline_pass".into(), answer.clone());
                match seen {
                    Some(s) => d.insert("latest_seen".into(), s.into()),
                    None => d.remove("latest_seen"),
                };
            });
        }
    }

    fn drop_pass(&mut self) {
        self.pass = None;
        self.pass_answer = None;
        if self.state.data.contains_key("offline_pass") {
            self.state.change(|d| {
                d.remove("offline_pass");
            });
        }
    }

    fn offline_status(&self) -> OfflineStatus {
        let Some(doc) = &self.pass else {
            return OfflineStatus { usable: false, reason: "no_pass".into(), until: None, seconds_left: 0, level: 0 };
        };
        let now = now();
        let until = doc.get("valid_until").and_then(|v| v.as_i64()).unwrap_or(0);
        let (reason, level) = judge_pass(doc, now, self.latest_seen);
        let usable = reason == "valid";
        OfflineStatus { usable, reason: reason.into(), until: Some(until), seconds_left: if usable { until - now } else { 0 }, level }
    }

    /// After `e`, go on with the offline pass if there is one. False: `e` stands.
    fn continue_offline(&mut self, e: &mut Error) -> bool {
        let network = matches!(e, Error::Network { .. });
        if !network && !NO_VERDICT.contains(&e.code()) {
            return false;
        }
        let status = self.offline_status();
        if let Error::Network { offline, .. } = e {
            *offline = if status.usable { String::new() } else { status.reason.clone() };
        }
        let Some(doc) = self.pass.clone() else { return false };
        // The name can be compared here. A password or a key cannot be checked without the server (SPEC 9).
        let other_user = self.typed_name.as_ref().map(|t| t.to_lowercase() != get_text(&doc, "user").to_lowercase()).unwrap_or(false);
        if !status.usable || other_user {
            if let Error::Network { offline, .. } = e {
                if status.usable {
                    *offline = "other_user".into();
                }
            }
            return false;
        }
        let now = now();
        let tiers = doc.get("tiers").and_then(|t| t.as_array()).cloned().unwrap_or_default();
        self.user = Some(UserInfo {
            username: get_text(&doc, "user").to_string(),
            level: status.level,
            tiers: tiers
                .iter()
                .map(|t| Tier {
                    name: str_of(t.get("name")),
                    level: t.get("level").and_then(|v| v.as_i64()).unwrap_or(0),
                    expires_at: t.get("expires_at").and_then(|v| v.as_i64()),
                    active: tier_active(t, now),
                })
                .collect(),
            created_at: None,
            last_login: None,
            offline: true,
        });
        self.offline = true;
        if now > self.latest_seen.unwrap_or(0) {
            self.latest_seen = Some(now);
            if now - get_int(&self.state.data, "latest_seen") >= CLOCK_TOLERANCE {
                self.state.change(|d| {
                    d.insert("latest_seen".into(), now.into());
                });
            }
        }
        true
    }

    fn forget(&mut self) {
        self.pass = None;
        self.pass_answer = None;
        self.state.change(|d| {
            for k in ["offline_pass", "installation", "report"] {
                d.remove(k);
            }
        });
    }

    fn check(&mut self) -> Result<UserInfo, Error> {
        let platform = self.platform.clone();
        let r = self.rpc("check", json!({"platform": platform}).as_object().cloned().unwrap(), true).and_then(|d| self.absorb(&d));
        if let Err(mut e) = r {
            if let Error::Auth(a) = &mut e {
                self.refused(a, false);
            }
            if !matches!(e, Error::Network { .. } | Error::Auth(_)) || self.creds.is_none() || !self.continue_offline(&mut e) {
                return Err(e);
            }
        }
        self.user.clone().ok_or_else(|| Error::SessionExpired("nobody is signed in".into()))
    }

    // -- updates and notices: also without a sign-in --

    /// A call that works before sign-in too. It uses the signed-in session if there is one, otherwise a session of its
    /// own, so that asking for an update never disturbs a sign-in.
    fn open_call(&mut self, method: &str, mut params: Obj) -> Result<Obj, Error> {
        self.check_fork();
        if self.sess.is_some() && self.user.is_some() && !self.offline {
            match self.rpc_once(method, &params, None) {
                Ok(r) => return self.data_of(r),
                Err(Error::SessionExpired(_)) => {} // the next check signs in again; this call goes on without
                Err(e) => return Err(e),
            }
        }
        if let Some(token) = self.state.data.get("installation").and_then(|i| i.get("token")).and_then(|t| t.as_str()) {
            params.insert("installation".into(), token.into());
        }
        let mut result = None;
        for fresh in [false, true] {
            let stale = self.side.as_ref().map(|s| s.opened.elapsed() > Duration::from_secs(50)).unwrap_or(true); // it lives for 60 s
            if fresh || stale {
                self.side = None;
                self.side = Some(self.handshake(true)?);
            }
            let side = self.side.as_mut().unwrap();
            match exchange(&self.net, &self.server, side, method, &params, None) {
                Ok(r) => {
                    result = Some(r);
                    break;
                }
                Err(e @ (Error::SessionExpired(_) | Error::Integrity(_))) => {
                    self.side = None;
                    if fresh || matches!(e, Error::Integrity(_)) {
                        return Err(e);
                    }
                }
                Err(e) => return Err(e),
            }
        }
        let result = result.expect("the loop ends with a result or returns");
        if text(result.get("code")) == Some("INSTALLATION_UNKNOWN") {
            self.state.change(|d| {
                d.remove("installation");
            });
        }
        let r = self.data_of(result);
        if let Err(Error::Auth(mut a)) = r {
            scrub(&mut a);
            return Err(Error::Auth(a));
        }
        r
    }

    /// The whole check of one release, with the clock and the numbers of this moment. None: no release.
    fn judge(&mut self, offer: Option<&Value>, changes: Option<&Value>) -> Result<Option<(Verdict, Obj)>, Error> {
        let known = self.state.data.get("key_changes").and_then(|k| k.as_array()).cloned().unwrap_or_default();
        let (current, keep) = current_release_key(&self.app_id, &self.release_key, &known, changes)?;
        if keep != known {
            // kept before the release is looked at: it is often still signed with the old key
            self.state.change(|d| {
                d.insert("key_changes".into(), Value::Array(keep.clone()));
            });
        }
        let offer = match offer {
            None | Some(Value::Null) => return Ok(None),
            Some(o) => o,
        };
        let installed_version = get_text(&self.state.data, "installed_version").to_string();
        let check = ReleaseCheck {
            release_key: &current,
            app_id: &self.app_id,
            platform: &self.platform,
            channel: &self.channel,
            version: &self.version,
            highest_installed: get_int(&self.state.data, "installed_sequence"),
            installed_version: &installed_version,
            now: now().max(self.server_time.unwrap_or(0)),
        };
        let (verdict, manifest) = check_release(offer, &check)?;
        if verdict == Verdict::Current {
            self.remember_installed(get_int(&manifest, "sequence"), get_text(&manifest, "version"));
        }
        Ok(Some((verdict, manifest)))
    }

    fn remember_installed(&mut self, sequence: i64, version: &str) {
        let d = &self.state.data;
        let newest = newer_version(get_text(d, "installed_version"), version).to_string();
        if sequence > get_int(d, "installed_sequence") || Some(newest.as_str()) != text(d.get("installed_version")) {
            let version = version.to_string();
            self.state.change(|d| mark_installed(d, sequence, &version));
        }
    }

    fn check_update(&mut self, key: Option<&str>) -> Result<Option<Update>, Error> {
        let mut params = json!({"platform": self.platform, "channel": self.channel}).as_object().cloned().unwrap();
        if let Some(k) = key.filter(|k| !k.is_empty()) {
            params.insert("key".into(), k.into());
        }
        let data = self.open_call("release.latest", params)?;
        self.saw_server_time(data.get("server_time"));
        if let Some(Value::Object(s)) = data.get("support") {
            self.support = Some(SupportInfo { ends_at: int_in(s.get("ends_at"), 0, MAX_TIME), ended: s.get("ended") == Some(&Value::Bool(true)) });
        }
        let mut offer = data.get("release").cloned();
        let changes = data.get("key_changes");
        let mut judged = self.judge(offer.as_ref(), changes)?;
        let current = matches!(judged, Some((Verdict::Current, _)));
        if let Some(held) = self.held_fix.clone() {
            let free = offer.as_ref().map(|o| truthy(o.get("download"))).unwrap_or(false);
            if !current && !free {
                // The license ran out and the newest release is not free. The refused sign-in named a security fix that is.
                if let Some((Verdict::Update, m)) = self.judge(Some(&held), changes)? {
                    offer = Some(held);
                    judged = Some((Verdict::Update, m));
                }
            }
        }
        self.send_report();
        match (judged, offer) {
            (Some((Verdict::Update, manifest)), Some(offer)) => Ok(Some(as_update(offer, &manifest))),
            _ => Ok(None),
        }
    }

    fn report(&mut self, release_id: &str, state: &str, detail: &str) -> bool {
        let report = json!({"release_id": release_id, "state": state, "detail": detail.chars().take(200).collect::<String>()});
        self.state.change(|d| {
            d.insert("report".into(), report.clone());
        });
        self.send_report()
    }

    /// Deliver the waiting report. Never fails: a lost report must not stop an update or a sign-in.
    fn send_report(&mut self) -> bool {
        let Some(Value::Object(report)) = self.state.data.get("report").cloned() else { return true };
        match self.open_call("update.result", report.clone()) {
            Ok(_) => {}
            Err(Error::Auth(a))
                if !(NO_VERDICT.contains(&a.code.as_str())
                    || ["RATE_LIMITED", "BLOCKED", "INSTALLATION_UNKNOWN", "MAINTENANCE"].contains(&a.code.as_str())) => {}
            Err(_) => return false,
        }
        let report = Value::Object(report);
        self.state.change(|d| {
            if d.get("report") == Some(&report) {
                d.remove("report");
            }
        });
        true
    }

    /// The version that was downloaded is the one that runs now: the installation worked.
    fn notice_installed_update(&mut self) {
        let Some(update) = self.state.data.get("update").and_then(|u| u.as_object()).cloned() else { return };
        if get_text(&update, "version") != self.version {
            return;
        }
        self.state.change(|d| {
            mark_installed(d, get_int(&update, "sequence"), get_text(&update, "version"));
            d.insert("report".into(), json!({"release_id": get_text(&update, "release_id"), "state": "installed", "detail": ""}));
            d.remove("update");
        });
    }

    fn end_session(&mut self) {
        if self.sess.as_ref().map(|s| s.signed_in).unwrap_or(false) && self.user.is_some() {
            self.save_pass(true);
            let _ = self.rpc_once("logout", &Obj::new(), Some(Duration::from_secs(4)));
        }
        self.destroy();
    }
}

fn as_update(offer: Value, manifest: &Obj) -> Update {
    let refused = if offer.get("download").map(|d| d.is_object()).unwrap_or(false) {
        String::new()
    } else if text(offer.get("download_refused")) == Some("LICENSE_EXPIRED") {
        "LICENSE_EXPIRED".into()
    } else {
        "LOGIN_REQUIRED".into()
    };
    let s = |n: &str| get_text(manifest, n).to_string();
    Update {
        id: str_of(offer.get("id")),
        version: s("version"),
        sequence: get_int(manifest, "sequence"),
        channel: s("channel"),
        security: manifest.get("security") == Some(&Value::Bool(true)),
        file_name: s("file_name"),
        size: get_int(manifest, "size"),
        sha256: s("sha256"),
        expires_at: get_int(manifest, "expires_at"),
        notes: plain(offer.get("notes")),
        published_at: int_in(offer.get("published_at"), 0, MAX_TIME),
        download_refused: refused,
        offer,
    }
}

// --- files -----------------------------------------------------------------------------------------------------------

/// None when the content is the signed one: size, then SHA-256.
pub fn problem_of(mut reader: impl Read, size: i64, sha: &str) -> Option<&'static str> {
    use sha2::{Digest, Sha256};
    let (mut digest, mut have) = (Sha256::new(), 0i64);
    let mut block = vec![0u8; 1 << 20];
    loop {
        match reader.read(&mut block) {
            Ok(0) => break,
            Ok(n) => {
                have += n as i64;
                if have > size {
                    break;
                }
                digest.update(&block[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Some("WRONG_SIZE"),
        }
    }
    if have != size {
        return Some("WRONG_SIZE");
    }
    if hex(&digest.finalize()) == sha { None } else { Some("WRONG_HASH") }
}

/// Reads the file from the disk, not what was sent.
fn file_problem(path: &Path, manifest: &Obj) -> Option<&'static str> {
    match fs::File::open(path) {
        Ok(f) => problem_of(f, get_int(manifest, "size"), get_text(manifest, "sha256")),
        Err(_) => Some("WRONG_SIZE"),
    }
}

fn size_of(path: &Path) -> u64 {
    fs::symlink_metadata(path).map(|m| m.len()).unwrap_or(0)
}

fn is_ours(name: &str) -> bool {
    let base = name.strip_suffix(".part").unwrap_or(name);
    match base.split_once('-') {
        Some((seq, hash)) => {
            (1..=10).contains(&seq.len()) && seq.bytes().all(|c| c.is_ascii_digit()) && hash.len() == 16
                && hash.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        }
        None => false,
    }
}

/// Remove what earlier updates left behind. Only names this SDK makes.
fn tidy(folder: &Path, keep: &str) {
    let Ok(entries) = fs::read_dir(folder) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_ours(&name) && name.replace(".part", "") != keep {
            let path = entry.path();
            if name.ends_with(".part") {
                delete(&path);
            } else {
                let _ = fs::remove_dir_all(&path);
            }
        }
    }
}

fn disk_problem(e: &std::io::Error) -> Error {
    Error::update(if disk_full(e) { "DISK_FULL" } else { "CANNOT_WRITE" })
}

// --- the client --------------------------------------------------------------------------------------------------------

/// The Wardfix client. All calls on a session are serialised with one lock; the client can be shared between threads
/// (`Arc<Client>`). Dropping it signs out (waiting a few seconds at most) and ends the heartbeat.
pub struct Client {
    shared: Arc<Shared>,
}

impl Client {
    /// `config` is the dashboard's `sdk-config.json` as JSON (see [`load_config`]). Wrong settings are an `SDKError`, before
    /// anything is sent.
    pub fn new(config: &Value, options: Options) -> Result<Client, Error> {
        let config = config.as_object().ok_or_else(|| Error::Sdk("the settings must be a JSON object".into()))?;
        let bad = || Error::Sdk("invalid settings: server_url, owner_id, app_id and public_keys are required".into());
        // A `domain`, or WARDFIX_DOMAIN in the environment, replaces `server_url`.
        let domain = text(config.get("domain")).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
            .or_else(|| std::env::var("WARDFIX_DOMAIN").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()));
        let server = match domain {
            Some(d) => server_url_of(&d),
            None => text(config.get("server_url")).ok_or_else(bad)?.trim_end_matches('/').to_string(),
        };
        let owner_id = text(config.get("owner_id")).ok_or_else(bad)?.to_string();
        let app_id = text(config.get("app_id")).ok_or_else(bad)?.to_string();
        let mut keys = Vec::new();
        for k in config.get("public_keys").and_then(|k| k.as_array()).ok_or_else(bad)? {
            let kid = text(k.get("kid")).ok_or_else(bad)?;
            let key = text(k.get("key")).and_then(b64u_decode).ok_or_else(bad)?;
            keys.push((kid.to_string(), key));
        }
        if let Some(p) = config.get("protocol") {
            if p.as_i64() != Some(1) {
                return Err(Error::Sdk("unsupported protocol version".into()));
            }
        }
        if keys.is_empty() || keys.iter().any(|(_, k)| k.len() != 32) {
            return Err(Error::Sdk("invalid settings: public_keys must contain Ed25519 keys".into()));
        }
        let release_key = match config.get("release_public_key") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::String(s)) if s.is_empty() => Vec::new(),
            Some(Value::String(s)) => b64u_decode(s).unwrap_or_else(|| vec![0]),
            Some(_) => vec![0],
        };
        if !release_key.is_empty() && release_key.len() != 32 {
            return Err(Error::Sdk("invalid settings: release_public_key must be an Ed25519 public key".into()));
        }
        let parts = split_url(&server);
        if !(parts.scheme == "https" || (parts.scheme == "http" && is_local(parts.host.as_deref()))) || parts.host.is_none() {
            return Err(Error::Sdk("server_url must use https://".into()));
        }
        if !is_version(&options.version) {
            return Err(Error::Sdk("version may contain letters, digits, dots, plus and minus, at most 32 characters".into()));
        }
        let platform = options.platform.clone().unwrap_or_else(|| detect_platform().to_string());
        if !is_platform(&platform) {
            return Err(Error::Sdk("platform must be a name such as windows-x64".into()));
        }
        let channel = options.channel.clone().or_else(|| text(config.get("channel")).filter(|c| !c.is_empty()).map(String::from))
            .unwrap_or_else(|| "stable".into());
        if channel != "stable" && channel != "beta" {
            return Err(Error::Sdk("channel must be stable or beta".into()));
        }
        let net = Arc::new(Net::new(options.timeout, &options.proxy, options.ca_file.as_deref())?);
        let hwid = compute_hwid(&app_id, &options.fingerprint.clone().unwrap_or_else(raw_fingerprint));
        let hwid_hex = hex(&hwid);
        let client_hash = match &options.client_hash {
            ClientHash::Auto => own_hash(),
            ClientHash::None => None,
            ClientHash::Hex(h) => Some(h.clone()),
        };
        let folder = match &options.state_dir {
            StateDir::Auto => default_state_folder(),
            StateDir::Memory => None,
            StateDir::Path(p) => Some(p.clone()),
        };
        let state = State::new(folder, &app_id, &hwid_hex);
        let mut core = Core {
            server, owner_id, app_id, keys, release_key, version: options.version.clone(), platform, channel, timeout: options.timeout, hwid,
            hwid_hex, client_hash, net, pid: std::process::id(), sess: None, side: None, creds: None, creds_accepted: false, typed_name: None,
            server_time: None, user: None, app: None, offline: false, held_fix: None, notices_waiting: 0, latest: None, support: None, state,
            pass: None, pass_answer: None, latest_seen: None,
        };
        core.load_pass();
        core.notice_installed_update();
        let on_invalid = options.on_invalid.unwrap_or_else(|| Box::new(|_reason: &str| std::process::exit(1)));
        Ok(Client {
            shared: Arc::new(Shared {
                core: Mutex::new(core),
                on_invalid: Mutex::new(on_invalid),
                hb: Mutex::new(None),
                interval: options.heartbeat_interval.as_secs_f64(),
            }),
        })
    }

    fn core(&self) -> MutexGuard<'_, Core> {
        lock(&self.shared.core)
    }

    // -- what is known --

    /// This device's ID as hex, the same value the dashboard shows.
    pub fn hwid(&self) -> String {
        self.core().hwid_hex.clone()
    }

    pub fn user(&self) -> Option<UserInfo> {
        self.core().user.clone()
    }

    pub fn app(&self) -> Option<AppInfo> {
        self.core().app.clone()
    }

    /// Unix time from the last signed answer. Compare tier dates against this rather than the local clock.
    pub fn server_time(&self) -> Option<i64> {
        self.core().server_time
    }

    /// Somebody is signed in, or the offline pass stands in for that.
    pub fn authenticated(&self) -> bool {
        let c = self.core();
        c.user.is_some() && (c.sess.is_some() || c.offline)
    }

    /// True while the program runs on its offline pass.
    pub fn offline(&self) -> bool {
        self.core().offline
    }

    /// How many notices wait, as of the last answer.
    pub fn notices_waiting(&self) -> i64 {
        self.core().notices_waiting
    }

    /// `{"version", "sequence", "security"}` of the last `check`: a hint that `check_update` is worth a call, not verified.
    pub fn latest(&self) -> Option<Value> {
        self.core().latest.clone()
    }

    pub fn support(&self) -> Option<SupportInfo> {
        self.core().support.clone()
    }

    /// Why the state file could not be read or written the last time, or "". The program works all the same.
    pub fn state_error(&self) -> String {
        self.core().state.error.clone()
    }

    /// Whether this program could go on without a connection, and for how long. Asks nobody.
    pub fn offline_status(&self) -> OfflineStatus {
        self.core().offline_status()
    }

    // -- sign-in --

    /// Sign in with a license key alone; the account is made on first use. Without a connection the offline pass of this
    /// device stands in: the key cannot be checked then.
    pub fn license(&self, key: &str) -> Result<UserInfo, Error> {
        self.auth("license", json!({"key": key}), Creds::License(key.into()))
    }

    /// Sign in with an account. Without a connection the offline pass of the same account stands in; the password cannot be
    /// checked then.
    pub fn login(&self, username: &str, password: &str) -> Result<UserInfo, Error> {
        self.auth("login", json!({"username": username, "password": password}), Creds::Login(username.into(), password.into()))
    }

    /// Make an account. `key` is needed when the product works with keys.
    pub fn register(&self, username: &str, password: &str, key: Option<&str>) -> Result<UserInfo, Error> {
        let mut params = json!({"username": username, "password": password});
        if let Some(k) = key.filter(|k| !k.is_empty()) {
            params["key"] = k.into();
        }
        self.auth("register", params, Creds::Login(username.into(), password.into()))
    }

    fn auth(&self, method: &str, params: Value, creds: Creds) -> Result<UserInfo, Error> {
        let user = self.core().auth(method, params.as_object().cloned().unwrap(), creds)?;
        self.start_heartbeat();
        Ok(user)
    }

    /// Add another key's tier and time to the user who is signed in.
    pub fn redeem(&self, key: &str) -> Result<UserInfo, Error> {
        let mut c = self.core();
        let data = c.rpc("redeem", json!({"key": key}).as_object().cloned().unwrap(), true)?;
        let user = user_from(data.get("user")).ok_or_else(|| integrity("malformed answer"))?;
        c.user = Some(user.clone());
        Ok(user)
    }

    /// Check access again now. The heartbeat does this by itself. Without a connection and with a good pass the user comes
    /// back with `offline` set.
    pub fn check(&self) -> Result<UserInfo, Error> {
        self.core().check()
    }

    /// A variable of the product (its minimum level applies).
    pub fn get_var(&self, name: &str) -> Result<String, Error> {
        let d = self.core().rpc("var.get", json!({"name": name}).as_object().cloned().unwrap(), true)?;
        Ok(str_of(d.get("value")))
    }

    /// A variable stored per customer. Missing names: `AuthError` `NOT_FOUND`.
    pub fn get_user_var(&self, name: &str) -> Result<String, Error> {
        let d = self.core().rpc("uservar.get", json!({"name": name}).as_object().cloned().unwrap(), true)?;
        Ok(str_of(d.get("value")))
    }

    pub fn set_user_var(&self, name: &str, value: &str) -> Result<(), Error> {
        self.core().rpc("uservar.set", json!({"name": name, "value": value}).as_object().cloned().unwrap(), true)?;
        Ok(())
    }

    /// A protected file, in memory. It is protected on its way but not signed with the release key: whoever controls the
    /// server can change it. Code that you run from a payload runs what the server sends.
    pub fn get_payload(&self, name: &str) -> Result<Vec<u8>, Error> {
        use base64::Engine;
        let d = self.core().rpc("payload.get", json!({"name": name}).as_object().cloned().unwrap(), true)?;
        text(d.get("data"))
            .and_then(|t| base64::engine::general_purpose::STANDARD.decode(t).ok())
            .ok_or_else(|| integrity("malformed payload"))
    }

    /// Call one of the product's proxy endpoints through the server.
    pub fn call(&self, name: &str, params: Obj) -> Result<ProxyResponse, Error> {
        use base64::Engine;
        let d = self.core().rpc("proxy.call", json!({"name": name, "params": params}).as_object().cloned().unwrap(), true)?;
        let body = match d.get("body") {
            None => Vec::new(),
            Some(Value::String(s)) => base64::engine::general_purpose::STANDARD.decode(s).map_err(|_| integrity("malformed proxy response"))?,
            Some(_) => return Err(integrity("malformed proxy response")),
        };
        Ok(ProxyResponse { status: d.get("status").and_then(|s| s.as_i64()).unwrap_or(0), content_type: str_of(d.get("content_type")), body })
    }

    /// One line (at most 256 characters) for the product's event log.
    pub fn log(&self, message: &str) -> Result<(), Error> {
        let m: String = message.chars().take(256).collect();
        self.core().rpc("log", json!({"message": m}).as_object().cloned().unwrap(), true)?;
        Ok(())
    }

    /// Ban this user and device for good, if the product allows it. There is no undo from the program.
    pub fn selfban(&self, reason: &str) -> Result<(), Error> {
        let r: String = reason.chars().take(256).collect();
        self.core().rpc("selfban", json!({"reason": r}).as_object().cloned().unwrap(), false)?;
        self.stop_heartbeat();
        let mut c = self.core();
        c.drop_pass();
        c.destroy();
        c.creds = None;
        Ok(())
    }

    /// End the session now and stop the heartbeat. The offline pass stays; use [`Client::forget`] as well when a person
    /// signs out for good.
    pub fn logout(&self) -> Result<(), Error> {
        self.stop_heartbeat();
        let mut c = self.core(); // in one piece, so that a heartbeat which is still waiting cannot sign in again
        let r = if c.sess.as_ref().map(|s| s.signed_in).unwrap_or(false) { c.rpc("logout", Obj::new(), false).map(|_| ()) } else { Ok(()) };
        c.destroy();
        c.creds = None;
        r
    }

    /// Remove the offline pass, the installation token and a waiting report from this computer. The number of the installed
    /// release and the release key stay: they protect against old versions.
    pub fn forget(&self) {
        self.core().forget();
    }

    /// Sign out if necessary and end the heartbeat. Waits a few seconds at most.
    pub fn close(&self) {
        if let Some(h) = lock(&self.shared.hb).as_ref() {
            h.stop.set();
        }
        let give_up = Instant::now() + Duration::from_secs(3);
        let guard = loop {
            match self.shared.core.try_lock() {
                Ok(g) => break Some(g),
                Err(TryLockError::Poisoned(p)) => break Some(p.into_inner()),
                Err(TryLockError::WouldBlock) if Instant::now() < give_up => thread::sleep(Duration::from_millis(10)),
                Err(TryLockError::WouldBlock) => break None,
            }
        };
        if let Some(mut c) = guard {
            c.end_session();
            c.creds = None;
        }
        self.stop_heartbeat();
    }

    // -- updates --

    /// The newest release for this computer if it is newer than this program, otherwise None. Works without a sign-in.
    /// `key` is a license key somebody typed in. `UpdateError` when an update cannot be trusted: that is not "no update".
    pub fn check_update(&self, key: Option<&str>) -> Result<Option<Update>, Error> {
        self.core().check_update(key)
    }

    /// Fetch the file, check size and SHA-256, and return its path. It never runs, installs or unpacks anything. Blocks,
    /// so call it from a worker thread. `progress(done, total)` returns false to stop; the piece stays for the next time.
    pub fn download_update(&self, update: &Update, folder: Option<&Path>, mut progress: Option<&mut dyn FnMut(u64, u64) -> bool>)
                           -> Result<PathBuf, Error> {
        let (manifest, state_folder) = {
            let mut c = self.core();
            let judged = c.judge(Some(&update.offer), None)?;
            (judged.map(|j| j.1).ok_or_else(|| Error::update("BAD_RELEASE"))?, c.state.folder.clone())
        };
        if !update.download_refused.is_empty() {
            return Err(Error::update(&update.download_refused));
        }
        let folder = match folder {
            Some(f) => f.to_path_buf(),
            None => match state_folder {
                Some(s) => s.join("downloads"),
                None => {
                    let mut r = [0u8; 6];
                    state::getrandom(&mut r);
                    std::env::temp_dir().join(format!("wardfix-{}", hex(&r)))
                }
            },
        };
        let folder = std::path::absolute(&folder).unwrap_or(folder);
        let name = format!("{}-{}", get_int(&manifest, "sequence"), &get_text(&manifest, "sha256")[..16]);
        let final_path = folder.join(&name).join(get_text(&manifest, "file_name"));
        let part = folder.join(format!("{name}.part"));
        let mut offer = update.offer.clone();
        let result = (|| -> Result<(), Error> {
            make_dirs(&folder).map_err(|e| disk_problem(&e))?;
            let lock = FileLock::take(&folder.join("wardfix-download.lock"), Duration::ZERO);
            if !lock.held {
                return Err(Error::update("DOWNLOAD_BUSY"));
            }
            if file_problem(&final_path, &manifest).is_some() {
                delete(&final_path);
                self.fetch(&mut offer, &manifest, &part, &mut progress)?;
                make_dirs(final_path.parent().unwrap()).map_err(|e| disk_problem(&e))?;
                patiently(|| fs::rename(&part, &final_path)).map_err(|e| disk_problem(&e))?;
            }
            tidy(&folder, &name);
            Ok(())
        })();
        if let Err(e) = result {
            if matches!(e.code(), "WRONG_SIZE" | "WRONG_HASH") {
                self.core().report(&update.id, "failed", e.code());
            }
            return Err(e);
        }
        let mut c = self.core();
        let stored = json!({"release_id": update.id, "version": get_text(&manifest, "version"), "sequence": get_int(&manifest, "sequence")});
        c.state.change(|d| {
            d.insert("update".into(), stored.clone());
        });
        c.report(&update.id, "downloaded", "");
        Ok(final_path)
    }

    /// Bring `part` to the signed size and content, or fail and leave at most a piece that can be continued.
    fn fetch(&self, offer: &mut Value, manifest: &Obj, part: &Path, progress: &mut Option<&mut dyn FnMut(u64, u64) -> bool>) -> Result<(), Error> {
        let size = get_int(manifest, "size") as u64;
        let mut refreshed = false;
        loop {
            let mut have = size_of(part);
            if have > size {
                delete(part);
                have = 0;
            }
            if have < size {
                match self.stream(offer, manifest, part, have, progress) {
                    Err(Error::Update(u)) if u.code == "LINK_EXPIRED" && !refreshed => {
                        refreshed = true;
                        let fresh = self.check_update(None)?;
                        match fresh {
                            Some(f) if f.sha256 == get_text(manifest, "sha256") && f.can_download() => *offer = f.offer,
                            _ => return Err(Error::update("LINK_EXPIRED")),
                        }
                        continue;
                    }
                    other => other?,
                }
            }
            match file_problem(part, manifest) {
                None => return Ok(()),
                Some(problem) => {
                    delete(part);
                    if have == 0 {
                        return Err(Error::update(problem));
                    }
                    // The piece from an earlier attempt was bad. Once more from the start; then the answer counts.
                }
            }
        }
    }

    fn open_download(&self, offer: &Value, have: u64) -> Result<ureq::Response, Error> {
        let (net, server) = {
            let c = self.core();
            (c.net.clone(), c.server.clone())
        };
        let url = offer.get("download").and_then(|d| d.as_object()).and_then(|d| d.get("url"));
        let (mut url, own) = download_address(&server, url)?;
        for _ in 0..6 {
            let response = net.get(&url, have)?;
            if ![301, 302, 303, 307, 308].contains(&response.status()) {
                return Ok(response);
            }
            let location = response.header("Location").unwrap_or("").to_string();
            drop(response);
            if own {
                return Err(Error::update("BAD_LINK")); // the license server sends the file itself
            }
            // Other servers may send us on, also to another host: no secret goes along, and the signature decides.
            let joined = url::Url::parse(&url).and_then(|b| b.join(&location)).map_err(|_| Error::update("BAD_LINK"))?;
            url = external_address(&server, Some(&Value::String(joined.to_string())))?;
        }
        Err(Error::update("BAD_LINK"))
    }

    fn stream(&self, offer: &Value, manifest: &Obj, part: &Path, mut have: u64, progress: &mut Option<&mut dyn FnMut(u64, u64) -> bool>)
              -> Result<(), Error> {
        let size = get_int(manifest, "size") as u64;
        let response = self.open_download(offer, have)?;
        match response.status() {
            206 => {
                let range = response.header("Content-Range").unwrap_or("");
                let span = range.strip_prefix("bytes ").and_then(|r| {
                    let (a, rest) = r.split_once('-')?;
                    let (b, c) = rest.split_once('/')?;
                    let num = |s: &str| (1..=18).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_digit());
                    (num(a) && num(b) && num(c)).then(|| (a.parse::<u64>().ok(), c.parse::<u64>().ok()))
                });
                if have == 0 || span != Some((Some(have), Some(size))) {
                    delete(part);
                    return Err(Error::network("the server sent another part of the file"));
                }
            }
            200 => have = 0,
            416 => {
                delete(part);
                return Err(Error::network("the download cannot be continued; try again"));
            }
            404 | 410 => return Err(Error::update("LINK_EXPIRED")),
            429 => {
                let wait = response.header("Retry-After").unwrap_or("");
                let mut e = AuthError::new("RATE_LIMITED", "Too many downloads. Try again later.", Obj::new());
                e.retry_after = if (1..=9).contains(&wait.len()) && wait.bytes().all(|c| c.is_ascii_digit()) { wait.parse().unwrap_or(0) } else { 0 };
                return Err(Error::Auth(e));
            }
            s => return Err(Error::network(format!("download failed with HTTP {s}"))),
        }
        if let Some(expected) = content_length(&response) {
            if have + expected != size {
                delete(part);
                return Err(Error::update("WRONG_SIZE"));
            }
        }
        if let Some(free) = part.parent().and_then(free_space) {
            if free < size - have {
                return Err(Error::update("DISK_FULL"));
            }
        }
        if have == 0 {
            delete(part);
        }
        let disk = |e: std::io::Error| {
            if disk_full(&e) {
                delete(part);
            }
            disk_problem(&e)
        };
        let mut options = private_options();
        options.append(true);
        if have == 0 {
            options.create_new(true);
        }
        let mut fh = options.open(part).map_err(disk)?;
        let give_up = Instant::now() + Duration::from_secs(600 + (size - have) / SLOWEST);
        let mut reader = response.into_reader();
        let mut block = vec![0u8; BLOCK];
        loop {
            let n = match reader.read(&mut block) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(Error::network(format!("{:?}", e.kind()))), // cut short: the piece stays
            };
            if n == 0 {
                break;
            }
            have += n as u64;
            if have > size {
                break;
            }
            fh.write_all(&block[..n]).map_err(disk)?;
            if let Some(p) = progress.as_mut() {
                if !p(have, size) {
                    return Err(Error::Sdk("the program stopped the download".into()));
                }
            }
            if Instant::now() > give_up {
                return Err(Error::update("DOWNLOAD_TOO_SLOW"));
            }
        }
        fh.sync_all().map_err(disk)?;
        drop(fh);
        if have > size {
            delete(part);
            return Err(Error::update("WRONG_SIZE"));
        }
        if have < size {
            return Err(Error::network("the download was cut short"));
        }
        Ok(())
    }

    /// Check a downloaded file again, right before you start it. `UpdateError` when it is not the signed one.
    pub fn verify_file(&self, path: &Path, update: &Update) -> Result<(), Error> {
        let manifest = self.core().judge(Some(&update.offer), None)?.map(|j| j.1).ok_or_else(|| Error::update("BAD_RELEASE"))?;
        match file_problem(path, &manifest) {
            None => Ok(()),
            Some(p) => Err(Error::update(p)),
        }
    }

    /// Tell the company what became of an update: "downloaded", "installed" or "failed". `detail` is a short text without
    /// personal data. False: not delivered yet; the SDK tries again at the next contact.
    pub fn report_update(&self, update: &Update, state: &str, detail: &str) -> Result<bool, Error> {
        if !["downloaded", "installed", "failed"].contains(&state) {
            return Err(Error::Sdk("state must be downloaded, installed or failed".into()));
        }
        let mut c = self.core();
        if state == "installed" {
            c.remember_installed(update.sequence, &update.version);
            c.state.change(|d| {
                d.remove("update");
            });
        }
        Ok(c.report(&update.id, state, detail))
    }

    /// Security notices for this installation, oldest first. Show each one as plain text, then call `notice_shown`.
    pub fn notices(&self, language: &str) -> Result<Vec<Notice>, Error> {
        let language: String = language.chars().take(16).collect();
        let data = self.core().open_call("notice.list", json!({"language": language}).as_object().cloned().unwrap())?;
        let mut out = Vec::new();
        for n in data.get("notices").and_then(|n| n.as_array()).cloned().unwrap_or_default() {
            let Some(id) = text(n.get("id")).filter(|i| is_notice_id(i)) else { continue };
            out.push(Notice {
                id: id.to_string(),
                created_at: int_in(n.get("created_at"), 0, MAX_TIME).unwrap_or(0),
                severity: plain(n.get("severity")),
                exploited: n.get("exploited") == Some(&Value::Bool(true)),
                subject: plain(n.get("subject")),
                body: plain(n.get("body")),
                versions: n.get("versions").and_then(|v| v.as_array()).map(|v| v.iter().map(|x| plain(Some(x))).collect()).unwrap_or_default(),
                fixed_in: plain(n.get("fixed_in")),
                release_id: plain(n.get("release_id")),
            });
        }
        Ok(out)
    }

    /// The person has seen this notice.
    pub fn notice_shown(&self, notice: &Notice) -> Result<(), Error> {
        let mut c = self.core();
        c.open_call("notice.shown", json!({"id": notice.id}).as_object().cloned().unwrap())?;
        c.notices_waiting = (c.notices_waiting - 1).max(0);
        Ok(())
    }

    // -- heartbeat --

    fn start_heartbeat(&self) {
        let interval = self.shared.interval;
        if interval <= 0.0 {
            return;
        }
        let mut hb = lock(&self.shared.hb);
        if hb.as_ref().map(|h| !h.handle.is_finished() && !h.stop.is_set()).unwrap_or(false) {
            return;
        }
        let stop = Arc::new(Stop { flag: Mutex::new(false), cv: Condvar::new() });
        let (weak, s) = (Arc::downgrade(&self.shared), stop.clone());
        if let Ok(handle) = thread::Builder::new().name("wardfix-heartbeat".into()).spawn(move || heartbeat_loop(weak, s, interval)) {
            *hb = Some(Heartbeat { stop, handle });
        }
    }

    fn stop_heartbeat(&self) {
        let Some(h) = lock(&self.shared.hb).take() else { return };
        h.stop.set();
        if h.handle.thread().id() == thread::current().id() {
            return;
        }
        let give_up = Instant::now() + Duration::from_secs(2);
        while !h.handle.is_finished() && Instant::now() < give_up {
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.close();
    }
}

fn own_hash() -> Option<String> {
    use sha2::{Digest, Sha256};
    let mut f = fs::File::open(std::env::current_exe().ok()?).ok()?;
    let mut h = Sha256::new();
    let mut block = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut block).ok()?;
        if n == 0 {
            break;
        }
        h.update(&block[..n]);
    }
    Some(hex(&h.finalize()))
}

/// "" = fine, "again" = nobody answered and the pass does not help, anything else = access ended for this reason.
fn beat(shared: &Shared) -> String {
    match lock(&shared.core).check() {
        Ok(_) => String::new(),
        Err(Error::Network { .. }) => "again".into(),
        Err(Error::Auth(a)) if a.code == "RATE_LIMITED" => String::new(), // too many customers behind one address
        Err(Error::Auth(a)) if NO_VERDICT.contains(&a.code.as_str()) => "again".into(),
        Err(Error::Auth(a)) => a.code,
        Err(e) => e.name().into(),
    }
}

fn heartbeat_loop(weak: Weak<Shared>, stop: Arc<Stop>, interval: f64) {
    let mut failures = 0;
    let mut last = now();
    loop {
        // A slightly random interval keeps thousands of programs from asking in the same second after an outage.
        let mut r = [0u8; 2];
        state::getrandom(&mut r);
        let factor = 0.9 + 0.2 * (u16::from_be_bytes(r) as f64 / 65535.0);
        if stop.wait(interval * factor) {
            return;
        }
        let Some(shared) = weak.upgrade() else { return };
        if (now() - last) as f64 > 2.0 * interval + 60.0 {
            failures = 0; // the computer slept: give the network time to come back
        }
        // Nothing may leave this thread, a panic least of all (SPEC 19): it counts as a failure.
        let mut reason = catch_unwind(AssertUnwindSafe(|| beat(&shared))).unwrap_or_else(|_| {
            log::error!("heartbeat failed: panic");
            "again".into()
        });
        last = now();
        if stop.is_set() {
            return; // closed while the call was running
        }
        if reason == "again" {
            failures += 1;
            if failures < 3 {
                continue;
            }
            let status = lock(&shared.core).offline_status();
            reason = match status.reason.as_str() {
                "expired" => "OFFLINE_EXPIRED",
                "clock_turned_back" => "CLOCK_TURNED_BACK",
                _ => "NETWORK",
            }
            .into();
        } else if reason.is_empty() {
            failures = 0;
            continue;
        }
        let _ = catch_unwind(AssertUnwindSafe(|| invalid(&shared, &stop, &reason)));
        return;
    }
}

/// Access ends: forget the session, tell the program once, end the thread.
fn invalid(shared: &Shared, stop: &Arc<Stop>, reason: &str) {
    lock(&shared.core).destroy();
    {
        let mut hb = lock(&shared.hb);
        if hb.as_ref().map(|h| Arc::ptr_eq(&h.stop, stop)).unwrap_or(false) {
            *hb = None; // this thread ends here
        }
    }
    let mut handler = lock(&shared.on_invalid);
    if catch_unwind(AssertUnwindSafe(|| handler(reason))).is_err() {
        log::error!("on_invalid failed: panic");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_problems() {
        let sha = hex(&sha256(&[b"abc"]));
        assert_eq!(problem_of(&b"abc"[..], 3, &sha), None);
        assert_eq!(problem_of(&b"abd"[..], 3, &sha), Some("WRONG_HASH"));
        assert_eq!(problem_of(&b"abcd"[..], 3, &sha), Some("WRONG_SIZE"));
        assert_eq!(problem_of(&b"ab"[..], 3, &sha), Some("WRONG_SIZE"));
    }

    #[test]
    fn only_own_leftovers_are_tidied() {
        assert!(is_ours("7-0123456789abcdef"));
        assert!(is_ours("7-0123456789abcdef.part"));
        assert!(!is_ours("setup.exe"));
        assert!(!is_ours("7-0123456789ABCDEF"));
        assert!(!is_ours("wardfix-download.lock"));
    }

    #[test]
    fn domains() {
        assert_eq!(server_url_of("license.example.com"), "https://license.example.com");
        assert_eq!(server_url_of("localhost:8000/"), "http://localhost:8000");
        assert_eq!(server_url_of("https://x.example"), "https://x.example");
    }

    fn config(url: &str) -> Value {
        json!({"server_url": url, "owner_id": "o".repeat(26), "app_id": "a".repeat(26), "protocol": 1,
               "public_keys": [{"kid": "k1", "key": b64u(&[1u8; 32])}]})
    }

    fn options() -> Options {
        let mut o = Options::new("1.0.0");
        o.state_dir = StateDir::Memory;
        o.fingerprint = Some(vec![1, 2, 3]);
        o.client_hash = ClientHash::None;
        o.proxy = Proxy::None;
        o
    }

    #[test]
    fn wrong_settings_are_refused_before_anything_is_sent() {
        for url in ["http://license.example.com", "http://127.0.0.1.example.com", "ftp://127.0.0.1", "license"] {
            assert_eq!(Client::new(&config(url), options()).err().map(|e| e.name()), Some("SDKError"), "{url}");
        }
        assert!(Client::new(&config("http://127.0.0.1:1"), options()).is_ok());
        assert!(Client::new(&config("https://license.example.com"), options()).is_ok());
        let mut o = options();
        o.version = "1.0 beta".into();
        assert!(Client::new(&config("https://license.example.com"), o).is_err());
        let mut c = config("https://license.example.com");
        c["release_public_key"] = "AAAA".into();
        assert!(Client::new(&c, options()).is_err());
    }

    #[test]
    fn a_call_without_server_is_a_network_error_quickly() {
        // Port 9 on this computer: nobody listens. No license key leaves the error.
        let mut o = options();
        o.timeout = Duration::from_secs(1);
        let client = Client::new(&config("http://127.0.0.1:9"), o).unwrap();
        let started = Instant::now();
        let err = client.license("SECRET-KEY-1234").unwrap_err();
        assert_eq!(err.name(), "NetworkError");
        assert_eq!(err.offline(), "no_pass");
        assert!(!format!("{err} {err:?}").contains("SECRET-KEY-1234"));
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(!client.authenticated());
    }

    #[test]
    fn state_without_disk_and_forget() {
        let dir = std::env::temp_dir().join(format!("wardfix-rust-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut o = options();
        o.state_dir = StateDir::Path(dir.clone());
        let client = Client::new(&config("http://127.0.0.1:9"), o).unwrap();
        {
            let mut c = client.core();
            c.state.change(|d| {
                d.insert("installation".into(), json!({"id": "i", "token": "t"}));
                d.insert("installed_sequence".into(), 7.into());
            });
            c.state.change(|d| {
                mark_installed(d, 3, "1.0.0"); // never goes down
            });
        }
        client.forget();
        let text = fs::read_to_string(dir.join("a".repeat(26)).join("state.json")).unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["format"], "wardfix/state/v1");
        assert_eq!(v["installed_sequence"], 7);
        assert!(v.get("installation").is_none());
        drop(client);
        let _ = fs::remove_dir_all(&dir);
    }
}
