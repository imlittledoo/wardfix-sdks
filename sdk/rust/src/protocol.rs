//! The pure parts of protocol `wardfix/v1`: encodings, the handshake, call frames and the signed documents.
//! Rules and the order of the checks: `sdk/SPEC.md`. Vectors: `sdk/conformance/vectors.json`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use hkdf::Hkdf;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};

use crate::error::Error;

pub const PROTO: &str = "wardfix/v1";
pub const MAX_SIGNED: usize = 4096;
pub const MAX_PASS: usize = 65536;
pub const MAX_KEY_CHANGES: usize = 100;
pub const MAX_SEQUENCE: i64 = 2_000_000_000;
pub const MAX_SIZE: i64 = (1i64 << 53) - 1;
pub const MAX_TIME: i64 = 1i64 << 40;
/// Seconds the clock may be behind without counting as turned back (SPEC 20.1).
pub const CLOCK_TOLERANCE: i64 = 300;

pub type Obj = Map<String, Value>;

// --- encodings ------------------------------------------------------------------------------------------

pub fn b64u(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Strict base64url without padding: only `A-Z a-z 0-9 - _`, no length 4n+1, no bits left over.
pub fn b64u_decode(text: &str) -> Option<Vec<u8>> {
    if text.len() % 4 == 1 || !text.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_') {
        return None;
    }
    let data = URL_SAFE_NO_PAD.decode(text).ok()?;
    if b64u(&data) != text {
        return None;
    }
    Some(data)
}

/// The same for any JSON value: only text can be base64url.
pub fn b64u_value(value: Option<&Value>) -> Option<Vec<u8>> {
    match value {
        Some(Value::String(s)) => b64u_decode(s),
        _ => None,
    }
}

pub fn lp(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
    out
}

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

#[allow(dead_code)]
pub fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok()).collect()
}

pub fn signed_message(kind: &str, body: &[u8]) -> Vec<u8> {
    let mut out = lp(format!("{PROTO}/{kind}").as_bytes());
    out.extend(lp(body));
    out
}

pub fn compute_hwid(app_id: &str, raw_fingerprint: &[u8]) -> [u8; 32] {
    sha256(&[&lp(format!("{PROTO}/hwid").as_bytes()), &lp(app_id.as_bytes()), &lp(raw_fingerprint)])
}

pub fn key_id(public_key: &[u8]) -> String {
    b64u(&sha256(&[public_key]))[..16].to_string()
}

// --- strict JSON --------------------------------------------------------------------------------------------

/// UTF-8, an object outside. Deep nesting is an error (serde_json stops at 128 levels), never a crash.
pub fn json_object(raw: &[u8]) -> Option<Obj> {
    match serde_json::from_slice::<Value>(raw) {
        Ok(Value::Object(m)) => Some(m),
        _ => None,
    }
}

/// A whole number in a range. `true`, `"5"` and `5.0` are not 5.
pub fn int_in(value: Option<&Value>, low: i64, high: i64) -> Option<i64> {
    match value {
        Some(Value::Number(n)) => n.as_i64().filter(|v| (low..=high).contains(v)),
        _ => None,
    }
}

pub fn text(value: Option<&Value>) -> Option<&str> {
    match value {
        Some(Value::String(s)) => Some(s.as_str()),
        _ => None,
    }
}

/// Python's truth of a JSON value, where the reference SDK relies on it.
pub fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().map(|f| f != 0.0).unwrap_or(true),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

pub fn is_version(v: &str) -> bool {
    (1..=32).contains(&v.len()) && v.bytes().all(|c| c.is_ascii_alphanumeric() || b".+-".contains(&c))
}

pub fn is_platform(v: &str) -> bool {
    (1..=32).contains(&v.len()) && v.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

pub fn is_sha256(v: &str) -> bool {
    v.len() == 64 && v.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

pub fn is_notice_id(v: &str) -> bool {
    v.len() == 26 && v.bytes().all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c))
}

// --- signatures -----------------------------------------------------------------------------------------------

/// The group order of Ed25519, little-endian.
const ORDER: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

fn below_order(s: &[u8]) -> bool {
    for i in (0..32).rev() {
        if s[i] != ORDER[i] {
            return s[i] < ORDER[i];
        }
    }
    false
}

pub fn verified(public_key: &[u8], signature: &[u8], message: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (<[u8; 32]>::try_from(public_key), <[u8; 64]>::try_from(signature)) else {
        return false;
    };
    // Checked here first: libraries differ exactly at this point (SPEC 19).
    if !below_order(&sig[32..]) {
        return false;
    }
    match VerifyingKey::from_bytes(&pk) {
        Ok(key) => key.verify(message, &Signature::from_bytes(&sig)).is_ok(),
        Err(_) => false,
    }
}

// --- handshake and calls -----------------------------------------------------------------------------------------

pub struct Keys {
    pub session_id: [u8; 32],
    pub k_c2s: [u8; 32],
    pub k_s2c: [u8; 32],
    pub public_key: Vec<u8>,
}

pub enum Handshake {
    /// A session, and the body it came with.
    Open(Keys, Obj),
    /// A refusal the server signed.
    Refused(Obj),
}

#[allow(clippy::too_many_arguments)]
pub fn transcript_hash(owner_id: &str, app_id: &str, version: &str, hwid: &[u8], client_pub: &[u8], client_nonce: &[u8],
                       server_pub: &[u8], server_nonce: &[u8], session_id: &[u8]) -> [u8; 32] {
    let parts: Vec<Vec<u8>> = [format!("{PROTO}/init").as_bytes(), owner_id.as_bytes(), app_id.as_bytes(), version.as_bytes(), hwid,
                               client_pub, client_nonce, server_pub, server_nonce, session_id]
        .iter()
        .map(|p| lp(p))
        .collect();
    let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
    sha256(&refs)
}

pub fn derive_keys(shared: &[u8], client_nonce: &[u8], server_nonce: &[u8], th: &[u8]) -> ([u8; 32], [u8; 32]) {
    let salt = [client_nonce, server_nonce].concat();
    let info = [format!("{PROTO}/keys").as_bytes(), th].concat();
    let mut okm = [0u8; 64];
    Hkdf::<Sha256>::new(Some(&salt), shared).expand(&info, &mut okm).expect("64 bytes is a valid length");
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    a.copy_from_slice(&okm[..32]);
    b.copy_from_slice(&okm[32..]);
    (a, b)
}

fn integrity(what: &str) -> Error {
    Error::Integrity(what.to_string())
}

/// The answer to `init`. The body is read only after its signature was checked. `IntegrityError` for all that is not genuine.
#[allow(clippy::too_many_arguments)]
pub fn finish_handshake(content: &[u8], public_keys: &[(String, Vec<u8>)], owner_id: &str, app_id: &str, version: &str, hwid: &[u8],
                        private: &StaticSecret, client_nonce: &[u8]) -> Result<Handshake, Error> {
    let env = json_object(content).ok_or_else(|| integrity("malformed init response"))?;
    let (Some(kid), Some(body), Some(sig)) = (env.get("kid"), b64u_value(env.get("body")), b64u_value(env.get("sig"))) else {
        return Err(integrity("malformed init response"));
    };
    if int_in(env.get("v"), 1, 1).is_none() {
        return Err(integrity("malformed init response"));
    }
    let public = match kid {
        Value::String(k) => public_keys.iter().find(|(id, _)| id == k).map(|(_, key)| key.clone()),
        _ => None,
    }
    .ok_or_else(|| integrity("init response signed with an unknown key"))?;
    let mut signed = lp(format!("{PROTO}/init-resp").as_bytes());
    signed.extend(lp(client_nonce));
    signed.extend(lp(&body));
    if !verified(&public, &sig, &signed) {
        return Err(integrity("invalid init signature"));
    }
    let data = json_object(&body).ok_or_else(|| integrity("malformed init body"))?;
    if data.get("ok") != Some(&Value::Bool(true)) {
        return Ok(Handshake::Refused(data));
    }
    let take = |name: &str| b64u_value(data.get(name)).and_then(|v| <[u8; 32]>::try_from(v).ok());
    let (Some(session_id), Some(server_pub), Some(server_nonce)) = (take("session_id"), take("server_pub"), take("server_nonce")) else {
        return Err(integrity("malformed init body"));
    };
    if !matches!(data.get("app"), Some(Value::Object(_))) {
        return Err(integrity("malformed init body"));
    }
    let shared = private.diffie_hellman(&XPublic::from(server_pub));
    if shared.as_bytes().iter().all(|b| *b == 0) {
        return Err(integrity("invalid server key"));
    }
    let client_pub = XPublic::from(private);
    let th = transcript_hash(owner_id, app_id, version, hwid, client_pub.as_bytes(), client_nonce, &server_pub, &server_nonce,
                             &session_id);
    let (k_c2s, k_s2c) = derive_keys(shared.as_bytes(), client_nonce, &server_nonce, &th);
    Ok(Handshake::Open(Keys { session_id, k_c2s, k_s2c, public_key: public }, data))
}

fn nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_be_bytes());
    n
}

pub fn encode_request(k_c2s: &[u8; 32], session_id: &[u8], counter: u64, plaintext: &[u8]) -> Vec<u8> {
    let mut head = vec![1u8];
    head.extend_from_slice(session_id);
    head.extend_from_slice(&counter.to_be_bytes());
    let ct = ChaCha20Poly1305::new(k_c2s.into())
        .encrypt(&nonce(counter).into(), Payload { msg: plaintext, aad: &head })
        .expect("encryption in memory does not fail");
    head.extend(ct);
    head
}

/// Counter, then signature, then decryption. `IntegrityError` for every failure.
pub fn decode_response(frame: &[u8], k_s2c: &[u8; 32], public_key: &[u8], session_id: &[u8], counter: u64) -> Result<Vec<u8>, Error> {
    if frame.len() < 1 + 8 + 16 + 64 || frame[0] != 1 {
        return Err(integrity("malformed response frame"));
    }
    let c = &frame[1..9];
    if u64::from_be_bytes(c.try_into().unwrap()) != counter {
        return Err(integrity("response counter mismatch"));
    }
    let (ct, sig) = (&frame[9..frame.len() - 64], &frame[frame.len() - 64..]);
    let signed = [lp(format!("{PROTO}/rpc-resp").as_bytes()).as_slice(), session_id, c, ct].concat();
    if !verified(public_key, sig, &signed) {
        return Err(integrity("invalid response signature"));
    }
    let aad = [&[2u8][..], session_id, c].concat();
    ChaCha20Poly1305::new(k_s2c.into())
        .decrypt(&nonce(counter).into(), Payload { msg: ct, aad: &aad })
        .map_err(|_| integrity("response decryption failed"))
}

// --- file names, versions, addresses ----------------------------------------------------------------------------------

fn bad_in_name(c: char) -> bool {
    let u = c as u32;
    "/\\:*?\"<>|".contains(c)
        || u <= 0x1f
        || (0x7f..=0x9f).contains(&u)
        || u == 0xad
        || u == 0x61c
        || (0x200b..=0x200f).contains(&u)
        || (0x2028..=0x202e).contains(&u)
        || (0x2060..=0x206f).contains(&u)
        || u == 0xfeff
}

/// A plain name: no folder, no drive, no invisible or reversing character, nothing Windows reserves.
pub fn safe_file_name(name: Option<&Value>) -> bool {
    let Some(name) = text(name) else { return false };
    if name.is_empty() || name.len() > 255 || name.chars().any(bad_in_name) {
        return false;
    }
    if name.starts_with([' ', '.']) || name.ends_with([' ', '.']) {
        return false;
    }
    let stem = name.split('.').next().unwrap_or("").to_ascii_lowercase();
    let device = matches!(stem.as_str(), "con" | "prn" | "aux" | "nul")
        || (stem.len() == 4 && (stem.starts_with("com") || stem.starts_with("lpt")) && stem.as_bytes()[3].is_ascii_digit());
    !device
}

/// The numbers before the first `-` or `+`, without leading zeros, trailing zeros removed.
fn version_numbers(version: &str) -> Vec<String> {
    let core = version.split(['-', '+']).next().unwrap_or("");
    let mut numbers: Vec<String> = core
        .split('.')
        .map(|part| {
            let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
            let trimmed = digits.trim_start_matches('0');
            if trimmed.is_empty() { "0".to_string() } else { trimmed.to_string() }
        })
        .collect();
    while numbers.len() > 1 && numbers.last().map(|n| n == "0").unwrap_or(false) {
        numbers.pop();
    }
    numbers
}

/// Is `a` older than `b`? Numbers can have 32 digits: they are compared as text without leading zeros.
pub fn version_older(a: &str, b: &str) -> bool {
    let (x, y) = (version_numbers(a), version_numbers(b));
    for (p, q) in x.iter().zip(y.iter()) {
        let order = p.len().cmp(&q.len()).then_with(|| p.cmp(q));
        if order != std::cmp::Ordering::Equal {
            return order == std::cmp::Ordering::Less;
        }
    }
    x.len() < y.len()
}

/// The newer of two versions; "" stands for none.
pub fn newer_version<'a>(a: &'a str, b: &'a str) -> &'a str {
    if a.is_empty() || b.is_empty() {
        return if a.is_empty() { b } else { a };
    }
    if version_older(a, b) { b } else { a }
}

pub const LOCAL: [&str; 3] = ["localhost", "127.0.0.1", "::1"];

pub fn is_local(host: Option<&str>) -> bool {
    host.map(|h| LOCAL.contains(&h)).unwrap_or(false)
}

/// What `urlsplit` of Python finds in an address, as far as the rules need it.
pub struct Parts {
    pub scheme: String,
    pub netloc: String,
    pub host: Option<String>,
    /// None: no port. Err: not a valid port.
    pub port: Result<Option<u32>, ()>,
}

pub fn split_url(url: &str) -> Parts {
    let mut rest = url;
    let mut scheme = String::new();
    if let Some(i) = url.find(':') {
        let s = &url[..i];
        if !s.is_empty() && s.as_bytes()[0].is_ascii_alphabetic() && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"+-.".contains(&c)) {
            scheme = s.to_ascii_lowercase();
            rest = &url[i + 1..];
        }
    }
    let mut netloc = String::new();
    if let Some(after) = rest.strip_prefix("//") {
        let end = after.find(['/', '?', '#']).unwrap_or(after.len());
        netloc = after[..end].to_string();
    }
    let hostport = netloc.rsplit('@').next().unwrap_or("").to_string();
    let (host, port_text) = if let Some(inner) = hostport.strip_prefix('[') {
        match inner.find(']') {
            Some(j) => (inner[..j].to_string(), inner[j + 1..].strip_prefix(':').unwrap_or("").to_string()),
            None => (inner.to_string(), String::new()),
        }
    } else {
        match hostport.split_once(':') {
            Some((h, p)) => (h.to_string(), p.to_string()),
            None => (hostport.clone(), String::new()),
        }
    };
    let port = if port_text.is_empty() {
        Ok(None)
    } else if port_text.bytes().all(|c| c.is_ascii_digit()) && port_text.len() <= 6 {
        let p: u32 = port_text.parse().unwrap_or(u32::MAX);
        if p <= 65535 { Ok(Some(p)) } else { Err(()) }
    } else {
        Err(())
    };
    let host = if host.is_empty() { None } else { Some(host.to_lowercase()) };
    Parts { scheme, netloc, host, port }
}

fn own_download_path(url: &str) -> bool {
    match url.strip_prefix("/api/v1/download/") {
        Some(rest) => (1..=300).contains(&rest.len()) && rest.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)),
        None => false,
    }
}

/// (full address, is it on the license server) for the `url` of a download.
pub fn download_address(server_url: &str, url: Option<&Value>) -> Result<(String, bool), Error> {
    if let Some(u) = text(url) {
        if own_download_path(u) {
            return Ok((format!("{server_url}{u}"), true));
        }
    }
    Ok((external_address(server_url, url)?, false))
}

/// https:// anywhere. http:// only on this computer, and only while the license server is on this computer too.
pub fn external_address(server_url: &str, url: Option<&Value>) -> Result<String, Error> {
    let bad = || Error::update("BAD_LINK");
    let u = text(url).ok_or_else(bad)?;
    if u.is_empty() || u.chars().count() > 4096 || !u.bytes().all(|c| (b'!'..=b'~').contains(&c)) || u.contains('\\') {
        return Err(bad());
    }
    let (parts, server) = (split_url(u), split_url(server_url));
    let local = parts.scheme == "http" && server.scheme == "http" && is_local(parts.host.as_deref()) && is_local(server.host.as_deref());
    let port_zero = matches!(parts.port, Ok(Some(0)));
    if parts.port.is_err() || !(parts.scheme == "https" || local) || parts.host.is_none() || parts.netloc.contains('@') || port_zero {
        return Err(bad());
    }
    Ok(u.to_string())
}

// --- key changes and releases --------------------------------------------------------------------------------------------

fn signed_pair(body: Option<&Value>, signature: Option<&Value>, limit: usize) -> Option<(Vec<u8>, Vec<u8>)> {
    let raw = b64u_value(body)?;
    let sig = b64u_value(signature)?;
    if raw.is_empty() || raw.len() > limit || sig.len() != 64 {
        return None;
    }
    Some((raw, sig))
}

/// (the release key that counts now, the statements that lead to it), starting from `built_in`.
/// Only the last key counts: a key is often changed because somebody else may have the old one.
pub fn follow_key_changes(app_id: &str, built_in: &[u8], changes: Option<&Value>) -> Result<(Vec<u8>, Vec<Value>), Error> {
    let empty = Vec::new();
    let list = match changes {
        None => &empty,
        Some(Value::Array(a)) if a.len() <= MAX_KEY_CHANGES => a,
        _ => return Err(Error::update("BAD_KEY_CHANGE")),
    };
    let mut current = built_in.to_vec();
    let mut seen = vec![built_in.to_vec()];
    let mut used = Vec::new();
    for change in list {
        let entry = change.as_object();
        let pair = entry.and_then(|e| signed_pair(e.get("statement"), e.get("signature"), MAX_SIGNED));
        let Some((raw, signature)) = pair else { return Err(Error::update("BAD_KEY_CHANGE")) };
        let Some(data) = json_object(&raw) else { return Err(Error::update("BAD_KEY_CHANGE")) };
        if text(data.get("old_key_id")) != Some(key_id(&current).as_str()) {
            continue; // a change from before this program was built, or of a key it never had
        }
        let new = b64u_value(data.get("new_public_key"));
        let genuine = match &new {
            Some(new) => {
                verified(&current, &signature, &signed_message("release-key", &raw))
                    && text(data.get("type")) == Some("wardfix/release-key/v1")
                    && text(data.get("app_id")) == Some(app_id)
                    && new.len() == 32
                    && text(data.get("new_key_id")) == Some(key_id(new).as_str())
                    && !seen.contains(new)
            }
            None => false,
        };
        if !genuine {
            return Err(Error::update("BAD_KEY_CHANGE"));
        }
        let new = new.unwrap();
        current = new.clone();
        seen.push(new);
        let e = entry.unwrap();
        let mut kept = Obj::new();
        kept.insert("statement".into(), e["statement"].clone());
        kept.insert("signature".into(), e["signature"].clone());
        used.push(Value::Object(kept));
    }
    Ok((current, used))
}

/// (the key that counts now, the statements to keep). `known` were kept earlier and go first: once a program followed a
/// change, no answer can lead it back to the old key.
pub fn current_release_key(app_id: &str, built_in: &[u8], known: &[Value], received: Option<&Value>) -> Result<(Vec<u8>, Vec<Value>), Error> {
    if built_in.is_empty() {
        return Err(Error::update("NO_RELEASE_KEY"));
    }
    let known_value = Value::Array(known.to_vec());
    let (current, mut keep) = match follow_key_changes(app_id, built_in, Some(&known_value)) {
        Ok((c, _)) => (c, known.to_vec()),
        Err(_) => (built_in.to_vec(), Vec::new()), // the file on the disk was damaged; the server sends the statements again
    };
    let (current, new) = follow_key_changes(app_id, &current, received)?;
    keep.extend(new);
    let skip = keep.len().saturating_sub(MAX_KEY_CHANGES);
    Ok((current, keep.split_off(skip)))
}

pub struct ReleaseCheck<'a> {
    pub release_key: &'a [u8],
    pub app_id: &'a str,
    pub platform: &'a str,
    pub channel: &'a str,
    pub version: &'a str,
    pub highest_installed: i64,
    pub installed_version: &'a str,
    pub now: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Update,
    Current,
}

fn manifest_sound(m: &Obj) -> bool {
    let is_text = |n: &str| matches!(m.get(n), Some(Value::String(_)));
    text(m.get("type")) == Some("wardfix/release/v1")
        && is_text("app_id")
        && is_text("key_id")
        && text(m.get("version")).map(is_version).unwrap_or(false)
        && int_in(m.get("sequence"), 1, MAX_SEQUENCE).is_some()
        && matches!(text(m.get("channel")), Some("stable") | Some("beta"))
        && is_text("platform")
        && is_text("file_name")
        && int_in(m.get("size"), 1, MAX_SIZE).is_some()
        && text(m.get("sha256")).map(is_sha256).unwrap_or(false)
        && matches!(m.get("security"), Some(Value::Bool(_)))
        && int_in(m.get("created_at"), 1, MAX_TIME).is_some()
        && int_in(m.get("expires_at"), 1, MAX_TIME).is_some()
}

/// The verdict on the `release` part of an answer, and its manifest; `UpdateError` for everything else.
pub fn check_release(offer: &Value, c: &ReleaseCheck) -> Result<(Verdict, Obj), Error> {
    let Some(offer) = offer.as_object() else { return Err(Error::update("BAD_RELEASE")) };
    let (raw, signature) =
        signed_pair(offer.get("manifest"), offer.get("signature"), MAX_SIGNED).ok_or_else(|| Error::update("BAD_RELEASE"))?;
    let current_id = key_id(c.release_key);
    if text(offer.get("key_id")) != Some(current_id.as_str()) {
        return Err(Error::update("WRONG_KEY"));
    }
    if !verified(c.release_key, &signature, &signed_message("release", &raw)) {
        return Err(Error::update("BAD_SIGNATURE"));
    }
    let manifest = json_object(&raw).filter(manifest_sound).ok_or_else(|| Error::update("BAD_RELEASE"))?;
    let s = |n: &str| text(manifest.get(n)).unwrap_or("");
    let version = s("version");
    let expires = int_in(manifest.get("expires_at"), 1, MAX_TIME).unwrap();
    let sequence = int_in(manifest.get("sequence"), 1, MAX_SEQUENCE).unwrap();
    let checks = [
        (s("key_id") != current_id, "WRONG_KEY"),
        (s("app_id") != c.app_id, "WRONG_PRODUCT"),
        (s("platform") != c.platform && s("platform") != "any", "WRONG_PLATFORM"),
        (s("channel") == "beta" && c.channel != "beta", "WRONG_CHANNEL"),
        (text(offer.get("version")) != Some(version), "WRONG_VERSION"),
        (!safe_file_name(manifest.get("file_name")), "BAD_FILE_NAME"),
        // Also when this version is installed already: an old answer may be hiding a newer release.
        (expires <= c.now, "EXPIRED_MANIFEST"),
    ];
    for (wrong, code) in checks {
        if wrong {
            return Err(Error::update(code));
        }
    }
    if version == c.version {
        return Ok((Verdict::Current, manifest));
    }
    // The version decides, against this program and against the newest version this computer ever installed. The signed
    // number decides only between equally old versions, and only when the number installed is known (SPEC 10, rule 13).
    let floor = if !c.installed_version.is_empty() && version_older(c.version, c.installed_version) { c.installed_version } else { c.version };
    if version_older(version, floor)
        || (!version_older(floor, version) && (c.highest_installed < 1 || sequence < c.highest_installed))
    {
        return Err(Error::update("OLDER_VERSION"));
    }
    Ok((Verdict::Update, manifest))
}

// --- offline pass ----------------------------------------------------------------------------------------------------------

/// ("valid", document) for a genuine pass of this product and device, otherwise (reason, None). No dates yet.
pub fn open_pass(answer: Option<&Value>, public_keys: &[(String, Vec<u8>)], app_id: &str, hwid: &str) -> (&'static str, Option<Obj>) {
    let Some(Value::Object(answer)) = answer else { return ("no_pass", None) };
    let Some((raw, signature)) = signed_pair(answer.get("pass"), answer.get("sig"), MAX_PASS) else { return ("malformed", None) };
    let key = text(answer.get("kid")).and_then(|kid| public_keys.iter().find(|(id, _)| id == kid));
    let Some((_, key)) = key else { return ("unknown_key", None) };
    if !verified(key, &signature, &signed_message("offline", &raw)) {
        return ("bad_signature", None);
    }
    let Some(doc) = json_object(&raw) else { return ("malformed", None) };
    let tiers_ok = match doc.get("tiers") {
        Some(Value::Array(tiers)) => tiers.iter().all(|t| {
            t.as_object()
                .map(|t| {
                    matches!(t.get("name"), Some(Value::String(_)))
                        && int_in(t.get("level"), -(1 << 31), (1 << 31) - 1).is_some()
                        && match t.get("expires_at") {
                            Some(Value::Null) => true,
                            v @ Some(_) => int_in(v, 0, MAX_TIME).is_some(),
                            None => false,
                        }
                })
                .unwrap_or(false)
        }),
        _ => false,
    };
    let sound = text(doc.get("type")) == Some("wardfix/offline/v1")
        && matches!(doc.get("app_id"), Some(Value::String(_)))
        && matches!(doc.get("hwid"), Some(Value::String(_)))
        && matches!(doc.get("user"), Some(Value::String(_)))
        && tiers_ok
        && int_in(doc.get("issued_at"), 1, MAX_TIME).is_some()
        && int_in(doc.get("valid_until"), 1, MAX_TIME).is_some();
    if !sound {
        return ("malformed", None);
    }
    if text(doc.get("app_id")) != Some(app_id) {
        return ("wrong_product", None);
    }
    if text(doc.get("hwid")) != Some(hwid) {
        return ("wrong_device", None);
    }
    ("valid", Some(doc))
}

pub fn tier_active(tier: &Value, now: i64) -> bool {
    match tier.get("expires_at") {
        Some(Value::Null) | None => true,
        v => int_in(v, 0, MAX_TIME).map(|e| e > now).unwrap_or(false),
    }
}

/// (reason, access level) of an opened pass at this moment. Below "valid" the level is 0.
pub fn judge_pass(doc: &Obj, now: i64, latest_seen: Option<i64>) -> (&'static str, i64) {
    let issued = int_in(doc.get("issued_at"), 1, MAX_TIME).unwrap_or(0);
    let until = int_in(doc.get("valid_until"), 1, MAX_TIME).unwrap_or(0);
    if now < issued.max(latest_seen.unwrap_or(0)) - CLOCK_TOLERANCE {
        return ("clock_turned_back", 0);
    }
    if now >= until {
        return ("expired", 0);
    }
    let tiers = doc.get("tiers").and_then(|t| t.as_array()).cloned().unwrap_or_default();
    let level = tiers
        .iter()
        .filter(|t| tier_active(t, now))
        .filter_map(|t| t.get("level").and_then(|l| l.as_i64()))
        .max()
        .unwrap_or(0);
    ("valid", level)
}

/// Text to show: no control or reversing characters, whatever the server sends.
pub fn plain(value: Option<&Value>) -> String {
    text(value)
        .unwrap_or("")
        .chars()
        .filter(|&c| {
            let u = c as u32;
            !((u <= 0x08) || (0x0b..=0x1f).contains(&u) || (0x7f..=0x9f).contains(&u) || u == 0x61c || u == 0x200e || u == 0x200f
                || (0x2028..=0x202e).contains(&u) || (0x2066..=0x2069).contains(&u))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn base64url_is_strict() {
        assert_eq!(b64u_decode("AAEC"), Some(vec![0, 1, 2]));
        assert_eq!(b64u_decode("AA"), Some(vec![0]));
        assert_eq!(b64u_decode("AB"), None); // bits left over
        assert_eq!(b64u_decode("AAA="), None);
        assert_eq!(b64u_decode("A"), None);
        assert_eq!(b64u_decode("A+B/"), None);
        assert_eq!(b64u_decode("AA A"), None);
    }

    #[test]
    fn versions_compare_by_numbers() {
        assert!(version_older("1.0.0", "1.0.1"));
        assert!(!version_older("1.0.0", "1.0"));
        assert!(!version_older("1.0.0-beta", "1.0.0"));
        assert!(version_older("1.9", "1.10"));
        assert!(version_older("1", "1.0.1"));
        assert!(version_older("99999999999999999999999999999998", "99999999999999999999999999999999"));
        assert!(!version_older("0010", "9"));
        assert_eq!(newer_version("", "1.0"), "1.0");
        assert_eq!(newer_version("1.2", "1.10"), "1.10");
    }

    #[test]
    fn file_names() {
        let ok = |n: &str| safe_file_name(Some(&json!(n)));
        assert!(ok("setup.exe"));
        assert!(!ok("..\\setup.exe"));
        assert!(!ok("a/b"));
        assert!(!ok("CON"));
        assert!(!ok("com1.txt"));
        assert!(ok("com10.txt"));
        assert!(ok("console.exe"));
        assert!(!ok(" setup.exe"));
        assert!(!ok("setup.exe."));
        assert!(!ok("set\u{202e}up.exe"));
        assert!(!ok(&"a".repeat(256)));
        assert!(!safe_file_name(Some(&json!(5))));
    }

    #[test]
    fn addresses() {
        let s = "https://license.example.com";
        assert!(download_address(s, Some(&json!("/api/v1/download/abc"))).unwrap().1);
        assert!(download_address(s, Some(&json!("/api/v1/download/../x"))).is_err());
        assert!(download_address(s, Some(&json!("https://user@x.example/a"))).is_err());
        assert!(download_address(s, Some(&json!("https://x.example:0/a"))).is_err());
        assert!(download_address(s, Some(&json!("https://x.example:99999/a"))).is_err());
        assert!(download_address(s, Some(&json!("http://127.0.0.1/a"))).is_err());
        assert!(download_address("http://127.0.0.1:1", Some(&json!("http://[::1]:5/a"))).is_ok());
        assert_eq!(download_address(s, Some(&json!("https://x.example/a"))).unwrap().1, false);
    }

    #[test]
    fn strict_numbers() {
        let v: Value = serde_json::from_str(r#"{"a": 5, "b": 5.0, "c": "5", "d": true}"#).unwrap();
        assert_eq!(int_in(v.get("a"), 0, 10), Some(5));
        assert_eq!(int_in(v.get("b"), 0, 10), None);
        assert_eq!(int_in(v.get("c"), 0, 10), None);
        assert_eq!(int_in(v.get("d"), 0, 10), None);
        let deep = "[".repeat(100_000);
        assert!(json_object(deep.as_bytes()).is_none());
    }

    #[test]
    fn stretched_signature_is_refused() {
        let mut s = ORDER;
        assert!(!below_order(&s));
        s[0] -= 1;
        assert!(below_order(&s));
    }

    #[test]
    fn frames_round_trip_and_tamper() {
        use ed25519_dalek::{Signer, SigningKey};
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let (sid, k) = ([3u8; 32], [9u8; 32]);
        let req = encode_request(&k, &sid, 1, b"{}");
        assert_eq!(req[0], 1);
        // build an answer
        let c = 5u64.to_be_bytes();
        let aad = [&[2u8][..], &sid, &c].concat();
        let ct = ChaCha20Poly1305::new((&k).into()).encrypt(&nonce(5).into(), Payload { msg: b"{\"ok\":true}", aad: &aad }).unwrap();
        let signed = [lp(b"wardfix/v1/rpc-resp").as_slice(), &sid, &c, &ct].concat();
        let sig = signer.sign(&signed).to_bytes();
        let frame = [&[1u8][..], &c, &ct, &sig].concat();
        let public = signer.verifying_key().to_bytes();
        assert_eq!(decode_response(&frame, &k, &public, &sid, 5).unwrap(), b"{\"ok\":true}");
        assert!(decode_response(&frame, &k, &public, &sid, 6).is_err());
        let mut bad = frame.clone();
        bad[12] ^= 1;
        assert!(decode_response(&bad, &k, &public, &sid, 5).is_err());
    }
}
