//! The small program through which sdk/conformance/run.py drives this SDK. Commands and answers: sdk/SPEC.md, section 15.
//! One JSON object per line in, one per line out. Only for tests: it moves the SDK's clock and speaks about its insides.
//!
//!     cargo build --features conformance --bin wardfix-conformance-driver

use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use wardfix_sdk::conformance as c;
use wardfix_sdk::{Client, ClientHash, Error, Notice, Options, Proxy, StateDir, Update};

enum Failure {
    Sdk(Error),
    Named(&'static str),
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        Failure::Sdk(e)
    }
}

type Answer = Result<Value, Failure>;

fn arg<'a>(a: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    a.get(name).filter(|v| !v.is_null())
}

fn s<'a>(a: &'a Map<String, Value>, name: &str) -> Result<&'a str, Failure> {
    arg(a, name).and_then(|v| v.as_str()).ok_or(Failure::Named("Unexpected arguments"))
}

fn hexarg(a: &Map<String, Value>, name: &str) -> Result<Vec<u8>, Failure> {
    c::unhex(s(a, name)?).ok_or(Failure::Named("Unexpected arguments"))
}

fn pinned(v: Option<&Value>) -> Vec<(String, Vec<u8>)> {
    v.and_then(|v| v.as_object())
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.as_str().and_then(c::b64u_decode).unwrap_or_default())).collect())
        .unwrap_or_default()
}

// --- vectors -----------------------------------------------------------------------------------------------------------

fn vector(group: &str, a: &Map<String, Value>) -> Answer {
    let r: Result<Value, Error> = (|| {
        Ok(match group {
            "base64url" => match arg(a, "text").and_then(|t| t.as_str()).and_then(c::b64u_decode) {
                Some(b) => json!({"hex": c::hex(&b)}),
                None => json!({"error": "INVALID"}),
            },
            "device_id" => {
                let raw = c::unhex(a["raw_fingerprint_hex"].as_str().unwrap_or("")).unwrap_or_default();
                json!({"hwid": c::hex(&c::compute_hwid(a["app_id"].as_str().unwrap_or(""), &raw))})
            }
            "version_order" => json!({"older": c::version_older(a["a"].as_str().unwrap_or(""), a["b"].as_str().unwrap_or(""))}),
            "file_name" => json!({"allowed": c::safe_file_name(a.get("name"))}),
            "download_address" => {
                let (address, own) = c::download_address(a["server_url"].as_str().unwrap_or(""), a.get("url"))?;
                json!({"address": address, "own": own})
            }
            "file" => {
                let content = a["content_b64u"].as_str().and_then(c::b64u_decode).unwrap_or_default();
                let size = a["size"].as_i64().unwrap_or(-1);
                json!({"result": c::problem_of(content.as_slice(), size, a["sha256"].as_str().unwrap_or("")).unwrap_or("ok")})
            }
            "handshake" => {
                let h = |n: &str| c::unhex(a[n].as_str().unwrap_or("")).unwrap_or_default();
                let private: [u8; 32] = h("client_private").try_into().unwrap_or([0; 32]);
                let secret = x25519_dalek::StaticSecret::from(private);
                let answer = a["answer_utf8"].as_str().unwrap_or("");
                match c::finish_handshake(answer.as_bytes(), &pinned(a.get("public_keys")), a["owner_id"].as_str().unwrap_or(""),
                                          a["app_id"].as_str().unwrap_or(""), a["version"].as_str().unwrap_or(""), &h("hwid"), &secret,
                                          &h("client_nonce"))? {
                    c::Handshake::Refused(d) => json!({"ok": false, "code": d.get("code").cloned().unwrap_or(json!("ERROR"))}),
                    c::Handshake::Open(k, d) => json!({"ok": true, "k_c2s": c::hex(&k.k_c2s), "k_s2c": c::hex(&k.k_s2c),
                                                       "session_id": c::hex(&k.session_id), "server_time": d.get("server_time")}),
                }
            }
            "call_request" => {
                let key: [u8; 32] = c::unhex(a["k_c2s"].as_str().unwrap_or("")).unwrap_or_default().try_into().unwrap_or([0; 32]);
                let sid = c::unhex(a["session_id"].as_str().unwrap_or("")).unwrap_or_default();
                let frame = c::encode_request(&key, &sid, a["counter"].as_u64().unwrap_or(0), a["plaintext_utf8"].as_str().unwrap_or("").as_bytes());
                json!({"frame": c::hex(&frame)})
            }
            "call_answer" => {
                let key: [u8; 32] = c::unhex(a["k_s2c"].as_str().unwrap_or("")).unwrap_or_default().try_into().unwrap_or([0; 32]);
                let sid = c::unhex(a["session_id"].as_str().unwrap_or("")).unwrap_or_default();
                let frame = c::unhex(a["frame"].as_str().unwrap_or("")).unwrap_or_default();
                let public = a["public_key"].as_str().and_then(c::b64u_decode).unwrap_or_default();
                let plain = c::decode_response(&frame, &key, &public, &sid, a["counter"].as_u64().unwrap_or(0))?;
                json!({"plaintext_utf8": String::from_utf8_lossy(&plain)})
            }
            "key_changes" => {
                let built_in = a["built_in"].as_str().and_then(c::b64u_decode).unwrap_or_default();
                let (key, _) = c::follow_key_changes(a["app_id"].as_str().unwrap_or(""), &built_in, a.get("changes"))?;
                json!({"key_id": c::key_id(&key)})
            }
            "release" => {
                let built_in = a["built_in"].as_str().and_then(c::b64u_decode).unwrap_or_default();
                let app_id = a["app_id"].as_str().unwrap_or("");
                let answer = &a["answer"];
                let (key, _) = c::current_release_key(app_id, &built_in, &[], answer.get("key_changes"))?;
                match answer.get("release") {
                    None | Some(Value::Null) => json!({"result": "none"}),
                    Some(release) => {
                        let check = c::ReleaseCheck {
                            release_key: &key,
                            app_id,
                            platform: a["platform"].as_str().unwrap_or(""),
                            channel: a["channel"].as_str().unwrap_or(""),
                            version: a["version"].as_str().unwrap_or(""),
                            highest_installed: a["highest_installed"].as_i64().unwrap_or(0),
                            installed_version: a.get("installed_version").and_then(|v| v.as_str()).unwrap_or(""),
                            now: a["now"].as_i64().unwrap_or(0),
                        };
                        let (verdict, _) = c::check_release(release, &check)?;
                        json!({"result": if verdict == c::Verdict::Update { "update" } else { "current" }})
                    }
                }
            }
            "offline_pass" => {
                let (mut reason, doc) =
                    c::open_pass(a.get("answer"), &pinned(a.get("public_keys")), a["app_id"].as_str().unwrap_or(""), a["hwid"].as_str().unwrap_or(""));
                let mut level = 0;
                if let Some(doc) = doc {
                    (reason, level) = c::judge_pass(&doc, a["now"].as_i64().unwrap_or(0), a.get("latest_seen").and_then(|v| v.as_i64()));
                }
                json!({"reason": reason, "level": level})
            }
            _ => json!({"error": "UNSUPPORTED"}),
        })
    })();
    Ok(match r {
        Ok(v) => v,
        Err(Error::Update(u)) => json!({"error": u.code}),
        Err(e) => json!({"error": e.name()}),
    })
}

// --- the live part ---------------------------------------------------------------------------------------------------------

#[derive(Default)]
struct Driver {
    client: Option<Client>,
    update: Option<Update>,
    notices: HashMap<String, Notice>,
    invalid: Arc<Mutex<Vec<String>>>,
}

fn user(u: wardfix_sdk::UserInfo) -> Value {
    json!({"username": u.username, "level": u.level, "offline": u.offline})
}

impl Driver {
    fn client(&self) -> Result<&Client, Failure> {
        self.client.as_ref().ok_or(Failure::Named("Unexpected no client"))
    }

    fn update(&self) -> Result<&Update, Failure> {
        self.update.as_ref().ok_or(Failure::Named("NoUpdate"))
    }

    fn start(&mut self, a: &Map<String, Value>) -> Answer {
        self.close();
        c::set_clock_offset(arg(a, "clock_offset").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64);
        self.update = None;
        self.invalid = Arc::new(Mutex::new(Vec::new()));
        let mut o = Options::new(s(a, "version")?);
        o.state_dir = StateDir::Path(PathBuf::from(s(a, "state_dir")?));
        o.fingerprint = Some(hexarg(a, "fingerprint_hex")?);
        o.platform = Some(arg(a, "platform").and_then(|v| v.as_str()).unwrap_or("windows-x64").to_string());
        o.channel = arg(a, "channel").and_then(|v| v.as_str()).map(String::from);
        o.timeout = Duration::from_secs_f64(arg(a, "timeout").and_then(|v| v.as_f64()).unwrap_or(5.0));
        o.heartbeat_interval = Duration::from_secs_f64(arg(a, "heartbeat").and_then(|v| v.as_f64()).unwrap_or(0.0));
        o.client_hash = ClientHash::None;
        o.proxy = Proxy::None;
        let seen = self.invalid.clone();
        o.on_invalid = Some(Box::new(move |reason: &str| seen.lock().unwrap().push(reason.to_string())));
        let client = Client::new(a.get("config").unwrap_or(&Value::Null), o)?;
        let hwid = client.hwid();
        self.client = Some(client);
        Ok(json!({"hwid": hwid}))
    }

    fn close(&mut self) {
        if let Some(client) = self.client.take() {
            client.close();
        }
    }

    fn run(&mut self, cmd: &str, a: &Map<String, Value>) -> Answer {
        match cmd {
            "hello" => Ok(json!({"sdk": "rust", "sdk_version": wardfix_sdk::VERSION, "language": rustc_version(),
                                 "platform": c::detect_platform(), "missing": []})),
            "vector" => vector(s(a, "group")?, arg(a, "case").and_then(|v| v.as_object()).ok_or(Failure::Named("Unexpected arguments"))?),
            "start" => self.start(a),
            "clock" => {
                c::set_clock_offset(arg(a, "offset").and_then(|v| v.as_f64()).unwrap_or(0.0) as i64);
                Ok(json!({}))
            }
            "license" => Ok(user(self.client()?.license(s(a, "key")?)?)),
            "login" => Ok(user(self.client()?.login(s(a, "username")?, s(a, "password")?)?)),
            "register" => {
                let key = arg(a, "key").and_then(|v| v.as_str());
                Ok(user(self.client()?.register(s(a, "username")?, s(a, "password")?, key)?))
            }
            "check" => Ok(user(self.client()?.check()?)),
            "status" => {
                let cl = self.client()?;
                let o = cl.offline_status();
                Ok(json!({"authenticated": cl.authenticated(), "offline": cl.offline(), "notices_waiting": cl.notices_waiting(),
                          "latest": cl.latest(), "invalid": *self.invalid.lock().unwrap(), "state_ok": cl.state_error().is_empty(),
                          "pass": {"usable": o.usable, "reason": o.reason, "seconds_left": o.seconds_left, "level": o.level}}))
            }
            "check_update" => {
                self.update = None;
                let key = arg(a, "key").and_then(|v| v.as_str());
                self.update = self.client()?.check_update(key)?;
                Ok(json!({"update": self.update.as_ref().map(|u| json!({"id": u.id, "version": u.version, "sequence": u.sequence,
                    "security": u.security, "file_name": u.file_name, "size": u.size, "sha256": u.sha256, "download_refused": u.download_refused}))}))
            }
            "download" => {
                let folder = arg(a, "folder").and_then(|v| v.as_str()).map(PathBuf::from);
                let path = self.client()?.download_update(self.update()?, folder.as_deref(), None)?;
                Ok(json!({"path": path.to_string_lossy()}))
            }
            "verify_file" => {
                self.client()?.verify_file(&PathBuf::from(s(a, "path")?), self.update()?)?;
                Ok(json!({}))
            }
            "report" => {
                let detail = arg(a, "detail").and_then(|v| v.as_str()).unwrap_or("");
                Ok(json!({"delivered": self.client()?.report_update(self.update()?, s(a, "state")?, detail)?}))
            }
            "list_notices" => {
                let found = self.client()?.notices(arg(a, "language").and_then(|v| v.as_str()).unwrap_or("en"))?;
                self.notices = found.iter().map(|n| (n.id.clone(), n.clone())).collect();
                Ok(json!({"notices": found.iter().map(|n| json!({"id": n.id, "created_at": n.created_at, "severity": n.severity,
                    "exploited": n.exploited, "subject": n.subject, "body": n.body, "versions": n.versions, "fixed_in": n.fixed_in,
                    "release_id": n.release_id})).collect::<Vec<_>>()}))
            }
            "notice_shown" => {
                let n = self.notices.get(s(a, "notice")?).cloned().ok_or(Failure::Named("Unexpected unknown notice"))?;
                self.client()?.notice_shown(&n)?;
                Ok(json!({}))
            }
            "forget" => {
                self.client()?.forget();
                Ok(json!({}))
            }
            "logout" => {
                self.client()?.logout()?;
                Ok(json!({}))
            }
            "close" => {
                self.close();
                Ok(json!({}))
            }
            _ => Err(Failure::Named("UnknownCommand")),
        }
    }
}

fn rustc_version() -> String {
    option_env!("WARDFIX_RUSTC").unwrap_or("rust").to_string()
}

fn answer(driver: &mut Driver, line: &str) -> Value {
    let Ok(Value::Object(mut request)) = serde_json::from_str::<Value>(line) else {
        return json!({"id": null, "ok": false, "error": {"name": "Unexpected input"}});
    };
    let id = request.remove("id").unwrap_or(Value::Null);
    let cmd = request.remove("cmd").and_then(|c| c.as_str().map(String::from)).unwrap_or_default();
    let result = catch_unwind(AssertUnwindSafe(|| driver.run(&cmd, &request))).unwrap_or(Err(Failure::Named("Unexpected panic")));
    match result {
        Ok(v) => json!({"id": id, "ok": true, "result": v}),
        Err(Failure::Named(name)) => json!({"id": id, "ok": false, "error": {"name": name}}),
        Err(Failure::Sdk(e)) => {
            let mut error = Map::new();
            error.insert("name".into(), e.name().into());
            if !e.code().is_empty() {
                error.insert("code".into(), e.code().into());
            }
            if !e.offline().is_empty() {
                error.insert("offline".into(), e.offline().into());
            }
            if e.retry_after() != 0 {
                error.insert("retry_after".into(), e.retry_after().into());
            }
            json!({"id": id, "ok": false, "error": error})
        }
    }
}

fn main() {
    let mut driver = Driver::default();
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let reply = answer(&mut driver, &line);
        let _ = writeln!(out, "{reply}");
        let _ = out.flush();
    }
    driver.close();
}
