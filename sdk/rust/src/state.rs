//! The state file, SPEC section 13. A problem with the disk never stops the program: then the values live in memory
//! until it ends, and `error` says why.

use serde_json::{Map, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant};

use crate::protocol::{int_in, is_version, json_object, newer_version, text, Obj, MAX_KEY_CHANGES, MAX_SEQUENCE, MAX_TIME};

pub const STATE_FORMAT: &str = "wardfix/state/v1";
const MAX_STATE: u64 = 1024 * 1024;

/// The usual place of each system for data that belongs to one user on one computer; None when there is none.
pub fn default_state_folder() -> Option<PathBuf> {
    let env = |n: &str| std::env::var_os(n).map(PathBuf::from).filter(|p| !p.as_os_str().is_empty());
    if let Some(dir) = std::env::var("WARDFIX_STATE_DIR").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    let home = env(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).filter(|p| p.is_absolute());
    if cfg!(windows) {
        let base = env("LOCALAPPDATA").or_else(|| home.map(|h| h.join("AppData").join("Local")))?;
        return base.is_absolute().then(|| base.join("Wardfix"));
    }
    if cfg!(target_os = "macos") {
        return home.map(|h| h.join("Library").join("Application Support").join("Wardfix"));
    }
    let base = env("XDG_STATE_HOME").filter(|p| p.is_absolute()).or_else(|| home.map(|h| h.join(".local").join("state")))?;
    Some(base.join("wardfix"))
}

/// On Windows a virus scanner or a second copy can hold a file for a moment.
pub fn patiently<T>(mut action: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for pause in [20u64, 50, 100, 200, 400, 0] {
        match action() {
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied && pause > 0 => sleep(Duration::from_millis(pause)),
            other => return other,
        }
    }
    unreachable!()
}

pub fn delete(path: &Path) {
    let _ = patiently(|| fs::remove_file(path));
}

pub fn make_dirs(path: &Path) -> io::Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(path)
}

pub fn private_options() -> OpenOptions {
    #[allow(unused_mut)]
    let mut o = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o
}

/// A lock between processes that the system gives back when the process dies (LockFileEx or flock).
pub struct FileLock {
    _file: Option<File>,
    pub held: bool,
}

impl FileLock {
    pub fn take(path: &Path, wait: Duration) -> FileLock {
        let Ok(file) = private_options().read(true).write(true).create(true).truncate(false).open(path) else {
            return FileLock { _file: None, held: false };
        };
        let give_up = Instant::now() + wait;
        loop {
            if file.try_lock().is_ok() {
                return FileLock { _file: Some(file), held: true };
            }
            if Instant::now() >= give_up {
                return FileLock { _file: Some(file), held: false };
            }
            sleep(Duration::from_millis(50));
        }
    }
}

fn strings(value: Option<&Value>, names: &[&str], limit: usize) -> Option<Value> {
    let obj = value?.as_object()?;
    let mut out = Map::new();
    for n in names {
        let s = text(obj.get(*n))?;
        if s.chars().count() > limit {
            return None;
        }
        out.insert((*n).to_string(), Value::String(s.to_string()));
    }
    Some(Value::Object(out))
}

pub fn strings_of(value: Option<&Value>, names: &[&str], limit: usize) -> Option<Value> {
    strings(value, names, limit)
}

pub fn get_int(d: &Obj, name: &str) -> i64 {
    d.get(name).and_then(|v| v.as_i64()).unwrap_or(0)
}

pub fn get_text<'a>(d: &'a Obj, name: &str) -> &'a str {
    text(d.get(name)).unwrap_or("")
}

/// Neither the number nor the version installed ever goes down.
pub fn mark_installed(d: &mut Obj, sequence: i64, version: &str) {
    let seq = sequence.max(get_int(d, "installed_sequence"));
    d.insert("installed_sequence".into(), seq.into());
    if is_version(version) {
        let newest = newer_version(get_text(d, "installed_version"), version).to_string();
        d.insert("installed_version".into(), newest.into());
    }
}

pub struct State {
    pub folder: Option<PathBuf>,
    pub error: String,
    app_id: String,
    hwid: String,
    pub data: Obj,
}

fn kind_name(e: &io::Error) -> String {
    format!("{:?}", e.kind())
}

impl State {
    pub fn new(folder: Option<PathBuf>, app_id: &str, hwid: &str) -> State {
        let valid_id = (1..=64).contains(&app_id.len()) && app_id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-');
        let folder = folder.filter(|_| valid_id).map(|f| f.join(app_id));
        let mut s = State { folder, error: String::new(), app_id: app_id.into(), hwid: hwid.into(), data: Obj::new() };
        s.data = s.read().unwrap_or_default();
        s
    }

    pub fn path(&self) -> PathBuf {
        self.folder.clone().unwrap_or_default().join("state.json")
    }

    /// Only what has the right shape. The file belongs to the user, so it can contain anything.
    fn clean(&self, raw: &Obj) -> Obj {
        let mut out = Obj::new();
        if text(raw.get("format")) != Some(STATE_FORMAT) || text(raw.get("app_id")) != Some(self.app_id.as_str()) {
            return out;
        }
        if let Some(Value::Array(changes)) = raw.get("key_changes") {
            if !changes.is_empty() && changes.len() <= MAX_KEY_CHANGES {
                let kept: Option<Vec<Value>> = changes.iter().map(|c| strings(Some(c), &["statement", "signature"], 6000)).collect();
                if let Some(kept) = kept {
                    out.insert("key_changes".into(), Value::Array(kept));
                }
            }
        }
        if text(raw.get("hwid")) != Some(self.hwid.as_str()) {
            return out; // copied from another computer: only what proves itself is of use here
        }
        for (name, fields, limit) in [
            ("installation", &["id", "token"][..], 120),
            ("offline_pass", &["pass", "sig", "kid"][..], 100_000),
            ("report", &["release_id", "state", "detail"][..], 200),
        ] {
            if let Some(v) = strings(raw.get(name), fields, limit) {
                out.insert(name.into(), v);
            }
        }
        if let Some(update) = raw.get("update").and_then(|u| u.as_object()) {
            if let (Some(seq), Some(Value::Object(mut v))) =
                (int_in(update.get("sequence"), 1, MAX_SEQUENCE), strings(raw.get("update"), &["release_id", "version"], 64))
            {
                v.insert("sequence".into(), seq.into());
                out.insert("update".into(), Value::Object(v));
            }
        }
        if let Some(v) = int_in(raw.get("latest_seen"), 1, MAX_TIME) {
            out.insert("latest_seen".into(), v.into());
        }
        if let Some(v) = int_in(raw.get("installed_sequence"), 1, MAX_SEQUENCE) {
            out.insert("installed_sequence".into(), v.into());
        }
        if let Some(v) = text(raw.get("installed_version")).filter(|v| is_version(v)) {
            out.insert("installed_version".into(), v.into());
        }
        out
    }

    fn read(&mut self) -> Option<Obj> {
        self.folder.as_ref()?;
        let path = self.path();
        let raw = patiently(|| {
            let mut buf = Vec::new();
            File::open(&path)?.take(MAX_STATE + 1).read_to_end(&mut buf)?;
            Ok(buf)
        });
        match raw {
            // Damaged or too large: like no file at all.
            Ok(raw) if raw.len() as u64 <= MAX_STATE => json_object(&raw).map(|o| self.clean(&o)),
            Ok(_) => None,
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => {
                self.error = kind_name(&e);
                None
            }
        }
    }

    /// Complete or not at all: a new file under another name, flushed to the disk, then put in place.
    fn write(&self, data: &Obj) -> io::Result<()> {
        let mut all = Obj::new();
        all.insert("format".into(), STATE_FORMAT.into());
        all.insert("app_id".into(), self.app_id.clone().into());
        all.insert("hwid".into(), self.hwid.clone().into());
        for (k, v) in data {
            all.insert(k.clone(), v.clone());
        }
        let text = serde_json::to_vec_pretty(&Value::Object(all)).map_err(io::Error::other)?;
        let mut random = [0u8; 4];
        getrandom(&mut random);
        let part = PathBuf::from(format!("{}.{}-{}.tmp", self.path().display(), std::process::id(), crate::protocol::hex(&random)));
        let result = (|| {
            let mut fh = private_options().write(true).create_new(true).open(&part)?;
            fh.write_all(&text)?;
            fh.sync_all()?;
            drop(fh);
            patiently(|| fs::rename(&part, self.path()))
        })();
        if result.is_err() {
            delete(&part);
        }
        result
    }

    /// Read again, edit, write: a second copy of the program may have written in the meantime.
    pub fn change(&mut self, edit: impl Fn(&mut Obj)) {
        let memory = self.data.clone();
        let Some(folder) = self.folder.clone() else {
            let mut d = memory;
            edit(&mut d);
            self.data = d;
            return;
        };
        let result: io::Result<Obj> = (|| {
            make_dirs(&folder)?;
            let _lock = FileLock::take(&folder.join("state.lock"), Duration::from_secs(2));
            let disk = self.read();
            let mut data = disk.clone().unwrap_or_else(|| memory.clone());
            let highest = get_int(&memory, "installed_sequence").max(get_int(&data, "installed_sequence"));
            if highest > 0 {
                data.insert("installed_sequence".into(), highest.into()); // never goes down
            }
            let newest = newer_version(get_text(&memory, "installed_version"), get_text(&data, "installed_version")).to_string();
            if !newest.is_empty() {
                data.insert("installed_version".into(), newest.into()); // neither does this
            }
            edit(&mut data);
            if Some(&data) != disk.as_ref() {
                self.write(&data)?;
            }
            Ok(data)
        })();
        match result {
            Ok(data) => {
                self.error.clear();
                self.data = data;
            }
            Err(e) => {
                self.error = kind_name(&e);
                let mut d = memory;
                edit(&mut d);
                self.data = d;
            }
        }
    }
}

pub fn getrandom(buf: &mut [u8]) {
    use rand_core::{OsRng, RngCore};
    OsRng.fill_bytes(buf);
}
