//! The device ID (SPEC section 4), the platform name and the free space on a disk.

use std::path::Path;

/// The system this process runs as. A 32-bit program on 64-bit Windows is "windows-x86": that is the file it needs.
pub fn detect_platform() -> &'static str {
    if cfg!(all(windows, target_arch = "x86_64")) {
        "windows-x64"
    } else if cfg!(all(windows, target_arch = "x86")) {
        "windows-x86"
    } else if cfg!(all(windows, target_arch = "aarch64")) {
        "windows-arm64"
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "linux-x64"
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        "linux-arm64"
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        "macos-x64"
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "macos-arm64"
    } else {
        "other"
    }
}

#[cfg(windows)]
mod win {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};

    type Hkey = isize;
    const HKEY_LOCAL_MACHINE: Hkey = 0x8000_0002u32 as i32 as isize;
    const RRF_RT_REG_SZ: u32 = 0x0000_0002;
    const RRF_SUBKEY_WOW6464KEY: u32 = 0x0001_0000;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegGetValueW(hkey: Hkey, subkey: *const u16, value: *const u16, flags: u32, kind: *mut u32, data: *mut u8,
                        size: *mut u32) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetVolumeInformationW(root: *const u16, name: *mut u16, name_size: u32, serial: *mut u32, max_len: *mut u32,
                                 flags: *mut u32, fs_name: *mut u16, fs_size: u32) -> i32;
        fn GetDiskFreeSpaceExW(dir: *const u16, free_to_caller: *mut u64, total: *mut u64, total_free: *mut u64) -> i32;
    }

    pub fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(Some(0)).collect()
    }

    /// A text value of HKLM, from the 64-bit view of the registry.
    pub fn registry(subkey: &str, name: &str) -> Option<String> {
        let (k, n) = (wide(subkey.as_ref()), wide(name.as_ref()));
        let mut buf = vec![0u16; 1024];
        let mut size = (buf.len() * 2) as u32;
        // SAFETY: the buffers live for the call and `size` is their size in bytes.
        let rc = unsafe {
            RegGetValueW(HKEY_LOCAL_MACHINE, k.as_ptr(), n.as_ptr(), RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, std::ptr::null_mut(),
                         buf.as_mut_ptr() as *mut u8, &mut size)
        };
        if rc != 0 {
            return None;
        }
        let len = (size as usize / 2).min(buf.len());
        let mut text = &buf[..len];
        while let Some((0, rest)) = text.split_last().map(|(l, r)| (*l, r)) {
            text = rest;
        }
        Some(OsString::from_wide(text).to_string_lossy().into_owned())
    }

    pub fn volume_serial(root: &str) -> Option<u32> {
        let r = wide(root.as_ref());
        let mut serial = 0u32;
        // SAFETY: only the serial number is asked for; the other pointers are null with size 0.
        let ok = unsafe {
            GetVolumeInformationW(r.as_ptr(), std::ptr::null_mut(), 0, &mut serial, std::ptr::null_mut(), std::ptr::null_mut(),
                                  std::ptr::null_mut(), 0)
        };
        (ok != 0).then_some(serial)
    }

    pub fn free_space(dir: &std::path::Path) -> Option<u64> {
        let d = wide(dir.as_os_str());
        let mut free = 0u64;
        // SAFETY: valid, zero-terminated path; the two other results are not asked for.
        let ok = unsafe { GetDiskFreeSpaceExW(d.as_ptr(), &mut free, std::ptr::null_mut(), std::ptr::null_mut()) };
        (ok != 0).then_some(free)
    }
}

#[cfg(windows)]
fn system_parts() -> Vec<String> {
    let mut parts = Vec::new();
    // If MachineGuid cannot be read, both cpu parts are left out too: programs in use already do it this way (SPEC 4).
    if let Some(guid) = win::registry("SOFTWARE\\Microsoft\\Cryptography", "MachineGuid") {
        parts.push(format!("guid:{guid}"));
        for name in ["Identifier", "ProcessorNameString"] {
            if let Some(v) = win::registry("HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", name) {
                parts.push(format!("cpu:{name}:{}", v.trim()));
            }
        }
    }
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into()) + "\\";
    if let Some(serial) = win::volume_serial(&drive) {
        parts.push(format!("vol:{serial:08x}"));
    }
    parts
}

#[cfg(target_os = "macos")]
fn system_parts() -> Vec<String> {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    let Ok(mut child) = Command::new("/usr/sbin/ioreg")
        .args(["-rd1", "-c", "IOPlatformExpertDevice"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return Vec::new();
    };
    let give_up = Instant::now() + Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < give_up => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Vec::new();
            }
        }
    }
    let mut out = String::new();
    if let Some(mut o) = child.stdout.take() {
        use std::io::Read;
        let _ = o.read_to_string(&mut out);
    }
    for line in out.lines() {
        if line.contains("IOPlatformUUID") {
            if let Some((_, v)) = line.split_once('=') {
                return vec![format!("mac:{}", v.trim().trim_matches('"'))];
            }
        }
    }
    Vec::new()
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn system_parts() -> Vec<String> {
    let mut parts = Vec::new();
    for path in ["/etc/machine-id", "/var/lib/dbus/machine-id", "/sys/class/dmi/id/product_uuid"] {
        if let Ok(bytes) = std::fs::read(path) {
            let v: String = bytes.iter().filter(|b| b.is_ascii()).map(|&b| b as char).collect();
            let v = v.trim();
            if !v.is_empty() {
                parts.push(format!("{path}:{v}"));
            }
        }
    }
    parts
}

/// The MAC address of a network card, 12 hex digits; a random one with the multicast bit when none can be read.
fn node() -> String {
    #[cfg(target_os = "linux")]
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        let mut names: Vec<_> = entries.filter_map(|e| e.ok()).map(|e| e.path()).collect();
        names.sort();
        for dir in names {
            if let Ok(text) = std::fs::read_to_string(dir.join("address")) {
                let mac: String = text.trim().chars().filter(|c| *c != ':').collect::<String>().to_lowercase();
                if mac.len() == 12 && mac != "000000000000" {
                    return mac;
                }
            }
        }
    }
    let mut b = [0u8; 6];
    crate::state::getrandom(&mut b);
    b[0] |= 0x01;
    crate::protocol::hex(&b)
}

/// The raw fingerprint every SDK builds the same way (SPEC section 4).
pub fn raw_fingerprint() -> Vec<u8> {
    let mut parts = system_parts();
    if parts.is_empty() {
        parts.push(format!("node:{}", node()));
    }
    parts.join("|").into_bytes()
}

/// Free bytes for this process in `dir`, if the system says.
pub fn free_space(dir: &Path) -> Option<u64> {
    #[cfg(windows)]
    {
        win::free_space(dir)
    }
    #[cfg(not(windows))]
    {
        let _ = dir;
        None // a full disk is found when writing: DISK_FULL all the same
    }
}

/// Whether an error of the system means "the disk is full".
pub fn disk_full(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::StorageFull
        || e.kind() == std::io::ErrorKind::QuotaExceeded
        || (cfg!(windows) && matches!(e.raw_os_error(), Some(39) | Some(112)))
        || (cfg!(unix) && matches!(e.raw_os_error(), Some(28) | Some(122)))
}
