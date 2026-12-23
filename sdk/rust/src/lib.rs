//! Wardfix client SDK for Rust, protocol `wardfix/v1`. See README.md and `sdk/SPEC.md`.
//!
//! ```no_run
//! use wardfix_sdk::{load_config, Client, Options};
//! let client = Client::new(&load_config("sdk-config.json")?, Options::new("1.0.0"))?;
//! let user = client.license("XXXX-XXXX-XXXX")?;
//! println!("signed in, level {}", user.level);
//! # Ok::<(), wardfix_sdk::Error>(())
//! ```

mod client;
mod device;
mod error;
mod net;
mod protocol;
mod state;

pub use client::{load_config, AppInfo, Client, ClientHash, Notice, OfflineStatus, Options, ProxyResponse, StateDir, SupportInfo, Tier,
                 Update, UserInfo};
pub use error::{AuthError, Error, UpdateError};
pub use net::Proxy;
pub use serde_json;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

use std::sync::atomic::{AtomicI64, Ordering};

static CLOCK_OFFSET: AtomicI64 = AtomicI64::new(0);

/// The computer's clock in Unix seconds. Everything that depends on the date asks here, so tests can move it.
pub(crate) fn now() -> i64 {
    let real = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    real + CLOCK_OFFSET.load(Ordering::Relaxed)
}

/// Only for the conformance driver (feature `conformance`): the pure functions behind the vectors, and a clock that
/// can be moved. Not part of the interface for programs.
#[cfg(feature = "conformance")]
#[doc(hidden)]
pub mod conformance {
    pub use crate::client::problem_of;
    pub use crate::device::detect_platform;
    pub use crate::protocol::*;

    pub fn set_clock_offset(seconds: i64) {
        super::CLOCK_OFFSET.store(seconds, super::Ordering::Relaxed);
    }
}
