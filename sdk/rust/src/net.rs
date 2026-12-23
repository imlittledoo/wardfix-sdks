//! HTTP, SPEC section 5. Errors of the HTTP library are passed on by their kind only: their text can hold an address.

use std::io::Read;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::error::Error;
use crate::protocol::{is_local, split_url};

pub const SMALL: usize = 4 * 1024 * 1024;
pub const LARGE: usize = 700 * 1024 * 1024;
pub const STALL: u64 = 30;
const BLOCK: usize = 64 * 1024;

/// Which proxy to use.
#[derive(Debug, Clone, Default)]
pub enum Proxy {
    /// The proxy of the system (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` in the environment).
    #[default]
    System,
    /// No proxy.
    None,
    /// This one, e.g. `http://proxy.example:3128`.
    Url(String),
}

pub struct Net {
    timeout: Duration,
    calls: ureq::Agent,
    calls_direct: ureq::Agent,
    files: ureq::Agent,
    files_direct: ureq::Agent,
}

pub struct Reply {
    pub status: u16,
    pub body: Vec<u8>,
}

fn tls(ca_file: Option<&std::path::Path>) -> Result<Arc<rustls::ClientConfig>, Error> {
    let mut roots = rustls::RootCertStore::empty();
    if let Ok(native) = rustls_native_certs::load_native_certs() {
        roots.add_parsable_certificates(native);
    }
    if let Some(path) = ca_file {
        let bad = || Error::Sdk("ca_file is not a readable file with certificates".into());
        let data = std::fs::read(path).map_err(|_| bad())?;
        let certs: Vec<_> = rustls_pemfile::certs(&mut data.as_slice()).collect::<Result<_, _>>().map_err(|_| bad())?;
        let (added, _) = roots.add_parsable_certificates(certs);
        if added == 0 {
            return Err(bad());
        }
    }
    #[allow(deprecated)] // the ring provider without post-quantum key exchange is enough here
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::Sdk("TLS cannot be set up".into()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

impl Net {
    pub fn new(timeout: Duration, proxy: &Proxy, ca_file: Option<&std::path::Path>) -> Result<Net, Error> {
        let tls = tls(ca_file)?;
        let build = |read: Duration, use_proxy: bool| -> Result<ureq::Agent, Error> {
            let mut b = ureq::AgentBuilder::new()
                .timeout_connect(timeout)
                .timeout_read(read)
                .timeout_write(timeout)
                .redirects(0)
                .user_agent(concat!("wardfix-sdk-rust/", env!("CARGO_PKG_VERSION")))
                .tls_config(tls.clone())
                .try_proxy_from_env(false);
            if use_proxy {
                match proxy {
                    Proxy::System => b = b.try_proxy_from_env(true),
                    Proxy::None => {}
                    Proxy::Url(u) => {
                        b = b.proxy(ureq::Proxy::new(u).map_err(|_| Error::Sdk("proxy is not a valid address".into()))?)
                    }
                }
            }
            Ok(b.build())
        };
        let stall = Duration::from_secs(STALL);
        Ok(Net {
            timeout,
            calls: build(timeout, true)?,
            calls_direct: build(timeout, false)?,
            files: build(stall, true)?,
            files_direct: build(stall, false)?,
        })
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// `localhost`, `127.0.0.1` and `::1` are never reached through a proxy.
    fn agent(&self, url: &str, file: bool) -> ureq::Agent {
        let local = is_local(split_url(url).host.as_deref());
        match (file, local) {
            (false, false) => self.calls.clone(),
            (false, true) => self.calls_direct.clone(),
            (true, false) => self.files.clone(),
            (true, true) => self.files_direct.clone(),
        }
    }

    /// One POST, read up to `limit` bytes, all within `total` (name lookup included).
    pub fn post(&self, url: &str, body: Vec<u8>, content_type: &str, limit: usize, total: Duration) -> Result<Reply, Error> {
        let agent = self.agent(url, false);
        let url = url.to_string();
        let content_type = content_type.to_string();
        let give_up = Instant::now() + total;
        bounded(total, move || {
            let request = agent
                .post(&url)
                .timeout(total)
                .set("Content-Type", &content_type)
                .set("Accept-Encoding", "identity");
            let response = match request.send_bytes(&body) {
                Ok(r) => r,
                Err(ureq::Error::Status(_, r)) => r,
                Err(ureq::Error::Transport(t)) => return Err(Error::network(format!("{:?}", t.kind()))),
            };
            let status = response.status();
            let expected = content_length(&response);
            let mut reader = response.into_reader();
            let mut out = Vec::new();
            let mut block = vec![0u8; BLOCK];
            loop {
                let n = reader.read(&mut block).map_err(|e| Error::network(format!("{:?}", e.kind())))?;
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&block[..n]);
                if out.len() > limit {
                    return Err(Error::network("the answer is too large"));
                }
                if Instant::now() > give_up {
                    return Err(Error::network("Timeout"));
                }
            }
            if let Some(len) = expected {
                if (out.len() as u64) < len {
                    return Err(Error::network("the answer was cut short"));
                }
            }
            Ok(Reply { status, body: out })
        })
    }

    /// The beginning of a GET for a download: status and headers. The body is read by the caller.
    pub fn get(&self, url: &str, range_from: u64) -> Result<ureq::Response, Error> {
        let agent = self.agent(url, true);
        let url = url.to_string();
        let total = 3 * self.timeout + Duration::from_secs(STALL);
        bounded(total, move || {
            let mut request = agent.get(&url).set("Accept-Encoding", "identity");
            if range_from > 0 {
                request = request.set("Range", &format!("bytes={range_from}-"));
            }
            match request.call() {
                Ok(r) => Ok(r),
                Err(ureq::Error::Status(_, r)) => Ok(r),
                Err(ureq::Error::Transport(t)) => Err(Error::network(format!("{:?}", t.kind()))),
            }
        })
    }
}

pub fn content_length(response: &ureq::Response) -> Option<u64> {
    let text = response.header("Content-Length")?;
    if (1..=18).contains(&text.len()) && text.bytes().all(|c| c.is_ascii_digit()) {
        text.parse().ok()
    } else {
        None
    }
}

/// Run `call` in a thread of its own and give up after `limit`. The limits of the HTTP library count each wait for data;
/// they do not cover a name lookup that hangs or a server that sends one byte now and then. This does. A thread that
/// was given up ends by itself, by the limits of the library.
pub fn bounded<T: Send + 'static>(limit: Duration, call: impl FnOnce() -> Result<T, Error> + Send + 'static) -> Result<T, Error> {
    let (tx, rx) = mpsc::channel();
    let spawned = std::thread::Builder::new().name("wardfix-request".into()).spawn(move || {
        // A panic in here must not leave this thread: it becomes an error of the call (SPEC 19).
        let result = catch_unwind(AssertUnwindSafe(call)).unwrap_or_else(|_| Err(Error::network("the request failed")));
        let _ = tx.send(result);
    });
    if spawned.is_err() {
        return Err(Error::network("no thread for the request"));
    }
    match rx.recv_timeout(limit) {
        Ok(result) => result,
        Err(_) => Err(Error::network("Timeout")),
    }
}
