//! A small program that uses the SDK: sign in with a license key, show the notices, look for an update.
//!
//!     cargo run --example example -- sdk-config.json 1.0.0
//!
//! The license key is read from standard input. Nothing is installed: a downloaded update is only checked and its path shown.

use std::io::{BufRead, Write};
use std::time::Duration;
use wardfix_sdk::{load_config, Client, Error, Options};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: example <sdk-config.json> <version of this program>");
        std::process::exit(2);
    }
    if let Err(e) = run(&args[1], &args[2]) {
        // Errors of the SDK never hold a key, a token or a download link, so they can be shown and logged.
        eprintln!("{e}");
        std::process::exit(1);
    }
}

fn run(config: &str, version: &str) -> Result<(), Error> {
    let mut options = Options::new(version);
    options.on_invalid = Some(Box::new(|reason: &str| {
        eprintln!("access ended: {reason}");
        std::process::exit(1);
    }));
    options.heartbeat_interval = Duration::from_secs(60);
    let client = Client::new(&load_config(config)?, options)?;
    println!("device ID: {}", client.hwid());

    // Updates and notices work before anybody signs in, and after a license ran out.
    match client.check_update(None) {
        Ok(Some(update)) => println!("update {} is there{}", update.version, if update.security { " (security fix)" } else { "" }),
        Ok(None) => println!("no update"),
        Err(e @ Error::Update(_)) => println!("an update was refused, maybe somebody holds a fix back: {e}"),
        Err(e) => println!("could not look for updates: {e}"),
    }

    print!("License key: ");
    let _ = std::io::stdout().flush();
    let mut key = String::new();
    let _ = std::io::stdin().lock().read_line(&mut key);
    let user = match client.license(key.trim()) {
        Ok(user) => user,
        Err(Error::Auth(a)) => {
            println!("refused: {} {}", a.code, a.message); // `message` is the company's text: show it
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    println!("signed in as {}, level {}{}", user.username, user.level, if user.offline { " (offline)" } else { "" });
    let status = client.offline_status();
    println!("offline use: {} ({} s left)", status.reason, status.seconds_left);

    // Notices are plain text: never show them as HTML.
    for notice in client.notices("en")? {
        println!("[{}] {}\n{}", notice.severity, notice.subject, notice.body);
        client.notice_shown(&notice)?;
    }

    if let Some(update) = client.check_update(None)? {
        if update.can_download() {
            let mut shown = 0u64;
            let mut progress = |done: u64, total: u64| {
                if done * 10 / total.max(1) != shown {
                    shown = done * 10 / total.max(1);
                    println!("{}%", shown * 10);
                }
                true // false stops the download; the piece stays for the next time
            };
            let path = client.download_update(&update, None, Some(&mut progress))?;
            client.verify_file(&path, &update)?; // right before the installer starts
            println!("checked file: {}", path.display());
        } else {
            println!("the update needs: {}", update.download_refused);
        }
    }
    client.close(); // signs out; dropping the client does the same
    Ok(())
}
