//! Root stops the worker over its socket, so a stop signal from anywhere else ends it like any process.
// macOS: the worker refuses to start outside root's spawn, which sets its groups.
#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader};
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const SIGTERM: i32 = 15;

#[test]
fn sigterm_ends_the_worker() {
    // The worker waits on root's TUN-fd message here; it never arrives.
    let (_root_end, worker_end) = UnixStream::pair().expect("socket pair");
    let mut worker = Command::new(env!("CARGO_BIN_EXE_gnosis_vpn-worker"))
        .env_remove("GNOSISVPN_LOG_FILE")
        // The start line below is INFO and must not depend on the caller's log settings.
        .env("RUST_LOG", "info")
        .env_remove("GNOSISVPN_STARTUP_LOG")
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(worker_end)))
        .stdout(Stdio::piped())
        .spawn()
        .expect("worker spawns");

    // Keeps draining stdout, so the worker never writes into a closed pipe.
    let stdout = worker.stdout.take().expect("piped stdout");
    let (started_tx, started_rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if line.contains("starting gnosis_vpn-worker") {
                let _ = started_tx.send(());
            }
        }
    });
    started_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("worker logs its start");
    std::thread::sleep(Duration::from_millis(300));

    let sent = Command::new("kill")
        .args(["-TERM", &worker.id().to_string()])
        .status()
        .expect("kill runs");
    assert!(sent.success());

    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = worker.try_wait().expect("wait on worker") {
            break status;
        }
        if Instant::now() > deadline {
            worker.kill().expect("cleanup kill");
            panic!("worker survived SIGTERM");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(status.signal(), Some(SIGTERM));
}
