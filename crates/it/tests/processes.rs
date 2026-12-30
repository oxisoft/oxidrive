//! The harness itself (DR-145): the server and daemons start, answer and stop cleanly, side
//! by side, each in its own directories. Unix only: see the crate docs.

#![cfg(unix)]

use std::net::TcpStream;

use oxisoft_drive_it::daemon::DaemonProcess;
use oxisoft_drive_it::scan::find_plaintext;
use oxisoft_drive_it::server::ServerProcess;

#[test]
fn the_server_starts_listens_and_stops_with_0() {
    let mut server = ServerProcess::start().unwrap();
    assert!(server.addr().ip().is_loopback());
    assert_eq!(server.url(), format!("http://{}", server.addr()));
    assert_eq!(server.origin(), "https://drive.example.com");
    assert!(server.dir().join("server.toml").is_file());
    TcpStream::connect(server.addr()).unwrap();
    assert_eq!(server.stop().unwrap().code(), Some(0));
    server.expect_log("stopped").unwrap();
    // Nothing was uploaded, so nothing of ours can be in there; the data dir exists to scan.
    assert!(server.data_dir().is_dir());
    assert_eq!(
        find_plaintext(&server.data_dir(), &[b"holiday.jpg"]).unwrap(),
        []
    );
    assert!(TcpStream::connect(server.addr()).is_err());
}

#[test]
fn a_daemon_answers_status_and_sigterm_exits_0_removing_its_socket() {
    let mut daemon = DaemonProcess::start().unwrap();
    assert!(daemon.socket().starts_with(daemon.dir()));
    // A Unix socket path has at most 104 bytes on macOS, 108 on Linux.
    assert!(daemon.socket().as_os_str().len() < 104);
    assert!(daemon.paths().config.starts_with(daemon.dir()));
    assert!(daemon.socket().exists());
    daemon.expect_log("oxidrived started").unwrap();
    let status = daemon.status().unwrap();
    assert!(status.status.success(), "{status:?}");
    let text = String::from_utf8_lossy(&status.stdout);
    assert!(text.contains("server: not signed in"), "{text}");
    assert!(daemon.pid() > 0);
    assert_eq!(daemon.stop().unwrap().code(), Some(0));
    daemon.expect_log("oxidrived stopped").unwrap();
    assert!(!daemon.socket().exists());
    // With the daemon gone the CLI fails instead of hanging.
    assert!(!daemon.status().unwrap().status.success());
}

#[test]
fn two_daemons_run_side_by_side() {
    let mut first = DaemonProcess::start().unwrap();
    let mut second = DaemonProcess::start().unwrap();
    assert_ne!(first.socket(), second.socket());
    assert_ne!(first.pid(), second.pid());
    assert!(first.status().unwrap().status.success());
    assert!(second.status().unwrap().status.success());
    assert_eq!(first.stop().unwrap().code(), Some(0));
    assert!(second.status().unwrap().status.success());
    assert_eq!(second.stop().unwrap().code(), Some(0));
}

#[test]
fn a_dropped_process_is_killed() {
    let server = ServerProcess::start().unwrap();
    let addr = server.addr();
    let daemon = DaemonProcess::start().unwrap();
    let socket = daemon.socket().to_owned();
    let dir = daemon.dir().to_owned();
    drop(server);
    drop(daemon);
    assert!(TcpStream::connect(addr).is_err());
    assert!(!socket.exists());
    assert!(!dir.exists());
}
