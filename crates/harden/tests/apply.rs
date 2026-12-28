//! `apply` in a process of its own (each integration test file is one): the flags really
//! change, and a second call returns the first report.

use std::io;
use std::sync::{Arc, Mutex, PoisonError};

/// A log sink the test can read back.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn apply_turns_off_core_dumps() {
    assert!(oxisoft_drive_harden::applied().is_none());
    let report = oxisoft_drive_harden::apply();
    assert!(std::ptr::eq(report, oxisoft_drive_harden::apply()));
    assert!(oxisoft_drive_harden::applied().is_some_and(|seen| std::ptr::eq(seen, report)));

    let captured = Captured::default();
    let sink = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || sink.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, oxisoft_drive_harden::log_applied);
    let logged =
        String::from_utf8_lossy(&captured.0.lock().unwrap_or_else(PoisonError::into_inner))
            .into_owned();
    assert!(
        logged.contains(&format!("process hardening: {report}")),
        "{logged}"
    );

    #[cfg(target_os = "linux")]
    {
        use rustix::process::{Resource, getrlimit};
        // Locking needs an unlimited memory-lock limit; with a finite one it is skipped.
        if getrlimit(Resource::Memlock).current.is_some() {
            assert!(
                matches!(report.memory_locked, oxisoft_drive_harden::Step::Skipped(_)),
                "{report}"
            );
        } else {
            assert!(report.memory_locked.is_done(), "{report}");
        }
    }

    #[cfg(unix)]
    {
        use rustix::process::{Resource, getrlimit};
        assert!(report.core_limit_zero.is_done(), "{report}");
        let core = getrlimit(Resource::Core);
        assert_eq!((core.current, core.maximum), (Some(0), Some(0)));
    }
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{DumpableBehavior, dumpable_behavior};
        assert!(report.not_dumpable.is_done(), "{report}");
        assert_eq!(
            dumpable_behavior().ok(),
            Some(DumpableBehavior::NotDumpable)
        );
    }
    #[cfg(not(unix))]
    assert!(!report.core_limit_zero.is_done());
}
