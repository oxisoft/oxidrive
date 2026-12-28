//! Process hardening for `oxidrived` and `oxidrive-server` (DR-118): secrets never reach a
//! core dump or swap.
//!
//! [`apply`] runs first thing in each binary's `main`, before any key is loaded:
//!
//! - **No core dumps.** `RLIMIT_CORE` soft and hard limits go to 0 (Unix), and on Linux the
//!   process is marked non-dumpable (`PR_SET_DUMPABLE 0`), which also stops other processes
//!   of the same user from attaching a debugger or reading `/proc/<pid>/mem`.
//! - **No swap.** On Linux and the BSDs every page is locked in RAM (`mlockall`, current and
//!   future pages) when the memory-lock limit is unlimited, as the shipped service units set
//!   it (`LimitMEMLOCK=infinity`). With a finite limit locking is skipped: with future pages
//!   locked, any allocation past the limit would abort the process. The units also set
//!   `MemorySwapMax=0`, which keeps the whole service out of swap through its cgroup.
//!
//! Windows writes no core dumps by default and has no rlimits; there the module does nothing
//! and says so in the report. Locking individual key buffers (`VirtualLock`) needs `unsafe`
//! code, which the workspace forbids.
//!
//! Everything is best effort: a step the OS refuses is reported, never fatal, so the daemon
//! still runs in a container that forbids `prctl` or `mlockall`.

use std::fmt;
use std::sync::OnceLock;

/// What [`apply`] managed to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Core dump size limit set to 0.
    pub core_limit_zero: Step,
    /// Process marked non-dumpable (Linux only).
    pub not_dumpable: Step,
    /// All pages locked in RAM.
    pub memory_locked: Step,
}

/// The outcome of one hardening step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// The step is in force.
    Done,
    /// Not attempted, with the reason (unsupported OS, limit too small).
    Skipped(&'static str),
    /// The OS refused, with its error.
    Failed(String),
}

impl Step {
    /// Whether the step is in force.
    #[must_use]
    pub const fn is_done(&self) -> bool {
        matches!(self, Self::Done)
    }
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Done => f.write_str("on"),
            Self::Skipped(reason) => write!(f, "skipped ({reason})"),
            Self::Failed(error) => write!(f, "failed ({error})"),
        }
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "core dumps off: {}; non-dumpable: {}; memory locked: {}",
            self.core_limit_zero, self.not_dumpable, self.memory_locked
        )
    }
}

static APPLIED: OnceLock<Report> = OnceLock::new();

/// Hardens the current process (see the module docs) and returns what took effect. Runs
/// once: later calls return the first report.
pub fn apply() -> &'static Report {
    APPLIED.get_or_init(|| Report {
        core_limit_zero: os::core_limit_zero(),
        not_dumpable: os::not_dumpable(),
        memory_locked: os::lock_memory(),
    })
}

/// The report of an earlier [`apply`] in this process, if any.
#[must_use]
pub fn applied() -> Option<&'static Report> {
    APPLIED.get()
}

/// Logs the report of an earlier [`apply`]: one info line, plus a warning for a step the OS
/// refused. Call it once logging is set up.
pub fn log_applied() {
    let Some(report) = applied() else { return };
    tracing::info!("process hardening: {report}");
    let failed = [
        &report.core_limit_zero,
        &report.not_dumpable,
        &report.memory_locked,
    ]
    .into_iter()
    .any(|step| matches!(step, Step::Failed(_)));
    if failed {
        tracing::warn!("process hardening incomplete: secrets may reach a core dump or swap");
    }
}

#[cfg(unix)]
mod os {
    use super::Step;
    use rustix::process::{Resource, Rlimit, setrlimit};

    pub(super) fn core_limit_zero() -> Step {
        let zero = Rlimit {
            current: Some(0),
            maximum: Some(0),
        };
        match setrlimit(Resource::Core, zero) {
            Ok(()) => Step::Done,
            Err(error) => Step::Failed(error.to_string()),
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn not_dumpable() -> Step {
        use rustix::process::{DumpableBehavior, set_dumpable_behavior};
        match set_dumpable_behavior(DumpableBehavior::NotDumpable) {
            Ok(()) => Step::Done,
            Err(error) => Step::Failed(error.to_string()),
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) const fn not_dumpable() -> Step {
        Step::Skipped("Linux only")
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    pub(super) fn lock_memory() -> Step {
        use rustix::mm::mlockall;
        use rustix::process::getrlimit;
        // `None` is RLIM_INFINITY. A finite limit plus MCL_FUTURE turns the first allocation
        // past it into an abort, so lock only when nothing can run out.
        if getrlimit(Resource::Memlock).current.is_some() {
            return Step::Skipped("memory-lock limit is finite; set LimitMEMLOCK=infinity");
        }
        match mlockall(lock_flags()) {
            Ok(()) => Step::Done,
            Err(error) => Step::Failed(error.to_string()),
        }
    }

    /// The pages to lock: those mapped now and every page mapped later.
    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    pub(super) fn lock_flags() -> rustix::mm::MlockAllFlags {
        use rustix::mm::MlockAllFlags;
        MlockAllFlags::CURRENT | MlockAllFlags::FUTURE
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    pub(super) const fn lock_memory() -> Step {
        Step::Skipped("no mlockall on this OS")
    }
}

#[cfg(not(unix))]
mod os {
    use super::Step;

    pub(super) const fn core_limit_zero() -> Step {
        Step::Skipped("no core dumps by default on this OS")
    }

    pub(super) const fn not_dumpable() -> Step {
        Step::Skipped("Linux only")
    }

    pub(super) const fn lock_memory() -> Step {
        Step::Skipped("needs unsafe code on this OS")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_reads_as_one_line() {
        let report = Report {
            core_limit_zero: Step::Done,
            not_dumpable: Step::Skipped("Linux only"),
            memory_locked: Step::Failed("EPERM".into()),
        };
        assert_eq!(
            report.to_string(),
            "core dumps off: on; non-dumpable: skipped (Linux only); memory locked: failed (EPERM)"
        );
        assert!(report.core_limit_zero.is_done());
        assert!(!report.not_dumpable.is_done());
        assert!(!report.memory_locked.is_done());
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    #[test]
    fn current_and_future_pages_are_locked() {
        use rustix::mm::MlockAllFlags;
        let flags = os::lock_flags();
        assert!(flags.contains(MlockAllFlags::CURRENT), "{flags:?}");
        assert!(flags.contains(MlockAllFlags::FUTURE), "{flags:?}");
    }
}
