//! `apply` in a process of its own (each integration test file is one): the flags really
//! change, and a second call returns the first report.

#[test]
fn apply_turns_off_core_dumps() {
    let report = oxisoft_drive_harden::apply();
    assert!(std::ptr::eq(report, oxisoft_drive_harden::apply()));
    assert!(std::ptr::eq(
        report,
        oxisoft_drive_harden::applied().unwrap_or(report)
    ));
    oxisoft_drive_harden::log_applied();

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
