use std::fs;
use std::io;
use std::path::Path;

/// The board's official rkaiq 3A daemon.
pub const RKAIQ_EXE: &str = "/oem/usr/bin/rkaiq_3A_server";
/// Where the board's rkaiq 3A daemon records its process id.
pub const RKAIQ_PIDFILE: &str = "/root/rkaiq_3A_server.pid";

/// Fail closed unless `pidfile` names a live process running `expected_exe`.
///
/// The pidfile is only a hint: `/proc/<pid>/exe` is the identity check, so a stale pid or a
/// recycled pid belonging to another executable cannot authorize External exposure control.
pub fn daemon_ready(pidfile: &Path, expected_exe: &Path) -> io::Result<()> {
    let text = fs::read_to_string(pidfile)
        .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", pidfile.display())))?;
    let text = text.trim();
    let pid = text.parse::<u32>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: malformed pid {text:?}", pidfile.display()),
        )
    })?;
    if pid == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: pid must be positive", pidfile.display()),
        ));
    }

    let actual = fs::canonicalize(Path::new("/proc").join(pid.to_string()).join("exe")).map_err(
        |error| io::Error::new(error.kind(), format!("pid {pid} is not running: {error}")),
    )?;
    let expected = fs::canonicalize(expected_exe).map_err(|error| {
        io::Error::new(error.kind(), format!("{}: {error}", expected_exe.display()))
    })?;
    if actual != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "pid {pid} runs {}, expected {}",
                actual.display(),
                expected.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::fs;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::process;

    struct ScratchDir(PathBuf);

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn scratch_dir(name: &str) -> ScratchDir {
        let path = env::temp_dir().join(format!("lfx-rkaiq-{}-{name}", process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).expect("create the scratch directory");
        ScratchDir(path)
    }

    #[test]
    fn live_matching_pid_is_ready() {
        let dir = scratch_dir("live");
        let pidfile = dir.0.join("rkaiq.pid");
        fs::write(&pidfile, process::id().to_string()).expect("write the live pid");

        daemon_ready(
            &pidfile,
            &env::current_exe().expect("current test executable"),
        )
        .expect("the live test process matches its executable");
    }

    #[test]
    fn missing_pidfile_is_rejected() {
        let dir = scratch_dir("missing");
        let pidfile = dir.0.join("missing.pid");

        let error = daemon_ready(
            &pidfile,
            &env::current_exe().expect("current test executable"),
        )
        .expect_err("a missing pidfile must fail closed");

        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(error.to_string().contains("missing.pid"), "{error}");
    }

    #[test]
    fn malformed_pid_is_rejected() {
        let dir = scratch_dir("malformed");
        let pidfile = dir.0.join("rkaiq.pid");
        let expected = env::current_exe().expect("current test executable");

        for text in ["", "not-a-pid", "-1", "12 34"] {
            fs::write(&pidfile, text).expect("write the malformed pid");
            let error =
                daemon_ready(&pidfile, &expected).expect_err("a malformed pid must fail closed");
            assert_eq!(
                error.kind(),
                io::ErrorKind::InvalidData,
                "{text:?}: {error}"
            );
        }
    }

    #[test]
    fn dead_pid_is_rejected() {
        let dir = scratch_dir("dead");
        let pidfile = dir.0.join("rkaiq.pid");
        let dead_pid = u32::MAX;
        fs::write(&pidfile, dead_pid.to_string()).expect("write the dead pid");

        let error = daemon_ready(
            &pidfile,
            &env::current_exe().expect("current test executable"),
        )
        .expect_err("a dead pid must fail closed");

        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(error.to_string().contains(&dead_pid.to_string()), "{error}");
    }

    #[test]
    fn wrong_executable_is_rejected() {
        let dir = scratch_dir("wrong-exe");
        let pidfile = dir.0.join("rkaiq.pid");
        fs::write(&pidfile, process::id().to_string()).expect("write the live pid");
        let expected = Path::new("/bin/sh");
        assert_ne!(
            fs::canonicalize(expected).expect("the wrong-executable fixture"),
            fs::canonicalize(env::current_exe().expect("current test executable"))
                .expect("the current test executable"),
            "the fixture must actually name a different executable"
        );

        let error =
            daemon_ready(&pidfile, expected).expect_err("the wrong executable must fail closed");

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("expected"), "{error}");
    }
}
