//! Keeps `ssh` from outliving a `SIGKILL`ed, crashed, or OOM-killed `rusty-conduit-ssh`,
//! where it would keep holding its `-R` ports and make the next start fail.
//!
//! - Linux: `PR_SET_PDEATHSIG(SIGTERM)` in the child.
//! - macOS: a forked watchdog process stops `ssh` when the parent exits.
//! - Windows: the process puts itself in a kill-on-close Job Object at startup
//!   ([`kill_children_on_exit`]); `ssh` joins it when spawned.
//! - Elsewhere: nothing yet. `kill_on_drop` still covers orderly exits on every platform.

use tokio::process::Command;

/// Puts this process in a new Job Object that Windows kills as a whole when its last handle
/// closes. Every child started afterwards joins the job, so it dies with this process however
/// the process ends. Call once, before any child is spawned, and only from the binary.
#[cfg(windows)]
pub(crate) fn kill_children_on_exit() -> std::io::Result<()> {
    use std::{io, mem, ptr};
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    // SAFETY: null attributes and name are allowed; `info` outlives the call that reads it,
    // and its size is passed with it; `job` is a valid handle until it is closed.
    unsafe {
        let job = CreateJobObjectW(ptr::null(), ptr::null());
        if job.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let assigned = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            ptr::from_ref(&info).cast(),
            mem::size_of_val(&info) as u32,
        ) != 0
            && AssignProcessToJobObject(job, GetCurrentProcess()) != 0;
        if !assigned {
            let error = io::Error::last_os_error();
            CloseHandle(job);
            return Err(error);
        }
        // `job` is never closed: the job must live exactly as long as this process.
    }
    Ok(())
}

/// Arms the guard for an `ssh` command before it is spawned.
pub(crate) fn guard(command: &mut Command) {
    imp::guard(command);
}

/// Linux sends the signal when the thread that spawned `ssh` exits. That thread is a runtime
/// worker (or the `block_on` thread), which lives as long as the runtime.
#[cfg(target_os = "linux")]
mod imp {
    use std::io;
    use tokio::process::Command;

    pub(super) fn guard(command: &mut Command) {
        // SAFETY: `getpid` has no preconditions.
        let parent = unsafe { libc::getpid() };
        // SAFETY: the closure only makes async-signal-safe calls and does not allocate.
        unsafe {
            command.pre_exec(move || set_parent_death_signal(parent));
        }
    }

    /// The check after `prctl` closes the race where the parent died just before it.
    fn set_parent_death_signal(expected_parent: libc::pid_t) -> io::Result<()> {
        let signal = libc::SIGTERM as libc::c_ulong;
        // SAFETY: `PR_SET_PDEATHSIG` takes integer arguments and touches no memory.
        if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, signal, 0, 0, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `getppid` has no preconditions.
        if unsafe { libc::getppid() } != expected_parent {
            return Err(io::Error::from_raw_os_error(libc::ESRCH));
        }
        Ok(())
    }
}

/// macOS has no parent-death signal. Between fork and exec, the child forks once more: the
/// grandchild becomes a watchdog and the child goes on to exec `ssh`, which therefore stays
/// the direct child of `rusty-conduit-ssh`. The watchdog waits on `kqueue` for either process
/// to exit; when the parent goes first it sends `SIGTERM`, then `SIGKILL` after the grace.
///
/// The watchdog is a forked copy of this program and has its name, so `pkill -9
/// rusty-conduit-ssh` kills it together with the parent and leaves `ssh` running.
#[cfg(target_os = "macos")]
mod imp {
    use std::io;
    use std::ptr;
    use tokio::process::Command;

    /// Matches `TERMINATE_GRACE` in `ssh.rs`.
    const GRACE_SECS: libc::time_t = 3;

    pub(super) fn guard(command: &mut Command) {
        // SAFETY: `getpid` and `getdtablesize` have no preconditions.
        let (parent, fd_limit) = unsafe { (libc::getpid(), libc::getdtablesize()) };
        // SAFETY: the closure and the watchdog only make async-signal-safe system calls and
        // never allocate.
        unsafe {
            command.pre_exec(move || start_watchdog(parent, fd_limit));
        }
    }

    fn start_watchdog(expected_parent: libc::pid_t, fd_limit: libc::c_int) -> io::Result<()> {
        // Taken before the fork: asked afterwards, `getppid` answers 1 (`launchd`) when this
        // process is already gone, and as root the watchdog would then signal `launchd`.
        // SAFETY: `getpid` has no preconditions.
        let ssh = unsafe { libc::getpid() };
        if ssh <= 1 || expected_parent <= 1 {
            return Ok(());
        }
        // SAFETY: `getppid` has no preconditions.
        if unsafe { libc::getppid() } != expected_parent {
            return Err(io::Error::from_raw_os_error(libc::ESRCH));
        }
        // SAFETY: the forked process runs only `watchdog`, which makes async-signal-safe
        // calls and ends in `_exit`.
        match unsafe { libc::fork() } {
            -1 => Err(io::Error::last_os_error()),
            0 => watchdog(expected_parent, ssh, fd_limit),
            _ => Ok(()),
        }
    }

    fn watchdog(parent: libc::pid_t, ssh: libc::pid_t, fd_limit: libc::c_int) -> ! {
        // SAFETY: plain system calls on integers and on locals that outlive each call.
        unsafe {
            // First, because std's exec-status pipe is among these descriptors and `spawn`
            // blocks until every copy of its write end is closed.
            for fd in 3..fd_limit {
                libc::close(fd);
            }
            libc::setsid();
            let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
            if null >= 0 {
                for fd in 0..3 {
                    libc::dup2(null, fd);
                }
                if null > 2 {
                    libc::close(null);
                }
            }

            let kq = libc::kqueue();
            if kq < 0 || !watch_exit(kq, ssh) {
                libc::_exit(0);
            }
            // `ssh` may have exited before it was watched and its PID may be in use again. It
            // is still our parent only if the watched process is the real one.
            if libc::getppid() != ssh {
                libc::_exit(0);
            }
            if !watch_exit(kq, parent) {
                if *libc::__error() == libc::ESRCH {
                    stop(kq, ssh);
                }
                libc::_exit(1);
            }
            loop {
                match wait_exit(kq, ptr::null()) {
                    Wait::Exited(pid) if pid == parent => stop(kq, ssh),
                    Wait::Exited(_) => libc::_exit(0),
                    Wait::Interrupted | Wait::Ended => {}
                }
            }
        }
    }

    /// `false` when the process is already gone.
    unsafe fn watch_exit(kq: libc::c_int, pid: libc::pid_t) -> bool {
        // SAFETY: an all-zero `kevent` is valid; `kevent` reads only `change`.
        unsafe {
            let mut change: libc::kevent = std::mem::zeroed();
            change.ident = pid as libc::uintptr_t;
            change.filter = libc::EVFILT_PROC;
            change.flags = libc::EV_ADD;
            change.fflags = libc::NOTE_EXIT;
            libc::kevent(kq, &change, 1, ptr::null_mut(), 0, ptr::null()) == 0
        }
    }

    enum Wait {
        /// This process exited.
        Exited(libc::pid_t),
        /// A signal handler ran (`EINTR`); the timeout has not passed.
        Interrupted,
        /// The timeout passed, or `kevent` failed for good.
        Ended,
    }

    /// Waits for the next exit of a watched process; a null `timeout` waits forever.
    unsafe fn wait_exit(kq: libc::c_int, timeout: *const libc::timespec) -> Wait {
        // SAFETY: an all-zero `kevent` is valid; `kevent` writes at most one event into it.
        unsafe {
            let mut event: libc::kevent = std::mem::zeroed();
            match libc::kevent(kq, ptr::null(), 0, &mut event, 1, timeout) {
                1 => Wait::Exited(event.ident as libc::pid_t),
                -1 if *libc::__error() == libc::EINTR => Wait::Interrupted,
                _ => Wait::Ended,
            }
        }
    }

    unsafe fn monotonic_now() -> libc::timespec {
        let mut now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `clock_gettime` is async-signal-safe and writes only `now`.
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) };
        now
    }

    /// The time from `now` to `deadline`, or `None` once it has passed.
    fn time_left(deadline: &libc::timespec, now: &libc::timespec) -> Option<libc::timespec> {
        let mut left = libc::timespec {
            tv_sec: deadline.tv_sec - now.tv_sec,
            tv_nsec: deadline.tv_nsec - now.tv_nsec,
        };
        if left.tv_nsec < 0 {
            left.tv_sec -= 1;
            left.tv_nsec += 1_000_000_000;
        }
        (left.tv_sec >= 0 && (left.tv_sec, left.tv_nsec) != (0, 0)).then_some(left)
    }

    /// The parent is gone: stop `ssh` the way `terminate` in `ssh.rs` does, then exit. An
    /// interrupted wait goes on for the rest of the grace.
    unsafe fn stop(kq: libc::c_int, ssh: libc::pid_t) -> ! {
        // SAFETY: plain system calls on integers and on local `timespec`s.
        unsafe {
            libc::kill(ssh, libc::SIGTERM);
            let mut deadline = monotonic_now();
            deadline.tv_sec += GRACE_SECS;
            while let Some(left) = time_left(&deadline, &monotonic_now()) {
                match wait_exit(kq, &left) {
                    Wait::Exited(pid) if pid == ssh => libc::_exit(0),
                    Wait::Exited(_) | Wait::Interrupted => {}
                    Wait::Ended => break,
                }
            }
            libc::kill(ssh, libc::SIGKILL);
            libc::_exit(0)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::{BufRead, BufReader};
        use std::os::unix::process::ExitStatusExt;
        use std::process::{Child, Command, ExitStatus, Stdio};
        use std::time::{Duration, Instant};

        /// Runs `body`, which must end in `_exit` and be async-signal-safe, in a fork.
        fn fork_running(body: impl FnOnce()) -> libc::pid_t {
            // SAFETY: the forked process runs only `body` and never returns from here.
            unsafe {
                match libc::fork() {
                    0 => {
                        body();
                        libc::_exit(99)
                    }
                    pid => {
                        assert!(pid > 0, "fork: {}", io::Error::last_os_error());
                        pid
                    }
                }
            }
        }

        /// Waits for `pid` to exit, calling `tick` every 10 ms until it does.
        fn reap(pid: libc::pid_t, tick: impl Fn()) -> ExitStatus {
            let deadline = Instant::now() + Duration::from_secs(20);
            loop {
                let mut status = 0;
                // SAFETY: `waitpid` writes only `status`; `pid` is our unreaped child.
                if unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } == pid {
                    return ExitStatus::from_raw(status);
                }
                if Instant::now() > deadline {
                    // SAFETY: as above.
                    unsafe { libc::kill(pid, libc::SIGKILL) };
                    panic!("the watchdog did not exit");
                }
                tick();
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        /// A stand-in for `ssh` that runs `on_term` on `SIGTERM`; returned once it is ready.
        fn fake_ssh(on_term: &str) -> Child {
            let script = format!("trap '{on_term}' TERM; echo ready; while :; do sleep 0.05; done");
            let mut child = Command::new("/bin/sh")
                .args(["-c", &script])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut line = String::new();
            BufReader::new(child.stdout.as_mut().unwrap())
                .read_line(&mut line)
                .unwrap();
            assert_eq!(line, "ready\n");
            child
        }

        /// Runs `stop` on `ssh` while a stream of handled signals interrupts its wait.
        fn stop_while_interrupted(ssh: &Child) {
            extern "C" fn ignore(_signal: libc::c_int) {}
            let handler: extern "C" fn(libc::c_int) = ignore;
            // SAFETY: the handler does nothing. It is set before the fork, so the forked
            // process has it from the start.
            unsafe { libc::signal(libc::SIGUSR1, handler as libc::sighandler_t) };
            let ssh = ssh.id() as libc::pid_t;
            // SAFETY: async-signal-safe calls on integers; `stop` ends in `_exit`.
            let watchdog = fork_running(|| unsafe {
                let kq = libc::kqueue();
                if kq < 0 || !watch_exit(kq, ssh) {
                    libc::_exit(98);
                }
                stop(kq, ssh)
            });
            // SAFETY: `watchdog` is not reaped while `tick` runs.
            let status = reap(watchdog, || unsafe {
                libc::kill(watchdog, libc::SIGUSR1);
            });
            assert_eq!(status.code(), Some(0));
        }

        #[test]
        fn watchdog_is_not_started_for_launchd() {
            // Without the guard this is `ESRCH`, because our parent is not PID 1.
            assert!(start_watchdog(1, 3).is_ok());
            assert!(start_watchdog(0, 3).is_ok());
        }

        /// The state after `ssh` exited and its PID was reused: the watched process exists but
        /// is not the watchdog's parent. The parent is gone too, so a watchdog that trusted
        /// the PID would stop the process at once.
        #[test]
        fn watchdog_leaves_a_process_that_is_not_its_parent_alone() {
            let mut gone = Command::new("/usr/bin/true").spawn().unwrap();
            gone.wait().unwrap();
            let parent = gone.id() as libc::pid_t;
            let mut unrelated = Command::new("/bin/sleep").arg("60").spawn().unwrap();
            let pid = unrelated.id() as libc::pid_t;
            // SAFETY: `getdtablesize` has no preconditions.
            let fd_limit = unsafe { libc::getdtablesize() };

            let status = reap(fork_running(|| watchdog(parent, pid, fd_limit)), || {});
            std::thread::sleep(Duration::from_millis(200));
            let unrelated_status = unrelated.try_wait().unwrap();
            let _ = unrelated.kill();
            let _ = unrelated.wait();

            assert_eq!(status.code(), Some(0));
            assert_eq!(unrelated_status, None, "an unrelated process was signalled");
        }

        #[test]
        fn interrupted_stop_lets_ssh_finish_within_the_grace() {
            let mut ssh = fake_ssh("sleep 1; exit 7");
            stop_while_interrupted(&ssh);
            let status = ssh.wait().unwrap();
            assert_eq!(status.code(), Some(7), "ssh was killed early: {status}");
        }

        #[test]
        fn interrupted_stop_still_kills_ssh_after_the_grace() {
            let mut ssh = fake_ssh(":");
            let start = Instant::now();
            stop_while_interrupted(&ssh);
            let elapsed = start.elapsed();
            let status = ssh.wait().unwrap();
            assert_eq!(status.signal(), Some(libc::SIGKILL));
            assert!(elapsed >= Duration::from_secs(3), "{elapsed:?}");
            assert!(elapsed < Duration::from_secs(8), "{elapsed:?}");
        }

        #[test]
        fn time_left_borrows_seconds_and_ends_at_the_deadline() {
            let at = |tv_sec, tv_nsec| libc::timespec { tv_sec, tv_nsec };
            let left = |now| time_left(&at(10, 100), &now).map(|t| (t.tv_sec, t.tv_nsec));
            assert_eq!(left(at(7, 50)), Some((3, 50)));
            assert_eq!(left(at(7, 200)), Some((2, 999_999_900)));
            assert_eq!(left(at(10, 100)), None);
            assert_eq!(left(at(10, 101)), None);
            assert_eq!(left(at(12, 0)), None);
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod imp {
    use tokio::process::Command;

    pub(super) fn guard(_command: &mut Command) {}
}
