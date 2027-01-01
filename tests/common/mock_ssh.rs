//! A fake `ssh` program, shared by the integration tests and the unit tests of `src/ssh.rs`.
//!
//! The supervisor only accepts a `-D` listener that belongs to the process it started. So the mock
//! has one: its script records the arguments and turns into this test program with `exec`, which
//! keeps the PID, and there runs [`mock_ssh_main`].

use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::signal::unix::{signal, SignalKind};

const WAIT: Duration = Duration::from_secs(10);
/// The [`MockSsh::dir`], for [`mock_ssh_main`].
const ENV_DIR: &str = "RCS_MOCK_SSH_DIR";

/// A fake `ssh` that records its arguments in `args`, a line per start in `pids`, and a line per
/// `SIGTERM` in `terms`.
pub struct MockSsh {
    pub dir: PathBuf,
}

impl MockSsh {
    /// It listens on the `-D` address and answers every SOCKS greeting, but nothing after it. See
    /// [`Self::relay_to`].
    pub fn new() -> Self {
        let test = format!("{}::mock_ssh_main", module_path!());
        let (_crate, test) = test.split_once("::").unwrap();
        let exe = std::env::current_exe().unwrap();
        Self::create(|dir| {
            format!(
                "export {ENV_DIR}='{}'\nexec '{}' --exact {test} --nocapture",
                dir.display(),
                exe.display()
            )
        })
    }

    /// It runs `script`, which finds the directory in `$dir`, and does not listen.
    pub fn with_script(script: &str) -> Self {
        Self::create(|dir| {
            let dir = dir.display();
            format!("dir='{dir}'\necho \"$$\" >> \"$dir/pids\"\n{script}")
        })
    }

    /// Like [`Self::new`], but after recording `SIGTERM` the mock stays alive for
    /// `delay`, which exposes what is still running while `ssh` terminates.
    pub fn with_term_delay(delay: Duration) -> Self {
        let mock = Self::new();
        mock.set("term_delay", &delay.as_millis().to_string());
        mock
    }

    /// Like [`Self::new`], but only `SIGKILL` stops it.
    pub fn ignoring_term() -> Self {
        let mock = Self::new();
        mock.set("ignore_term", "");
        mock
    }

    fn create(body: impl FnOnce(&Path) -> String) -> Self {
        use std::os::unix::fs::PermissionsExt;
        static NEXT: AtomicUsize = AtomicUsize::new(0);

        let dir = std::env::temp_dir().join(format!(
            "rcs-mock-ssh-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = format!(
            "#!/bin/sh\n\
             [ \"$1\" = \"--probe\" ] && exit 0\n\
             [ \"$1\" = \"-G\" ] && exit 0\n\
             printf '%s\\n' \"$@\" > '{}/args'\n\
             {}\n",
            dir.display(),
            body(&dir)
        );
        let staged = dir.join("ssh.new");
        std::fs::write(&staged, script).unwrap();
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(&staged, dir.join("ssh")).unwrap();
        let mock = Self { dir };
        mock.wait_until_executable();
        mock
    }

    /// A concurrent `fork` can briefly inherit the write fd and cause `ETXTBSY`.
    fn wait_until_executable(&self) {
        for _ in 0..400 {
            match std::process::Command::new(self.bin())
                .arg("--probe")
                .status()
            {
                Ok(_) => return,
                Err(e) if e.raw_os_error() == Some(26) => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("mock ssh cannot run: {e}"),
            }
        }
        panic!("mock ssh stayed busy");
    }

    fn set(&self, name: &str, value: &str) {
        std::fs::write(self.dir.join(name), value).unwrap();
    }

    /// Pass the connections to the `-D` listener on to this address.
    pub fn relay_to(&self, addr: SocketAddr) {
        self.set("relay", &addr.to_string());
    }

    /// While held, starts do not listen yet, as when `ssh` is busy with the login.
    pub fn hold(&self, hold: bool) {
        if hold {
            self.set("hold", "");
        } else {
            std::fs::remove_file(self.dir.join("hold")).unwrap();
        }
    }

    pub fn bin(&self) -> PathBuf {
        self.dir.join("ssh")
    }

    pub fn lines(&self, name: &str) -> Vec<String> {
        let text = std::fs::read_to_string(self.dir.join(name)).unwrap_or_default();
        text.lines().map(str::to_owned).collect()
    }

    pub async fn wait_for_pids(&self, count: usize) -> Vec<String> {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let pids = self.lines("pids");
            if pids.len() >= count {
                return pids;
            }
            let started = pids.len();
            assert!(
                tokio::time::Instant::now() < deadline,
                "only {started} ssh starts"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

impl Drop for MockSsh {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Not a test, but what the script of [`MockSsh::new`] runs. Does nothing in a normal test run.
#[test]
fn mock_ssh_main() {
    let Some(dir) = std::env::var_os(ENV_DIR) else {
        return;
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    std::process::exit(runtime.block_on(run(Path::new(&dir))));
}

async fn run(dir: &Path) -> i32 {
    let append = |name: &str, line: &str| {
        let mut options = std::fs::OpenOptions::new();
        let mut file = options
            .create(true)
            .append(true)
            .open(dir.join(name))
            .unwrap();
        file.write_all(format!("{line}\n").as_bytes()).unwrap();
    };
    let mut term = signal(SignalKind::terminate()).unwrap();
    // Only now, so a test that has seen the PID can send the signal.
    append("pids", &std::process::id().to_string());
    let terminated = async {
        loop {
            term.recv().await;
            if !dir.join("ignore_term").exists() {
                return;
            }
        }
    };
    tokio::select! {
        () = terminated => {}
        () = listen(dir) => return 255,
    }
    append("terms", "term");
    let delay = std::fs::read_to_string(dir.join("term_delay")).unwrap_or_default();
    tokio::time::sleep(Duration::from_millis(delay.parse().unwrap_or(0))).await;
    0
}

/// Returns only if the port is taken, like `ssh` with `ExitOnForwardFailure=yes`.
async fn listen(dir: &Path) {
    while dir.join("hold").exists() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let args = std::fs::read_to_string(dir.join("args")).unwrap();
    let addr = args.lines().skip_while(|arg| *arg != "-D").nth(1).unwrap();
    let Ok(listener) = TcpListener::bind(addr).await else {
        return;
    };
    let relay = std::fs::read_to_string(dir.join("relay")).ok();
    loop {
        let Ok((mut socket, _)) = listener.accept().await else {
            continue;
        };
        let relay = relay.clone();
        tokio::spawn(async move {
            let Some(relay) = relay else {
                let mut greeting = [0; 3];
                if socket.read_exact(&mut greeting).await.is_ok() {
                    let _ = socket.write_all(&[0x05, 0x00]).await;
                }
                return;
            };
            if let Ok(mut upstream) = TcpStream::connect(relay).await {
                let _ = copy_bidirectional(&mut socket, &mut upstream).await;
            }
        });
    }
}

pub fn kill_hard(pid: &str) {
    let status = std::process::Command::new("kill")
        .args(["-KILL", pid])
        .status()
        .unwrap();
    assert!(status.success());
}

pub fn is_alive(pid: &str) -> bool {
    std::process::Command::new("kill")
        .args(["-0", pid])
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap()
        .success()
}
