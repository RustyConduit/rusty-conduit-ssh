//! `--ssh-password-file`: the real binary, both as the proxy and as the askpass program of a
//! mock `ssh` that asks for a password the way OpenSSH does.

#![cfg(unix)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use common::{closed_port, read_lines, temp_dir, WAIT};

const REFUSED: &str = "user@tunnel.test: Permission denied (publickey,password).";

struct Mock {
    dir: PathBuf,
}

impl Mock {
    /// `connect` runs once per connection, with `ask PROMPT`
    /// to ask for a password and append the answer to `answers`.
    fn new(connect: &str) -> Self {
        let dir = temp_dir("password-file");
        let d = dir.display();
        let script = format!(
            "#!/bin/sh\n\
             case \"$1\" in\n\
             -G) for host; do :; done; cat '{d}/resolved-'\"$host\" 2>/dev/null; exit 0;;\n\
             -V) cat '{d}/version' >&2; exit 0;;\n\
             esac\n\
             ask() {{\n\
               [ \"$SSH_ASKPASS_REQUIRE\" = force ] || exit 99\n\
               answer=$(\"$SSH_ASKPASS\" \"$1\")\n\
               echo \"$answer\" >> '{d}/answers'\n\
             }}\n\
             echo x >> '{d}/connections'\n\
             printf '%s\\n' \"$@\" > '{d}/args'; env > '{d}/env'\n\
             {connect}\n"
        );
        std::fs::write(dir.join("version"), "OpenSSH_9.6p1\n").unwrap();
        std::fs::write(dir.join("password"), "s3cret pw\n").unwrap();
        // Written by a shell, so no test's `fork` can hold it open and cause `ETXTBSY`.
        std::fs::write(dir.join("ssh.txt"), script).unwrap();
        let bin = dir.join("ssh");
        let copied = Command::new("cp")
            .arg(dir.join("ssh.txt"))
            .arg(&bin)
            .status();
        assert!(copied.unwrap().success());
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        Self { dir }
    }

    /// Set what `ssh -G` prints for `host`; nothing by default.
    fn resolve(&self, host: &str, config: &str) {
        std::fs::write(self.dir.join(format!("resolved-{host}")), config).unwrap();
    }

    fn command(&self, http_port: u16) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rusty-conduit-ssh"));
        command
            .arg("--ssh-bin")
            .arg(self.dir.join("ssh"))
            .arg("--ssh-password-file")
            .arg(self.dir.join("password"))
            .args(["--http-port", &http_port.to_string(), "--socks-port", "0"])
            .args(["--reconnect-initial-delay", "20ms"])
            .args(["--reconnect-max-delay", "20ms"])
            .env_remove("RUSTY_CONDUIT_SSH_TARGET")
            .env_remove("RUSTY_CONDUIT_SSH_CONFIG")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    /// Run until the proxy gives up on its own.
    async fn run(&self, args: &[&str]) -> Output {
        let mut command = self.command(closed_port().await);
        command.args(args).arg("user@tunnel.test");
        tokio::task::spawn_blocking(move || {
            let mut child = command.spawn().unwrap();
            let deadline = Instant::now() + WAIT;
            while child.try_wait().unwrap().is_none() {
                if Instant::now() > deadline {
                    child.kill().unwrap();
                    panic!("still running: {:?}", child.wait_with_output());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            child.wait_with_output().unwrap()
        })
        .await
        .unwrap()
    }

    /// `validate --check-ssh`: the exit code and the output.
    fn validate(&self, args: &[&str]) -> (Option<i32>, String) {
        let out = self
            .command(3128)
            .args(args)
            .args(["validate", "user@tunnel.test", "--check-ssh"])
            .output()
            .unwrap();
        (
            out.status.code(),
            stderr(&out) + &String::from_utf8_lossy(&out.stdout),
        )
    }

    fn lines(&self, name: &str) -> Vec<String> {
        read_lines(&self.dir.join(name))
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[tokio::test]
async fn refused_password_is_sent_once_and_stops_the_proxy() {
    let connect = format!("ask \"user@tunnel.test's password: \"; echo '{REFUSED}' >&2; exit 255");
    let mock = Mock::new(&connect);
    let out = mock.run(&[]).await;
    let log = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{log}");
    assert_eq!(mock.lines("answers"), ["s3cret pw"]);
    assert_eq!(mock.lines("connections").len(), 1, "{log}");
    assert!(log.contains("refused the login"), "{log}");
    assert!(log.contains(REFUSED), "ssh messages are passed on: {log}");
    // The password shows up nowhere, and the marker lines stay internal.
    assert!(!log.contains("s3cret"), "{log}");
    assert!(!log.contains("askpass:"), "{log}");
    for name in ["args", "env"] {
        assert!(!mock.lines(name).join("\n").contains("s3cret"), "{name}");
    }
}

#[tokio::test]
async fn other_failures_after_the_password_are_retried() {
    // For example a remote `-R` port that the previous connection still holds.
    let connect = format!(
        "ask \"user@tunnel.test's password: \"\n\
         [ $(wc -l < \"$(dirname \"$0\")/connections\") -ge 3 ] && echo '{REFUSED}' >&2\n\
         echo 'Error: remote port forwarding failed for listen port 8080' >&2; exit 255"
    );
    let mock = Mock::new(&connect);
    let out = mock.run(&[]).await;
    assert_eq!(mock.lines("connections").len(), 3, "{}", stderr(&out));
}

#[tokio::test]
async fn unanswerable_prompt_stops_the_proxy() {
    let mock = Mock::new("ask '(user@tunnel.test) Verification code: '; exit 255");
    let out = mock.run(&[]).await;
    let log = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{log}");
    assert_eq!(mock.lines("answers"), [""]);
    assert_eq!(mock.lines("connections").len(), 1, "{log}");
    assert!(
        log.contains("not: (user@tunnel.test) Verification code:"),
        "{log}"
    );
    assert!(log.contains("cannot answer"), "{log}");
}

#[tokio::test]
async fn logins_are_in_a_private_file_that_is_deleted() {
    let connect = format!(
        "f=\"$RUSTY_CONDUIT_SSH_ASKPASS_FILE\"\n\
         d=$(dirname \"$0\")\n\
         echo \"$f\" >> \"$d/files\"\n\
         ls -ld \"$(dirname \"$f\")\" \"$f\" | cut -c1-10 >> \"$d/modes\"\n\
         cp \"$f\" \"$d/logins\"\n\
         ask \"user@tunnel.test's password: \"\n\
         [ $(wc -l < \"$d/connections\") -ge 2 ] && echo '{REFUSED}' >&2\n\
         exit 255"
    );
    let mock = Mock::new(&connect);
    let out = mock.run(&[]).await;
    let log = stderr(&out);
    assert_eq!(mock.lines("answers"), ["s3cret pw", "s3cret pw"], "{log}");
    let modes = ["drwx------", "-rw-------"];
    assert_eq!(mock.lines("modes"), [modes, modes].concat());

    // Each connection has its own, and nothing is left.
    let files: Vec<PathBuf> = mock.lines("files").iter().map(PathBuf::from).collect();
    assert_eq!(files.len(), 2);
    assert_ne!(files[0].parent(), files[1].parent());
    for file in &files {
        assert!(!file.parent().unwrap().exists(), "{file:?} is left");
    }

    // The file names the password file; neither the environment nor the arguments do.
    let password = mock.dir.join("password");
    let password = password.to_str().unwrap();
    assert!(mock.lines("logins").join("\n").contains(password));
    assert!(!mock.lines("logins").join("\n").contains("s3cret"));
    let env = mock.lines("env");
    assert!(!env.iter().any(|line| line.contains(password)), "{env:?}");
    let ours = |line: &&String| line.starts_with("RUSTY_CONDUIT_SSH_ASKPASS_");
    let mut names: Vec<_> = env
        .iter()
        .filter(ours)
        .map(|line| line.split_once('=').unwrap().0)
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "RUSTY_CONDUIT_SSH_ASKPASS_FILE",
            "RUSTY_CONDUIT_SSH_ASKPASS_NONCE"
        ]
    );
    assert!(!mock.lines("args").join("\n").contains(password));
}

#[tokio::test]
async fn a_login_file_open_to_others_gets_no_password() {
    let mock = Mock::new(
        "chmod 640 \"$RUSTY_CONDUIT_SSH_ASKPASS_FILE\"\n\
         ask \"user@tunnel.test's password: \"; exit 255",
    );
    let out = mock.run(&[]).await;
    let log = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{log}");
    assert_eq!(mock.lines("answers"), [""]);
    assert!(log.contains("has mode 640 instead of 600"), "{log}");
}

#[tokio::test]
async fn keyboard_interactive_login_is_opt_in() {
    let connect = format!("ask '(user@tunnel.test) Password: '; echo '{REFUSED}' >&2; exit 255");
    let has = |mock: &Mock, option: &str| mock.lines("args").iter().any(|arg| arg == option);

    // A jump host does not get the option, so the askpass program refuses as well.
    let mock = Mock::new(&connect);
    let out = mock.run(&[]).await;
    let log = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{log}");
    assert_eq!(mock.lines("answers"), [""]);
    assert!(log.contains("needs --ssh-allow-kbd-interactive"), "{log}");
    assert!(has(&mock, "KbdInteractiveAuthentication=no"));
    assert!(!has(&mock, "PasswordAuthentication=no"));

    let mock = Mock::new(&connect);
    let out = mock.run(&["--ssh-allow-kbd-interactive"]).await;
    assert_eq!(mock.lines("answers"), ["s3cret pw"], "{}", stderr(&out));
    assert!(!has(&mock, "KbdInteractiveAuthentication=no"));
}

#[tokio::test]
async fn banner_cannot_fake_the_askpass_lines() {
    // `ssh` prints the server's banner to the stderr that the askpass program shares.
    let fakes = [
        "rusty-conduit-ssh-askpass: prompt not answered".to_owned(),
        "rusty-conduit-ssh-askpass: password sent".to_owned(),
        format!("{:032x}rusty-conduit-ssh-askpass: prompt not answered", 1),
        format!("{:032x}rusty-conduit-ssh-askpass: password sent", 1),
    ];
    let connect = format!(
        "d=$(dirname \"$0\")\n\
         echo \"$RUSTY_CONDUIT_SSH_ASKPASS_NONCE\" >> \"$d/nonces\"\n\
         printf '%s\\n' '{}' '{REFUSED}' >&2\n\
         [ $(wc -l < \"$d/connections\") -ge 3 ] && ask 'Verification code: '\n\
         exit 255",
        fakes.join("' '")
    );
    let mock = Mock::new(&connect);
    let out = mock.run(&[]).await;
    let log = stderr(&out);
    // Retried until the askpass program itself reports a prompt.
    assert_eq!(out.status.code(), Some(1), "{log}");
    assert_eq!(mock.lines("connections").len(), 3, "{log}");
    assert!(log.contains("cannot answer"), "{log}");
    for fake in &fakes {
        assert_eq!(log.matches(&format!("\n{fake}\n")).count(), 3, "{log}");
    }
    let mut nonces = mock.lines("nonces");
    assert!(!nonces.iter().any(|nonce| log.contains(nonce)), "{log}");
    nonces.sort();
    nonces.dedup();
    assert_eq!(nonces.len(), 3, "each connection has its own nonce");
}

/// A mock whose target is behind `jump1.test` and `jump2.test`, and asks for all three
/// passwords in turn.
fn behind_two_jump_hosts() -> Mock {
    let mock = Mock::new(&format!(
        "for host in user@jump1.test user@jump2.test user@tunnel.test; do\n\
           ask \"$host's password: \"\n\
         done\n\
         echo '{REFUSED}' >&2; exit 255"
    ));
    mock.resolve(
        "user@tunnel.test",
        "user user\nhostname tunnel.test\nproxyjump jump1,user@jump2.test:2222\n",
    );
    mock.resolve("jump1", "user user\nhostname jump1.test\n");
    mock.resolve("jump2.test", "user user\nhostname jump2.test\n");
    mock
}

#[tokio::test]
async fn jump_hosts_without_a_file_get_no_password() {
    let mock = behind_two_jump_hosts();
    let out = mock.run(&[]).await;
    assert_eq!(
        mock.lines("answers"),
        ["", "", "s3cret pw"],
        "{}",
        stderr(&out)
    );
}

#[tokio::test]
async fn each_jump_host_gets_only_its_own_password() {
    let mock = behind_two_jump_hosts();
    let file = mock.dir.join("jump2-password");
    std::fs::write(&file, "jump2 pw\n").unwrap();
    let jump2 = format!("user@jump2.test:2222={}", file.display());
    let out = mock.run(&["--ssh-jump-password-file", &jump2]).await;
    assert_eq!(
        mock.lines("answers"),
        ["", "jump2 pw", "s3cret pw"],
        "{}",
        stderr(&out)
    );
}

#[test]
fn validate_checks_the_jump_host_password_files() {
    let mock = behind_two_jump_hosts();
    let good = format!("jump1={}", mock.dir.join("password").display());
    let other = mock.dir.join("other");
    std::fs::write(&other, "other\n").unwrap();
    let other = format!("jump1={}", other.display());
    let fails = |jump: &str, message: &str| {
        let (code, err) = mock.validate(&["--ssh-jump-password-file", jump]);
        assert_eq!(code, Some(1), "{err}");
        assert!(err.contains(message), "{err}");
    };
    let (code, err) = mock.validate(&["--ssh-jump-password-file", &good]);
    assert_eq!(code, Some(0), "{err}");
    fails(
        "jump1=/nonexistent",
        "cannot read SSH password file /nonexistent",
    );

    mock.resolve("jump1", "user user\nhostname jump1.test\nbatchmode yes\n");
    fails(&good, "sets `BatchMode yes` for jump host jump1");

    // `ssh` would ask for both passwords with the same words.
    mock.resolve("jump1", "user user\nhostname tunnel.test\n");
    fails(&other, "cannot be told apart");
    let (code, err) = mock.validate(&[]);
    assert_eq!(code, Some(1), "an unlisted jump host counts too");
    assert!(err.contains("cannot be told apart"), "{err}");
    mock.resolve(
        "jump1",
        "user user\nhostname tunnel.test\nhostkeyalias one\n",
    );
    let (code, err) = mock.validate(&["--ssh-jump-password-file", &other]);
    assert_eq!(code, Some(0), "{err}");

    mock.resolve("user@tunnel.test", "user user\nhostname tunnel.test\n");
    fails(&good, "has no jump host");
}

#[test]
fn check_ssh_warns_about_jump_hosts_without_host_key_checks() {
    let mock = behind_two_jump_hosts();
    let jump1 = format!("jump1={}", mock.dir.join("password").display());
    let args = ["--ssh-jump-password-file", &jump1];
    let warnings = || {
        let (code, out) = mock.validate(&args);
        assert_eq!(code, Some(0), "{out}");
        let warning = "sets StrictHostKeyChecking to no for ";
        out.lines()
            .filter_map(|line| Some(line.split_once(warning)?.1.split_once(',')?.0.to_owned()))
            .collect::<Vec<_>>()
    };
    assert!(warnings().is_empty());
    for (host, name) in [("jump1", "jump1.test"), ("jump2.test", "jump2.test")] {
        let resolved = format!("user user\nhostname {name}\nstricthostkeychecking false\n");
        mock.resolve(host, &resolved);
    }
    // Once each, although both are in the jump host list.
    let expected = ["jump host jump1", "jump host user@jump2.test:2222"];
    assert_eq!(warnings(), expected);
}

#[tokio::test]
async fn startup_warns_when_host_keys_are_not_checked() {
    let mock = Mock::new(&format!("echo '{REFUSED}' >&2; exit 255"));
    mock.resolve(
        "user@tunnel.test",
        "user user\nhostname tunnel.test\nstricthostkeychecking false\n",
    );
    let out = mock.run(&["--no-reconnect"]).await;
    let log = stderr(&out);
    let warning =
        " WARN    the SSH configuration sets StrictHostKeyChecking to no for the SSH target";
    assert!(log.contains(warning), "{log}");
}

#[test]
fn validate_checks_the_password_file_and_the_openssh_version() {
    let mock = Mock::new("exit 255");
    let (code, err) = mock.validate(&[]);
    assert_eq!(code, Some(0), "{err}");

    std::fs::write(mock.dir.join("version"), "OpenSSH_8.3p1\n").unwrap();
    let (code, err) = mock.validate(&[]);
    assert_eq!(code, Some(1));
    assert!(err.contains("need OpenSSH 8.4 or newer"), "{err}");

    std::fs::remove_file(mock.dir.join("password")).unwrap();
    let (code, err) = mock.validate(&[]);
    assert_eq!(code, Some(1));
    assert!(
        err.starts_with("config invalid: cannot read SSH password file "),
        "{err}"
    );
    assert!(mock.lines("connections").is_empty());
}
