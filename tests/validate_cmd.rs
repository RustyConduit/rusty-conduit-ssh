//! Binary tests for the `validate` subcommand and CLI usage exit codes.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempFile(PathBuf);

impl TempFile {
    fn new(tag: &str, body: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rusty-conduit-ssh-validate-{tag}-{}-{n}.toml",
            std::process::id()
        ));
        fs::write(&path, body).unwrap();
        Self(path)
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn run(args: &[&str]) -> (Option<i32>, String, String) {
    let bin = env!("CARGO_BIN_EXE_rusty-conduit-ssh");
    let out = Command::new(bin)
        .args(args)
        .env_remove("RUSTY_CONDUIT_SSH_TARGET")
        .env_remove("RUSTY_CONDUIT_SSH_CONFIG")
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn validate_with_target_exits_zero() {
    let (code, out, err) = run(&["validate", "example.test"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("config OK: none target=example.test"), "{out}");
}

#[test]
fn validate_without_target_exits_one() {
    let (code, _, err) = run(&["validate"]);
    assert_eq!(code, Some(1));
    assert!(err.contains("config invalid:"), "{err}");
    assert!(err.contains("missing SSH target"), "{err}");
}

#[test]
fn validate_with_invalid_toml_exits_one() {
    let bad = TempFile::new("bad-toml", "http_port = \"nope\"\n");
    let (code, _, err) = run(&["validate", "example.test", "--config", bad.path()]);
    assert_eq!(code, Some(1));
    assert!(err.contains("config invalid:"), "{err}");
}

#[test]
fn validate_rejects_a_config_that_is_not_a_small_regular_file() {
    let large = TempFile::new("large", &"#".repeat(4 * 1024 * 1024 + 1));
    let dir = std::env::temp_dir();
    let mut cases = vec![
        (large.path(), "larger than 4096 KiB"),
        (dir.to_str().unwrap(), "not a regular file"),
    ];
    if cfg!(unix) {
        cases.push(("/dev/zero", "not a regular file"));
    }
    for (path, problem) in cases {
        let (code, _, err) = run(&["validate", "example.test", "--config", path]);
        assert_eq!(code, Some(1), "{err}");
        let expected = format!("config invalid: failed to read config file {path}: {problem}");
        assert_eq!(err.trim_end(), expected);
    }
}

#[test]
fn unknown_flag_exits_two() {
    let (code, _, _) = run(&["example.test", "--no-such-flag"]);
    assert_eq!(code, Some(2));
}

fn ssh_on_path() -> bool {
    Command::new("ssh").arg("-V").output().is_ok()
}

#[test]
fn validate_checks_the_ssh_program_unless_settings_only() {
    let args = ["--ssh-bin", "/nonexistent/ssh", "validate", "example.test"];
    let (code, _, err) = run(&args);
    assert_eq!(code, Some(1));
    assert!(
        err.starts_with("config invalid: --ssh-bin /nonexistent/ssh does not exist"),
        "{err}"
    );
    let (code, _, err) = run(&[&args[..], &["--settings-only"]].concat());
    assert_eq!(code, Some(0), "{err}");
}

#[test]
fn validate_checks_the_identity_file() {
    let args = ["-i", "/nonexistent/id_ed25519", "validate", "example.test"];
    let (code, _, err) = run(&args);
    assert_eq!(code, Some(1));
    let expected = "config invalid: --ssh-identity: cannot read SSH key /nonexistent/id_ed25519";
    assert!(err.starts_with(expected), "{err}");
    if !ssh_on_path() {
        return;
    }
    let (code, _, err) = run(&[&["--ssh-backend", "openssh"], &args[..]].concat());
    assert_eq!(code, Some(1));
    assert!(
        err.starts_with("config invalid: cannot read --ssh-identity /nonexistent/id_ed25519"),
        "{err}"
    );
}

#[test]
fn check_ssh_runs_ssh_g_on_the_ssh_config() {
    if !ssh_on_path() {
        return;
    }
    let bad = TempFile::new("bad-ssh-config", "Host x\n    Bogus yes\n");
    let (code, _, err) = run(&["-F", bad.path(), "validate", "x", "--check-ssh"]);
    assert_eq!(code, Some(1));
    assert!(
        err.starts_with("config invalid: `ssh -G` rejected the SSH configuration:"),
        "{err}"
    );
    assert!(err.to_lowercase().contains("bogus"), "{err}");

    let good = TempFile::new("good-ssh-config", "Host x\n    HostName example.test\n");
    let (code, out, err) = run(&["-F", good.path(), "validate", "x", "--check-ssh"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.starts_with("config OK: none target=x"), "{out}");
    assert!(!out.contains("StrictHostKeyChecking"), "{out}");
    assert!(!out.contains("ssh was not run"), "{out}");
}

/// With the real `ssh`, which has its own way to print the value.
#[test]
fn check_ssh_warns_when_host_keys_are_not_checked() {
    if !ssh_on_path() {
        return;
    }
    for (value, warns) in [("no", true), ("off", true), ("accept-new", false)] {
        let text = format!("Host x\n    StrictHostKeyChecking {value}\n");
        let config = TempFile::new("host-key", &text);
        let (code, out, err) = run(&["-F", config.path(), "validate", "x", "--check-ssh"]);
        assert_eq!(code, Some(0), "{err}");
        let warning = "WARN: the SSH configuration sets StrictHostKeyChecking to no for the SSH";
        assert_eq!(out.contains(warning), warns, "{value}: {out}");
    }
}

#[test]
fn check_ssh_and_settings_only_exclude_each_other() {
    let (code, _, err) = run(&["validate", "x", "--settings-only", "--check-ssh"]);
    assert_eq!(code, Some(2), "{err}");
}

#[test]
fn check_ssh_has_no_effect_on_the_built_in_client() {
    let (code, out, err) = run(&["validate", "example.test", "--check-ssh"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("NOTICE: --check-ssh has no effect"), "{out}");
    let (_, out, _) = run(&["validate", "example.test"]);
    assert!(!out.contains("--check-ssh"), "{out}");
}

/// A configuration from someone else can be checked without running what it names.
#[cfg(unix)]
#[test]
fn validate_runs_no_program_without_check_ssh() {
    use std::os::unix::fs::PermissionsExt;

    let ran = TempFile::new("ran", "");
    let password = TempFile::new("password", "pw\n");
    let probe = TempFile::new(
        "probe",
        &format!("#!/bin/sh\necho \"$1\" >> '{}'\n", ran.path()),
    );
    fs::set_permissions(probe.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let config = TempFile::new(
        "probe-config",
        &format!(
            "[ssh]\nbin = \"{}\"\npassword_file = \"{}\"\n",
            probe.path(),
            password.path()
        ),
    );
    let args = ["validate", "example.test", "--config", config.path()];
    for extra in [&[][..], &["--settings-only"]] {
        let (code, out, err) = run(&[&args[..], extra].concat());
        assert_eq!(code, Some(0), "{err}");
        assert_eq!(fs::read_to_string(ran.path()).unwrap(), "", "{extra:?}");
        let notice = "NOTICE: ssh was not run";
        assert_eq!(out.contains(notice), extra.is_empty(), "{out}");
    }
    // The same program does run with the option.
    let (code, _, err) = run(&[&args[..], &["--check-ssh"]].concat());
    assert_eq!(code, Some(0), "{err}");
    let ran = fs::read_to_string(ran.path()).unwrap();
    assert_eq!(ran, "-G\n-V\n");
}

/// `Match exec` in the SSH config is a way to run a command, too.
#[cfg(unix)]
#[test]
fn validate_runs_no_match_exec_without_check_ssh() {
    if !ssh_on_path() {
        return;
    }
    let ran = TempFile::new("match-ran", "");
    let config = TempFile::new(
        "match-exec",
        &format!("Match exec \"echo x >> {}\"\n    Port 22\n", ran.path()),
    );
    let args = ["-F", config.path(), "validate", "example.test"];
    let (code, _, err) = run(&args);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(fs::read_to_string(ran.path()).unwrap(), "");
    let (code, _, err) = run(&[&args[..], &["--check-ssh"]].concat());
    assert_eq!(code, Some(0), "{err}");
    assert_ne!(fs::read_to_string(ran.path()).unwrap(), "");
}

#[test]
fn validate_checks_the_mitm_ca_files_unless_settings_only() {
    let ca = [
        "--mitm-ca-cert",
        "/nonexistent/ca.pem",
        "--mitm-ca-key",
        "/nonexistent/ca.key",
    ];
    let (code, _, err) = run(&[&ca[..], &["validate", "example.test"]].concat());
    assert_eq!(code, Some(1));
    assert!(
        err.starts_with("config invalid: MITM setup failed:"),
        "{err}"
    );
    let (code, _, err) = run(&[&ca[..], &["validate", "example.test", "--settings-only"]].concat());
    assert_eq!(code, Some(0), "{err}");
}

#[test]
fn mitm_passphrase_file_must_be_a_small_regular_file() {
    let large = TempFile::new("large-pass", &"x".repeat(64 * 1024 + 1));
    let small = TempFile::new("small-pass", &"x".repeat(64 * 1024));
    let dir = std::env::temp_dir();
    let mut cases = vec![
        (large.path(), "larger than 64 KiB"),
        (dir.to_str().unwrap(), "not a regular file"),
    ];
    if cfg!(unix) {
        cases.push(("/dev/zero", "not a regular file"));
    }
    let args = |path| {
        let ca = ["--mitm-ca-p12", "/nonexistent/ca.p12"];
        [&ca[..], &["--mitm-ca-passphrase-file", path]].concat()
    };
    for (path, problem) in cases {
        let expected =
            format!("MITM setup failed: failed to read passphrase file {path}: {problem}");
        let (code, _, err) = run(&[&args(path)[..], &["validate", "example.test"]].concat());
        assert_eq!(code, Some(1), "{err}");
        assert_eq!(err.trim_end(), format!("config invalid: {expected}"));
        // Startup fails on it as well, before it runs `ssh`.
        let start = ["--ssh-bin", "/nonexistent/ssh", "example.test"];
        let (code, out, err) = run(&[&args(path)[..], &start].concat());
        assert_eq!(code, Some(1), "{err}");
        assert!(format!("{out}{err}").contains(&expected), "{out}{err}");
    }
    // The largest file that fits is read, and the missing CA is the next problem.
    let (code, _, err) = run(&[&args(small.path())[..], &["validate", "example.test"]].concat());
    assert_eq!(code, Some(1));
    assert!(err.contains("/nonexistent/ca.p12"), "{err}");
}

#[test]
fn validate_checks_the_block_list_files_unless_settings_only() {
    let empty = TempFile::new("empty-list", "# nothing here\n");
    let missing = "/nonexistent/list.txt";
    let lists = format!("{missing},{}", empty.path());
    let args = ["--block-list", &lists, "validate", "example.test"];
    let (code, _, err) = run(&args);
    assert_eq!(code, Some(1));
    assert!(
        err.starts_with(&format!(
            "config invalid: blocklist list.txt: cannot read {missing}: "
        )),
        "{err}"
    );
    assert!(err.contains("; blocklist "), "{err}");
    assert!(
        err.contains(&format!("{} has no usable entries", empty.path())),
        "{err}"
    );
    let (code, _, err) = run(&[&args[..], &["--settings-only"]].concat());
    assert_eq!(code, Some(0), "{err}");

    let good = TempFile::new("good-list", "ads.invalid\n");
    let (code, out, err) = run(&["--block-list", good.path(), "validate", "example.test"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.starts_with("config OK:"), "{out}");
}

#[test]
fn validate_warns_about_allowed_missing_block_lists() {
    let missing = "/nonexistent/list.txt";
    let args = [
        "--block-list",
        missing,
        "--allow-missing-block-list",
        "validate",
        "example.test",
    ];
    let (code, out, err) = run(&args);
    assert_eq!(code, Some(0), "{err}");
    assert!(
        out.contains(&format!(
            "WARN: blocklist list.txt: cannot read {missing}: "
        )),
        "{out}"
    );
    let (code, out, err) = run(&[&args[..], &["--settings-only"]].concat());
    assert_eq!(code, Some(0), "{err}");
    assert!(!out.contains("WARN"), "{out}");
}

#[test]
fn validate_resolves_the_inbound_password_unless_settings_only() {
    let config = TempFile::new(
        "auth",
        "[auth]\nusername = \"alice\"\npassword_file = \"/nonexistent/pw\"\n",
    );
    let (code, _, err) = run(&["validate", "example.test", "--config", config.path()]);
    assert_eq!(code, Some(1));
    assert!(
        err.starts_with(
            "config invalid: inbound authentication: cannot read the password: \
             password file /nonexistent/pw: "
        ),
        "{err}"
    );
    let (code, _, err) = run(&[
        "validate",
        "example.test",
        "--config",
        config.path(),
        "--settings-only",
    ]);
    assert_eq!(code, Some(0), "{err}");

    // Half a configuration is wrong in the settings themselves.
    let (code, _, err) = run(&[
        "--auth-user",
        "alice",
        "validate",
        "example.test",
        "--settings-only",
    ]);
    assert_eq!(code, Some(1));
    assert!(err.contains("username but no password"), "{err}");
}

#[test]
fn validate_warns_about_inline_secrets_without_showing_them() {
    let config = TempFile::new(
        "inline",
        "[auth]\nusername = \"alice\"\npassword = \"canary-secret\"\n",
    );
    let (code, out, err) = run(&[
        "validate",
        "example.test",
        "--config",
        config.path(),
        "--settings-only",
    ]);
    assert_eq!(code, Some(0), "{err}");
    assert!(
        out.contains("WARN: auth.password is set in clear text in the config file"),
        "{out}"
    );
    assert!(!out.contains("canary-secret"), "{out}");
    let world = "is accessible to other users";
    assert!(!out.contains(world), "no file is looked at: {out}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (mode, warns) in [(0o644, true), (0o600, false)] {
            fs::set_permissions(config.path(), fs::Permissions::from_mode(mode)).unwrap();
            let (code, out, err) = run(&["validate", "example.test", "--config", config.path()]);
            assert_eq!(code, Some(0), "{err}");
            let warning = format!("WARN: --config {} {world}", config.path());
            assert_eq!(out.contains(&warning), warns, "{mode:o}: {out}");
        }
    }
}

#[test]
fn validate_checks_the_reverse_block_list_files() {
    let missing = "/nonexistent/reverse.txt";
    let args = ["--reverse-block-list", missing, "validate", "example.test"];
    let (code, _, err) = run(&args);
    assert_eq!(code, Some(1));
    assert!(err.contains(&format!("cannot read {missing}: ")), "{err}");
    let (code, out, err) = run(&[&["--allow-missing-block-list"], &args[..]].concat());
    assert_eq!(code, Some(0), "{err}");
    assert!(
        out.contains("WARN: blocklist reverse.txt: cannot read"),
        "{out}"
    );
}
