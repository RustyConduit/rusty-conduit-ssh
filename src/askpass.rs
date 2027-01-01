//! Password login for `ssh` without a terminal (`--ssh-password-file` and
//! `--ssh-jump-password-file`).
//!
//! OpenSSH only takes a password from a terminal or from the program in `SSH_ASKPASS`. The
//! supervisor points `SSH_ASKPASS` at this same binary and passes the paths of the password
//! files in the environment. `ssh` then runs the binary once per prompt, and
//! `answer_if_askpass` prints the password instead of starting the proxy. The password itself
//! is never in an argument, an environment variable, or a log.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use zeroize::Zeroizing;

/// The largest password file that is read.
const MAX_PASSWORD_FILE: usize = 64 * 1024;

/// The [`Askpass::logins`], one `name<TAB>path` per line with an empty name for `None`. Its
/// presence is what turns this binary into the helper.
const ENV_LOGINS: &str = "RUSTY_CONDUIT_SSH_ASKPASS_LOGINS";

/// The [`new_nonce`] of the `ssh` attempt, which starts every [`answered_line`] and
/// [`unanswered_line`].
const ENV_NONCE: &str = "RUSTY_CONDUIT_SSH_ASKPASS_NONCE";

const ANSWERED: &str = "rusty-conduit-ssh-askpass: password sent";
const UNANSWERED: &str = "rusty-conduit-ssh-askpass: prompt not answered";

/// A fresh random value for one `ssh` attempt. `ssh` prints the server's banner to the same
/// stderr as the helper's lines, and a server that does not know the nonce cannot fake them.
pub(crate) fn new_nonce() -> Result<String, String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|e| format!("cannot get random bytes: {e}"))?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

/// Written to stderr when a password is handed to `ssh`. The helper shares the stderr of `ssh`,
/// so the supervisor sees this line there and drops it.
pub(crate) fn answered_line(nonce: &str) -> String {
    format!("{nonce}{ANSWERED}")
}

/// Like [`answered_line`], when a prompt gets no answer. `ssh` then sends the server an empty
/// one, which counts as a failed login.
pub(crate) fn unanswered_line(nonce: &str) -> String {
    format!("{nonce}{UNANSWERED}")
}

/// How `ssh` gets its passwords; built by [`crate::ssh::check_ssh_setup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Askpass {
    /// The program `ssh` runs for each prompt: this binary.
    pub program: PathBuf,
    pub logins: Vec<Login>,
}

/// One password file and the prompts it answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Login {
    /// The `user@host` that `ssh` names in its prompt; `None` answers any. With a jump host
    /// every login has a name: the `ssh` for the jump host inherits the same environment, and
    /// no host may be given the password of another.
    pub name: Option<String>,
    pub password_file: PathBuf,
}

impl Askpass {
    /// Make `ssh` ask this binary. `force` also skips the terminal.
    pub(crate) fn apply(&self, command: &mut tokio::process::Command, nonce: &str) {
        let logins: Vec<String> = self
            .logins
            .iter()
            .map(|login| {
                let name = login.name.as_deref().unwrap_or_default();
                format!("{name}\t{}", login.password_file.display())
            })
            .collect();
        command
            .env("SSH_ASKPASS", &self.program)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env(ENV_LOGINS, logins.join("\n"))
            .env(ENV_NONCE, nonce);
    }
}

/// Check a password file and that its path survives [`ENV_LOGINS`].
pub(crate) fn check_password_file(path: &Path) -> Result<(), String> {
    if path.to_str().is_none_or(|p| p.contains('\n')) {
        return Err(format!(
            "SSH password file path {path:?} must be UTF-8 without line breaks"
        ));
    }
    read_password(path).map(|_| ())
}

/// Read the password: one line, with its line ending removed. `ssh` would silently cut a longer
/// text at the first line ending, so that is an error here.
pub(crate) fn read_password(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let shown = path.display();
    let cannot_read = |e| format!("cannot read SSH password file {shown}: {e}");
    let check_regular = |metadata: std::fs::Metadata| {
        if metadata.is_file() {
            Ok(())
        } else {
            Err(format!("SSH password file {shown} is not a regular file"))
        }
    };
    // Before opening, because that alone can block on a FIFO; and again on what was opened.
    check_regular(std::fs::metadata(path).map_err(cannot_read)?)?;
    let file = std::fs::File::open(path).map_err(cannot_read)?;
    check_regular(file.metadata().map_err(cannot_read)?)?;
    // Allocated once, with room for the line ending that `answer` adds: a buffer that grows
    // leaves copies behind that are not wiped.
    let mut password = Zeroizing::new(Vec::with_capacity(MAX_PASSWORD_FILE + 1));
    file.take(MAX_PASSWORD_FILE as u64 + 1)
        .read_to_end(&mut password)
        .map_err(cannot_read)?;
    if password.len() > MAX_PASSWORD_FILE {
        return Err(format!(
            "SSH password file {shown} is larger than {} KiB",
            MAX_PASSWORD_FILE / 1024
        ));
    }
    if password.last() == Some(&b'\n') {
        password.pop();
        if password.last() == Some(&b'\r') {
            password.pop();
        }
    }
    if password.is_empty() {
        return Err(format!("SSH password file {shown} is empty"));
    }
    if password.iter().any(|b| matches!(b, b'\n' | b'\r' | 0)) {
        return Err(format!(
            "SSH password file {shown} must hold only the password, on one line"
        ));
    }
    Ok(password)
}

/// Answer one `ssh` prompt if `ssh` started this process as its askpass program. `None` means
/// a normal start.
pub(crate) fn answer_if_askpass() -> Option<ExitCode> {
    let logins = std::env::var_os(ENV_LOGINS)?;
    let nonce = std::env::var(ENV_NONCE).unwrap_or_default();
    let prompt = std::env::args_os()
        .nth(1)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    Some(match answer(&logins.to_string_lossy(), &nonce, &prompt) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rusty-conduit-ssh: {e}\n{}", unanswered_line(&nonce));
            ExitCode::FAILURE
        }
    })
}

fn answer(logins: &str, nonce: &str, prompt: &str) -> Result<(), String> {
    if !is_password_prompt(prompt) {
        return Err(format!(
            "SSH password files answer only password prompts, not: {}",
            prompt.trim()
        ));
    }
    let file = password_file_for(logins, prompt)
        .ok_or_else(|| format!("no SSH password file is set for: {}", prompt.trim()))?;
    let mut password = read_password(file)?;
    password.push(b'\n');
    eprintln!("{}", answered_line(nonce));
    std::io::stdout()
        .write_all(&password)
        .map_err(|e| format!("cannot pass the password to ssh: {e}"))
}

/// The password file for the host that `ssh` names in `prompt`.
fn password_file_for<'a>(logins: &'a str, prompt: &str) -> Option<&'a Path> {
    logins
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .find(|(name, _)| name.is_empty() || is_from(prompt, name))
        .map(|(_, path)| Path::new(path))
}

/// Whether `prompt` asks for the login password, and not for a key passphrase, a security key
/// PIN, a host key confirmation, a one-time code, or a new password after the old one expired
/// (PAM asks for a "New UNIX password", for example).
fn is_password_prompt(prompt: &str) -> bool {
    let text = prompt.to_ascii_lowercase();
    // `ssh` puts "(user@host) " before prompts written by the server.
    let text = match text.strip_prefix('(').and_then(|t| t.split_once(") ")) {
        Some((_, rest)) => rest,
        None => &text,
    };
    text.contains("password")
        && ![
            "passphrase",
            "yes/no",
            "new ",
            "retype",
            "pin for",
            "enter pin",
        ]
        .iter()
        .any(|other| text.contains(other))
}

/// Whether `ssh` marked `prompt` as coming from `name` (`user@host`): either its own
/// "user@host's password: " or the "(user@host) " it puts before a server's prompt.
fn is_from(prompt: &str, name: &str) -> bool {
    let starts = |prefix: String| {
        prompt
            .get(..prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(&prefix))
    };
    starts(format!("{name}'s ")) || starts(format!("({name}) "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonces_are_128_bit_hex_and_fresh() {
        let nonces = [new_nonce().unwrap(), new_nonce().unwrap()];
        for nonce in &nonces {
            assert_eq!(nonce.len(), 32, "{nonce}");
            assert!(nonce.bytes().all(|b| b.is_ascii_hexdigit()), "{nonce}");
        }
        assert_ne!(nonces[0], nonces[1]);
    }

    #[test]
    fn only_login_password_prompts_are_answered() {
        for prompt in [
            "alice@example.test's password: ",
            "(alice@example.test) Password: ",
            "(alice@example.test) Password for alice@example.test:",
            "Password:",
            "alice@new.test's password: ",
        ] {
            assert!(is_password_prompt(prompt), "{prompt}");
        }
        for prompt in [
            "",
            "Enter passphrase for key '/home/alice/password.key': ",
            "(alice@example.test) Verification code: ",
            "(alice@password.test) Verification code: ",
            "The authenticity of host 'password.test' can't be established.\n\
             Are you sure you want to continue connecting (yes/no/[fingerprint])? ",
            "(alice@example.test) New password: ",
            "Retype alice@example.test's new password: ",
            "New UNIX password:",
            "(alice@example.test) New UNIX password: ",
            "(alice@example.test) Retype new UNIX password: ",
            "(alice@example.test) New LDAP password: ",
            "(alice@example.test) Retype password: ",
            "Enter PIN for ED25519-SK key /home/alice/password_keys/id_ed25519_sk: ",
            "Enter PIN for 'password token': ",
            "PIN for password token: ",
            "Enter PIN (not your password): ",
        ] {
            assert!(!is_password_prompt(prompt), "{prompt}");
        }
    }

    #[test]
    fn prompts_are_matched_to_the_target() {
        let name = "alice@target.test";
        assert!(is_from("alice@target.test's password: ", name));
        assert!(is_from("alice@TARGET.test's password: ", name));
        assert!(is_from("(alice@target.test) Password: ", name));
        for other in [
            "alice@jump.test's password: ",
            "(alice@jump.test) Password: ",
            // A jump host can choose the text after its own "(user@host) ".
            "(alice@jump.test) alice@target.test's password: ",
            "alice@target.test.evil.test's password: ",
            "Password: ",
            "é",
        ] {
            assert!(!is_from(other, name), "{other}");
        }
    }

    #[test]
    fn each_host_gets_its_own_password_file() {
        let logins = "bob@jump.test\t/pw/jump\nalice@target.test\t/pw/target";
        let file = |logins, prompt| password_file_for(logins, prompt).and_then(Path::to_str);
        assert_eq!(file(logins, "bob@jump.test's password: "), Some("/pw/jump"));
        assert_eq!(
            file(logins, "(alice@target.test) Password: "),
            Some("/pw/target")
        );
        assert_eq!(file(logins, "carol@other.test's password: "), None);
        assert_eq!(file(logins, "Password: "), None);
        assert_eq!(file("\t/pw/any", "Password: "), Some("/pw/any"));
    }

    #[test]
    fn password_file_is_one_line() {
        let path =
            std::env::temp_dir().join(format!("rusty-conduit-ssh-pass-{}", std::process::id()));
        let read = |body: &[u8]| {
            std::fs::write(&path, body).unwrap();
            read_password(&path)
        };
        for body in ["s3 cret", "s3 cret\n", "s3 cret\r\n"] {
            assert_eq!(**read(body.as_bytes()).unwrap(), *b"s3 cret");
        }
        for body in ["", "\n", "\r\n"] {
            assert!(read(body.as_bytes()).unwrap_err().ends_with("is empty"));
        }
        for body in ["s3cret\n\n", "s3cret\nmore", "s3\0cret"] {
            let err = read(body.as_bytes()).unwrap_err();
            assert!(err.ends_with("on one line"), "{err}");
            assert!(!err.contains("cret"), "{err}");
        }
        std::fs::remove_file(&path).unwrap();
        let err = read_password(&path).unwrap_err();
        assert!(err.starts_with("cannot read SSH password file "), "{err}");
    }

    #[test]
    fn password_file_size_is_capped() {
        let path =
            std::env::temp_dir().join(format!("rusty-conduit-ssh-big-{}", std::process::id()));
        let read = |len: usize| {
            std::fs::write(&path, "s3cret--".repeat(len / 8 + 1).split_at(len).0).unwrap();
            read_password(&path)
        };
        let mut password = read(MAX_PASSWORD_FILE).unwrap();
        assert_eq!(password.len(), MAX_PASSWORD_FILE);
        let buffer = password.as_ptr();
        password.push(b'\n');
        assert_eq!(password.as_ptr(), buffer, "the password was copied");
        for len in [MAX_PASSWORD_FILE + 1, 4 * MAX_PASSWORD_FILE] {
            let err = read(len).unwrap_err();
            assert!(err.ends_with("is larger than 64 KiB"), "{err}");
            assert!(!err.contains("s3cret"), "{err}");
        }
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn password_file_must_be_a_regular_file() {
        let mut paths = vec![std::env::temp_dir()];
        if cfg!(unix) {
            paths.push("/dev/zero".into());
        }
        for path in paths {
            let err = read_password(&path).unwrap_err();
            assert!(err.ends_with("is not a regular file"), "{err}");
        }
    }
}
