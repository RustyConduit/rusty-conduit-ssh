//! Password login for `ssh` without a terminal (`--ssh-password-file` and
//! `--ssh-jump-password-file`).
//!
//! OpenSSH only takes a password from a terminal or from the program in `SSH_ASKPASS`. The
//! supervisor points `SSH_ASKPASS` at this same binary. Which password file is for which host is in
//! a private `LoginFile`, and only the path of that file is in the environment. `ssh` then runs
//! the binary once per prompt, and `answer_if_askpass` prints the password instead of starting the
//! proxy. The password itself is never in an argument, an environment variable, that file, or a
//! log.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use zeroize::Zeroizing;

/// The largest password file that is read.
const MAX_PASSWORD_FILE: usize = 64 * 1024;

/// The largest [`LoginFile`] that is read.
const MAX_LOGIN_FILE: u64 = 1024 * 1024;

/// The path of the [`LoginFile`]. Its presence is what turns this binary into the helper.
const ENV_FILE: &str = "RUSTY_CONDUIT_SSH_ASKPASS_FILE";

/// The [`new_nonce`] of the `ssh` attempt, which starts every [`answered_line`] and
/// [`unanswered_line`].
const ENV_NONCE: &str = "RUSTY_CONDUIT_SSH_ASKPASS_NONCE";

const ANSWERED: &str = "rusty-conduit-ssh-askpass: password sent";
const UNANSWERED: &str = "rusty-conduit-ssh-askpass: prompt not answered";

/// The first line of a [`LoginFile`] with [`Askpass::allow_kbd_interactive`].
const KBD_ALLOWED: &str = "kbd-interactive allowed";
const KBD_REFUSED: &str = "kbd-interactive refused";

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
    /// Also answer a password prompt that the server wrote (`--ssh-allow-kbd-interactive`). `ssh`
    /// does not pass `KbdInteractiveAuthentication=no` on to jump hosts, so the helper checks too.
    pub allow_kbd_interactive: bool,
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
    pub(crate) fn apply(
        &self,
        command: &mut tokio::process::Command,
        file: &LoginFile,
        nonce: &str,
    ) {
        command
            .env("SSH_ASKPASS", &self.program)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env(ENV_FILE, file.path())
            .env(ENV_NONCE, nonce);
    }

    /// What a [`LoginFile`] holds: whether keyboard-interactive prompts are allowed, and then one
    /// `name<TAB>path` per line, with an empty name for `None`.
    fn to_text(&self) -> String {
        let mut text = String::from(if self.allow_kbd_interactive {
            KBD_ALLOWED
        } else {
            KBD_REFUSED
        });
        for login in &self.logins {
            let name = login.name.as_deref().unwrap_or_default();
            text += &format!("\n{name}\t{}", login.password_file.display());
        }
        text
    }
}

/// The [`Askpass`] settings for one `ssh` attempt, in a file that only this user can read, within a
/// directory of its own. Dropping it deletes both.
#[derive(Debug)]
pub(crate) struct LoginFile {
    dir: PathBuf,
}

impl LoginFile {
    pub(crate) fn create(askpass: &Askpass) -> Result<Self, String> {
        let temp = std::env::temp_dir();
        Self::create_in(&temp, askpass).or_else(|e| {
            // In a container with a read-only file system, only this one can be written.
            let memory = Path::new("/dev/shm");
            if cfg!(target_os = "linux") && memory.is_dir() {
                Self::create_in(memory, askpass).map_err(|other| format!("{e}; {other}"))
            } else {
                Err(e)
            }
        })
    }

    fn create_in(parent: &Path, askpass: &Askpass) -> Result<Self, String> {
        let dir = parent.join(format!("rusty-conduit-ssh-{}", new_nonce()?));
        let shown = parent.display();
        let fail =
            |e| format!("cannot write the private file for the SSH password login in {shown}: {e}");
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = std::fs::DirBuilder::new();
        let mut options = std::fs::OpenOptions::new();
        // Both fail if something is there already.
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
            builder.mode(0o700);
            options.mode(0o600);
        }
        builder.create(&dir).map_err(fail)?;
        let file = Self { dir: dir.clone() };
        options
            .open(file.path())
            .and_then(|mut f| f.write_all(askpass.to_text().as_bytes()))
            .map_err(fail)?;
        Ok(file)
    }

    fn path(&self) -> PathBuf {
        self.dir.join("logins")
    }
}

impl Drop for LoginFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Read a [`LoginFile`], which must be as [`LoginFile::create`] made it.
fn read_login_file(path: &Path) -> Result<String, String> {
    let shown = path.display();
    let cannot_read = |e| format!("cannot read {shown}: {e}");
    let check = |metadata: std::fs::Metadata| {
        if !metadata.is_file() {
            return Err(format!("{shown} is not a regular file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = metadata.permissions().mode() & 0o7777;
            if mode != 0o600 {
                return Err(format!("{shown} has mode {mode:o} instead of 600"));
            }
        }
        Ok(())
    };
    // Before opening, for links and FIFOs; and again on what was opened.
    check(std::fs::symlink_metadata(path).map_err(cannot_read)?)?;
    let file = std::fs::File::open(path).map_err(cannot_read)?;
    check(file.metadata().map_err(cannot_read)?)?;
    let mut text = String::new();
    file.take(MAX_LOGIN_FILE)
        .read_to_string(&mut text)
        .map_err(cannot_read)?;
    Ok(text)
}

/// Check a password file and that its path survives a [`LoginFile`].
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
    let file = std::env::var_os(ENV_FILE)?;
    let nonce = std::env::var(ENV_NONCE).unwrap_or_default();
    let prompt = std::env::args_os()
        .nth(1)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let answered = read_login_file(Path::new(&file)).and_then(|t| answer(&t, &nonce, &prompt));
    Some(match answered {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rusty-conduit-ssh: {e}\n{}", unanswered_line(&nonce));
            ExitCode::FAILURE
        }
    })
}

/// `settings` is the text of the [`LoginFile`].
fn answer(settings: &str, nonce: &str, prompt: &str) -> Result<(), String> {
    let (kbd, logins) = settings.split_once('\n').unwrap_or((settings, ""));
    if !is_password_prompt(prompt) {
        return Err(format!(
            "SSH password files answer only password prompts, not: {}",
            prompt.trim()
        ));
    }
    if kbd != KBD_ALLOWED && !is_from_ssh(prompt) {
        return Err(format!(
            "the server asks for the password with keyboard-interactive login, which needs \
             --ssh-allow-kbd-interactive: {}",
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
pub(crate) fn is_password_prompt(prompt: &str) -> bool {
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

/// Whether `prompt` is the one `ssh` itself writes for password login, "user@host's password: ".
/// All others come from the server, by keyboard-interactive login; `ssh` puts "(user@host) " before
/// those.
fn is_from_ssh(prompt: &str) -> bool {
    !prompt.starts_with('(') && prompt.trim_end().ends_with("'s password:")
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
    fn prompts_of_the_server_are_told_from_those_of_ssh() {
        assert!(is_from_ssh("alice@example.test's password: "));
        for prompt in [
            "(alice@example.test) Password: ",
            "(alice@example.test) alice@example.test's password: ",
            "Password: ",
            "alice@example.test's password: again? ",
        ] {
            assert!(!is_from_ssh(prompt), "{prompt}");
        }
    }

    #[test]
    fn keyboard_interactive_prompts_need_permission() {
        let mut askpass = Askpass {
            program: "/bin/ssh".into(),
            logins: vec![Login {
                name: None,
                password_file: "/nonexistent/password".into(),
            }],
            allow_kbd_interactive: false,
        };
        let prompt = "(alice@example.test) Password: ";
        let err = answer(&askpass.to_text(), "", prompt).unwrap_err();
        assert!(err.contains("--ssh-allow-kbd-interactive"), "{err}");
        // These get as far as reading the password.
        let passes = |askpass: &Askpass, prompt| {
            let err = answer(&askpass.to_text(), "", prompt).unwrap_err();
            assert!(err.starts_with("cannot read SSH password file"), "{err}");
        };
        passes(&askpass, "alice@example.test's password: ");
        askpass.allow_kbd_interactive = true;
        passes(&askpass, prompt);
        // A damaged file allows nothing.
        assert!(answer("", "", prompt).is_err());
        assert!(answer("\t/nonexistent/password", "", "a@b's password: ")
            .unwrap_err()
            .starts_with("no SSH password file"));
    }

    #[test]
    fn login_file_is_private_and_deleted() {
        let askpass = Askpass {
            program: "/bin/ssh".into(),
            logins: vec![
                Login {
                    name: Some("bob@jump.test".into()),
                    password_file: "/pw/jump".into(),
                },
                Login {
                    name: None,
                    password_file: "/pw/target".into(),
                },
            ],
            allow_kbd_interactive: false,
        };
        let file = LoginFile::create(&askpass).unwrap();
        let other = LoginFile::create(&askpass).unwrap();
        assert_ne!(file.dir, other.dir);
        let text = read_login_file(&file.path()).unwrap();
        assert_eq!(
            text,
            "kbd-interactive refused\nbob@jump.test\t/pw/jump\n\t/pw/target"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            let mode = |path: &Path| {
                let metadata = std::fs::metadata(path).unwrap();
                metadata.permissions().mode() & 0o7777
            };
            assert_eq!(mode(&file.dir), 0o700);
            assert_eq!(mode(&file.path()), 0o600);

            let link = file.dir.join("link");
            symlink(file.path(), &link).unwrap();
            let err = read_login_file(&link).unwrap_err();
            assert!(err.ends_with("is not a regular file"), "{err}");
            for mode in [0o640, 0o604, 0o700, 0o400] {
                let permissions = std::fs::Permissions::from_mode(mode);
                std::fs::set_permissions(file.path(), permissions).unwrap();
                let err = read_login_file(&file.path()).unwrap_err();
                assert!(err.ends_with("instead of 600"), "{err}");
            }
        }
        assert!(read_login_file(&file.dir).is_err());
        let missing = Path::new("/nonexistent");
        let err = LoginFile::create_in(missing, &askpass).unwrap_err();
        assert!(err.contains(" in /nonexistent: "), "{err}");

        let dir = file.dir.clone();
        drop(file);
        assert!(!dir.exists());
        assert!(other.path().exists());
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
