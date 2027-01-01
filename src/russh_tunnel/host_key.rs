//! Strict host key checks against OpenSSH known_hosts files. A key is accepted only if it is on
//! record for the host; nothing here ever adds one.

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use ring::hmac;
use russh::keys::ssh_key::known_hosts::{Entry, HostPatterns, Marker};
use russh::keys::{Algorithm, HashAlg, PublicKey};

use super::error::TunnelError;

/// The largest known_hosts file that is read.
const MAX_KNOWN_HOSTS: u64 = 16 * 1024 * 1024;
const DEFAULT_SSH_PORT: u16 = 22;

/// The records of one or more known_hosts files.
#[derive(Debug, Clone, Default)]
pub struct KnownHosts {
    entries: Vec<Entry>,
    /// Where they came from, for messages.
    files: String,
}

/// What the records say about a key that a host presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// This key is on record for the host.
    Trusted,
    /// Only other keys are on record for the host.
    Changed,
    /// Nothing is on record for the host.
    Unknown,
    /// The key is marked `@revoked` for the host, which wins over any other record.
    Revoked,
}

/// The files OpenSSH reads by default.
fn default_files() -> Vec<PathBuf> {
    let user = std::env::home_dir().map(|home| home.join(".ssh").join("known_hosts"));
    let system = if cfg!(windows) {
        std::env::var_os("ProgramData").map(|dir| Path::new(&dir).join("ssh/ssh_known_hosts"))
    } else {
        Some(PathBuf::from("/etc/ssh/ssh_known_hosts"))
    };
    user.into_iter().chain(system).collect()
}

fn read(path: &Path) -> io::Result<String> {
    // Before opening, because that alone can block on a FIFO; and again on what was opened.
    let check = |metadata: fs::Metadata| {
        if metadata.is_file() {
            Ok(())
        } else {
            Err(io::Error::other("not a regular file"))
        }
    };
    check(fs::metadata(path)?)?;
    let file = fs::File::open(path)?;
    check(file.metadata()?)?;
    let mut bytes = Vec::new();
    file.take(MAX_KNOWN_HOSTS + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_KNOWN_HOSTS {
        return Err(io::Error::other("larger than 16 MiB"));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

impl KnownHosts {
    /// Read `file`, or the files OpenSSH reads by default, which may be missing.
    pub fn load(file: Option<&Path>) -> Result<Self, TunnelError> {
        let paths = match file {
            Some(path) => vec![path.to_path_buf()],
            None => default_files(),
        };
        let mut known = Self {
            files: paths
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(" or "),
            entries: Vec::new(),
        };
        for path in &paths {
            match read(path) {
                Ok(text) => known.add(&text),
                Err(e) if file.is_none() && e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(TunnelError::LocalFile(format!(
                        "cannot read known_hosts file {}: {e}",
                        path.display()
                    )));
                }
            }
        }
        Ok(known)
    }

    /// Lines that cannot be read, such as those with a key type we do not support, grant nothing
    /// and are skipped, as OpenSSH does.
    fn add(&mut self, text: &str) {
        let lines = text.lines().map(str::trim);
        self.entries.extend(
            lines
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .filter_map(|line| line.parse::<Entry>().ok()),
        );
    }

    /// The records for a host, without those of certificate authorities, which we do not support.
    fn records(&self, host: &str, port: u16) -> impl Iterator<Item = &Entry> {
        let host = host.to_ascii_lowercase();
        let name = if port == DEFAULT_SSH_PORT {
            host
        } else {
            format!("[{host}]:{port}")
        };
        self.entries.iter().filter(move |entry| {
            entry.marker() != Some(&Marker::CertAuthority)
                && patterns_match(entry.host_patterns(), &name)
        })
    }

    pub fn check(&self, host: &str, port: u16, key: &PublicKey) -> Verdict {
        let mut verdict = Verdict::Unknown;
        for entry in self.records(host, port) {
            let same = entry.public_key().key_data() == key.key_data();
            match (entry.marker(), same) {
                (Some(Marker::Revoked), true) => return Verdict::Revoked,
                (Some(_), _) => {}
                (None, true) => verdict = Verdict::Trusted,
                (None, false) if verdict == Verdict::Unknown => verdict = Verdict::Changed,
                (None, false) => {}
            }
        }
        verdict
    }

    /// Whether any key is on record for the host.
    pub fn knows(&self, host: &str, port: u16) -> bool {
        self.records(host, port).any(|e| e.marker().is_none())
    }

    /// `algorithms` with those of the recorded keys first. A server with several keys presents the
    /// first one we ask for, and only a recorded one can be accepted.
    pub fn prefer_recorded(
        &self,
        host: &str,
        port: u16,
        algorithms: &[Algorithm],
    ) -> Vec<Algorithm> {
        let recorded: Vec<Algorithm> = self
            .records(host, port)
            .filter(|entry| entry.marker().is_none())
            .map(|entry| entry.public_key().algorithm())
            .collect();
        // An RSA key signs with several algorithms.
        let is_recorded = |a: &Algorithm| {
            recorded.iter().any(|r| {
                r == a || (matches!(r, Algorithm::Rsa { .. }) && matches!(a, Algorithm::Rsa { .. }))
            })
        };
        let (mut first, rest): (Vec<_>, Vec<_>) = algorithms.iter().cloned().partition(is_recorded);
        first.extend(rest);
        first
    }

    /// `Ok` only for a key on record. `hop` names the server in the error.
    pub fn enforce(
        &self,
        hop: &str,
        host: &str,
        port: u16,
        key: &PublicKey,
    ) -> Result<(), TunnelError> {
        let hop = hop.to_owned();
        let files = self.files.clone();
        let algorithm = key.algorithm().as_str().to_owned();
        let sha256 = key.fingerprint(HashAlg::Sha256).to_string();
        Err(match self.check(host, port, key) {
            Verdict::Trusted => return Ok(()),
            Verdict::Unknown => TunnelError::HostKeyUnknown {
                hop,
                files,
                algorithm,
                sha256,
            },
            Verdict::Changed => TunnelError::HostKeyChanged {
                hop,
                files,
                algorithm,
                sha256,
            },
            Verdict::Revoked => TunnelError::HostKeyRevoked {
                hop,
                files,
                algorithm,
                sha256,
            },
        })
    }
}

/// Whether `name` (lower case, `[host]:port` unless the port is 22) matches. A matching `!pattern`
/// rules the whole line out.
fn patterns_match(patterns: &HostPatterns, name: &str) -> bool {
    match patterns {
        HostPatterns::Patterns(patterns) => {
            let mut matched = false;
            for pattern in patterns {
                let pattern = pattern.to_ascii_lowercase();
                match pattern.strip_prefix('!') {
                    Some(negated) if glob(negated.as_bytes(), name.as_bytes()) => return false,
                    Some(_) => {}
                    None => matched |= glob(pattern.as_bytes(), name.as_bytes()),
                }
            }
            matched
        }
        HostPatterns::HashedName { salt, hash } => {
            let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, salt);
            hmac::verify(&key, name.as_bytes(), hash).is_ok()
        }
    }
}

/// `*` matches any run of characters and `?` any single one; everything else, brackets included,
/// matches itself. Goes back only to the last `*`, so a hostile pattern cannot make it slow.
fn glob(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        if p < pattern.len() && pattern[p] == b'*' {
            star = Some((p, t));
            p += 1;
        } else if p < pattern.len() && (pattern[p] == b'?' || pattern[p] == text[t]) {
            p += 1;
            t += 1;
        } else if let Some((star_p, star_t)) = star {
            star = Some((star_p, star_t + 1));
            p = star_p + 1;
            t = star_t + 1;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|b| *b == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::russh_tunnel::test_key;

    fn line(hosts: &str, seed: u8) -> String {
        format!("{hosts} {}\n", public(seed).to_openssh().unwrap())
    }

    fn public(seed: u8) -> PublicKey {
        test_key(seed).public_key().clone()
    }

    fn known(text: &str) -> KnownHosts {
        let mut known = KnownHosts::default();
        known.add(text);
        known
    }

    #[test]
    fn only_the_recorded_key_is_trusted() {
        let known = known(&format!(
            "# comment\n\n{}{}",
            line("a.test,10.0.0.1", 1),
            line("[a.test]:2222", 2)
        ));
        for (host, port, seed, verdict) in [
            ("a.test", 22, 1, Verdict::Trusted),
            ("A.Test", 22, 1, Verdict::Trusted),
            ("10.0.0.1", 22, 1, Verdict::Trusted),
            ("a.test", 22, 2, Verdict::Changed),
            ("a.test", 2222, 2, Verdict::Trusted),
            ("a.test", 2222, 1, Verdict::Changed),
            ("a.test", 2223, 1, Verdict::Unknown),
            ("b.test", 22, 1, Verdict::Unknown),
            ("xa.test", 22, 1, Verdict::Unknown),
        ] {
            assert_eq!(
                known.check(host, port, &public(seed)),
                verdict,
                "{host}:{port} key {seed}"
            );
        }
        assert!(known.knows("a.test", 2222) && !known.knows("a.test", 2223));
    }

    #[test]
    fn several_records_for_one_host_are_alternatives() {
        let known = known(&(line("a.test", 1) + &line("a.test", 2)));
        assert_eq!(known.check("a.test", 22, &public(1)), Verdict::Trusted);
        assert_eq!(known.check("a.test", 22, &public(2)), Verdict::Trusted);
        assert_eq!(known.check("a.test", 22, &public(3)), Verdict::Changed);
    }

    #[test]
    fn revoked_wins_and_authorities_are_not_host_keys() {
        let known = known(&format!(
            "{}@revoked {}@cert-authority {}",
            line("a.test", 1),
            line("*", 1),
            line("b.test", 2)
        ));
        assert_eq!(known.check("a.test", 22, &public(1)), Verdict::Revoked);
        assert_eq!(known.check("a.test", 22, &public(2)), Verdict::Changed);
        assert_eq!(known.check("b.test", 22, &public(2)), Verdict::Unknown);
        assert!(!known.knows("b.test", 22));
    }

    #[test]
    fn wildcards_and_negation() {
        let known = known(&line("*.example.test,!bad.example.test,10.0.0.?", 1));
        let check = |host| known.check(host, 22, &public(1));
        assert_eq!(check("good.example.test"), Verdict::Trusted);
        assert_eq!(check("bad.example.test"), Verdict::Unknown);
        assert_eq!(check("example.test"), Verdict::Unknown);
        assert_eq!(check("10.0.0.7"), Verdict::Trusted);
        assert_eq!(check("10.0.0.77"), Verdict::Unknown);
        for (pattern, text, matches) in [
            ("", "", true),
            ("*", "", true),
            ("a*b*c", "a-b-b-c", true),
            ("a*b*c", "a-b-b-d", false),
            ("[h]:22", "[h]:22", true),
            ("[h]:*", "[h]:2022", true),
            ("h", "hh", false),
        ] {
            let found = glob(pattern.as_bytes(), text.as_bytes());
            assert_eq!(found, matches, "{pattern} {text}");
        }
    }

    /// The hashed line is from russh's own tests and names `example.com`.
    #[test]
    fn hashed_host_names_match() {
        let key = "ssh-ed25519 \
                   AAAAC3NzaC1lZDI1NTE5AAAAILIG2T/B0l0gaqj3puu510tu9N1OkQ4znY3LYuEm5zCF";
        let known = known(&format!(
            "|1|O33ESRMWPVkMYIwJ1Uw+n877jTo=|nuuC5vEqXlEZ/8BXQR7m619W6Ak= {key}\n"
        ));
        let key = PublicKey::from_openssh(key).unwrap();
        assert_eq!(known.check("example.com", 22, &key), Verdict::Trusted);
        assert_eq!(known.check("example.com", 2222, &key), Verdict::Unknown);
        assert_eq!(known.check("example.org", 22, &key), Verdict::Unknown);
    }

    #[test]
    fn unreadable_lines_grant_nothing() {
        let known = known(&format!(
            "garbage\na.test ssh-rsa !!!\n{}",
            line("b.test", 1)
        ));
        assert_eq!(known.check("a.test", 22, &public(1)), Verdict::Unknown);
        assert_eq!(known.check("b.test", 22, &public(1)), Verdict::Trusted);
    }

    #[test]
    fn recorded_key_types_are_asked_for_first() {
        let known = known(&line("a.test", 1));
        let rsa = Algorithm::Rsa {
            hash: Some(HashAlg::Sha512),
        };
        let all = [rsa.clone(), Algorithm::Ed25519];
        assert_eq!(
            known.prefer_recorded("a.test", 22, &all),
            [Algorithm::Ed25519, rsa]
        );
        assert_eq!(known.prefer_recorded("b.test", 22, &all), all);
    }

    #[test]
    fn a_named_file_must_be_readable() {
        for path in [Path::new("/nonexistent/known_hosts"), &std::env::temp_dir()] {
            let err = KnownHosts::load(Some(path)).unwrap_err();
            assert!(matches!(err, TunnelError::LocalFile(_)), "{err}");
            assert!(!err.is_permanent());
        }
    }
}
