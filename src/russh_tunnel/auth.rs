//! Logging in to one SSH server: with a private key file, a password file, the keys of the running
//! ssh-agent, or the standard key files in `~/.ssh`.
//!
//! Each credential is tried at most once per connection. The agent only signs on this machine; it
//! is never forwarded to a server.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use russh::client::{AuthResult, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::agent::client::{AgentClient, AgentStream};
use russh::keys::agent::AgentIdentity;
use russh::keys::{decode_secret_key, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey};
use russh::{MethodKind, MethodSet};
use zeroize::Zeroizing;

use super::error::TunnelError;
use super::handler::HopHandler;
use crate::askpass;
use crate::config::read_bounded;

/// The largest private key file that is read.
const MAX_KEY_FILE: usize = 1024 * 1024;
/// The key files tried without `--ssh-identity`, in `~/.ssh`.
const DEFAULT_KEYS: [&str; 3] = ["id_ed25519", "id_ecdsa", "id_rsa"];
/// Upper bound on keyboard-interactive rounds, so a server cannot loop us forever.
const MAX_KEYBOARD_ROUNDS: usize = 8;

type Agent = AgentClient<Box<dyn AgentStream + Send + Unpin>>;

/// Where the credentials for one server come from.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HopLogin {
    /// `--ssh-identity`. Without it, the standard key files are tried.
    pub identity: Option<PathBuf>,
    pub password_file: Option<PathBuf>,
    /// Also answer keyboard-interactive password prompts with the password.
    pub allow_kbd_interactive: bool,
}

/// A private key file.
pub(super) enum KeyFile {
    Usable(Arc<PrivateKey>),
    /// Protected with a passphrase, which there is no way to ask for. Its public key if the file
    /// shows it, to find the key in the agent.
    Encrypted(Option<PublicKey>),
}

pub(super) fn read_key(path: &Path) -> Result<KeyFile, String> {
    let fail = |e: &dyn std::fmt::Display| format!("cannot read SSH key {}: {e}", path.display());
    let text = read_bounded(path, MAX_KEY_FILE).map_err(|e| fail(&e))?;
    match decode_secret_key(&text, None) {
        Ok(key) => Ok(KeyFile::Usable(Arc::new(key))),
        Err(e) => {
            let openssh = PrivateKey::from_openssh(text.as_bytes()).ok();
            let encrypted = matches!(e, russh::keys::Error::KeyIsEncrypted)
                || openssh.as_ref().is_some_and(PrivateKey::is_encrypted)
                || text.contains("ENCRYPTED");
            if encrypted {
                Ok(KeyFile::Encrypted(
                    openssh.map(|key| key.public_key().clone()),
                ))
            } else {
                Err(fail(&e))
            }
        }
    }
}

/// The standard key files that exist.
pub(super) fn default_keys() -> Vec<PathBuf> {
    let Some(home) = std::env::home_dir() else {
        return Vec::new();
    };
    DEFAULT_KEYS
        .iter()
        .map(|name| home.join(".ssh").join(name))
        .filter(|path| path.is_file())
        .collect()
}

pub(super) fn read_password(path: &Path) -> Result<Zeroizing<String>, String> {
    let bytes = askpass::read_password(path)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| format!("SSH password file {} is not UTF-8", path.display()))?;
    Ok(Zeroizing::new(text.to_owned()))
}

/// Whether an ssh-agent seems to be there.
pub(super) fn has_agent() -> bool {
    if cfg!(windows) {
        Path::new(WINDOWS_AGENT_PIPE).exists()
    } else {
        std::env::var_os("SSH_AUTH_SOCK").is_some_and(|path| !path.is_empty())
    }
}

/// The pipe of the OpenSSH agent service.
const WINDOWS_AGENT_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

#[cfg(unix)]
async fn connect_agent() -> Result<Agent, russh::keys::Error> {
    Ok(AgentClient::connect_env().await?.dynamic())
}

#[cfg(windows)]
async fn connect_agent() -> Result<Agent, russh::keys::Error> {
    Ok(AgentClient::connect_named_pipe(WINDOWS_AGENT_PIPE)
        .await?
        .dynamic())
}

/// One thing to log in with.
enum Credential {
    Key(Arc<PrivateKey>),
    Password(Zeroizing<String>),
    Agent(Box<AgentIdentity>),
}

impl Credential {
    fn name(&self) -> &'static str {
        match self {
            Self::Key(_) => "key file",
            Self::Password(_) => "password",
            Self::Agent(_) => "ssh-agent key",
        }
    }
}

/// Everything there is to log in with, in the order it is tried: what the user named first.
struct Credentials {
    list: Vec<Credential>,
    agent: Option<Agent>,
    /// Why something could not be used.
    notes: Vec<String>,
}

impl Credentials {
    async fn load(login: &HopLogin) -> Result<Self, TunnelError> {
        let mut list = Vec::new();
        let mut notes = Vec::new();
        let mut wanted = None;
        if let Some(path) = &login.identity {
            match read_key(path).map_err(TunnelError::LocalFile)? {
                KeyFile::Usable(key) => list.push(Credential::Key(key)),
                KeyFile::Encrypted(public) => {
                    wanted = public;
                    notes.push(format!(
                        "{} has a passphrase, so only ssh-agent can use it",
                        path.display()
                    ));
                }
            }
        }
        if let Some(path) = &login.password_file {
            let password = read_password(path).map_err(TunnelError::LocalFile)?;
            list.push(Credential::Password(password));
        }
        let mut agent = None;
        if has_agent() {
            match agent_identities().await {
                Ok((client, mut identities)) => {
                    // A server ends the connection after a few refused keys.
                    identities.sort_by_key(|id| {
                        wanted.as_ref().map(PublicKey::key_data) != Some(id.public_key().key_data())
                    });
                    list.extend(
                        identities
                            .into_iter()
                            .map(|id| Credential::Agent(Box::new(id))),
                    );
                    agent = Some(client);
                }
                Err(e) => notes.push(format!("cannot use ssh-agent: {e}")),
            }
        }
        if login.identity.is_none() {
            for path in default_keys() {
                match read_key(&path) {
                    Ok(KeyFile::Usable(key)) => list.push(Credential::Key(key)),
                    Ok(KeyFile::Encrypted(_)) => {
                        notes.push(format!("{} has a passphrase", path.display()));
                    }
                    Err(e) => notes.push(e),
                }
            }
        }
        Ok(Self { list, agent, notes })
    }
}

async fn agent_identities() -> Result<(Agent, Vec<AgentIdentity>), russh::keys::Error> {
    let mut agent = connect_agent().await?;
    let identities = agent.request_identities().await?;
    Ok((agent, identities))
}

/// The server's answer to one credential.
enum Answer {
    Accepted,
    Refused {
        detail: String,
        /// The methods it accepts next.
        offered: MethodSet,
    },
    /// The connection ended.
    Lost(String),
}

impl Answer {
    fn refused(detail: impl Into<String>, offered: &MethodSet) -> Self {
        Self::Refused {
            detail: detail.into(),
            offered: offered.clone(),
        }
    }
}

/// Log in on a connection whose host key was accepted. `hop` names the server in errors.
pub(super) async fn authenticate(
    handle: &mut Handle<HopHandler>,
    hop: &str,
    user: &str,
    login: &HopLogin,
) -> Result<(), TunnelError> {
    let Credentials {
        mut list,
        mut agent,
        notes,
    } = Credentials::load(login).await?;
    let lost = |detail: String| TunnelError::Disconnected {
        hop: hop.to_owned(),
        detail,
    };

    // Tells which methods the server accepts; some servers need no login at all.
    let none = handle.authenticate_none(user).await;
    let mut offered = match answer(handle, none) {
        Answer::Accepted => return Ok(()),
        Answer::Refused { offered, .. } => offered,
        Answer::Lost(detail) => return Err(lost(detail)),
    };

    let mut refusals: Vec<String> = Vec::new();
    let mut password_sent = false;
    while let Some(next) = list
        .iter()
        .position(|credential| is_offered(credential, &offered, login.allow_kbd_interactive))
    {
        let credential = list.remove(next);
        let name = credential.name();
        let result = match credential {
            Credential::Key(key) => try_key(handle, user, key, &offered).await,
            Credential::Password(password) => {
                password_sent = true;
                if offered.contains(&MethodKind::Password) {
                    let result = handle.authenticate_password(user, password.as_str()).await;
                    answer(handle, result)
                } else {
                    try_keyboard(handle, user, &password, &offered).await
                }
            }
            Credential::Agent(identity) => match &mut agent {
                Some(agent) => try_agent(handle, user, agent, *identity, &offered).await,
                None => continue,
            },
        };
        match result {
            Answer::Accepted => return Ok(()),
            Answer::Refused {
                detail,
                offered: now,
            } => {
                refusals.push(format!("{name}: {detail}"));
                offered = now;
            }
            // A server may hang up instead of refusing the last login it allows. Once it got a
            // password, trying again could lock the account.
            Answer::Lost(detail) => {
                refusals.push(format!("{name}: {detail}"));
                if password_sent {
                    break;
                }
                return Err(lost(refusals.join("; ")));
            }
        }
    }

    let only_keyboard = offered.contains(&MethodKind::KeyboardInteractive)
        && !offered.contains(&MethodKind::Password)
        && login.password_file.is_some()
        && !login.allow_kbd_interactive;
    if only_keyboard {
        refusals.push(
            "the server takes passwords only with keyboard-interactive login, which needs \
             --ssh-allow-kbd-interactive"
                .to_owned(),
        );
    }
    if refusals.is_empty() {
        let methods: Vec<&str> = offered.iter().map(Into::into).collect();
        refusals.push(format!(
            "there is no key or password to log in with (the server accepts {})",
            methods.join(", ")
        ));
    }
    refusals.extend(notes);
    Err(TunnelError::AuthFailed {
        hop: hop.to_owned(),
        detail: refusals.join("; "),
    })
}

fn is_offered(credential: &Credential, offered: &MethodSet, allow_keyboard: bool) -> bool {
    match credential {
        Credential::Password(_) => {
            offered.contains(&MethodKind::Password)
                || (allow_keyboard && offered.contains(&MethodKind::KeyboardInteractive))
        }
        Credential::Key(_) | Credential::Agent(_) => offered.contains(&MethodKind::PublicKey),
    }
}

fn answer(handle: &Handle<HopHandler>, result: Result<AuthResult, russh::Error>) -> Answer {
    match result {
        Ok(AuthResult::Success) => Answer::Accepted,
        Ok(AuthResult::Failure {
            remaining_methods,
            partial_success,
        }) => failure(handle, remaining_methods, partial_success),
        Err(e) => Answer::Lost(e.to_string()),
    }
}

/// russh reports an ended connection as a failure with no methods left.
fn failure(handle: &Handle<HopHandler>, offered: MethodSet, partial_success: bool) -> Answer {
    if offered.is_empty() && !partial_success && handle.is_closed() {
        return Answer::Lost("the connection ended before the server replied".into());
    }
    let detail = if partial_success {
        "accepted, but the server wants another login method as well"
    } else {
        "refused"
    };
    Answer::Refused {
        detail: detail.into(),
        offered,
    }
}

/// The hash to sign with, which only RSA keys have a choice of. `Err` holds the final answer.
async fn rsa_hash(
    handle: &Handle<HopHandler>,
    is_rsa: bool,
    offered: &MethodSet,
) -> Result<Option<HashAlg>, Answer> {
    if !is_rsa {
        return Ok(None);
    }
    match handle.best_supported_rsa_hash().await {
        Ok(Some(Some(hash))) => Ok(Some(hash)),
        Ok(None) => Ok(Some(HashAlg::Sha512)),
        Ok(Some(None)) => Err(Answer::refused(
            "the server only supports SHA-1 RSA signatures, which are not safe",
            offered,
        )),
        Err(e) => Err(Answer::Lost(e.to_string())),
    }
}

async fn try_key(
    handle: &mut Handle<HopHandler>,
    user: &str,
    key: Arc<PrivateKey>,
    offered: &MethodSet,
) -> Answer {
    let hash = match rsa_hash(handle, key.algorithm().is_rsa(), offered).await {
        Ok(hash) => hash,
        Err(answer) => return answer,
    };
    let signer = PrivateKeyWithHashAlg::new(key, hash);
    let result = handle.authenticate_publickey(user, signer).await;
    answer(handle, result)
}

async fn try_agent(
    handle: &mut Handle<HopHandler>,
    user: &str,
    agent: &mut Agent,
    identity: AgentIdentity,
    offered: &MethodSet,
) -> Answer {
    let is_rsa = identity.public_key().algorithm().is_rsa();
    let hash = match rsa_hash(handle, is_rsa, offered).await {
        Ok(hash) => hash,
        Err(answer) => return answer,
    };
    let result = match identity {
        AgentIdentity::PublicKey { key, .. } => {
            handle
                .authenticate_publickey_with(user, key, hash, agent)
                .await
        }
        AgentIdentity::Certificate { certificate, .. } => {
            handle
                .authenticate_certificate_with(user, certificate, hash, agent)
                .await
        }
    };
    match result {
        Ok(result) => answer(handle, Ok(result)),
        Err(e) if handle.is_closed() => Answer::Lost(e.to_string()),
        Err(e) => Answer::refused(format!("the agent did not sign: {e}"), offered),
    }
}

/// Send `password` to the first prompt that asks for the login password, and nothing to any other
/// prompt.
async fn try_keyboard(
    handle: &mut Handle<HopHandler>,
    user: &str,
    password: &Zeroizing<String>,
    offered: &MethodSet,
) -> Answer {
    let mut reply = handle
        .authenticate_keyboard_interactive_start(user, None::<String>)
        .await;
    let mut sent = false;
    for _ in 0..MAX_KEYBOARD_ROUNDS {
        match reply {
            Err(e) => return Answer::Lost(e.to_string()),
            Ok(KeyboardInteractiveAuthResponse::Success) => return Answer::Accepted,
            Ok(KeyboardInteractiveAuthResponse::Failure {
                remaining_methods,
                partial_success,
            }) => return failure(handle, remaining_methods, partial_success),
            Ok(KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. }) => {
                let mut responses = Vec::with_capacity(prompts.len());
                for prompt in &prompts {
                    if sent || prompt.echo || !askpass::is_password_prompt(&prompt.prompt) {
                        return Answer::refused(
                            format!("no answer for the prompt {:?}", prompt.prompt),
                            offered,
                        );
                    }
                    sent = true;
                    responses.push(password.to_string());
                }
                reply = handle
                    .authenticate_keyboard_interactive_respond(responses)
                    .await;
            }
        }
    }
    Answer::refused("too many keyboard-interactive rounds", offered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::russh_tunnel::test_key;
    use russh::keys::ssh_key::{Cipher, Kdf, LineEnding};

    #[test]
    fn key_files_are_usable_encrypted_or_an_error() {
        let path = std::env::temp_dir().join(format!("rcs-key-{}", std::process::id()));
        let read = |text: &str| {
            std::fs::write(&path, text).unwrap();
            read_key(&path)
        };
        let key = test_key(1);
        let text = key.to_openssh(LineEnding::LF).unwrap();
        match read(&text).unwrap() {
            KeyFile::Usable(read) => assert_eq!(read.public_key(), key.public_key()),
            KeyFile::Encrypted(_) => panic!("not encrypted"),
        }
        let kdf = Kdf::Bcrypt {
            salt: vec![7; 16],
            rounds: 1,
        };
        let encrypted = key.encrypt_with(Cipher::Aes256Ctr, kdf, 1, "secret");
        let text = encrypted.unwrap().to_openssh(LineEnding::LF).unwrap();
        match read(&text).unwrap() {
            KeyFile::Encrypted(Some(public)) => {
                assert_eq!(public.key_data(), key.public_key().key_data());
            }
            _ => panic!("the key has a passphrase"),
        }
        let pkcs8 =
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n";
        assert!(matches!(read(pkcs8), Ok(KeyFile::Encrypted(None))));
        let err = read("not a key").err().unwrap();
        assert!(err.starts_with("cannot read SSH key "), "{err}");
        std::fs::remove_file(&path).unwrap();
        assert!(read_key(&path).is_err());
    }

    #[test]
    fn a_password_waits_for_a_method_that_takes_it() {
        let password = Credential::Password(Zeroizing::new("pw".into()));
        let offer = |methods: &[MethodKind]| MethodSet::from(methods);
        let keyboard = offer(&[MethodKind::KeyboardInteractive]);
        assert!(!is_offered(&password, &keyboard, false));
        assert!(is_offered(&password, &keyboard, true));
        assert!(is_offered(
            &password,
            &offer(&[MethodKind::Password]),
            false
        ));
        let key = Credential::Key(Arc::new(test_key(1)));
        assert!(!is_offered(&key, &offer(&[MethodKind::Password]), true));
        assert!(is_offered(&key, &offer(&[MethodKind::PublicKey]), false));
    }
}
