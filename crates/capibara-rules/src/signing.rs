//! Signatures of rule packs.
//!
//! A pack's digest lists the SHA-256 hash of each of its files, sorted by
//! path. An author signs the digest with an SSH key, as `ssh-keygen -Y
//! sign` does, in the namespace `capibara-pack`, and puts the signature in
//! `pack.sig` at the root of the pack. Anyone can then check that the
//! files are the ones that the key signed, without the network. Capibara
//! verifies Ed25519 keys, which `ssh-keygen -t ed25519` makes.
//!
//! Which keys to trust is the user's decision: the file `trusted-keys` of
//! the store lists keys for each pack name, or for every pack with `*`.

use std::fmt::Write as _;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest as _, Sha256};
use ssh_key::{Algorithm, HashAlg, PublicKey, SshSig};
use thiserror::Error;

/// The file at the root of a pack that holds its signature.
pub const SIGNATURE_FILE: &str = "pack.sig";

/// The namespace of pack signatures, so that a signature made for another
/// purpose, such as a Git commit, can't pass for one.
pub const NAMESPACE: &str = "capibara-pack";

/// The first line of the signed text, which names its format.
const HEADER: &str = "capibara pack digest 1\n";

/// An error from computing, signing, or verifying a digest.
#[derive(Debug, Error)]
pub enum SigningError {
    /// A file couldn't be read or written.
    #[error("{path}: {source}")]
    Io {
        /// The path.
        path: PathBuf,
        /// The error.
        source: std::io::Error,
    },
    /// The pack has something that a digest can't cover.
    #[error("{path}: {message}")]
    Unsupported {
        /// The path.
        path: PathBuf,
        /// What is wrong.
        message: String,
    },
    /// The signature is invalid or doesn't match the pack.
    #[error("{0}")]
    Invalid(String),
    /// ssh-keygen failed.
    #[error("ssh-keygen failed: {0}")]
    Sign(String),
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> SigningError + '_ {
    move |source| SigningError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// The digest of a pack: what its signature covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackDigest {
    /// The text that is signed: a header line, then a line for each file
    /// with its SHA-256 hash and its path, sorted by path.
    pub text: String,
    /// The SHA-256 hash of the text, as `sha256:` and hexadecimal, which
    /// names the exact contents of the pack.
    pub hash: String,
}

impl PackDigest {
    /// Returns the files and their hashes, by path.
    pub fn files(&self) -> Vec<(&str, &str)> {
        self.text
            .lines()
            .skip(1)
            .filter_map(|line| line.split_once("  "))
            .map(|(hash, path)| (path, hash))
            .collect()
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// Computes the digest of the pack in a directory. It covers every file
/// except `pack.sig` at the root and `.git` directories. A pack can't
/// contain symbolic links or special files, and its paths must be UTF-8
/// without line breaks.
pub fn digest(root: &Path) -> Result<PackDigest, SigningError> {
    let mut files: Vec<(String, String)> = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(directory) = stack.pop() {
        for entry in std::fs::read_dir(&directory).map_err(io(&directory))? {
            let entry = entry.map_err(io(&directory))?;
            let path = entry.path();
            let name = entry.file_name();
            if name == ".git" {
                continue;
            }
            let kind = entry.file_type().map_err(io(&path))?;
            let relative = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_str()
                .filter(|text| !text.contains(['\n', '\r']))
                .ok_or_else(|| SigningError::Unsupported {
                    path: path.clone(),
                    message: "the path isn't UTF-8 text on one line".into(),
                })?
                .replace('\\', "/");
            if kind.is_dir() {
                stack.push(path);
            } else if kind.is_file() {
                if relative == SIGNATURE_FILE {
                    continue;
                }
                let mut file = std::fs::File::open(&path).map_err(io(&path))?;
                let mut hasher = Sha256::new();
                let mut buffer = vec![0u8; 1 << 16];
                loop {
                    let read = file.read(&mut buffer).map_err(io(&path))?;
                    if read == 0 {
                        break;
                    }
                    hasher.update(&buffer[..read]);
                }
                files.push((relative, hex(&hasher.finalize())));
            } else {
                return Err(SigningError::Unsupported {
                    path,
                    message: "a pack can't contain symbolic links or special files".into(),
                });
            }
        }
    }
    files.sort();
    let mut text = HEADER.to_string();
    for (path, hash) in &files {
        let _ = writeln!(text, "{hash}  {path}");
    }
    let hash = format!("sha256:{}", hex(&Sha256::digest(text.as_bytes())));
    Ok(PackDigest { text, hash })
}

/// The key that signed a pack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signer {
    /// The public key.
    pub key: PublicKey,
}

impl Signer {
    /// Returns the key's SHA-256 fingerprint, as `ssh-keygen -l` shows it.
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.key)
    }

    /// Returns the key in OpenSSH's format, without a comment.
    pub fn openssh(&self) -> String {
        openssh(&self.key)
    }
}

/// Returns a key's SHA-256 fingerprint, as `ssh-keygen -l` shows it.
pub fn fingerprint(key: &PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

/// Writes a public key in OpenSSH's format, without its comment.
pub fn openssh(key: &PublicKey) -> String {
    let mut bare = key.clone();
    bare.set_comment("");
    bare.to_openssh()
        .map(|text| text.trim().to_string())
        .unwrap_or_default()
}

/// Parses a public key in OpenSSH's format, such as a line of a `.pub`
/// file. Only Ed25519 keys are accepted.
pub fn parse_public_key(text: &str) -> Result<PublicKey, SigningError> {
    let key = PublicKey::from_openssh(text.trim())
        .map_err(|error| SigningError::Invalid(format!("not an SSH public key: {error}")))?;
    if key.algorithm() != Algorithm::Ed25519 {
        return Err(SigningError::Invalid(format!(
            "{} keys aren't supported; Capibara verifies Ed25519 keys, which ssh-keygen -t ed25519 makes",
            key.algorithm()
        )));
    }
    Ok(key)
}

/// Verifies the signature of the pack in a directory against its files.
/// Returns the key that signed it, or nothing if the pack has no
/// signature, and an error if the signature is invalid or doesn't match
/// the files.
pub fn verify(root: &Path) -> Result<Option<Signer>, SigningError> {
    // The digest fails on links and special files, pack.sig included, so
    // it comes first.
    let digest = digest(root)?;
    let path = root.join(SIGNATURE_FILE);
    let file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io(&path)(error)),
    };
    // A signature is a few hundred bytes.
    let mut text = String::new();
    file.take(MAX_SIGNATURE)
        .read_to_string(&mut text)
        .map_err(io(&path))?;
    verify_text(&digest.text, &text).map(Some)
}

/// The most bytes of `pack.sig` that are read.
const MAX_SIGNATURE: u64 = 64 << 10;

/// Verifies a signature, in the armored format of `ssh-keygen -Y sign`,
/// of a digest's text.
pub fn verify_text(digest: &str, signature: &str) -> Result<Signer, SigningError> {
    let signature = SshSig::from_pem(signature.trim()).map_err(|error| {
        SigningError::Invalid(format!("{SIGNATURE_FILE} isn't an SSH signature: {error}"))
    })?;
    if signature.namespace() != NAMESPACE {
        return Err(SigningError::Invalid(format!(
            "{SIGNATURE_FILE} was made for {:?}, not for Capibara packs; sign with capibara pack sign",
            signature.namespace()
        )));
    }
    let key = PublicKey::from(signature.public_key().clone());
    if key.algorithm() != Algorithm::Ed25519 {
        return Err(SigningError::Invalid(format!(
            "{SIGNATURE_FILE} was made with a {} key; Capibara verifies Ed25519 keys only",
            key.algorithm()
        )));
    }
    key.verify(NAMESPACE, digest.as_bytes(), &signature)
        .map_err(|_| {
            SigningError::Invalid(format!(
                "{SIGNATURE_FILE} doesn't match the files of the pack: they changed after it was signed"
            ))
        })?;
    Ok(Signer { key })
}

/// Signs the pack in a directory with an SSH key by running `ssh-keygen
/// -Y sign`, which may ask for the key's passphrase, and writes the
/// signature to `pack.sig`. `key` is the private key, or the public key of
/// a private key that ssh-agent holds. Returns the signer.
pub fn sign(root: &Path, key: &Path) -> Result<Signer, SigningError> {
    let digest = digest(root)?;
    // ssh-keygen signs a file, and writes the signature next to it, in a
    // directory of its own.
    let scratch = std::env::temp_dir().join(format!(
        "capibara-sign-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos())
    ));
    std::fs::create_dir(&scratch).map_err(io(&scratch))?;
    let result = (|| {
        let message = scratch.join("digest");
        std::fs::write(&message, &digest.text).map_err(io(&message))?;
        let output = Command::new("ssh-keygen")
            .args(["-Y", "sign", "-n", NAMESPACE, "-f"])
            .arg(key)
            .arg(&message)
            .stdin(std::process::Stdio::inherit())
            .stderr(std::process::Stdio::piped())
            .output()
            .map_err(|error| SigningError::Sign(error.to_string()))?;
        if !output.status.success() {
            return Err(SigningError::Sign(
                String::from_utf8_lossy(&output.stderr).trim().to_string(),
            ));
        }
        let produced = scratch.join("digest.sig");
        std::fs::read_to_string(&produced).map_err(io(&produced))
    })();
    let _ = std::fs::remove_dir_all(&scratch);
    let signature = result?;
    let signer = verify_text(&digest.text, &signature)?;
    let path = root.join(SIGNATURE_FILE);
    std::fs::write(&path, signature).map_err(io(&path))?;
    Ok(signer)
}

/// The keys that the user trusts to sign packs, from the file
/// `trusted-keys`: a line for each key, with the pack name that it may
/// sign, or `*` for every pack, and the key in OpenSSH's format. Lines
/// that start with `#` are comments.
#[derive(Clone, Debug, Default)]
pub struct TrustedKeys {
    entries: Vec<(String, PublicKey)>,
}

impl TrustedKeys {
    /// Reads the trusted keys from a file. A missing file trusts nothing.
    pub fn load(path: &Path) -> Result<TrustedKeys, SigningError> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(TrustedKeys::default());
            }
            Err(error) => return Err(io(path)(error)),
        };
        let mut keys = TrustedKeys::default();
        for (number, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let invalid = |message: String| SigningError::Unsupported {
                path: path.to_path_buf(),
                message: format!("line {}: {message}", number + 1),
            };
            let (pattern, key) = line
                .split_once(char::is_whitespace)
                .ok_or_else(|| invalid("expected a pack name and a key".into()))?;
            let key = parse_public_key(key).map_err(|error| invalid(error.to_string()))?;
            keys.entries.push((pattern.to_string(), key));
        }
        Ok(keys)
    }

    /// Writes the trusted keys to a file.
    pub fn save(&self, path: &Path) -> Result<(), SigningError> {
        let mut text = String::from(
            "# Keys trusted to sign rule packs: a pack name, or * for every pack, and a key.\n",
        );
        for (pattern, key) in &self.entries {
            let comment = key.comment().as_str_lossy();
            let comment = if comment.is_empty() {
                String::new()
            } else {
                format!(" {comment}")
            };
            let _ = writeln!(text, "{pattern} {}{comment}", openssh(key));
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(io(parent))?;
        }
        std::fs::write(path, text).map_err(io(path))
    }

    /// Trusts a key to sign a pack, or every pack with `*`. Returns false
    /// if it was already trusted.
    pub fn add(&mut self, pattern: &str, key: PublicKey) -> bool {
        if self
            .entries
            .iter()
            .any(|(known, existing)| known == pattern && existing.key_data() == key.key_data())
        {
            return false;
        }
        self.entries.push((pattern.to_string(), key));
        true
    }

    /// Stops trusting the keys of a pattern whose fingerprint is
    /// `fingerprint`, or every key of the pattern without one. Returns how
    /// many it removed.
    pub fn remove(&mut self, pattern: &str, fingerprint: Option<&str>) -> usize {
        let before = self.entries.len();
        self.entries.retain(|(known, key)| {
            !(known == pattern
                && fingerprint.is_none_or(|fingerprint| {
                    key.fingerprint(HashAlg::Sha256).to_string() == fingerprint
                }))
        });
        before - self.entries.len()
    }

    /// Returns true if the key may sign the pack.
    pub fn trusts(&self, pack: &str, key: &PublicKey) -> bool {
        self.entries.iter().any(|(pattern, trusted)| {
            (pattern == "*" || pattern == pack) && trusted.key_data() == key.key_data()
        })
    }

    /// Returns the entries: patterns and keys.
    pub fn entries(&self) -> &[(String, PublicKey)] {
        &self.entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digests_cover_every_file_but_the_signature() {
        let root = std::env::temp_dir().join(format!("capibara-digest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("rules/net")).unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join("pack.toml"), "[pack]\n").unwrap();
        std::fs::write(root.join("rules/net/a.rule"), "# a\n").unwrap();
        std::fs::write(root.join(".git/HEAD"), "ref").unwrap();
        std::fs::write(root.join(SIGNATURE_FILE), "signature").unwrap();
        let first = digest(&root).unwrap();
        let hash = |text: &str| hex(&Sha256::digest(text.as_bytes()));
        assert_eq!(
            first.files(),
            [
                ("pack.toml", hash("[pack]\n").as_str()),
                ("rules/net/a.rule", hash("# a\n").as_str()),
            ]
        );
        assert!(first.text.starts_with(HEADER));
        assert_eq!(first.hash, format!("sha256:{}", hash(&first.text)));
        // A change to a file, or a new file, changes the hash; the
        // signature and .git don't.
        std::fs::write(root.join(SIGNATURE_FILE), "another").unwrap();
        std::fs::write(root.join(".git/HEAD"), "other").unwrap();
        assert_eq!(digest(&root).unwrap(), first);
        std::fs::write(root.join("rules/net/a.rule"), "# b\n").unwrap();
        assert_ne!(digest(&root).unwrap().hash, first.hash);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/hostname", root.join("rules/link.rule")).unwrap();
            assert!(
                digest(&root)
                    .unwrap_err()
                    .to_string()
                    .contains("symbolic links")
            );
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rejects_keys_that_are_not_ed25519() {
        let rsa = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 user@host";
        assert!(parse_public_key(rsa).is_err());
        assert!(parse_public_key("not a key").is_err());
    }
}
