// SPDX-License-Identifier: AGPL-3.0-only

//! Layer 2 secret providers: allowlisted host environment ([`EnvAllowlistProvider`]),
//! authenticated encrypted local vault ([`EncryptedVaultProvider`] using PBKDF2-HMAC-SHA256 +
//! ChaCha20-Poly1305 AEAD), and ordered resolution chain ([`ChainedSecretProvider`]).
//!
//! Security invariants:
//! - Vault files reject symlinks, enforce `0600` permissions on Unix, and bound file size to
//!   [`MAX_VAULT_FILE_BYTES`].
//! - Keys, plaintext buffers, and [`SecretString`] values are wiped from memory via `zeroize`.
//! - Writes use atomic temp staging + `sync_all()` + `persist`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    fmt::Write as _,
    fs, io,
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
};

use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead as _, KeyInit as _, Payload},
};
use kat0_pipeline_engine::{
    EngineError, SecretAuditRecord, SecretProvider, SecretString, validate_secret_name,
    validate_secret_value,
};
use kat0_pipeline_protocol::limits::{
    MAX_VAULT_FILE_BYTES, MAX_VAULT_SECRETS, MAX_WORKFLOW_SECRETS,
};
use pbkdf2::{pbkdf2_hmac_array, sha2::Sha256};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize as _;

/// Current format version for encrypted local vault files.
pub const VAULT_SCHEMA_VERSION: u32 = 1;

/// Default environment variable supplying the master passphrase for [`EncryptedVaultProvider`].
pub const VAULT_KEY_ENV: &str = "KAT0_PIPELINE_VAULT_KEY";

/// Default PBKDF2-HMAC-SHA256 iteration count for new encrypted vaults (OWASP recommendation).
pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 600_000;

const MIN_PBKDF2_ITERATIONS: u32 = 10_000;
const MAX_PBKDF2_ITERATIONS: u32 = 2_000_000;
const VAULT_AAD: &[u8] = b"kat0-pipeline-vault-v1";

/// Versioned authenticated-encryption envelope stored on disk (`.kat0/vault.enc`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultEnvelope {
    /// Format version; must equal [`VAULT_SCHEMA_VERSION`] (`1`).
    pub schema_version: u32,
    /// Key derivation algorithm (`"pbkdf2-hmac-sha256"`).
    pub kdf: String,
    /// PBKDF2 iteration count (`10_000..=2_000_000`).
    pub iterations: u32,
    /// 16-byte random salt encoded as 32 lowercase hex characters.
    pub salt_hex: String,
    /// AEAD cipher (`"chacha20-poly1305"`).
    pub cipher: String,
    /// 12-byte random nonce encoded as 24 lowercase hex characters.
    pub nonce_hex: String,
    /// Hex-encoded AEAD ciphertext + 16-byte Poly1305 authentication tag.
    pub ciphertext_hex: String,
}

/// Environment provider restricted to an explicit allowlist of secret names (least privilege).
#[derive(Clone, Debug)]
pub struct EnvAllowlistProvider {
    allowlist: BTreeSet<String>,
}

impl EnvAllowlistProvider {
    /// Creates an environment provider that will only expose variables present in `allowlist`.
    pub fn new(allowlist: BTreeSet<String>) -> Result<Self, EngineError> {
        for name in &allowlist {
            validate_secret_name(name)?;
        }
        Ok(Self { allowlist })
    }
}

impl SecretProvider for EnvAllowlistProvider {
    fn provider_name(&self) -> &'static str {
        "env"
    }

    fn get_secret(&self, name: &str) -> Result<Option<SecretString>, EngineError> {
        validate_secret_name(name)?;
        if !self.allowlist.contains(name) {
            return Ok(None);
        }
        match std::env::var(name) {
            Ok(value) => {
                validate_secret_value(&value)?;
                Ok(Some(SecretString::new(value)))
            }
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => Err(EngineError::new(format!(
                "Environment secret {name:?} is not valid UTF-8"
            ))),
        }
    }

    fn list_names(&self) -> Result<Vec<String>, EngineError> {
        Ok(self
            .allowlist
            .iter()
            .filter(|name| std::env::var_os(name).is_some())
            .cloned()
            .collect())
    }
}

/// Local authenticated encrypted secrets vault (`ChaCha20-Poly1305` + `PBKDF2-HMAC-SHA256`).
pub struct EncryptedVaultProvider {
    path: PathBuf,
    master_key: SecretString,
    iterations: u32,
    entries: BTreeMap<String, SecretString>,
}

impl fmt::Debug for EncryptedVaultProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedVaultProvider")
            .field("path", &self.path)
            .field("secret_count", &self.entries.len())
            .finish()
    }
}

impl EncryptedVaultProvider {
    /// Opens an encrypted vault at `path` using `master_key`. If the file does not yet exist,
    /// opens an empty vault ready to be saved on first [`Self::set_secret`].
    pub fn open(path: impl Into<PathBuf>, master_key: SecretString) -> Result<Self, EngineError> {
        Self::open_with_iterations(path, master_key, DEFAULT_PBKDF2_ITERATIONS)
    }

    /// Opens an encrypted vault using the master key from [`VAULT_KEY_ENV`].
    pub fn open_from_env(path: impl Into<PathBuf>) -> Result<Self, EngineError> {
        let key = std::env::var(VAULT_KEY_ENV).map_err(|_| {
            EngineError::new(format!(
                "Vault master key environment variable {VAULT_KEY_ENV} is not set"
            ))
        })?;
        if key.is_empty() {
            return Err(EngineError::new(format!(
                "Vault master key environment variable {VAULT_KEY_ENV} must not be empty"
            )));
        }
        Self::open(path, SecretString::new(key))
    }

    /// Opens an encrypted vault with a custom PBKDF2 iteration count (`10_000..=2_000_000`).
    pub fn open_with_iterations(
        path: impl Into<PathBuf>,
        master_key: SecretString,
        iterations: u32,
    ) -> Result<Self, EngineError> {
        if master_key.is_empty() {
            return Err(EngineError::new("Vault master key must not be empty"));
        }
        if !(MIN_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&iterations) {
            return Err(EngineError::new(format!(
                "Vault PBKDF2 iterations must be in {MIN_PBKDF2_ITERATIONS}..={MAX_PBKDF2_ITERATIONS}"
            )));
        }
        let path = path.into();
        let entries = match crate::fs_util::open_regular_nofollow(&path) {
            Ok(file) => {
                let meta = file.metadata().map_err(|err| {
                    EngineError::new(format!("Failed to inspect vault {}: {err}", path.display()))
                })?;
                if meta.len() > MAX_VAULT_FILE_BYTES {
                    return Err(EngineError::new(format!(
                        "Vault file {} exceeds maximum of {} MiB",
                        path.display(),
                        MAX_VAULT_FILE_BYTES / (1024 * 1024)
                    )));
                }
                let mut raw = String::new();
                file.take(MAX_VAULT_FILE_BYTES.saturating_add(1))
                    .read_to_string(&mut raw)
                    .map_err(|err| {
                        EngineError::new(format!("Failed to read vault {}: {err}", path.display()))
                    })?;
                if raw.len() as u64 > MAX_VAULT_FILE_BYTES {
                    return Err(EngineError::new("Vault file exceeds maximum allowed size"));
                }
                decrypt_envelope_json(&raw, &master_key)?
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(err) => {
                return Err(EngineError::new(format!(
                    "Failed to open vault {} (must be a regular file, symlinks rejected): {err}",
                    path.display()
                )));
            }
        };

        Ok(Self {
            path,
            master_key,
            iterations,
            entries,
        })
    }

    /// Inserts or updates a secret and atomically re-encrypts the vault on disk with `0600` perms.
    pub fn set_secret(&mut self, name: &str, value: SecretString) -> Result<(), EngineError> {
        validate_secret_name(name)?;
        validate_secret_value(value.expose_secret())?;
        if !self.entries.contains_key(name) && self.entries.len() >= MAX_VAULT_SECRETS {
            return Err(EngineError::new(format!(
                "Vault exceeds maximum of {MAX_VAULT_SECRETS} secrets"
            )));
        }
        self.entries.insert(name.to_owned(), value);
        self.save()
    }

    /// Removes a secret by name and atomically persists the updated encrypted vault.
    pub fn remove_secret(&mut self, name: &str) -> Result<bool, EngineError> {
        validate_secret_name(name)?;
        let existed = self.entries.remove(name).is_some();
        if existed {
            self.save()?;
        }
        Ok(existed)
    }

    fn save(&self) -> Result<(), EngineError> {
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        crate::fs_util::create_dir_all_restricted(parent, "vault")?;

        let envelope = encrypt_entries(&self.entries, &self.master_key, self.iterations)?;
        let bytes = serde_json::to_vec_pretty(&envelope).map_err(|err| {
            EngineError::new(format!("Failed to serialize vault envelope: {err}"))
        })?;

        let mut builder = tempfile::Builder::new();
        builder.prefix(".vault-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            builder.permissions(fs::Permissions::from_mode(0o600));
        }
        let mut staged = builder
            .tempfile_in(parent)
            .map_err(|err| EngineError::new(format!("Failed to stage vault file: {err}")))?;
        staged
            .write_all(&bytes)
            .map_err(|err| EngineError::new(format!("Failed to write vault file: {err}")))?;
        staged
            .as_file()
            .sync_all()
            .map_err(|err| EngineError::new(format!("Failed to sync vault file: {err}")))?;
        staged
            .persist(&self.path)
            .map_err(|err| EngineError::new(format!("Failed to persist vault file: {err}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600)).map_err(|err| {
                EngineError::new(format!(
                    "Failed to enforce 0600 permissions on vault file {}: {err}",
                    self.path.display()
                ))
            })?;
        }
        Ok(())
    }
}

impl SecretProvider for EncryptedVaultProvider {
    fn provider_name(&self) -> &'static str {
        "vault"
    }

    fn get_secret(&self, name: &str) -> Result<Option<SecretString>, EngineError> {
        validate_secret_name(name)?;
        Ok(self.entries.get(name).cloned())
    }

    fn list_names(&self) -> Result<Vec<String>, EngineError> {
        Ok(self.entries.keys().cloned().collect())
    }
}

/// Ordered chain of [`SecretProvider`] instances resolving declared job secrets with least
/// privilege and accurate provider attribution in [`SecretAuditRecord`].
#[derive(Default)]
pub struct ChainedSecretProvider {
    providers: Vec<Box<dyn SecretProvider>>,
}

impl fmt::Debug for ChainedSecretProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.providers.iter().map(|p| p.provider_name()).collect();
        f.debug_struct("ChainedSecretProvider")
            .field("providers", &names)
            .finish()
    }
}

impl ChainedSecretProvider {
    /// Creates an empty provider chain.
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a provider at the end of the fallback chain.
    pub fn push(&mut self, provider: Box<dyn SecretProvider>) {
        self.providers.push(provider);
    }

    /// Resolves only `declared_secrets` for `job_id`, recording the exact supplying provider name
    /// in each [`SecretAuditRecord`] (never values).
    pub fn resolve_for_job(
        &self,
        job_id: &str,
        declared_secrets: &BTreeSet<String>,
        accessed_at_ms: u64,
    ) -> Result<(BTreeMap<String, SecretString>, Vec<SecretAuditRecord>), EngineError> {
        if declared_secrets.len() > MAX_WORKFLOW_SECRETS {
            return Err(EngineError::new(format!(
                "Job {job_id:?} exceeds maximum of {MAX_WORKFLOW_SECRETS} declared secrets"
            )));
        }
        let mut resolved = BTreeMap::new();
        let mut audits = Vec::new();
        for name in declared_secrets {
            validate_secret_name(name)?;
            for provider in &self.providers {
                if let Some(secret) = provider.get_secret(name)? {
                    audits.push(SecretAuditRecord {
                        job_id: job_id.to_owned(),
                        secret_name: name.clone(),
                        provider: provider.provider_name().to_owned(),
                        accessed_at_ms,
                    });
                    resolved.insert(name.clone(), secret);
                    break;
                }
            }
        }
        Ok((resolved, audits))
    }
}

impl SecretProvider for ChainedSecretProvider {
    fn provider_name(&self) -> &'static str {
        "chained"
    }

    fn get_secret(&self, name: &str) -> Result<Option<SecretString>, EngineError> {
        for provider in &self.providers {
            if let Some(secret) = provider.get_secret(name)? {
                return Ok(Some(secret));
            }
        }
        Ok(None)
    }

    fn list_names(&self) -> Result<Vec<String>, EngineError> {
        let mut names = BTreeSet::new();
        for provider in &self.providers {
            for name in provider.list_names()? {
                names.insert(name);
            }
        }
        Ok(names.into_iter().collect())
    }
}

/// Decrypts and authenticates a JSON-encoded [`VaultEnvelope`] with `master_key`.
pub fn decrypt_envelope_json(
    raw_json: &str,
    master_key: &SecretString,
) -> Result<BTreeMap<String, SecretString>, EngineError> {
    if raw_json.len() as u64 > MAX_VAULT_FILE_BYTES {
        return Err(EngineError::new("Vault envelope exceeds maximum size"));
    }
    let envelope: VaultEnvelope = serde_json::from_str(raw_json)
        .map_err(|err| EngineError::new(format!("Invalid vault JSON envelope: {err}")))?;
    if envelope.schema_version != VAULT_SCHEMA_VERSION {
        return Err(EngineError::new(format!(
            "Unsupported vault schema_version {}; expected {VAULT_SCHEMA_VERSION}",
            envelope.schema_version
        )));
    }
    if envelope.kdf != "pbkdf2-hmac-sha256" {
        return Err(EngineError::new(format!(
            "Unsupported vault KDF {:?}",
            envelope.kdf
        )));
    }
    if !(MIN_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&envelope.iterations) {
        return Err(EngineError::new(format!(
            "Vault iterations {} out of allowed range ({MIN_PBKDF2_ITERATIONS}..={MAX_PBKDF2_ITERATIONS})",
            envelope.iterations
        )));
    }
    if envelope.cipher != "chacha20-poly1305" {
        return Err(EngineError::new(format!(
            "Unsupported vault cipher {:?}",
            envelope.cipher
        )));
    }

    let salt = decode_hex(&envelope.salt_hex)?;
    if salt.len() != 16 {
        return Err(EngineError::new("Vault salt must be 16 bytes"));
    }
    let nonce_bytes = decode_hex(&envelope.nonce_hex)?;
    if nonce_bytes.len() != 12 {
        return Err(EngineError::new("Vault nonce must be 12 bytes"));
    }
    let ciphertext = decode_hex(&envelope.ciphertext_hex)?;

    let mut derived_key = pbkdf2_hmac_array::<Sha256, 32>(
        master_key.expose_secret().as_bytes(),
        &salt,
        envelope.iterations,
    );
    let cipher = ChaCha20Poly1305::new((&derived_key).into());
    let nonce = Nonce::from_slice(&nonce_bytes);
    let plaintext_res = cipher.decrypt(
        nonce,
        Payload {
            msg: &ciphertext,
            aad: VAULT_AAD,
        },
    );
    derived_key.zeroize();

    let mut plaintext = plaintext_res.map_err(|_| {
        EngineError::new("Vault decryption failed (invalid master key or tampered vault)")
    })?;
    let parsed_res: Result<BTreeMap<String, String>, _> = serde_json::from_slice(&plaintext);
    plaintext.zeroize();

    let mut parsed = parsed_res
        .map_err(|err| EngineError::new(format!("Corrupt decrypted vault payload: {err}")))?;
    if parsed.len() > MAX_VAULT_SECRETS {
        for value in parsed.values_mut() {
            value.zeroize();
        }
        return Err(EngineError::new(format!(
            "Vault exceeds maximum of {MAX_VAULT_SECRETS} secrets"
        )));
    }
    let mut entries = BTreeMap::new();
    while let Some((name, mut value)) = parsed.pop_first() {
        if let Err(err) = validate_secret_name(&name).and_then(|()| validate_secret_value(&value)) {
            value.zeroize();
            for remaining in parsed.values_mut() {
                remaining.zeroize();
            }
            return Err(err);
        }
        entries.insert(name, SecretString::new(value));
    }
    Ok(entries)
}

fn encrypt_entries(
    entries: &BTreeMap<String, SecretString>,
    master_key: &SecretString,
    iterations: u32,
) -> Result<VaultEnvelope, EngineError> {
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut salt).map_err(|err| {
        EngineError::new(format!("OS CSPRNG failed generating vault salt: {err}"))
    })?;
    getrandom::fill(&mut nonce_bytes).map_err(|err| {
        EngineError::new(format!("OS CSPRNG failed generating vault nonce: {err}"))
    })?;

    let mut plain_map: BTreeMap<&str, &str> = BTreeMap::new();
    for (k, v) in entries {
        plain_map.insert(k.as_str(), v.expose_secret());
    }
    let mut plaintext = serde_json::to_vec(&plain_map)
        .map_err(|err| EngineError::new(format!("Failed to encode vault plaintext: {err}")))?;

    let mut derived_key =
        pbkdf2_hmac_array::<Sha256, 32>(master_key.expose_secret().as_bytes(), &salt, iterations);
    let cipher = ChaCha20Poly1305::new((&derived_key).into());
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext_res = cipher.encrypt(
        nonce,
        Payload {
            msg: &plaintext,
            aad: VAULT_AAD,
        },
    );
    derived_key.zeroize();
    plaintext.zeroize();

    let ciphertext =
        ciphertext_res.map_err(|_| EngineError::new("Failed to encrypt vault payload"))?;

    Ok(VaultEnvelope {
        schema_version: VAULT_SCHEMA_VERSION,
        kdf: "pbkdf2-hmac-sha256".to_owned(),
        iterations,
        salt_hex: encode_hex(&salt),
        cipher: "chacha20-poly1305".to_owned(),
        nonce_hex: encode_hex(&nonce_bytes),
        ciphertext_hex: encode_hex(&ciphertext),
    })
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn decode_hex(raw: &str) -> Result<Vec<u8>, EngineError> {
    let (chunks, remainder) = raw.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(EngineError::new("Odd-length hexadecimal string in vault"));
    }
    let mut out = Vec::with_capacity(chunks.len());
    for &[hi_b, lo_b] in chunks {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Result<u8, EngineError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(EngineError::new("Invalid hexadecimal character in vault")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_vault_round_trips_rejects_wrong_key_and_tampering_and_never_leaks_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.enc");
        let key = SecretString::new("master-passphrase-for-tests");

        // Use 10_000 iterations in unit tests for fast execution while exercising full KDF + AEAD.
        let mut vault =
            EncryptedVaultProvider::open_with_iterations(&vault_path, key.clone(), 10_000).unwrap();
        vault
            .set_secret("API_TOKEN", SecretString::new("tok_live_secret_999"))
            .unwrap();
        vault
            .set_secret("DB_PASS", SecretString::new("p@ssword!"))
            .unwrap();

        // Raw file on disk must NOT contain plaintext secret values or names.
        let on_disk = fs::read_to_string(&vault_path).unwrap();
        assert!(!on_disk.contains("tok_live_secret_999"));
        assert!(!on_disk.contains("API_TOKEN"));
        assert!(!on_disk.contains("p@ssword!"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Re-opening with correct key succeeds.
        let reopened =
            EncryptedVaultProvider::open_with_iterations(&vault_path, key.clone(), 10_000).unwrap();
        assert_eq!(
            reopened
                .get_secret("API_TOKEN")
                .unwrap()
                .unwrap()
                .expose_secret(),
            "tok_live_secret_999"
        );
        assert_eq!(reopened.list_names().unwrap(), vec!["API_TOKEN", "DB_PASS"]);
        assert!(!format!("{reopened:?}").contains("tok_live_secret_999"));

        // Wrong master key must fail AEAD authentication.
        assert!(
            EncryptedVaultProvider::open_with_iterations(
                &vault_path,
                SecretString::new("wrong-key"),
                10_000,
            )
            .is_err()
        );

        // Chained provider resolves least-privilege declared secrets with audit trail.
        let mut chain = ChainedSecretProvider::new();
        chain.push(Box::new(reopened));
        let declared = BTreeSet::from(["API_TOKEN".to_owned()]);
        let (resolved, audits) = chain.resolve_for_job("deploy", &declared, 1234).unwrap();
        assert_eq!(resolved.len(), 1);
        assert!(!resolved.contains_key("DB_PASS"));
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].provider, "vault");
        assert_eq!(audits[0].secret_name, "API_TOKEN");

        // Tampering with ciphertext fails authentication.
        let mut env: VaultEnvelope = serde_json::from_str(&on_disk).unwrap();
        let mut chars: Vec<char> = env.ciphertext_hex.chars().collect();
        chars[0] = if chars[0] == '0' { '1' } else { '0' };
        env.ciphertext_hex = chars.into_iter().collect();
        fs::write(&vault_path, serde_json::to_vec(&env).unwrap()).unwrap();
        assert!(EncryptedVaultProvider::open_with_iterations(&vault_path, key, 10_000).is_err());
    }

    #[test]
    #[allow(deprecated)]
    fn default_pbkdf2_iterations_meets_owasp_and_matches_legacy_kdf() {
        assert_eq!(DEFAULT_PBKDF2_ITERATIONS, 600_000);
        // Fixed RFC 6070 / RFC 7914 PBKDF2-HMAC-SHA256 standard vector ("password", "salt", c = 2)
        // ensuring vault key derivation remains compatible even if the legacy helper is removed.
        let rfc_vec = pbkdf2_hmac_array::<Sha256, 32>(b"password", b"salt", 2);
        assert_eq!(
            encode_hex(&rfc_vec),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
        let legacy = kat0_pipeline_engine::sha256::pbkdf2_hmac_sha256(
            b"compat-passphrase",
            b"0123456789abcdef",
            10_000,
        );
        let rustcrypto =
            pbkdf2_hmac_array::<Sha256, 32>(b"compat-passphrase", b"0123456789abcdef", 10_000);
        assert_eq!(legacy, rustcrypto);
    }

    #[test]
    fn engine_sha256_and_hmac_match_rustcrypto_oracle_differentially() {
        use pbkdf2::hmac::{Hmac, KeyInit as _, Mac as _};
        use pbkdf2::sha2::Digest as _;

        let sizes = [0usize, 1, 55, 56, 63, 64, 65, 127, 128, 129, 130 * 1024];
        for size in sizes {
            let data: Vec<u8> = (0..size)
                .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
                .collect();
            let expected: [u8; 32] = Sha256::digest(&data).into();
            assert_eq!(kat0_pipeline_engine::sha256::digest(&data), expected);

            let mut streaming = kat0_pipeline_engine::sha256::Sha256::new();
            for chunk in data.chunks(1009) {
                streaming.update(chunk);
            }
            assert_eq!(streaming.finalize(), expected);

            for key_len in [0usize, 16, 64, 100] {
                let key: Vec<u8> = (0..key_len).map(|i| (i ^ 0x5a) as u8).collect();
                let mut mac = Hmac::<Sha256>::new_from_slice(&key).unwrap();
                mac.update(&data);
                let expected_hmac: [u8; 32] = mac.finalize().into_bytes().into();
                assert_eq!(
                    kat0_pipeline_engine::sha256::hmac_sha256(&key, &data),
                    expected_hmac
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn vault_save_preserves_preexisting_parent_mode_and_restricts_newly_created_dirs() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let existing_parent = dir.path().join("workspace");
        fs::create_dir(&existing_parent).unwrap();
        fs::set_permissions(&existing_parent, fs::Permissions::from_mode(0o755)).unwrap();

        // 1. Saving directly inside a pre-existing directory must NOT chmod that parent to 0700.
        let direct_vault = existing_parent.join("vault.enc");
        let mut vault = EncryptedVaultProvider::open_with_iterations(
            &direct_vault,
            SecretString::new("master-pass-1"),
            10_000,
        )
        .unwrap();
        vault
            .set_secret("TOKEN", SecretString::new("secret-val"))
            .unwrap();
        let parent_mode = fs::metadata(&existing_parent).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            parent_mode, 0o755,
            "pre-existing parent directory permissions must never be overwritten"
        );
        let file_mode = fs::metadata(&direct_vault).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600);

        // 2. Newly created intermediate directories DO receive 0700 while existing parent stays 0755.
        let nested_vault = existing_parent.join("private/sub/vault.enc");
        let mut nested = EncryptedVaultProvider::open_with_iterations(
            &nested_vault,
            SecretString::new("master-pass-2"),
            10_000,
        )
        .unwrap();
        nested
            .set_secret("TOKEN", SecretString::new("secret-val-2"))
            .unwrap();
        assert_eq!(
            fs::metadata(&existing_parent).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(existing_parent.join("private"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(existing_parent.join("private/sub"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    #[cfg(unix)]
    #[test]
    fn vault_open_rejects_symlink_atomically() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let real_vault = outside.path().join("real.enc");
        let mut vault = EncryptedVaultProvider::open_with_iterations(
            &real_vault,
            SecretString::new("master-pass-sym"),
            10_000,
        )
        .unwrap();
        vault
            .set_secret("TOKEN", SecretString::new("secret-val"))
            .unwrap();

        let link_vault = dir.path().join("link.enc");
        symlink(&real_vault, &link_vault).unwrap();

        let err = EncryptedVaultProvider::open_with_iterations(
            &link_vault,
            SecretString::new("master-pass-sym"),
            10_000,
        )
        .expect_err("symlinked vault path must be rejected via O_NOFOLLOW");
        assert!(
            err.to_string().contains("symlinks rejected"),
            "expected symlink rejection error, got: {err}"
        );
    }
}
