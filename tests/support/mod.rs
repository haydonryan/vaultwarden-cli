#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers use unwrap/expect/panic for assertion setup"
)]

use aes::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use anyhow::{Context, Result};
use assert_cmd::Command;
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use cbc::Encryptor;
use hmac::{Hmac, KeyInit, Mac};
use keyring_core::api::CredentialStoreApi;
use sha2::Sha256;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use tempfile::TempDir;
use vaultwarden_cli::config::Config;
use vaultwarden_cli::crypto::{CryptoKeys, KdfIterations, MasterKey};
use vaultwarden_cli::models::{
    Cipher, CipherData, CipherId, Collection, CollectionId, FieldData, FieldType, Folder, FolderId,
    KdfType, LoginData, NestedCipherData, OrgId, Organization, Profile, SyncResponse,
    TokenResponse, UriData, UriMatchType, UserId,
};

type Aes256CbcEnc = Encryptor<aes::Aes256>;

pub struct TestContext {
    temp_dir: TempDir,
}

static ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

impl TestContext {
    pub fn new() -> Self {
        Self {
            temp_dir: TempDir::new().expect("create temp dir"),
        }
    }

    pub fn root(&self) -> &Path {
        self.temp_dir.path()
    }

    pub fn home_dir(&self) -> PathBuf {
        self.root().join("home")
    }

    pub fn config_root(&self) -> PathBuf {
        self.root().join("config-root")
    }

    /// Point this process at the context's config directory.
    ///
    /// Prefer `Config::load_from_dir`, `TestContext::scoped_config`, or
    /// `TestContext::binary`, which avoid process-global mutation. This helper
    /// remains only for tests that must exercise environment-based discovery;
    /// callers must hold `env_lock()` for the full mutation window.
    #[allow(
        unsafe_code,
        reason = "test helper mutates process env under the caller-held env_lock"
    )]
    pub fn set_process_env(&self) {
        std::fs::create_dir_all(self.home_dir()).expect("create home dir");
        std::fs::create_dir_all(self.config_root()).expect("create config root");
        // SAFETY: callers must hold `env_lock()` for the full mutation window,
        // so no concurrent thread mutates process environment variables.
        unsafe {
            std::env::set_var("HOME", self.home_dir());
            std::env::set_var("XDG_CONFIG_HOME", self.config_root());
        }
    }

    pub fn config_dir(&self) -> PathBuf {
        #[cfg(target_os = "macos")]
        {
            return self
                .home_dir()
                .join("Library")
                .join("Application Support")
                .join("com.vaultwarden.vaultwarden-cli");
        }

        #[cfg(not(target_os = "macos"))]
        {
            self.config_root().join("vaultwarden-cli")
        }
    }

    pub fn config_path(&self) -> PathBuf {
        Config::config_path_in(self.config_dir())
    }

    pub fn keys_path(&self) -> PathBuf {
        Config::keys_path_in(self.config_dir())
    }

    pub fn tokens_path(&self) -> PathBuf {
        Config::tokens_path_in(self.config_dir())
    }

    pub fn scoped_config(&self, config: Config) -> Config {
        config.with_config_dir(self.config_dir())
    }

    pub fn load_config(&self) -> Result<Config> {
        Config::load_from_dir(self.config_dir())
    }

    pub fn write_config(&self, config: &Config) -> Result<()> {
        if let Some(parent) = self.config_path().parent() {
            fs::create_dir_all(parent)?;
        }
        let content = serde_json::to_string_pretty(config)?;
        fs::write(self.config_path(), content)?;

        // Tokens are excluded from config.json during serialization via
        // #[serde(skip_serializing, default)], though legacy configs may still
        // deserialize token fields, so tests must write tokens.json separately
        // for the binary to find them.
        if let Some(access_token) = &config.access_token {
            let saved = serde_json::json!({
                "access_token": access_token,
                "refresh_token": config.refresh_token,
                "token_expiry": config.token_expiry,
            });
            fs::write(self.tokens_path(), serde_json::to_string(&saved)?)?;
        }

        Ok(())
    }

    /// Create the config directory without writing any files.
    /// Useful when a test needs the directory to exist for a file-fallback path
    /// to succeed, but does not want to write a config file itself.
    pub fn create_config_dir(&self) {
        fs::create_dir_all(self.config_dir()).expect("create config dir");
    }

    pub fn write_raw_config(&self, content: &str) -> Result<()> {
        if let Some(parent) = self.config_path().parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(self.config_path(), content)?;
        Ok(())
    }

    pub fn write_raw_keys(&self, content: &str) -> Result<()> {
        if let Some(parent) = self.keys_path().parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(self.keys_path(), content)?;
        Ok(())
    }

    pub fn write_saved_user_keys(&self, keys: &CryptoKeys) -> Result<()> {
        self.write_saved_keys(keys, &[])
    }

    pub fn write_saved_keys(
        &self,
        user_keys: &CryptoKeys,
        org_keys: &[(&str, &CryptoKeys)],
    ) -> Result<()> {
        let org_keys = org_keys
            .iter()
            .map(|(id, keys)| {
                (
                    (*id).to_string(),
                    serde_json::json!({
                        "enc_key": BASE64.encode(keys.enc_key_bytes()),
                        "mac_key": BASE64.encode(keys.mac_key_bytes())
                    }),
                )
            })
            .collect::<serde_json::Map<_, _>>();

        self.write_raw_keys(&format!(
            r#"{{
                "user_keys": {{
                    "enc_key": "{}",
                    "mac_key": "{}"
                }},
                "org_keys": {}
            }}"#,
            BASE64.encode(user_keys.enc_key_bytes()),
            BASE64.encode(user_keys.mac_key_bytes()),
            serde_json::Value::Object(org_keys)
        ))
    }

    pub fn read_config_json(&self) -> Result<serde_json::Value> {
        let content = fs::read_to_string(self.config_path())?;
        serde_json::from_str(&content).context("parse config json")
    }

    pub fn binary(&self) -> Command {
        let mut cmd = Command::cargo_bin("vaultwarden-cli").expect("binary exists");
        cmd.env("HOME", self.home_dir());
        cmd.env("XDG_CONFIG_HOME", self.config_root());
        cmd.env("VAULTWARDEN_ALLOW_PLAINTEXT_JSON", "true");
        cmd.env("VAULTWARDEN_ALLOW_INSECURE_KEY_FILE", "true");
        cmd
    }
}

pub fn env_lock() -> MutexGuard<'static, ()> {
    ENV_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .expect("env lock poisoned")
}

pub struct ScopedEnvVar {
    name: &'static str,
    previous: Option<String>,
}

impl ScopedEnvVar {
    #[allow(
        unsafe_code,
        reason = "test helper mutates process env under the caller-held env_lock"
    )]
    pub fn set(name: &'static str, value: &str) -> Self {
        let previous = std::env::var(name).ok();
        // SAFETY: callers must hold `env_lock()` for the full mutation window,
        // so no concurrent thread mutates process environment variables.
        unsafe { std::env::set_var(name, value) };
        Self { name, previous }
    }
}

impl Drop for ScopedEnvVar {
    #[allow(
        unsafe_code,
        reason = "test helper restores process env under the caller-held env_lock"
    )]
    fn drop(&mut self) {
        // SAFETY: callers must hold `env_lock()` for the full mutation window,
        // so no concurrent thread mutates process environment variables.
        unsafe {
            if let Some(value) = &self.previous {
                std::env::set_var(self.name, value);
            } else {
                std::env::remove_var(self.name);
            }
        }
    }
}

pub fn allow_insecure_key_file_fallback() -> ScopedEnvVar {
    ScopedEnvVar::set("VAULTWARDEN_ALLOW_INSECURE_KEY_FILE", "true")
}

pub struct MockKeyring {
    previous: Option<Arc<keyring_core::CredentialStore>>,
}

impl Drop for MockKeyring {
    fn drop(&mut self) {
        if let Some(previous) = self.previous.take() {
            keyring_core::set_default_store(previous);
        } else {
            keyring_core::unset_default_store();
        }
    }
}

pub fn mock_keyring() -> MockKeyring {
    let previous = keyring_core::unset_default_store();
    keyring_core::set_default_store(keyring_core::mock::Store::new().unwrap());
    MockKeyring { previous }
}

#[derive(Debug)]
struct UnavailableKeyringStore;

impl CredentialStoreApi for UnavailableKeyringStore {
    fn vendor(&self) -> String {
        "vaultwarden-cli-test".to_string()
    }

    fn id(&self) -> String {
        "unavailable".to_string()
    }

    fn build(
        &self,
        _service: &str,
        _user: &str,
        _modifiers: Option<&HashMap<&str, &str>>,
    ) -> keyring_core::Result<keyring_core::Entry> {
        Err(keyring_core::Error::NoDefaultStore)
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

pub fn unavailable_keyring() -> MockKeyring {
    let previous = keyring_core::unset_default_store();
    keyring_core::set_default_store(Arc::new(UnavailableKeyringStore));
    MockKeyring { previous }
}

pub const fn test_crypto_keys() -> CryptoKeys {
    CryptoKeys::from_key_bytes(
        [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31,
        ],
        [
            32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53,
            54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
        ],
    )
}

pub fn encrypted_user_key(
    password: &str,
    email: &str,
    iterations: u32,
    keys: &CryptoKeys,
) -> String {
    let master_key = MasterKey::derive(
        password,
        email,
        KdfIterations::new(iterations).expect("non-zero iterations"),
    );
    let stretched = master_key.stretch().expect("stretch master key");

    let mut symmetric_key = Vec::with_capacity(64);
    symmetric_key.extend_from_slice(keys.enc_key_bytes());
    symmetric_key.extend_from_slice(keys.mac_key_bytes());

    encrypt_bytes_for_test(&symmetric_key, stretched.enc_key(), stretched.mac_key())
}

pub fn encrypt_string_for_test(plaintext: &str, keys: &CryptoKeys) -> String {
    encrypt_bytes_for_test(
        plaintext.as_bytes(),
        keys.enc_key_bytes(),
        keys.mac_key_bytes(),
    )
}

pub fn encrypt_bytes_for_test(plaintext: &[u8], enc_key: &[u8], mac_key: &[u8]) -> String {
    let iv: Vec<u8> = (64u8..80).collect();
    let mut buf = plaintext.to_vec();
    let msg_len = buf.len();
    buf.resize(msg_len + 16, 0);

    let ciphertext = Aes256CbcEnc::new_from_slices(enc_key, &iv)
        .expect("cipher init")
        .encrypt_padded::<Pkcs7>(&mut buf, msg_len)
        .expect("padding")
        .to_vec();

    let mut hmac = Hmac::<Sha256>::new_from_slice(mac_key).expect("hmac init");
    hmac.update(&iv);
    hmac.update(&ciphertext);
    let mac = hmac.finalize().into_bytes();

    format!(
        "2.{}|{}|{}",
        BASE64.encode(&iv),
        BASE64.encode(&ciphertext),
        BASE64.encode(mac)
    )
}

pub fn token_response(access_token: &str) -> TokenResponse {
    TokenResponse {
        access_token: access_token.to_string(),
        expires_in: 3600,
        token_type: "Bearer".to_string(),
        refresh_token: Some("refresh-token".to_string()),
        scope: Some("api".to_string()),
        key: Some("2.encrypted-key".to_string()),
        private_key: Some("2.encrypted-private-key".to_string()),
        kdf: Some(KdfType::Pbkdf2),
        kdf_iterations: Some(600_000),
    }
}

pub fn profile(email: &str) -> Profile {
    Profile {
        id: UserId::new("user-1".to_string()).unwrap(),
        email: email.to_string(),
        name: Some("Test User".to_string()),
        key: None,
        private_key: None,
        organizations: Vec::new(),
    }
}

pub fn organization(id: &str, name: &str, key: Option<&str>) -> Organization {
    Organization {
        id: OrgId::new(id.to_string()).unwrap(),
        name: Some(name.to_string()),
        key: key.map(str::to_string),
    }
}

pub fn collection(id: &str, name: &str, organization_id: &str) -> Collection {
    Collection {
        id: CollectionId::new(id.to_string()).unwrap(),
        name: name.to_string(),
        organization_id: OrgId::new(organization_id.to_string()).unwrap(),
    }
}

pub fn folder(id: &str, name: &str) -> Folder {
    Folder {
        id: FolderId::new(id.to_string()).unwrap(),
        name: name.to_string(),
    }
}

pub fn login_cipher(id: &str, name: &str, username: &str, password: &str, uri: &str) -> Cipher {
    Cipher {
        id: CipherId::new(id.to_string()).unwrap(),
        organization_id: None,
        deleted_date: None,
        name: Some(name.to_string()),
        notes: None,
        folder_id: None,
        collection_ids: Vec::new(),
        fields: None,
        data: None,
        cipher_data: Some(CipherData::Login(LoginData {
            username: Some(username.to_string()),
            password: Some(password.to_string()),
            totp: None,
            uris: Some(vec![UriData {
                uri: Some(uri.to_string()),
                r#match: Some(UriMatchType::Domain),
            }]),
        })),
    }
}

pub fn nested_login_cipher(
    id: &str,
    name: &str,
    username: &str,
    password: &str,
    uri: &str,
) -> Cipher {
    Cipher {
        id: CipherId::new(id.to_string()).unwrap(),
        organization_id: None,
        deleted_date: None,
        name: None,
        notes: None,
        folder_id: None,
        collection_ids: Vec::new(),
        fields: None,
        data: Some(NestedCipherData {
            name: Some(name.to_string()),
            notes: None,
            username: Some(username.to_string()),
            password: Some(password.to_string()),
            totp: None,
            uri: Some(uri.to_string()),
            uris: None,
            fields: None,
        }),
        cipher_data: Some(CipherData::Login(LoginData {
            username: None,
            password: None,
            totp: None,
            uris: None,
        })),
    }
}

pub fn field(name: &str, value: &str, field_type: FieldType) -> FieldData {
    FieldData {
        name: Some(name.to_string()),
        value: Some(value.to_string()),
        r#type: field_type,
    }
}

pub fn sync_response(email: &str, ciphers: Vec<Cipher>) -> SyncResponse {
    SyncResponse {
        ciphers,
        folders: Vec::new(),
        collections: Vec::new(),
        profile: profile(email),
    }
}
