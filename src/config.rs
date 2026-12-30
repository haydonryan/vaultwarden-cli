use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use directories::ProjectDirs;
use keyring_core::{Entry, Error as KeyringError};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::crypto::{CryptoKeys, KdfIterations};
use crate::models::OrgId;

// ── Warning capture (for testability) ───────────────────────────────────────
//
// In production `emit_warning` writes directly to stderr via `eprintln!`.
// Tests can activate capture mode by calling `capture_warnings()`, which
// returns a RAII `WarnCapture` guard.  While the guard is live, all calls to
// `emit_warning` accumulate into an in-memory buffer instead of printing.
// When the guard is dropped, capture mode is deactivated.
//
// The static uses `Mutex<Option<_>>` so the same code path is exercised in
// both modes; there is no `#[cfg(test)]` split, which means this works
// correctly from integration tests in `tests/` (which compile the crate
// without the `test` cfg flag).

static WARN_CAPTURE: std::sync::Mutex<Option<Vec<String>>> = std::sync::Mutex::new(None);
thread_local! {
    static CONFIG_DIR_OVERRIDE: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

const ALLOW_INSECURE_KEY_FILE_ENV: &str = "VAULTWARDEN_ALLOW_INSECURE_KEY_FILE";

/// Lock the warning-capture mutex, recovering from poisoning.
///
/// Poisoning only occurs when a thread panics while holding the lock.  The
/// captured buffer is a plain `Option<Vec<String>>` whose invariants survive
/// such a panic, and warnings are best-effort diagnostics, so recovering the
/// guard is preferable to panicking the CLI.
fn warn_capture_guard() -> std::sync::MutexGuard<'static, Option<Vec<String>>> {
    WARN_CAPTURE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Emit a warning.  In normal operation this prints to stderr.  While a
/// [`WarnCapture`] guard is active the message is recorded in its buffer
/// instead so that tests can assert on warning output.
fn emit_warning(msg: &str) {
    let mut guard = warn_capture_guard();
    if let Some(ref mut buf) = *guard {
        buf.push(msg.to_string());
    } else {
        eprintln!("{msg}");
    }
}

/// Activate warning capture mode and return a RAII guard.
///
/// While the returned [`WarnCapture`] is live, calls to [`emit_warning`]
/// accumulate into an internal buffer rather than printing to stderr.  Call
/// [`WarnCapture::drain`] to retrieve and clear the accumulated messages.
/// Dropping the guard restores normal stderr output.
///
/// Because capture is process-wide (not thread-local), callers must ensure
/// mutual exclusion — in tests, hold the `env_lock()` for the guard's
/// lifetime so parallel tests cannot interfere.
#[must_use]
pub fn capture_warnings() -> WarnCapture {
    *warn_capture_guard() = Some(Vec::new());
    WarnCapture { _private: () }
}

/// RAII guard returned by [`capture_warnings`].  Deactivates capture on drop.
pub struct WarnCapture {
    _private: (),
}

impl WarnCapture {
    /// Drain and return all warnings collected since capture was activated
    /// (or since the last `drain` call).
    #[must_use]
    pub fn drain(&self) -> Vec<String> {
        warn_capture_guard()
            .as_mut()
            .map_or_else(Vec::new, std::mem::take)
    }
}

impl Drop for WarnCapture {
    fn drop(&mut self) {
        *warn_capture_guard() = None;
    }
}

pub struct ConfigDirOverride {
    _private: (),
}

impl Drop for ConfigDirOverride {
    fn drop(&mut self) {
        Config::clear_config_dir_override_for_process();
    }
}

// ── Optional KdfIterations deserialization (graceful fallback for zero) ────

/// Deserialize `Option<KdfIterations>`, mapping zero and non-numeric values
/// to `None` and rejecting iteration counts outside the supported `u32` range.
fn deserialize_optional_kdf_iterations<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<KdfIterations>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<serde_json::Value>::deserialize(deserializer)?;
    match opt {
        Some(serde_json::Value::Number(n)) => {
            let Some(raw) = n.as_u64() else {
                return Ok(None);
            };
            let iterations = u32::try_from(raw).map_err(|err| {
                serde::de::Error::custom(format!(
                    "kdf_iterations value {raw} exceeds the supported u32 range: {err}"
                ))
            })?;
            Ok(KdfIterations::new(iterations))
        }
        Some(_) | None => Ok(None),
    }
}

// ── Secure file write ────────────────────────────────────────────────────────

/// Write `content` to `path` atomically with owner-only (0o600) permissions.
///
/// This eliminates both the TOCTOU race of the naive `fs::write` + `chmod`
/// pattern and the partial-write corruption of an in-place `O_TRUNC` write.
///
/// ## Why atomic (temp-file + rename + fsync)
///
/// The prior implementation opened the target with `O_CREAT | O_WRONLY | O_TRUNC`
/// and `write_all`'d in place: a process kill, power loss, or disk-full mid-write
/// could leave `config.json` / `tokens.json` / `keys.json` truncated or
/// half-written, breaking every subsequent command ("Failed to parse config"),
/// forcing a surprise re-login, or losing persisted unlock state.
///
/// This version writes to a uniquely-named temp file in the same directory,
/// fsyncs it, then atomically `rename`s it over the target. A reader only ever
/// observes either the complete old file or the complete new file. A subsequent
/// `fsync` on the parent directory makes the rename itself durable across a
/// power loss.
///
/// ## Security properties preserved
///
/// - **`fchmod(fd, 0o600)`** via `File::set_permissions` — operates on the
///   open file descriptor, not the path, so it is not subject to TOCTOU and
///   guarantees exactly `0o600` regardless of the umask, before any data is
///   written.
/// - **`O_NOFOLLOW`** — the temp file is opened with `O_NOFOLLOW`, and `rename`
///   replaces the destination *entry* (a symlink at the target is replaced,
///   never followed), so this never writes through a symlink.
///
/// # Errors
///
/// Returns an error if a unique temp file cannot be created, written, fsynced,
/// renamed, or if its permissions cannot be set.
pub fn write_secure(path: &std::path::Path, content: impl AsRef<[u8]>) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        use std::time::{SystemTime, UNIX_EPOCH};

        let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
        let file_name = path
            .file_name()
            .context("Secret-file path must name a file")?
            .to_string_lossy();
        let process_id = std::process::id();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("System clock is before the Unix epoch")?
            .as_nanos();

        let temp_path = parent.join(format!(".{file_name}.{process_id}.{nonce}.tmp"));
        // map_err (not with_context) embeds the OS error text into a single
        // message so that err.to_string() surfaces "No such file or directory"
        // rather than only the context wrapper. with_context would hide the
        // underlying io::Error behind a chain layer that Display does not show.
        let result = (|| -> Result<()> {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true) // fail if the temp path already exists
                .custom_flags(libc::O_NOFOLLOW) // refuse to open through a symlink
                .mode(0o600) // initial creation mode (umask applied by kernel)
                .open(&temp_path)
                .map_err(|e| anyhow::anyhow!("Failed to open {}: {e}", temp_path.display()))?;
            // fchmod via fd — not path — ensures exactly 0o600 before any data lands
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    anyhow::anyhow!("Failed to set permissions on {}: {e}", temp_path.display())
                })?;
            file.write_all(content.as_ref())
                .map_err(|e| anyhow::anyhow!("Failed to write {}: {e}", temp_path.display()))?;
            file.flush()
                .map_err(|e| anyhow::anyhow!("Failed to flush {}: {e}", temp_path.display()))?;
            file.sync_all()
                .map_err(|e| anyhow::anyhow!("Failed to fsync {}: {e}", temp_path.display()))?;
            drop(file);
            fs::rename(&temp_path, path)
                .map_err(|e| anyhow::anyhow!("Failed to rename onto {}: {e}", path.display()))?;
            // fsync the parent dir so the rename itself is durable across a power loss.
            if let Ok(parent_fd) = fs::File::open(parent) {
                drop(parent_fd.sync_all());
            }
            Ok(())
        })();

        // Clean up the temp file whenever the attempt failed. `remove_file` is a
        // no-op if the path never materialised. The original `temp_path.exists()`
        // guard and the AlreadyExists retry were equivalent mutants: every error
        // path wraps the io::Error into an anyhow message, so the downcast never
        // matched and the retry branch was unreachable.
        if let Err(err) = result {
            drop(fs::remove_file(&temp_path));
            return Err(err);
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, content)
            .map_err(|e| anyhow::anyhow!("Failed to write {}: {e}", path.display()))
    }
}

/// Set owner-only permissions (0o700) on a directory.
///
/// Directories cannot use the fd-based approach in [`write_secure`] because
/// `mkdir` has no equivalent atomic fd + `fchmod` primitive in the standard
/// library. A briefly world-traversable directory (before this call narrows it)
/// reveals directory structure but not file *contents*, so the risk is lower
/// than for secret-bearing files. On non-Unix platforms this is a no-op.
fn set_secure_dir_permissions(path: &std::path::Path) -> Result<()> {
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("Failed to set secure permissions on {}", path.display()))?;
    }
    Ok(())
}

fn set_secure_file_permissions(path: &std::path::Path) -> Result<()> {
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("Failed to set secure permissions on {}", path.display()))?;
    }
    Ok(())
}

fn insecure_key_file_fallback_allowed() -> bool {
    cfg!(test)
        || std::env::var(ALLOW_INSECURE_KEY_FILE_ENV)
            .is_ok_and(|value| matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "YES"))
}

// ── Session lifecycle marker types ─────────────────────────────────────────
//
// These zero-sized types encode the Config session state at compile time,
// replacing runtime is_logged_in() / is_unlocked() checks with type-safe
// method dispatch.

/// Marker trait for session states (sealed).
pub trait SessionState: std::fmt::Debug + Clone + Send + 'static {}

/// Not logged in — no server or access token.
#[derive(Debug, Clone, Copy)]
pub struct LoggedOut;
impl SessionState for LoggedOut {}

/// Logged in but vault is locked — has access token but no decrypted keys.
#[derive(Debug, Clone, Copy)]
pub struct LoggedInLocked;
impl SessionState for LoggedInLocked {}

/// Logged in and vault is unlocked — has access token and decrypted keys.
#[derive(Debug, Clone, Copy)]
pub struct LoggedInUnlocked;
impl SessionState for LoggedInUnlocked {}

/// A typed wrapper over [`Config`] that encodes the session state at compile time.
///
/// `Session<S>` replaces runtime `is_logged_in()` / `is_unlocked()` checks
/// with compile-time type enforcement.  Methods that require a particular
/// session state only exist on the matching `Session<S>` variant.
///
/// # State transitions
///
/// | Operation | From → To |
/// |---|---|
/// | `login()` | `Session<LoggedOut>` → `Result<Session<LoggedInLocked>>` |
/// | `unlock()` | `Session<LoggedInLocked>` → `Result<Session<LoggedInUnlocked>>` |
/// | `lock()` | `Session<LoggedInUnlocked>` → `Session<LoggedInLocked>` |
/// | `logout()` | any logged-in state → `Session<LoggedOut>` |
#[derive(Debug, Clone)]
pub struct Session<S: SessionState> {
    pub config: Config,
    pub _state: std::marker::PhantomData<S>,
}

// ── Runtime-to-compile-time bridges ────────────────────────────────────────

impl Session<LoggedOut> {
    /// Check at runtime that the inner Config is logged in and return a
    /// `Session<LoggedInLocked>`.  This is the bridge between the dynamic
    /// disk state and compile-time type safety.
    ///
    /// # Errors
    ///
    /// Returns an error if the config is not logged in (no access token or
    /// server).
    pub fn require_logged_in(self) -> Result<Session<LoggedInLocked>> {
        if self.config.access_token.is_some() && self.config.server.is_some() {
            Ok(Session {
                config: self.config,
                _state: std::marker::PhantomData,
            })
        } else {
            anyhow::bail!("Not logged in. Please run 'vaultwarden-cli login' first.");
        }
    }

    /// Check at runtime that the inner Config is unlocked and return a
    /// `Session<LoggedInUnlocked>`.
    ///
    /// # Errors
    ///
    /// Returns an error if the vault is locked or the user is not logged in.
    pub fn require_unlocked(self) -> Result<Session<LoggedInUnlocked>> {
        if self.config.crypto_keys.is_some() {
            Ok(Session {
                config: self.config,
                _state: std::marker::PhantomData,
            })
        } else if self.config.access_token.is_none() || self.config.server.is_none() {
            anyhow::bail!("Not logged in. Please run 'vaultwarden-cli login' first.");
        } else {
            anyhow::bail!("Vault is locked. Please run 'vaultwarden-cli unlock' first.");
        }
    }
}

impl<S: SessionState> std::ops::Deref for Session<S> {
    type Target = Config;
    fn deref(&self) -> &Config {
        &self.config
    }
}

// ── Session state transitions ──────────────────────────────────────────────

impl Config {
    /// Convenience: load from disk and wrap in `Session<LoggedOut>`.
    ///
    /// # Errors
    ///
    /// Returns an error if the config cannot be loaded from disk.
    pub fn load_session() -> Result<Session<LoggedOut>> {
        Ok(Session {
            config: Self::load()?,
            _state: std::marker::PhantomData,
        })
    }
}

impl Session<LoggedOut> {
    /// Transition from logged-out to logged-in-locked after a successful login.
    /// This does NOT perform the login — it's a type-safe wrapper for code that
    /// has already populated the Config fields.
    #[must_use]
    pub fn into_logged_in_locked(self) -> Session<LoggedInLocked> {
        Session {
            config: self.config,
            _state: std::marker::PhantomData,
        }
    }
}

impl Session<LoggedInLocked> {
    /// Transition from logged-in-locked to logged-in-unlocked after a successful
    /// unlock.  This does NOT perform the unlock — it's a type-safe wrapper.
    #[must_use]
    pub fn into_unlocked(self) -> Session<LoggedInUnlocked> {
        Session {
            config: self.config,
            _state: std::marker::PhantomData,
        }
    }

    /// Logout: clear session state and return to logged-out.
    ///
    /// # Errors
    ///
    /// Returns an error if clearing the persisted session state fails.
    pub fn logout(mut self) -> Result<Session<LoggedOut>> {
        self.config.clear()?;
        Ok(Session {
            config: self.config,
            _state: std::marker::PhantomData,
        })
    }
}

impl Session<LoggedInUnlocked> {
    /// Lock: remove decrypted keys and return to locked state.
    ///
    /// # Errors
    ///
    /// Returns an error if the saved keys cannot be deleted.
    pub fn lock(self) -> Result<Session<LoggedInLocked>> {
        self.config.delete_saved_keys()?;
        // Create a new Config with keys cleared
        let mut config = self.config;
        config.crypto_keys = None;
        config.org_crypto_keys = HashMap::new();
        Ok(Session {
            config,
            _state: std::marker::PhantomData,
        })
    }

    /// Logout: clear session state and return to logged-out.
    ///
    /// # Errors
    ///
    /// Returns an error if clearing the persisted session state fails.
    pub fn logout(mut self) -> Result<Session<LoggedOut>> {
        self.config.clear()?;
        Ok(Session {
            config: self.config,
            _state: std::marker::PhantomData,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Config {
    pub server: Option<String>,
    pub client_id: Option<String>,
    pub email: Option<String>,
    // Tokens are stored in the OS keyring (or tokens.json fallback) rather
    // than config.json.  We skip *serialization* only so that pre-existing
    // config.json files that still contain these fields are transparently read
    // and can be migrated into keyring/tokens.json storage on the next save.
    // Use save_tokens() / load_saved_tokens() to persist between sessions.
    #[serde(skip_serializing, default)]
    pub access_token: Option<String>,
    #[serde(skip_serializing, default)]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing, default)]
    pub token_expiry: Option<i64>,
    pub encrypted_key: Option<String>,
    pub encrypted_private_key: Option<String>,
    /// PBKDF2 iteration count. Uses `KdfIterations` newtype to enforce
    /// non-zero at construction.  Falls back to `None` (which callers
    /// typically treat as the Bitwarden default of 600 000) when the JSON
    /// value is missing, null, or zero.
    #[serde(default, deserialize_with = "deserialize_optional_kdf_iterations")]
    pub kdf_iterations: Option<KdfIterations>,
    // Organization encrypted keys: org_id -> encrypted_key
    #[serde(default)]
    pub org_keys: HashMap<OrgId, String>,
    // Store derived keys (base64 encoded) - only in memory/session
    #[serde(skip)]
    pub crypto_keys: Option<CryptoKeys>,
    // Decrypted organization keys: org_id -> keys
    #[serde(skip)]
    pub org_crypto_keys: HashMap<OrgId, CryptoKeys>,
    // Test and embedded callers can pin config I/O to an explicit directory
    // instead of mutating process-global HOME/XDG_CONFIG_HOME.
    #[serde(skip)]
    #[doc(hidden)]
    pub config_dir_override: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPersistenceOutcome {
    SystemKeyring,
    LegacyKeyFile,
    NotPersisted,
}

impl Config {
    /// Return the directory used to store configuration files.
    ///
    /// # Errors
    ///
    /// Returns an error if the platform config directory cannot be determined.
    pub fn config_dir() -> Result<PathBuf> {
        if let Some(path) = CONFIG_DIR_OVERRIDE.with(|override_dir| override_dir.borrow().clone()) {
            return Ok(path);
        }

        ProjectDirs::from("com", "vaultwarden", "vaultwarden-cli")
            .map(|dirs| dirs.config_dir().to_path_buf())
            .context("Failed to determine config directory")
    }

    /// Override this thread's config directory used by static path lookups.
    ///
    /// This is intended for tests around CLI entrypoints whose production code
    /// must call [`Config::load`]. Callers must serialize use externally and
    /// call [`clear_config_dir_override_for_process`] before releasing that
    /// lock when other tests on the same thread may call static path helpers.
    pub fn set_config_dir_override_for_process(config_dir: impl Into<PathBuf>) {
        CONFIG_DIR_OVERRIDE.with(|override_dir| {
            override_dir.replace(Some(config_dir.into()));
        });
    }

    pub fn scoped_config_dir_override_for_thread(
        config_dir: impl Into<PathBuf>,
    ) -> ConfigDirOverride {
        Self::set_config_dir_override_for_process(config_dir);
        ConfigDirOverride { _private: () }
    }

    /// Clear a thread-local config directory override set by
    /// [`set_config_dir_override_for_process`].
    pub fn clear_config_dir_override_for_process() {
        CONFIG_DIR_OVERRIDE.with(|override_dir| {
            override_dir.replace(None);
        });
    }

    /// Return the path to `config.json` in the config directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the config directory cannot be determined.
    pub fn config_path() -> Result<PathBuf> {
        Ok(Self::config_dir()?.join("config.json"))
    }

    /// Return the path to `keys.json` in the config directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the config directory cannot be determined.
    pub fn keys_path() -> Result<PathBuf> {
        Ok(Self::config_dir()?.join("keys.json"))
    }

    /// Return the path to `tokens.json` in the config directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the config directory cannot be determined.
    pub fn tokens_path() -> Result<PathBuf> {
        Ok(Self::config_dir()?.join("tokens.json"))
    }

    /// Return the path to the token-refresh lock file.
    ///
    /// # Errors
    ///
    /// Returns an error if the config directory cannot be determined.
    pub fn token_refresh_lock_path() -> Result<PathBuf> {
        Ok(Self::config_dir()?.join("token-refresh.lock"))
    }

    /// Load the config from the default config directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the config directory cannot be determined or the
    /// config file cannot be read or parsed.
    pub fn load() -> Result<Self> {
        Self::load_from_dir(Self::config_dir()?)
    }

    /// Load the config from the given config directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the config file cannot be read or parsed.
    pub fn load_from_dir(config_dir: impl Into<PathBuf>) -> Result<Self> {
        let config_dir = config_dir.into();
        let path = config_dir.join("config.json");
        if path.exists() {
            let content = fs::read_to_string(&path)
                .with_context(|| format!("Failed to read config from {}", path.display()))?;
            let mut config: Self =
                serde_json::from_str(&content).context("Failed to parse config")?;
            config.config_dir_override = Some(config_dir);

            // Try to load saved keys. A genuinely absent entry falls back to
            // the legacy file and is benign; a present-but-corrupt or
            // unreadable keyring entry is a real persistence problem and must
            // be surfaced rather than silently masking an unlocked vault as
            // locked.
            if let Err(err) = config.load_saved_keys() {
                emit_warning(&format!(
                    "Warning: Failed to load saved keys from system keyring: {err:#}",
                ));
            }

            // Try to load saved tokens (non-fatal: user must re-login if
            // missing), but surface a corrupt/unreadable keyring entry instead
            // of silently triggering a surprise re-auth.
            if let Err(err) = config.load_saved_tokens() {
                emit_warning(&format!(
                    "Warning: Failed to load saved tokens from system keyring: {err:#}",
                ));
            }

            Ok(config)
        } else {
            Ok(Self::default().with_config_dir(config_dir))
        }
    }

    #[must_use]
    pub fn with_config_dir(mut self, config_dir: impl Into<PathBuf>) -> Self {
        self.config_dir_override = Some(config_dir.into());
        self
    }

    fn effective_config_dir(&self) -> Result<PathBuf> {
        self.config_dir_override
            .clone()
            .map_or_else(Self::config_dir, Ok)
    }

    fn config_file_path(&self) -> Result<PathBuf> {
        Ok(self.effective_config_dir()?.join("config.json"))
    }

    fn keys_file_path(&self) -> Result<PathBuf> {
        Ok(self.effective_config_dir()?.join("keys.json"))
    }

    fn tokens_file_path(&self) -> Result<PathBuf> {
        Ok(self.effective_config_dir()?.join("tokens.json"))
    }

    /// Return the path to the token-refresh lock file for this config.
    ///
    /// # Errors
    ///
    /// Returns an error if the effective config directory cannot be determined.
    pub fn token_refresh_lock_file_path(&self) -> Result<PathBuf> {
        Ok(self.effective_config_dir()?.join("token-refresh.lock"))
    }

    pub fn config_path_in(config_dir: impl AsRef<Path>) -> PathBuf {
        config_dir.as_ref().join("config.json")
    }

    pub fn keys_path_in(config_dir: impl AsRef<Path>) -> PathBuf {
        config_dir.as_ref().join("keys.json")
    }

    pub fn tokens_path_in(config_dir: impl AsRef<Path>) -> PathBuf {
        config_dir.as_ref().join("tokens.json")
    }

    /// Persist the config and tokens to disk.
    ///
    /// # Errors
    ///
    /// Returns an error if the config file cannot be written, or if saving
    /// tokens fails.
    pub fn save(&self) -> Result<()> {
        let path = self.config_file_path()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create config directory {}", parent.display())
            })?;
            set_secure_dir_permissions(parent)?;
        }
        let content = serde_json::to_string_pretty(self)?;
        // write_secure opens with O_CREAT+mode(0o600) then fchmod via fd before
        // writing, eliminating the TOCTOU race of fs::write + set_permissions.
        write_secure(&path, content.as_bytes())?;
        // Persist tokens to keyring/file whenever config is saved.
        // Tokens use #[serde(skip_serializing, default)]: not written to config.json,
        // but read back from legacy configs for migration into keyring/tokens.json.
        if self.access_token.is_some() {
            self.save_tokens()?;
        }
        Ok(())
    }

    fn keys_to_key_data(keys: &CryptoKeys) -> KeyData {
        KeyData {
            enc_key: BASE64.encode(keys.enc_key_bytes()),
            mac_key: BASE64.encode(keys.mac_key_bytes()),
        }
    }

    fn key_data_to_keys(data: &KeyData) -> Result<CryptoKeys> {
        let enc_key: [u8; 32] = BASE64
            .decode(&data.enc_key)?
            .try_into()
            .map_err(|_len| anyhow::anyhow!("enc_key must be exactly 32 bytes"))?;
        let mac_key: [u8; 32] = BASE64
            .decode(&data.mac_key)?
            .try_into()
            .map_err(|_len| anyhow::anyhow!("mac_key must be exactly 32 bytes"))?;
        Ok(CryptoKeys::from_key_bytes(enc_key, mac_key))
    }

    /// Persist decrypted keys to the system keyring (or the insecure file
    /// fallback when explicitly enabled).
    ///
    /// # Errors
    ///
    /// Returns an error if the keys cannot be serialized or written to the
    /// selected storage.
    pub fn save_keys(&self) -> Result<KeyPersistenceOutcome> {
        // Store keys in the OS keyring instead of a plaintext file.
        // If keyring is unavailable, default to no-persist rather than writing
        // decrypted keys to disk. A plaintext file fallback exists only behind
        // an explicit unsafe compatibility/test opt-in.
        let user_keys = self.crypto_keys.as_ref().map(Self::keys_to_key_data);
        let org_keys: HashMap<String, KeyData> = self
            .org_crypto_keys
            .iter()
            .map(|(id, keys)| (id.to_string(), Self::keys_to_key_data(keys)))
            .collect();

        let saved = SavedKeys {
            user_keys,
            org_keys,
        };
        let content = serde_json::to_string(&saved)?;

        // Stage 1: determine whether we can even attempt the keyring.
        //
        // `client_id` is used as the keyring account name.  If it is absent
        // (e.g. incomplete login, manually edited config) we cannot construct
        // a stable keyring key and must fall back to file storage.  This is
        // a security degradation, so we warn explicitly rather than silently
        // downgrading.
        let keyring_entry = self.client_id.as_deref().map_or_else(
            || {
                emit_warning("Warning: client_id is not set — cannot use the system keyring.");
                None
            },
            |client_id| match keyring_entry_for_keys(client_id) {
                Ok(entry) => Some(entry),
                Err(err) => {
                    emit_warning(&format!(
                        "Warning: Could not create keyring entry: {err}. \
                         Key persistence will be disabled unless insecure file fallback is explicitly enabled.",
                    ));
                    None
                }
            },
        );

        // Stage 2: write to the keyring if we have an entry; otherwise file.
        if let Some(entry) = keyring_entry {
            match entry.set_password(&content) {
                Ok(()) => {
                    // Remove legacy keys.json if it exists
                    let path = self.keys_file_path()?;
                    if path.exists() {
                        drop(fs::remove_file(&path));
                    }
                    return Ok(KeyPersistenceOutcome::SystemKeyring);
                }
                Err(err) => {
                    emit_warning(&format!(
                        "Warning: Could not store keys in system keyring: {err}. \
                         Key persistence will be disabled unless insecure file fallback is explicitly enabled.",
                    ));
                }
            }
        }

        let path = self.keys_file_path()?;
        if !insecure_key_file_fallback_allowed() {
            if path.exists() {
                drop(fs::remove_file(&path));
            }
            emit_warning(&format!(
                "Warning: Vault keys were not persisted. Unlock state is memory-only because \
                 the system keyring is unavailable. To use the legacy plaintext keys.json \
                 fallback, set {ALLOW_INSECURE_KEY_FILE_ENV}=true."
            ));
            return Ok(KeyPersistenceOutcome::NotPersisted);
        }

        emit_warning(&format!(
            "Warning: {ALLOW_INSECURE_KEY_FILE_ENV}=true enables legacy plaintext keys.json \
             storage. keys.json is owner-only but decrypted vault keys are not encrypted at rest."
        ));

        // Explicit insecure file fallback — reached from all three keyring failure paths:
        //   • client_id is None
        //   • keyring entry creation failed
        //   • keyring set_password failed
        // write_secure uses fchmod-via-fd to avoid the TOCTOU race.
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create config directory {}", parent.display())
            })?;
            set_secure_dir_permissions(parent)?;
        }
        write_secure(&path, content.as_bytes())?;
        Ok(KeyPersistenceOutcome::LegacyKeyFile)
    }

    /// Load saved keys from the system keyring, falling back to the legacy
    /// `keys.json` file.
    /// Load saved keys from the system keyring, falling back to the legacy
    /// `keys.json` file.
    ///
    /// # Errors
    ///
    /// Returns an error if the persisted keys cannot be read, parsed, or
    /// decoded.
    pub fn load_saved_keys(&mut self) -> Result<()> {
        // Try OS keyring first.
        //
        // Distinguish a genuinely absent entry (no keyring store, or NoEntry)
        // — benign, fall back to the legacy file — from an entry that is
        // present but corrupt or unreadable. The latter is a real persistence
        // problem and must be surfaced, not silently masked as a locked vault,
        // and must NOT fall back to a possibly-stale legacy file.
        if let Some(client_id) = &self.client_id
            && let Ok(entry) = keyring_entry_for_keys(client_id)
        {
            match entry.get_password() {
                Ok(content) => {
                    // Entry present; it is authoritative. A corrupt entry
                    // is a persistence problem — fail loudly rather than
                    // silently treating the vault as locked.
                    let saved: SavedKeys = serde_json::from_str(&content)
                        .with_context(|| "Saved keys in system keyring are corrupt")?;
                    if let Some(keys_data) = saved.user_keys {
                        self.crypto_keys = Some(Self::key_data_to_keys(&keys_data)?);
                    }
                    for (id, keys_data) in saved.org_keys {
                        self.org_crypto_keys.insert(
                            OrgId::new(id).map_err(|e| {
                                anyhow::anyhow!("Invalid org ID in saved keys: {e}")
                            })?,
                            Self::key_data_to_keys(&keys_data)?,
                        );
                    }
                    return Ok(());
                }
                Err(KeyringError::NoEntry) => {
                    // Genuinely absent — fall back to the legacy file below.
                }
                Err(err) => {
                    // Entry present but unreadable (e.g. transient
                    // secret-service failure, or no default keychain in a
                    // headless/CI session). Surface it; only fall back to a
                    // possibly-stale legacy file when the insecure file
                    // fallback is explicitly opted in.
                    if !insecure_key_file_fallback_allowed() {
                        return Err(err)
                            .with_context(|| "Failed to load saved keys from system keyring");
                    }
                }
            }
        }

        // Fallback: read from file (legacy)
        let path = self.keys_file_path()?;
        if path.exists() {
            if !insecure_key_file_fallback_allowed() {
                drop(fs::remove_file(&path));
                emit_warning(&format!(
                    "Warning: Ignored and removed legacy plaintext keys.json. Unlock again with \
                     system keyring support, or set {ALLOW_INSECURE_KEY_FILE_ENV}=true to accept \
                     the insecure file fallback."
                ));
                return Ok(());
            }
            set_secure_file_permissions(&path)?;
            let content = fs::read_to_string(&path)?;
            let saved: SavedKeys = serde_json::from_str(&content)?;

            if let Some(keys_data) = saved.user_keys {
                self.crypto_keys = Some(Self::key_data_to_keys(&keys_data)?);
            }

            for (id, keys_data) in saved.org_keys {
                self.org_crypto_keys.insert(
                    OrgId::new(id)
                        .map_err(|e| anyhow::anyhow!("Invalid org ID in saved keys: {e}"))?,
                    Self::key_data_to_keys(&keys_data)?,
                );
            }
        }
        Ok(())
    }

    /// Delete saved keys from the system keyring and the legacy `keys.json`
    /// file.
    /// Delete saved keys from the system keyring and the legacy `keys.json`
    /// file.
    ///
    /// # Errors
    ///
    /// Returns an error if the keys cannot be deleted from the keyring or the
    /// file cannot be removed.
    pub fn delete_saved_keys(&self) -> Result<()> {
        // Delete from OS keyring
        if let Some(client_id) = &self.client_id
            && let Some(entry) = optional_keyring_entry_for_delete(
                keyring_entry_for_keys(client_id),
                "saved vault keys",
            )?
        {
            delete_keyring_credential(&entry, "saved vault keys")?;
        }

        // Also remove legacy keys.json if it exists
        let path = self.keys_file_path()?;
        if path.exists() {
            fs::remove_file(&path)?;
        }
        Ok(())
    }

    /// Persist tokens to the system keyring, falling back to `tokens.json`.
    ///
    /// # Errors
    ///
    /// Returns an error if the tokens cannot be serialized or written.
    pub fn save_tokens(&self) -> Result<()> {
        let Some(access_token) = self.access_token.as_ref() else {
            return Ok(()); // nothing to persist
        };
        let access_token = access_token.clone();
        let saved = SavedTokens {
            access_token,
            refresh_token: self.refresh_token.clone(),
            token_expiry: self.token_expiry,
        };
        let content = serde_json::to_string(&saved)?;

        // Stage 1: determine whether we can attempt the keyring.
        // `client_id` is used as the keyring account discriminator.
        let keyring_entry = self.client_id.as_deref().map_or_else(
            || {
                emit_warning(
                    "Warning: client_id is not set — tokens will be stored in a \
                     file instead of the system keyring (less secure).",
                );
                None
            },
            |client_id| match keyring_entry_for_tokens(client_id) {
                Ok(entry) => Some(entry),
                Err(err) => {
                    emit_warning(&format!(
                        "Warning: Could not create keyring entry for tokens: {err}. \
                         Falling back to file-based token storage (less secure).",
                    ));
                    None
                }
            },
        );

        // Stage 2: write to keyring if available; otherwise file.
        if let Some(entry) = keyring_entry {
            match entry.set_password(&content) {
                Ok(()) => {
                    // Remove tokens.json if it exists (keyring is now authoritative)
                    let path = self.tokens_file_path()?;
                    if path.exists() {
                        drop(fs::remove_file(&path));
                    }
                    return Ok(());
                }
                Err(err) => {
                    emit_warning(&format!(
                        "Warning: Could not store tokens in system keyring: {err}. \
                         Falling back to file-based token storage (less secure).",
                    ));
                }
            }
        }

        // File fallback — write_secure uses fchmod-via-fd to avoid the TOCTOU race.
        let path = self.tokens_file_path()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create config directory {}", parent.display())
            })?;
            set_secure_dir_permissions(parent)?;
        }
        write_secure(&path, content.as_bytes())?;
        Ok(())
    }

    /// Load saved tokens from the system keyring, falling back to the legacy
    /// Load saved tokens from the system keyring, falling back to the legacy
    /// `tokens.json` file.
    ///
    /// # Errors
    ///
    /// Returns an error if the persisted tokens cannot be read or parsed.
    pub fn load_saved_tokens(&mut self) -> Result<()> {
        // Try OS keyring first.
        //
        // A genuinely absent entry (no keyring store, or NoEntry) falls back to
        // the file; a present-but-corrupt or unreadable entry is a real
        // persistence problem and must be surfaced rather than silently
        // triggering a surprise re-auth.
        if let Some(client_id) = &self.client_id
            && let Ok(entry) = keyring_entry_for_tokens(client_id)
        {
            match entry.get_password() {
                Ok(content) => {
                    let saved: SavedTokens = serde_json::from_str(&content)
                        .with_context(|| "Saved tokens in system keyring are corrupt")?;
                    self.access_token = Some(saved.access_token);
                    self.refresh_token = saved.refresh_token;
                    self.token_expiry = saved.token_expiry;
                    return Ok(());
                }
                Err(KeyringError::NoEntry) => {
                    // Genuinely absent — fall back to file below.
                }
                Err(err) => {
                    // Entry present but unreadable (e.g. transient
                    // secret-service failure, or no default keychain in a
                    // headless/CI session). Surface it; only fall back to the
                    // file store when the insecure file fallback is opted in.
                    if !insecure_key_file_fallback_allowed() {
                        return Err(err)
                            .with_context(|| "Failed to load saved tokens from system keyring");
                    }
                }
            }
        }

        // Fallback: read from file
        let path = self.tokens_file_path()?;
        if path.exists() {
            set_secure_file_permissions(&path)?;
            let content = fs::read_to_string(&path)?;
            let saved: SavedTokens = serde_json::from_str(&content)?;
            self.access_token = Some(saved.access_token);
            self.refresh_token = saved.refresh_token;
            self.token_expiry = saved.token_expiry;
        }
        Ok(())
    }

    /// Delete saved tokens from the system keyring and the legacy `tokens.json`
    /// file.
    ///
    /// # Errors
    ///
    /// Returns an error if the tokens cannot be deleted from the keyring or the
    /// file cannot be removed.
    pub fn delete_saved_tokens(&self) -> Result<()> {
        // Delete from OS keyring
        if let Some(client_id) = &self.client_id
            && let Some(entry) = optional_keyring_entry_for_delete(
                keyring_entry_for_tokens(client_id),
                "saved tokens",
            )?
        {
            delete_keyring_credential(&entry, "saved tokens")?;
        }

        // Also remove tokens.json if it exists
        let path = self.tokens_file_path()?;
        if path.exists() {
            fs::remove_file(&path)?;
        }
        Ok(())
    }

    /// Clear all session state and persist the reset config.
    ///
    /// # Errors
    ///
    /// Returns an error if the saved keys or tokens cannot be deleted, or the
    /// config cannot be saved.
    pub fn clear(&mut self) -> Result<()> {
        self.server = None;
        self.client_id = None;
        self.email = None;
        self.access_token = None;
        self.refresh_token = None;
        self.token_expiry = None;
        self.crypto_keys = None;
        self.org_crypto_keys.clear();
        self.encrypted_key = None;
        self.encrypted_private_key = None;
        self.org_keys.clear();
        self.delete_saved_keys()?;
        self.delete_saved_tokens()?;
        self.save()
    }

    #[must_use]
    pub fn get_keys_for_cipher(&self, org_id: Option<&str>) -> Option<&CryptoKeys> {
        org_id.map_or(self.crypto_keys.as_ref(), |org_id| {
            self.org_crypto_keys.get(org_id)
        })
    }

    #[must_use]
    pub const fn is_logged_in(&self) -> bool {
        self.access_token.is_some() && self.server.is_some()
    }

    #[must_use]
    pub const fn is_unlocked(&self) -> bool {
        self.crypto_keys.is_some()
    }

    #[must_use]
    pub fn get_server(&self) -> Option<&str> {
        self.server.as_deref()
    }
}

#[derive(Serialize, Deserialize)]
struct KeyData {
    enc_key: String,
    mac_key: String,
}

#[derive(Serialize, Deserialize)]
struct SavedTokens {
    access_token: String,
    refresh_token: Option<String>,
    token_expiry: Option<i64>,
}

#[derive(Serialize, Deserialize, Default)]
struct SavedKeys {
    user_keys: Option<KeyData>,
    #[serde(default)]
    org_keys: HashMap<String, KeyData>,
}

fn keyring_entry(client_id: &str) -> Result<Entry> {
    #[cfg(not(test))]
    ensure_native_keyring_store()?;
    Ok(Entry::new("vaultwarden-cli", client_id)?)
}

fn keyring_entry_for_keys(client_id: &str) -> Result<Entry> {
    #[cfg(not(test))]
    ensure_native_keyring_store()?;
    Ok(Entry::new("vaultwarden-cli", &format!("{client_id}:keys"))?)
}

fn keyring_entry_for_tokens(client_id: &str) -> Result<Entry> {
    #[cfg(not(test))]
    ensure_native_keyring_store()?;
    Ok(Entry::new(
        "vaultwarden-cli",
        &format!("{client_id}:tokens"),
    )?)
}

#[cfg(not(test))]
fn ensure_native_keyring_store() -> Result<()> {
    if keyring_core::get_default_store().is_some() {
        return Ok(());
    }

    install_native_keyring_store()
}

#[cfg(not(test))]
fn install_native_keyring_store() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        keyring_core::set_default_store(dbus_secret_service_keyring_store::Store::new()?);
    }

    #[cfg(target_os = "macos")]
    {
        keyring_core::set_default_store(apple_native_keyring_store::keychain::Store::new()?);
    }

    #[cfg(target_os = "windows")]
    {
        keyring_core::set_default_store(windows_native_keyring_store::Store::new()?);
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        anyhow::bail!(
            "System keyring storage is not configured for this platform; \
             set {ALLOW_INSECURE_KEY_FILE_ENV}=true to use file fallback where available"
        );
    }

    Ok(())
}

fn optional_keyring_entry_for_delete(entry: Result<Entry>, label: &str) -> Result<Option<Entry>> {
    match entry {
        Ok(entry) => Ok(Some(entry)),
        Err(err) => {
            if err
                .downcast_ref::<KeyringError>()
                .is_some_and(|err| matches!(err, KeyringError::NoEntry))
            {
                Ok(None)
            } else {
                Err(err).with_context(|| format!("Failed to access {label} in system keyring"))
            }
        }
    }
}

fn delete_keyring_credential(entry: &Entry, label: &str) -> Result<()> {
    match entry.delete_credential() {
        Ok(()) | Err(KeyringError::NoEntry) => Ok(()),
        Err(err) => {
            Err(err).with_context(|| format!("Failed to delete {label} from system keyring"))
        }
    }
}

/// Store a client secret in the system keyring.
/// Store a client secret in the system keyring.
///
/// # Errors
///
/// Returns an error if the keyring entry cannot be created or the secret
/// cannot be stored.
pub fn store_client_secret(client_id: &str, secret: &str) -> Result<()> {
    keyring_entry(client_id)?.set_password(secret)?;
    Ok(())
}

/// Retrieve a client secret from the system keyring.
///
/// # Errors
///
/// Returns an error if the keyring entry cannot be created or the secret is
/// not found.
pub fn get_client_secret(client_id: &str) -> Result<String> {
    keyring_entry(client_id)?
        .get_password()
        .context("Client secret not found")
}

/// Delete a client secret from the system keyring.
///
/// # Errors
///
/// Returns an error if the keyring entry cannot be created or the secret
/// cannot be deleted.
pub fn delete_client_secret(client_id: &str) -> Result<()> {
    if let Some(entry) =
        optional_keyring_entry_for_delete(keyring_entry(client_id), "client secret")?
    {
        delete_keyring_credential(&entry, "client secret")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockKeyring {
        previous: Option<std::sync::Arc<keyring_core::CredentialStore>>,
    }

    impl MockKeyring {
        fn install() -> anyhow::Result<Self> {
            let previous = keyring_core::unset_default_store();
            keyring_core::set_default_store(anyhow::Context::context(
                keyring_core::mock::Store::new(),
                "unwrap",
            )?);
            Ok(Self { previous })
        }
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

    fn mock_entry(user: &str) -> anyhow::Result<Entry> {
        anyhow::Context::context(
            Entry::new("vaultwarden-cli", user),
            "mock keyring entry should be created",
        )
    }

    fn fail_next_keyring_call(entry: &Entry) -> anyhow::Result<()> {
        let mock = anyhow::Context::context(
            entry.as_any().downcast_ref::<keyring_core::mock::Cred>(),
            "entry should come from mock keyring",
        )?;
        mock.set_error(KeyringError::Invalid(
            "delete".to_string(),
            "simulated failure".to_string(),
        ));
        Ok(())
    }

    // Config state tests
    mod config_state_tests {
        use super::*;

        #[test]
        fn test_config_default() {
            let config = Config::default();

            assert!(config.server.is_none());
            assert!(config.client_id.is_none());
            assert!(config.email.is_none());
            assert!(config.access_token.is_none());
            assert!(config.refresh_token.is_none());
            assert!(config.token_expiry.is_none());
            assert!(config.encrypted_key.is_none());
            assert!(config.encrypted_private_key.is_none());
            assert!(config.kdf_iterations.is_none());
            assert!(config.org_keys.is_empty());
            assert!(config.crypto_keys.is_none());
            assert!(config.org_crypto_keys.is_empty());
        }

        #[test]
        fn test_is_logged_in_false_when_no_token() {
            let config = Config {
                server: Some("https://vault.example.com".to_string()),
                access_token: None,
                ..Default::default()
            };
            assert!(!config.is_logged_in());
        }

        #[test]
        fn test_is_logged_in_false_when_no_server() {
            let config = Config {
                server: None,
                access_token: Some("token".to_string()),
                ..Default::default()
            };
            assert!(!config.is_logged_in());
        }

        #[test]
        fn test_is_logged_in_true_when_both_present() {
            let config = Config {
                server: Some("https://vault.example.com".to_string()),
                access_token: Some("token".to_string()),
                ..Default::default()
            };
            assert!(config.is_logged_in());
        }

        #[test]
        fn test_is_unlocked_false_when_no_keys() {
            let config = Config::default();
            assert!(!config.is_unlocked());
        }

        #[test]
        fn test_is_unlocked_true_when_keys_present() {
            let config = Config {
                crypto_keys: Some(CryptoKeys::from_key_bytes([0u8; 32], [0u8; 32])),
                ..Default::default()
            };
            assert!(config.is_unlocked());
        }

        #[test]
        fn test_get_server() {
            let config = Config {
                server: Some("https://vault.example.com".to_string()),
                ..Default::default()
            };
            assert_eq!(config.get_server(), Some("https://vault.example.com"));
        }

        #[test]
        fn test_get_server_none() {
            let config = Config::default();
            assert_eq!(config.get_server(), None);
        }
    }

    // Warning capture lifecycle tests
    mod warn_capture_tests {
        use super::*;

        #[test]
        fn dropping_warn_capture_deactivates_global_capture() {
            let capture = capture_warnings();
            assert!(
                warn_capture_guard().is_some(),
                "capture_warnings must activate capture mode"
            );
            drop(capture);
            assert!(
                warn_capture_guard().is_none(),
                "dropping WarnCapture must clear the global capture buffer"
            );
        }
    }

    // Session lifecycle tests
    mod session_tests {
        use super::*;

        fn logged_out(config: Config) -> Session<LoggedOut> {
            Session {
                config,
                _state: std::marker::PhantomData,
            }
        }

        #[test]
        fn require_logged_in_accepts_both_token_and_server() -> anyhow::Result<()> {
            let session = logged_out(Config {
                access_token: Some("token".to_string()),
                server: Some("https://vault.example.com".to_string()),
                ..Default::default()
            });
            let locked = anyhow::Context::context(
                session.require_logged_in(),
                "token and server present should succeed",
            )?;
            assert_eq!(locked.access_token.as_deref(), Some("token"));
            assert_eq!(locked.server.as_deref(), Some("https://vault.example.com"));
            Ok(())
        }

        #[test]
        fn require_logged_in_rejects_token_without_server() -> anyhow::Result<()> {
            let session = logged_out(Config {
                access_token: Some("token".to_string()),
                server: None,
                ..Default::default()
            });
            let err = anyhow::Context::context(
                session.require_logged_in().err(),
                "token without server must be rejected",
            )?;
            assert!(
                err.to_string().contains("Not logged in"),
                "unexpected error: {err:#}"
            );
            Ok(())
        }

        #[test]
        fn require_logged_in_rejects_server_without_token() -> anyhow::Result<()> {
            let session = logged_out(Config {
                access_token: None,
                server: Some("https://vault.example.com".to_string()),
                ..Default::default()
            });
            let err = anyhow::Context::context(
                session.require_logged_in().err(),
                "server without token must be rejected",
            )?;
            assert!(
                err.to_string().contains("Not logged in"),
                "unexpected error: {err:#}"
            );
            Ok(())
        }

        #[test]
        fn require_unlocked_accepts_present_keys() -> anyhow::Result<()> {
            let session = logged_out(Config {
                crypto_keys: Some(CryptoKeys::from_key_bytes([1u8; 32], [2u8; 32])),
                ..Default::default()
            });
            let unlocked =
                anyhow::Context::context(session.require_unlocked(), "present keys should unlock")?;
            assert!(unlocked.crypto_keys.is_some());
            Ok(())
        }

        #[test]
        fn require_unlocked_rejects_server_without_token_as_not_logged_in() -> anyhow::Result<()> {
            let session = logged_out(Config {
                crypto_keys: None,
                access_token: None,
                server: Some("https://vault.example.com".to_string()),
                ..Default::default()
            });
            let err = anyhow::Context::context(
                session.require_unlocked().err(),
                "server without token must report not logged in",
            )?;
            assert!(
                err.to_string().contains("Not logged in"),
                "unexpected error: {err:#}"
            );
            Ok(())
        }

        #[test]
        fn require_unlocked_rejects_token_without_server_as_not_logged_in() -> anyhow::Result<()> {
            let session = logged_out(Config {
                crypto_keys: None,
                access_token: Some("token".to_string()),
                server: None,
                ..Default::default()
            });
            let err = anyhow::Context::context(
                session.require_unlocked().err(),
                "token without server must report not logged in",
            )?;
            assert!(
                err.to_string().contains("Not logged in"),
                "unexpected error: {err:#}"
            );
            Ok(())
        }

        #[test]
        fn require_unlocked_reports_locked_vault_when_logged_in_without_keys() -> anyhow::Result<()>
        {
            let session = logged_out(Config {
                crypto_keys: None,
                access_token: Some("token".to_string()),
                server: Some("https://vault.example.com".to_string()),
                ..Default::default()
            });
            let err = anyhow::Context::context(
                session.require_unlocked().err(),
                "logged-in session without keys must report locked",
            )?;
            assert!(
                err.to_string().contains("Vault is locked"),
                "unexpected error: {err:#}"
            );
            Ok(())
        }

        #[test]
        fn deref_exposes_inner_config_not_a_default() {
            let session = Session::<LoggedInLocked> {
                config: Config {
                    access_token: Some("deref-token".to_string()),
                    server: Some("https://vault.example.com".to_string()),
                    ..Default::default()
                },
                _state: std::marker::PhantomData,
            };
            assert_eq!(session.access_token.as_deref(), Some("deref-token"));
            assert_eq!(session.server.as_deref(), Some("https://vault.example.com"));
        }
    }

    // Client-secret keyring tests
    mod client_secret_tests {
        use super::*;

        #[test]
        fn store_and_get_client_secret_round_trip() -> anyhow::Result<()> {
            let _keyring_guard = crate::KEYRING_TEST_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _mock_keyring = MockKeyring::install()?;
            anyhow::Context::context(
                store_client_secret("client-secret-roundtrip", "stored-secret"),
                "storing a client secret should succeed",
            )?;
            assert_eq!(
                get_client_secret("client-secret-roundtrip")
                    .context("stored client secret should be retrievable")?,
                "stored-secret"
            );
            Ok(())
        }

        #[test]
        fn get_client_secret_reports_missing_entry() -> anyhow::Result<()> {
            let _keyring_guard = crate::KEYRING_TEST_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _mock_keyring = MockKeyring::install()?;
            let err = anyhow::Context::context(
                get_client_secret("client-secret-absent").err(),
                "missing client secret must be reported",
            )?;
            assert!(
                err.to_string().contains("Client secret not found"),
                "unexpected error: {err:#}"
            );
            Ok(())
        }
    }

    mod keyring_delete_tests {
        use super::*;

        #[test]
        fn delete_saved_keys_ignores_missing_keyring_entry() -> anyhow::Result<()> {
            let _keyring_guard = crate::KEYRING_TEST_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _mock_keyring = MockKeyring::install()?;
            let config = Config {
                client_id: Some("client-keys-missing".to_string()),
                ..Default::default()
            };

            anyhow::Context::context(
                config.delete_saved_keys(),
                "missing keyring keys should be idempotent",
            )?;
            Ok(())
        }

        #[test]
        fn delete_saved_keys_reports_keyring_delete_failure() -> anyhow::Result<()> {
            let _keyring_guard = crate::KEYRING_TEST_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _mock_keyring = MockKeyring::install()?;
            let entry = mock_entry("client-keys-fail:keys")?;
            anyhow::Context::context(entry.set_password("saved keys"), "unwrap")?;
            fail_next_keyring_call(&entry)?;

            let config = Config {
                client_id: Some("client-keys-fail".to_string()),
                ..Default::default()
            };

            let err = anyhow::Context::context(
                config.delete_saved_keys().err(),
                "keyring delete failure should be reported",
            )?;

            assert!(
                err.to_string()
                    .contains("Failed to delete saved vault keys from system keyring"),
                "unexpected error: {err:#}"
            );
            Ok(())
        }

        #[test]
        fn delete_saved_tokens_reports_keyring_delete_failure() -> anyhow::Result<()> {
            let _keyring_guard = crate::KEYRING_TEST_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _mock_keyring = MockKeyring::install()?;
            let entry = mock_entry("client-tokens-fail:tokens")?;
            anyhow::Context::context(entry.set_password("saved tokens"), "unwrap")?;
            fail_next_keyring_call(&entry)?;

            let config = Config {
                client_id: Some("client-tokens-fail".to_string()),
                ..Default::default()
            };

            let err = anyhow::Context::context(
                config.delete_saved_tokens().err(),
                "keyring token delete failure should be reported",
            )?;

            assert!(
                err.to_string()
                    .contains("Failed to delete saved tokens from system keyring"),
                "unexpected error: {err:#}"
            );
            Ok(())
        }

        #[test]
        fn delete_client_secret_ignores_missing_keyring_entry() -> anyhow::Result<()> {
            let _keyring_guard = crate::KEYRING_TEST_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _mock_keyring = MockKeyring::install()?;

            anyhow::Context::context(
                delete_client_secret("client-secret-missing"),
                "missing client secret should be idempotent",
            )?;
            Ok(())
        }

        #[test]
        fn delete_client_secret_reports_keyring_delete_failure() -> anyhow::Result<()> {
            let _keyring_guard = crate::KEYRING_TEST_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _mock_keyring = MockKeyring::install()?;
            let entry = mock_entry("client-secret-fail")?;
            anyhow::Context::context(entry.set_password("client secret"), "unwrap")?;
            fail_next_keyring_call(&entry)?;

            let err = anyhow::Context::context(
                delete_client_secret("client-secret-fail").err(),
                "client secret delete failure should be reported",
            )?;

            assert!(
                err.to_string()
                    .contains("Failed to delete client secret from system keyring"),
                "unexpected error: {err:#}"
            );
            Ok(())
        }
    }

    // Key retrieval tests
    mod key_retrieval_tests {
        use super::*;

        #[test]
        fn test_get_keys_for_cipher_user_keys() -> anyhow::Result<()> {
            let user_keys = CryptoKeys::from_key_bytes([1u8; 32], [2u8; 32]);

            let config = Config {
                crypto_keys: Some(user_keys.clone()),
                ..Default::default()
            };

            let keys = anyhow::Context::context(config.get_keys_for_cipher(None), "unwrap")?;
            assert_eq!(*keys.enc_key_bytes(), *user_keys.enc_key_bytes());
            Ok(())
        }

        #[test]
        fn test_get_keys_for_cipher_org_keys() -> anyhow::Result<()> {
            let user_keys = CryptoKeys::from_key_bytes([1u8; 32], [2u8; 32]);
            let org_keys = CryptoKeys::from_key_bytes([3u8; 32], [4u8; 32]);

            let mut config = Config {
                crypto_keys: Some(user_keys),
                ..Default::default()
            };
            config.org_crypto_keys.insert(
                OrgId::new("org-123".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                org_keys.clone(),
            );

            let keys =
                anyhow::Context::context(config.get_keys_for_cipher(Some("org-123")), "unwrap")?;
            assert_eq!(*keys.enc_key_bytes(), *org_keys.enc_key_bytes());
            Ok(())
        }

        #[test]
        fn test_get_keys_for_cipher_org_not_found() {
            let user_keys = CryptoKeys::from_key_bytes([1u8; 32], [2u8; 32]);

            let config = Config {
                crypto_keys: Some(user_keys),
                ..Default::default()
            };

            // Requesting keys for an org that doesn't exist
            let keys = config.get_keys_for_cipher(Some("nonexistent-org"));
            assert!(keys.is_none());
        }

        #[test]
        fn test_get_keys_for_cipher_no_keys() {
            let config = Config::default();
            assert!(config.get_keys_for_cipher(None).is_none());
        }
    }

    // Serialization tests
    mod serialization_tests {
        use super::*;

        #[test]
        fn test_config_serialization_excludes_crypto_keys() -> anyhow::Result<()> {
            let config = Config {
                server: Some("https://vault.example.com".to_string()),
                crypto_keys: Some(CryptoKeys::from_key_bytes([1u8; 32], [2u8; 32])),
                ..Default::default()
            };

            let json = anyhow::Context::context(serde_json::to_string(&config), "unwrap")?;

            // crypto_keys should not be in the serialized output (marked with skip)
            assert!(!json.contains("enc_key"));
            assert!(!json.contains("mac_key"));
            // But server should be there
            assert!(json.contains("vault.example.com"));

            Ok(())
        }

        #[test]
        fn test_config_deserialization() -> anyhow::Result<()> {
            // access_token, refresh_token, and token_expiry use
            // #[serde(skip_serializing, default)]: they are NOT written to
            // config.json but ARE read back from legacy configs that still
            // contain them.  This lets upgrade code detect and migrate old
            // tokens into keyring / tokens.json storage.
            let json = r#"{
            "server": "https://vault.example.com",
            "client_id": "user.client-123",
            "email": "user@example.com",
            "access_token": "test-token",
            "refresh_token": "test-refresh",
            "token_expiry": 1234567890,
            "kdf_iterations": 600000
        }"#;

            let config: Config = anyhow::Context::context(serde_json::from_str(json), "unwrap")?;
            assert_eq!(config.server, Some("https://vault.example.com".to_string()));
            assert_eq!(config.client_id, Some("user.client-123".to_string()));
            assert_eq!(config.email, Some("user@example.com".to_string()));
            assert_eq!(config.kdf_iterations.map(KdfIterations::get), Some(600_000));
            // Legacy token values present in JSON are deserialized so callers
            // can detect and migrate them into keyring / tokens.json.
            assert_eq!(config.access_token, Some("test-token".to_string()));
            assert_eq!(config.refresh_token, Some("test-refresh".to_string()));
            assert_eq!(config.token_expiry, Some(1_234_567_890));
            // Pure in-memory fields are never present in JSON.
            assert!(config.crypto_keys.is_none());
            Ok(())
        }

        #[test]
        fn test_config_deserialization_maps_zero_and_invalid_kdf_iterations_to_none()
        -> anyhow::Result<()> {
            for kdf_json in ["\"kdf_iterations\": 0", "\"kdf_iterations\": \"invalid\""] {
                let json = format!(r#"{{ "server": "https://vault.example.com", {kdf_json} }}"#);
                let config: Config =
                    anyhow::Context::context(serde_json::from_str(&json), "unwrap")?;
                assert_eq!(
                    config.kdf_iterations, None,
                    "expected kdf_iterations to fall back to None for {kdf_json}"
                );
            }

            // A valid value is still preserved through the same deserializer.
            let config: Config = anyhow::Context::context(
                serde_json::from_str(r#"{ "server": "x", "kdf_iterations": 600000 }"#),
                "unwrap",
            )?;
            assert_eq!(config.kdf_iterations.map(KdfIterations::get), Some(600_000));
            Ok(())
        }

        #[test]
        fn test_config_serialization_excludes_tokens() -> anyhow::Result<()> {
            // Tokens held in memory must NOT be written back to config.json;
            // they are persisted separately via keyring / tokens.json.
            let config = Config {
                server: Some("https://vault.example.com".to_string()),
                access_token: Some("secret-access".to_string()),
                refresh_token: Some("secret-refresh".to_string()),
                token_expiry: Some(9_999_999_999),
                ..Default::default()
            };

            let json = anyhow::Context::context(serde_json::to_string(&config), "unwrap")?;

            assert!(
                !json.contains("access_token"),
                "access_token must not appear in config.json"
            );
            assert!(
                !json.contains("refresh_token"),
                "refresh_token must not appear in config.json"
            );
            assert!(
                !json.contains("token_expiry"),
                "token_expiry must not appear in config.json"
            );
            assert!(
                !json.contains("secret-access"),
                "token value must not appear in config.json"
            );
            assert!(json.contains("vault.example.com"));
            Ok(())
        }

        #[test]
        fn test_config_with_org_keys() -> anyhow::Result<()> {
            let mut config = Config::default();
            config.org_keys.insert(
                OrgId::new("org-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                "encrypted-key-1".to_string(),
            );
            config.org_keys.insert(
                OrgId::new("org-2".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                "encrypted-key-2".to_string(),
            );

            let json = anyhow::Context::context(serde_json::to_string(&config), "unwrap")?;
            assert!(json.contains("org-1"));
            assert!(json.contains("encrypted-key-1"));

            let deserialized: Config =
                anyhow::Context::context(serde_json::from_str(&json), "unwrap")?;
            assert_eq!(deserialized.org_keys.len(), 2);
            assert_eq!(
                deserialized.org_keys.get("org-1"),
                Some(&"encrypted-key-1".to_string())
            );
            Ok(())
        }
    }

    // File I/O tests using tempdir
    // Note: These tests use direct file operations to avoid environment variable issues
    mod file_io_tests {
        use super::*;
        use std::fs;
        use tempfile::TempDir;

        #[test]
        fn test_config_dir_returns_path() {
            // Just verify it doesn't error
            let result = Config::config_dir();
            assert!(result.is_ok());
        }

        #[test]
        fn test_config_path_is_config_json() -> anyhow::Result<()> {
            let result = Config::config_path();
            assert!(result.is_ok());
            let path = anyhow::Context::context(result, "unwrap")?;
            assert!(path.ends_with("config.json"));
            Ok(())
        }

        #[test]
        fn test_keys_path_is_keys_json() -> anyhow::Result<()> {
            let result = Config::keys_path();
            assert!(result.is_ok());
            let path = anyhow::Context::context(result, "unwrap")?;
            assert!(path.ends_with("keys.json"));

            Ok(())
        }

        // Test direct serialization/deserialization without filesystem
        #[test]
        fn test_config_save_load_roundtrip() -> anyhow::Result<()> {
            let temp_dir = anyhow::Context::context(TempDir::new(), "unwrap")?;
            let config_path = temp_dir.path().join("config.json");

            let config = Config {
                server: Some("https://test.example.com".to_string()),
                client_id: Some("test-client".to_string()),
                email: Some("test@example.com".to_string()),
                access_token: Some("test-token".to_string()),
                kdf_iterations: KdfIterations::new(100_000),
                ..Default::default()
            };

            // Save manually to temp location
            let content =
                anyhow::Context::context(serde_json::to_string_pretty(&config), "unwrap")?;
            anyhow::Context::context(fs::write(&config_path, &content), "unwrap")?;

            // Load manually from temp location
            let loaded_content =
                anyhow::Context::context(fs::read_to_string(&config_path), "unwrap")?;
            let loaded: Config =
                anyhow::Context::context(serde_json::from_str(&loaded_content), "unwrap")?;

            assert_eq!(loaded.server, config.server);
            assert_eq!(loaded.client_id, config.client_id);
            assert_eq!(loaded.email, config.email);
            assert_eq!(loaded.kdf_iterations, config.kdf_iterations);
            Ok(())
        }

        #[test]
        fn test_keys_save_load_roundtrip() -> anyhow::Result<()> {
            let temp_dir = anyhow::Context::context(TempDir::new(), "unwrap")?;
            let keys_path = temp_dir.path().join("keys.json");

            let config = Config {
                crypto_keys: Some(CryptoKeys::from_key_bytes([0x42u8; 32], [0x43u8; 32])),
                ..Default::default()
            };

            // Manually save keys
            let user_keys = config.crypto_keys.as_ref().map(|keys| KeyData {
                enc_key: BASE64.encode(keys.enc_key_bytes()),
                mac_key: BASE64.encode(keys.mac_key_bytes()),
            });

            let saved = SavedKeys {
                user_keys,
                org_keys: HashMap::new(),
            };
            let content = anyhow::Context::context(serde_json::to_string(&saved), "unwrap")?;
            anyhow::Context::context(fs::write(&keys_path, &content), "unwrap")?;

            // Load keys back
            let loaded_content =
                anyhow::Context::context(fs::read_to_string(&keys_path), "unwrap")?;
            let loaded_saved: SavedKeys =
                anyhow::Context::context(serde_json::from_str(&loaded_content), "unwrap")?;

            let keys_data = anyhow::Context::context(loaded_saved.user_keys, "unwrap")?;
            let enc_key = anyhow::Context::context(BASE64.decode(&keys_data.enc_key), "unwrap")?;
            let mac_key = anyhow::Context::context(BASE64.decode(&keys_data.mac_key), "unwrap")?;

            assert_eq!(enc_key, vec![0x42u8; 32]);
            assert_eq!(mac_key, vec![0x43u8; 32]);
            Ok(())
        }

        #[test]
        fn test_org_keys_save_load_roundtrip() -> anyhow::Result<()> {
            let temp_dir = anyhow::Context::context(TempDir::new(), "unwrap")?;
            let keys_path = temp_dir.path().join("keys.json");

            let mut config = Config::default();
            config.org_crypto_keys.insert(
                OrgId::new("org-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                CryptoKeys::from_key_bytes([0x11u8; 32], [0x12u8; 32]),
            );
            config.org_crypto_keys.insert(
                OrgId::new("org-2".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                CryptoKeys::from_key_bytes([0x21u8; 32], [0x22u8; 32]),
            );

            // Manually save keys
            let org_keys: HashMap<String, KeyData> = config
                .org_crypto_keys
                .iter()
                .map(|(id, keys)| {
                    (
                        id.to_string(),
                        KeyData {
                            enc_key: BASE64.encode(keys.enc_key_bytes()),
                            mac_key: BASE64.encode(keys.mac_key_bytes()),
                        },
                    )
                })
                .collect();

            let saved = SavedKeys {
                user_keys: None,
                org_keys,
            };
            let content = anyhow::Context::context(serde_json::to_string(&saved), "unwrap")?;
            anyhow::Context::context(fs::write(&keys_path, &content), "unwrap")?;

            // Load keys back
            let loaded_content =
                anyhow::Context::context(fs::read_to_string(&keys_path), "unwrap")?;
            let loaded_saved: SavedKeys =
                anyhow::Context::context(serde_json::from_str(&loaded_content), "unwrap")?;

            assert_eq!(loaded_saved.org_keys.len(), 2);

            let org1_data = &loaded_saved.org_keys["org-1"];
            let org1_enc = anyhow::Context::context(BASE64.decode(&org1_data.enc_key), "unwrap")?;
            assert_eq!(org1_enc, vec![0x11u8; 32]);
            Ok(())
        }

        #[test]
        fn test_delete_keys_file() -> anyhow::Result<()> {
            let temp_dir = anyhow::Context::context(TempDir::new(), "unwrap")?;
            let keys_path = temp_dir.path().join("keys.json");

            // Create a file
            anyhow::Context::context(fs::write(&keys_path, "{}"), "unwrap")?;
            assert!(keys_path.exists());

            // Delete it
            anyhow::Context::context(fs::remove_file(&keys_path), "unwrap")?;
            assert!(!keys_path.exists());
            Ok(())
        }

        #[test]
        fn test_delete_nonexistent_keys_ok() -> anyhow::Result<()> {
            let temp_dir = anyhow::Context::context(TempDir::new(), "unwrap")?;
            let keys_path = temp_dir.path().join("nonexistent.json");

            // Should not panic when file doesn't exist
            if keys_path.exists() {
                anyhow::Context::context(fs::remove_file(&keys_path), "unwrap")?;
            }
            // No error expected
            Ok(())
        }

        #[test]
        fn test_clear_config_fields() -> anyhow::Result<()> {
            let mut config = Config {
                server: Some("https://test.example.com".to_string()),
                client_id: Some("test-client".to_string()),
                access_token: Some("test-token".to_string()),
                refresh_token: Some("refresh-token".to_string()),
                token_expiry: Some(1_234_567_890),
                encrypted_key: Some("encrypted-key".to_string()),
                encrypted_private_key: Some("private-key".to_string()),
                crypto_keys: Some(CryptoKeys::from_key_bytes([0u8; 32], [0u8; 32])),
                ..Default::default()
            };
            config.org_keys.insert(
                OrgId::new("org-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                "key".to_string(),
            );
            config.org_crypto_keys.insert(
                OrgId::new("org-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
                CryptoKeys::from_key_bytes([0u8; 32], [0u8; 32]),
            );

            // Manually clear fields (simulating clear() behavior without file ops)
            config.access_token = None;
            config.refresh_token = None;
            config.token_expiry = None;
            config.crypto_keys = None;
            config.encrypted_key = None;
            config.encrypted_private_key = None;
            config.org_keys.clear();
            config.org_crypto_keys.clear();

            // These should be cleared
            assert!(config.access_token.is_none());
            assert!(config.refresh_token.is_none());
            assert!(config.token_expiry.is_none());
            assert!(config.crypto_keys.is_none());
            assert!(config.encrypted_key.is_none());
            assert!(config.encrypted_private_key.is_none());
            assert!(config.org_keys.is_empty());
            assert!(config.org_crypto_keys.is_empty());

            // Server and client_id should remain (for re-login)
            assert!(config.server.is_some());
            assert!(config.client_id.is_some());
            Ok(())
        }

        #[test]
        fn test_load_empty_keys_file() -> anyhow::Result<()> {
            let temp_dir = anyhow::Context::context(TempDir::new(), "unwrap")?;
            let keys_path = temp_dir.path().join("keys.json");

            // Write empty saved keys structure
            let saved = SavedKeys::default();
            let content = anyhow::Context::context(serde_json::to_string(&saved), "unwrap")?;
            anyhow::Context::context(fs::write(&keys_path, &content), "unwrap")?;

            // Load it back
            let loaded_content =
                anyhow::Context::context(fs::read_to_string(&keys_path), "unwrap")?;
            let loaded: SavedKeys =
                anyhow::Context::context(serde_json::from_str(&loaded_content), "unwrap")?;

            assert!(loaded.user_keys.is_none());
            assert!(loaded.org_keys.is_empty());
            Ok(())
        }

        #[cfg(unix)]
        #[test]
        fn test_write_secure_never_writes_through_symlink() -> anyhow::Result<()> {
            use std::os::unix::fs::symlink;

            let temp_dir = anyhow::Context::context(TempDir::new(), "unwrap")?;
            let target_path = temp_dir.path().join("target.json");
            let link_path = temp_dir.path().join("config.json");

            // Target holds original content; a symlink sits where write_secure writes.
            anyhow::Context::context(fs::write(&target_path, "original"), "unwrap")?;
            anyhow::Context::context(symlink(&target_path, &link_path), "unwrap")?;

            anyhow::Context::context(write_secure(&link_path, b"malicious-overwrite"), "unwrap")?;

            // write_secure must never write THROUGH the symlink: the linked-to
            // target is untouched. The atomic temp-file+rename replaces the
            // symlink entry itself with a regular file holding the new content.
            assert_eq!(
                fs::read_to_string(&target_path).context("unwrap")?,
                "original"
            );
            assert_eq!(
                fs::read_to_string(&link_path).context("unwrap")?,
                "malicious-overwrite"
            );
            // The link has been replaced by a regular file (not followed).
            assert!(
                fs::symlink_metadata(&link_path)
                    .context("unwrap")?
                    .file_type()
                    .is_file()
            );
            Ok(())
        }

        #[cfg(unix)]
        #[test]
        fn test_write_secure_uses_atomic_temp_file_rename() -> anyhow::Result<()> {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};

            let temp_dir = anyhow::Context::context(TempDir::new(), "unwrap")?;
            let path = temp_dir.path().join("config.json");

            // First write establishes an inode; the second must replace it via
            // temp-file+rename (a brand-new inode), not truncate in place (which
            // would keep the same inode).
            anyhow::Context::context(write_secure(&path, b"first"), "unwrap")?;
            let original_ino = anyhow::Context::context(fs::metadata(&path), "unwrap")?.ino();

            anyhow::Context::context(write_secure(&path, b"second"), "unwrap")?;

            // Content is complete and correct.
            assert_eq!(fs::read_to_string(&path).context("unwrap")?, "second");
            // Atomic rename replaced the file with a new inode.
            let new_ino = anyhow::Context::context(fs::metadata(&path), "unwrap")?.ino();
            assert_ne!(
                new_ino, original_ino,
                "write_secure must rename a new temp file over the target, not truncate in place"
            );
            // No temp-file litter remains in the directory.
            let leftover: Vec<_> =
                anyhow::Context::context(fs::read_dir(temp_dir.path()), "unwrap")?
                    .filter_map(Result::ok)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| n.contains(".tmp"))
                    .collect();
            assert!(
                leftover.is_empty(),
                "temp files should be renamed away, found {leftover:?}"
            );
            // Permissions are exactly owner-only 0o600.
            assert_eq!(
                fs::metadata(&path).context("unwrap")?.permissions().mode() & 0o777,
                0o600
            );
            Ok(())
        }

        #[cfg(unix)]
        #[test]
        fn test_write_secure_cleans_temp_file_and_reports_first_error() -> anyhow::Result<()> {
            let temp_dir = anyhow::Context::context(TempDir::new(), "unwrap")?;
            let target_dir = temp_dir.path().join("target-dir");
            anyhow::Context::context(fs::create_dir(&target_dir), "unwrap")?;

            let err = anyhow::Context::context(
                write_secure(&target_dir, b"content").err(),
                "renaming a temp file onto a directory must fail",
            )?;
            let message = err.to_string();

            // The failure is a rename error, not an exhausted retry loop: only
            // an AlreadyExists collision is retried.
            assert!(
                message.contains("Failed to rename onto"),
                "unexpected error: {message}"
            );
            assert!(
                !message.contains("Failed to create unique temporary file"),
                "a non-AlreadyExists error must not be retried 100 times: {message}"
            );
            // The failed attempt must remove its temp file, leaving no litter.
            let leftover: Vec<_> =
                anyhow::Context::context(fs::read_dir(temp_dir.path()), "unwrap")?
                    .filter_map(Result::ok)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| n.contains(".tmp"))
                    .collect();
            assert!(
                leftover.is_empty(),
                "failed writes must remove the temp file, found {leftover:?}"
            );
            Ok(())
        }
    }
}
