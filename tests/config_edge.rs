pub mod support;

use anyhow::Context;
use support::{
    TestContext, allow_insecure_key_file_fallback, env_lock, mock_keyring, unavailable_keyring,
};
use vaultwarden_cli::config::{self, Config, KeyPersistenceOutcome};
use vaultwarden_cli::crypto::CryptoKeys;
use vaultwarden_cli::models::OrgId;

fn fail_keyring_password(entry: &keyring_core::Entry) -> anyhow::Result<()> {
    let mock = anyhow::Context::context(
        entry.as_any().downcast_ref::<keyring_core::mock::Cred>(),
        "entry should come from mock keyring",
    )?;
    mock.set_error(keyring_core::Error::Invalid(
        "get_password".to_string(),
        "simulated read failure".to_string(),
    ));
    Ok(())
}

struct RestoreDefaultStore(Option<std::sync::Arc<keyring_core::CredentialStore>>);

impl Drop for RestoreDefaultStore {
    fn drop(&mut self) {
        if let Some(previous) = self.0.take() {
            keyring_core::set_default_store(previous);
        } else {
            keyring_core::unset_default_store();
        }
    }
}

#[test]
fn config_load_fails_for_invalid_config_json() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    anyhow::Context::context(ctx.write_raw_config("{not-json"), "unwrap")?;

    let err = anyhow::Context::context(ctx.load_config().err(), "config load should fail")?;

    assert!(err.to_string().contains("Failed to parse config"));
    Ok(())
}

#[test]
fn config_load_ignores_invalid_saved_keys_json() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    anyhow::Context::context(
        ctx.write_raw_config(
            r#"{
        "server": "https://vault.example.com"
    }"#,
        ),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_raw_keys("{not-json"), "unwrap")?;

    let config = anyhow::Context::context(ctx.load_config(), "config load should continue")?;

    assert_eq!(config.server.as_deref(), Some("https://vault.example.com"));
    assert!(config.crypto_keys.is_none());
    assert!(config.org_crypto_keys.is_empty());
    Ok(())
}

#[test]
fn config_load_ignores_invalid_saved_key_base64() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    anyhow::Context::context(
        ctx.write_raw_config(
            r#"{
        "server": "https://vault.example.com"
    }"#,
        ),
        "unwrap",
    )?;
    anyhow::Context::context(
        ctx.write_raw_keys(
            r#"{
        "user_keys": {
            "enc_key": "%%%not-base64%%%",
            "mac_key": "%%%not-base64%%%"
        },
        "org_keys": {}
    }"#,
        ),
        "unwrap",
    )?;

    let config = anyhow::Context::context(ctx.load_config(), "config load should continue")?;

    assert_eq!(config.server.as_deref(), Some("https://vault.example.com"));
    assert!(config.crypto_keys.is_none());
    assert!(config.org_crypto_keys.is_empty());
    Ok(())
}

#[test]
fn config_save_keys_recreates_missing_config_dir() -> anyhow::Result<()> {
    let _guard = env_lock();
    let _allow_key_file = allow_insecure_key_file_fallback();
    let ctx = TestContext::new()?;

    let config = ctx.scoped_config(Config {
        crypto_keys: Some(CryptoKeys::from_key_bytes([7u8; 32], [9u8; 32])),
        ..Default::default()
    });

    anyhow::Context::context(
        config.save_keys(),
        "save_keys should recreate the missing config dir and succeed",
    )?;

    assert!(
        ctx.keys_path().exists(),
        "keys.json should be written after the config dir is recreated"
    );
    Ok(())
}

#[test]
fn config_save_keys_warns_when_client_id_is_none() -> anyhow::Result<()> {
    let _guard = env_lock();
    let _unavailable_keyring = unavailable_keyring();
    let _allow_key_file = allow_insecure_key_file_fallback();
    let ctx = TestContext::new()?;

    // Create the config directory so the file fallback can succeed —
    // we want to verify the *warning*, not the file-write failure.
    ctx.create_config_dir()?;

    let config = ctx.scoped_config(Config {
        // client_id deliberately absent: no keyring account can be formed
        crypto_keys: Some(CryptoKeys::from_key_bytes([7u8; 32], [9u8; 32])),
        ..Default::default()
    });

    let capture = config::capture_warnings();
    anyhow::Context::context(
        config.save_keys(),
        "save_keys should succeed via file fallback",
    )?;
    let warnings = capture.drain();

    assert!(
        warnings
            .iter()
            .any(|w| w.contains("client_id") && w.contains("not set")),
        "expected a warning about missing client_id, got: {warnings:?}"
    );
    // The explicit unsafe fallback path must also be mentioned.
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("VAULTWARDEN_ALLOW_INSECURE_KEY_FILE")),
        "expected a warning mentioning the insecure key-file opt-in, got: {warnings:?}"
    );
    Ok(())
}

#[test]
fn warning_capture_drain_clears_messages_and_drop_restores_stderr_mode() -> anyhow::Result<()> {
    let _guard = env_lock();
    let _unavailable_keyring = unavailable_keyring();
    let ctx = TestContext::new()?;
    ctx.create_config_dir()?;

    let config = ctx.scoped_config(Config {
        crypto_keys: Some(CryptoKeys::from_key_bytes([7u8; 32], [9u8; 32])),
        ..Default::default()
    });

    let capture = config::capture_warnings();
    anyhow::Context::context(
        config.save_keys(),
        "save_keys should succeed without persistence",
    )?;
    let warnings = capture.drain();
    assert!(
        warnings.iter().any(|warning| warning.contains("client_id")),
        "expected missing client_id warning, got: {warnings:?}"
    );
    assert!(
        capture.drain().is_empty(),
        "drain should clear captured warnings"
    );
    drop(capture);

    anyhow::Context::context(
        config.save_keys(),
        "save_keys should use stderr after capture drops",
    )?;
    let next_capture = config::capture_warnings();
    assert!(
        next_capture.drain().is_empty(),
        "warnings emitted after drop should not remain captured"
    );
    Ok(())
}

#[test]
fn scoped_config_dir_override_cleans_up_static_paths_and_lock_path() -> anyhow::Result<()> {
    let _guard = env_lock();
    let override_ctx = TestContext::new()?;
    let env_ctx = TestContext::new()?;
    env_ctx.set_process_env()?;

    {
        let _override = Config::scoped_config_dir_override_for_thread(override_ctx.config_dir());
        assert_eq!(
            Config::config_path().context("unwrap")?,
            override_ctx.config_path()
        );
        assert_eq!(
            Config::keys_path().context("unwrap")?,
            override_ctx.keys_path()
        );
        assert_eq!(
            Config::tokens_path().context("unwrap")?,
            override_ctx.tokens_path()
        );
        assert_eq!(
            Config::token_refresh_lock_path().context("unwrap")?,
            override_ctx.config_dir().join("token-refresh.lock")
        );
    }

    assert_eq!(
        Config::config_path().context("unwrap")?,
        env_ctx.config_path()
    );
    assert_eq!(
        Config::token_refresh_lock_path().context("unwrap")?,
        env_ctx.config_dir().join("token-refresh.lock")
    );
    Ok(())
}

#[test]
fn config_save_keys_defaults_to_no_persist_without_keyring() -> anyhow::Result<()> {
    let _guard = env_lock();
    let _deny_key_file = support::ScopedEnvVar::set("VAULTWARDEN_ALLOW_INSECURE_KEY_FILE", "false");
    let _unavailable_keyring = unavailable_keyring();
    let ctx = TestContext::new()?;
    ctx.create_config_dir()?;

    let config = ctx.scoped_config(Config {
        crypto_keys: Some(CryptoKeys::from_key_bytes([7u8; 32], [9u8; 32])),
        ..Default::default()
    });

    let capture = config::capture_warnings();
    let outcome = anyhow::Context::context(
        config.save_keys(),
        "no-persist key fallback should not fail",
    )?;
    assert_eq!(outcome, KeyPersistenceOutcome::NotPersisted);
    let warnings = capture.drain();

    assert!(
        !ctx.keys_path().exists(),
        "keys.json should not be written unless insecure file fallback is explicit"
    );
    assert!(
        warnings.iter().any(|w| w.contains("not persisted")),
        "expected no-persist warning, got: {warnings:?}"
    );
    Ok(())
}

#[test]
fn config_save_keys_removes_stale_legacy_file_after_keyring_success() -> anyhow::Result<()> {
    let _guard = env_lock();
    let _mock_keyring = mock_keyring()?;
    let ctx = TestContext::new()?;
    anyhow::Context::context(ctx.write_raw_keys(r#"{"stale":true}"#), "unwrap")?;

    let config = ctx.scoped_config(Config {
        client_id: Some("client-id".to_string()),
        crypto_keys: Some(CryptoKeys::from_key_bytes([7u8; 32], [9u8; 32])),
        ..Default::default()
    });

    let outcome = anyhow::Context::context(config.save_keys(), "keys should save to mock keyring")?;

    assert_eq!(outcome, KeyPersistenceOutcome::SystemKeyring);
    assert!(
        !ctx.keys_path().exists(),
        "stale legacy keys.json should be removed after keyring save"
    );
    Ok(())
}

#[test]
fn config_save_keys_removes_stale_legacy_file_when_no_persist_is_required() -> anyhow::Result<()> {
    let _guard = env_lock();
    let _unavailable_keyring = unavailable_keyring();
    let _disallow_key_file =
        support::ScopedEnvVar::set("VAULTWARDEN_ALLOW_INSECURE_KEY_FILE", "false");
    let ctx = TestContext::new()?;
    anyhow::Context::context(ctx.write_raw_keys(r#"{"stale":true}"#), "unwrap")?;

    let config = ctx.scoped_config(Config {
        client_id: Some("client-id".to_string()),
        crypto_keys: Some(CryptoKeys::from_key_bytes([7u8; 32], [9u8; 32])),
        ..Default::default()
    });

    let capture = config::capture_warnings();
    let outcome =
        anyhow::Context::context(config.save_keys(), "no-persist fallback should not fail")?;
    let warnings = capture.drain();

    assert_eq!(outcome, KeyPersistenceOutcome::NotPersisted);
    assert!(
        !ctx.keys_path().exists(),
        "stale legacy keys.json should be removed when key persistence is disabled"
    );
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("not persisted")),
        "expected no-persist warning, got: {warnings:?}"
    );
    Ok(())
}

#[test]
fn config_load_saved_keys_removes_legacy_file_unless_insecure_fallback_is_allowed()
-> anyhow::Result<()> {
    let _guard = env_lock();
    let _unavailable_keyring = unavailable_keyring();
    let _disallow_key_file =
        support::ScopedEnvVar::set("VAULTWARDEN_ALLOW_INSECURE_KEY_FILE", "false");
    let ctx = TestContext::new()?;
    anyhow::Context::context(
        ctx.write_saved_user_keys(&CryptoKeys::from_key_bytes([1u8; 32], [2u8; 32])),
        "unwrap",
    )?;

    let mut config = ctx.scoped_config(Config {
        client_id: Some("client-id".to_string()),
        ..Default::default()
    });
    let capture = config::capture_warnings();
    anyhow::Context::context(
        config.load_saved_keys(),
        "legacy file should be ignored and removed",
    )?;
    let warnings = capture.drain();

    assert!(config.crypto_keys.is_none());
    assert!(
        !ctx.keys_path().exists(),
        "legacy keys.json should be removed unless explicitly allowed"
    );
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("Ignored and removed legacy plaintext keys.json")),
        "expected legacy removal warning, got: {warnings:?}"
    );
    Ok(())
}

#[test]
fn config_load_saved_keys_accepts_legacy_file_when_insecure_fallback_is_allowed()
-> anyhow::Result<()> {
    let _guard = env_lock();
    let _unavailable_keyring = unavailable_keyring();
    let _allow_key_file = allow_insecure_key_file_fallback();
    let ctx = TestContext::new()?;
    anyhow::Context::context(
        ctx.write_saved_user_keys(&CryptoKeys::from_key_bytes([1u8; 32], [2u8; 32])),
        "unwrap",
    )?;

    let mut config = ctx.scoped_config(Config {
        client_id: Some("client-id".to_string()),
        ..Default::default()
    });
    anyhow::Context::context(
        config.load_saved_keys(),
        "legacy file should load when explicitly allowed",
    )?;

    let keys = anyhow::Context::context(config.crypto_keys, "legacy user keys should load")?;
    assert_eq!(*keys.enc_key_bytes(), [1u8; 32]);
    assert_eq!(*keys.mac_key_bytes(), [2u8; 32]);
    assert!(
        ctx.keys_path().exists(),
        "allowed legacy keys.json should remain in place"
    );
    Ok(())
}

#[test]
fn config_save_keys_round_trips_when_config_dir_exists() -> anyhow::Result<()> {
    let _guard = env_lock();
    let _unavailable_keyring = unavailable_keyring();
    let _allow_key_file = allow_insecure_key_file_fallback();
    let ctx = TestContext::new()?;

    let mut config = ctx.scoped_config(Config {
        server: Some("https://vault.example.com".to_string()),
        access_token: Some("token".to_string()),
        crypto_keys: Some(CryptoKeys::from_key_bytes([1u8; 32], [2u8; 32])),
        ..Default::default()
    });
    config.org_crypto_keys.insert(
        OrgId::new("org-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
        CryptoKeys::from_key_bytes([3u8; 32], [4u8; 32]),
    );

    anyhow::Context::context(config.save(), "unwrap")?;
    let outcome = anyhow::Context::context(config.save_keys(), "unwrap")?;
    assert_eq!(outcome, KeyPersistenceOutcome::LegacyKeyFile);

    let loaded = anyhow::Context::context(ctx.load_config(), "unwrap")?;

    let user_keys = anyhow::Context::context(loaded.crypto_keys, "user keys should load")?;
    assert_eq!(*user_keys.enc_key_bytes(), [1u8; 32]);
    assert_eq!(*user_keys.mac_key_bytes(), [2u8; 32]);

    let org_keys =
        anyhow::Context::context(loaded.org_crypto_keys.get("org-1"), "org keys should load")?;
    assert_eq!(*org_keys.enc_key_bytes(), [3u8; 32]);
    assert_eq!(*org_keys.mac_key_bytes(), [4u8; 32]);
    Ok(())
}

#[test]
fn config_clear_removes_account_metadata_runtime_state_and_saved_keys() -> anyhow::Result<()> {
    let _guard = env_lock();
    let _unavailable_keyring = unavailable_keyring();
    let _allow_key_file = allow_insecure_key_file_fallback();
    let ctx = TestContext::new()?;

    let mut config = ctx.scoped_config(Config {
        server: Some("https://vault.example.com".to_string()),
        client_id: Some("client-id".to_string()),
        email: Some("user@example.com".to_string()),
        access_token: Some("token".to_string()),
        refresh_token: Some("refresh-token".to_string()),
        token_expiry: Some(12345),
        encrypted_key: Some("encrypted-key".to_string()),
        encrypted_private_key: Some("encrypted-private-key".to_string()),
        crypto_keys: Some(CryptoKeys::from_key_bytes([1u8; 32], [2u8; 32])),
        ..Default::default()
    });
    config.org_keys.insert(
        OrgId::new("org-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
        "encrypted-org-key".to_string(),
    );
    config.org_crypto_keys.insert(
        OrgId::new("org-1".to_string()).map_err(|e| anyhow::anyhow!("{e}"))?,
        CryptoKeys::from_key_bytes([3u8; 32], [4u8; 32]),
    );

    anyhow::Context::context(config.save(), "unwrap")?;
    anyhow::Context::context(config.save_keys(), "unwrap")?;
    assert!(ctx.keys_path().exists());

    let _mock_keyring = mock_keyring()?;
    anyhow::Context::context(config.clear(), "unwrap")?;

    assert!(!ctx.keys_path().exists());

    let loaded = anyhow::Context::context(ctx.load_config(), "unwrap")?;
    assert!(loaded.server.is_none());
    assert!(loaded.client_id.is_none());
    assert!(loaded.email.is_none());
    assert!(loaded.access_token.is_none());
    assert!(loaded.refresh_token.is_none());
    assert!(loaded.token_expiry.is_none());
    assert!(loaded.encrypted_key.is_none());
    assert!(loaded.encrypted_private_key.is_none());
    assert!(loaded.crypto_keys.is_none());
    assert!(loaded.org_keys.is_empty());
    assert!(loaded.org_crypto_keys.is_empty());
    Ok(())
}

// ── Token storage tests ──────────────────────────────────────────────────────

#[test]
fn config_tokens_not_present_in_config_json_after_save() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;

    let config = ctx.scoped_config(Config {
        server: Some("https://vault.example.com".to_string()),
        access_token: Some("secret-token-abc".to_string()),
        refresh_token: Some("refresh-token-xyz".to_string()),
        token_expiry: Some(9_999_999_999),
        ..Default::default()
    });
    anyhow::Context::context(config.save(), "unwrap")?;

    let raw = anyhow::Context::context(std::fs::read_to_string(ctx.config_path()), "unwrap")?;
    assert!(
        !raw.contains("secret-token-abc"),
        "access_token must not appear in config.json: {raw}"
    );
    assert!(
        !raw.contains("refresh-token-xyz"),
        "refresh_token must not appear in config.json: {raw}"
    );
    assert!(
        !raw.contains("9999999999"),
        "token_expiry must not appear in config.json: {raw}"
    );
    Ok(())
}

#[test]
fn config_save_load_round_trips_tokens() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;

    let config = ctx.scoped_config(Config {
        server: Some("https://vault.example.com".to_string()),
        access_token: Some("round-trip-token".to_string()),
        refresh_token: Some("round-trip-refresh".to_string()),
        token_expiry: Some(1_234_567_890),
        ..Default::default()
    });
    // save() calls save_tokens() internally; with client_id=None it falls back
    // to tokens.json (same as save_keys falls back to keys.json).
    anyhow::Context::context(config.save(), "unwrap")?;

    let loaded = anyhow::Context::context(ctx.load_config(), "unwrap")?;
    assert_eq!(
        loaded.access_token.as_deref(),
        Some("round-trip-token"),
        "access_token should survive save/load"
    );
    assert_eq!(
        loaded.refresh_token.as_deref(),
        Some("round-trip-refresh"),
        "refresh_token should survive save/load"
    );
    assert_eq!(
        loaded.token_expiry,
        Some(1_234_567_890),
        "token_expiry should survive save/load"
    );
    Ok(())
}

#[test]
fn config_save_tokens_noops_when_access_token_is_absent() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;

    let config = ctx.scoped_config(Config {
        refresh_token: Some("refresh-without-access".to_string()),
        token_expiry: Some(1_234),
        ..Default::default()
    });

    anyhow::Context::context(
        config.save_tokens(),
        "save_tokens should no-op without an access token",
    )?;

    assert!(
        !ctx.tokens_path().exists(),
        "tokens.json should not be created when there is no access token"
    );
    Ok(())
}

#[test]
fn config_save_tokens_recreates_missing_config_dir() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;

    let config = ctx.scoped_config(Config {
        access_token: Some("token".to_string()),
        ..Default::default()
    });

    anyhow::Context::context(
        config.save_tokens(),
        "save_tokens should recreate the missing config dir and succeed",
    )?;

    assert!(
        ctx.tokens_path().exists(),
        "tokens.json should be written after the config dir is recreated"
    );
    Ok(())
}

#[test]
fn config_load_ignores_invalid_saved_tokens_json() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    anyhow::Context::context(
        ctx.write_raw_config(
            r#"{
        "server": "https://vault.example.com"
    }"#,
        ),
        "unwrap",
    )?;
    anyhow::Context::context(std::fs::write(ctx.tokens_path(), "{not-json"), "unwrap")?;

    let config = anyhow::Context::context(ctx.load_config(), "config load should continue")?;

    assert_eq!(config.server.as_deref(), Some("https://vault.example.com"));
    assert!(config.access_token.is_none());
    assert!(config.refresh_token.is_none());
    assert!(config.token_expiry.is_none());
    Ok(())
}

#[test]
fn config_load_saved_tokens_reports_malformed_file() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    ctx.create_config_dir()?;
    anyhow::Context::context(std::fs::write(ctx.tokens_path(), "{not-json"), "unwrap")?;

    let mut config = Config::default().with_config_dir(ctx.config_dir());
    let err = anyhow::Context::context(
        config.load_saved_tokens().err(),
        "direct token load should report malformed persisted state",
    )?;

    assert!(err.to_string().contains("line 1 column"));
    Ok(())
}

#[test]
fn config_load_surfaces_corrupt_keyring_keys_instead_of_silently_locking() -> anyhow::Result<()> {
    let _guard = env_lock();
    let _mock_keyring = mock_keyring()?;
    let ctx = TestContext::new()?;

    let config = ctx.scoped_config(Config {
        server: Some("https://vault.example.com".to_string()),
        client_id: Some("client-corrupt-keys".to_string()),
        crypto_keys: Some(CryptoKeys::from_key_bytes([1u8; 32], [2u8; 32])),
        ..Default::default()
    });
    // config.json must exist for load_from_dir to attempt keyring load.
    anyhow::Context::context(ctx.write_config(&config), "write config")?;
    // Successful write into the (mock) system keyring.
    assert_eq!(
        config
            .save_keys()
            .context("save_keys should persist to the keyring")?,
        KeyPersistenceOutcome::SystemKeyring
    );

    // Corrupt the keyring entry after the successful write.
    anyhow::Context::context(
        anyhow::Context::context(
            keyring_core::Entry::new("vaultwarden-cli", "client-corrupt-keys:keys"),
            "mock keyring entry",
        )?
        .set_password("{not-json"),
        "corrupt the keyring entry",
    )?;

    let capture = config::capture_warnings();
    let loaded = anyhow::Context::context(ctx.load_config(), "config load should continue")?;
    let warnings = capture.drain();

    // The persistence problem must be surfaced, not silently masked as locked.
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("corrupt") && w.contains("saved keys")),
        "expected a warning about corrupt saved keys, got: {warnings:?}"
    );
    assert!(
        loaded.crypto_keys.is_none(),
        "corrupt keyring keys must not load into the vault"
    );
    assert!(!loaded.is_unlocked(), "vault must remain locked");
    Ok(())
}

#[test]
fn config_load_surfaces_corrupt_keyring_tokens_instead_of_silently_reauthenticating()
-> anyhow::Result<()> {
    let _guard = env_lock();
    let _mock_keyring = mock_keyring()?;
    let ctx = TestContext::new()?;

    let config = ctx.scoped_config(Config {
        server: Some("https://vault.example.com".to_string()),
        client_id: Some("client-corrupt-tokens".to_string()),
        access_token: Some("token".to_string()),
        refresh_token: Some("refresh".to_string()),
        ..Default::default()
    });
    // config.json must exist for load_from_dir to attempt keyring load.
    anyhow::Context::context(ctx.write_config(&config), "write config")?;
    // Successful write into the (mock) system keyring.
    anyhow::Context::context(
        config.save_tokens(),
        "save_tokens should persist to the keyring",
    )?;

    // Corrupt the keyring entry after the successful write.
    anyhow::Context::context(
        anyhow::Context::context(
            keyring_core::Entry::new("vaultwarden-cli", "client-corrupt-tokens:tokens"),
            "mock keyring entry",
        )?
        .set_password("{not-json"),
        "corrupt the keyring entry",
    )?;

    let capture = config::capture_warnings();
    let loaded = anyhow::Context::context(ctx.load_config(), "config load should continue")?;
    let warnings = capture.drain();

    // The persistence problem must be surfaced rather than silently
    // re-authenticating with missing tokens.
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("corrupt") && w.contains("saved tokens")),
        "expected a warning about corrupt saved tokens, got: {warnings:?}"
    );
    assert!(
        loaded.access_token.is_none() && loaded.refresh_token.is_none(),
        "corrupt keyring tokens must not load"
    );
    Ok(())
}

#[test]
fn config_load_saved_keys_surfaces_keyring_read_failure_unless_insecure_fallback_is_allowed()
-> anyhow::Result<()> {
    let _guard = env_lock();
    let _mock_keyring = mock_keyring()?;
    let _deny_key_file = support::ScopedEnvVar::set("VAULTWARDEN_ALLOW_INSECURE_KEY_FILE", "false");
    let ctx = TestContext::new()?;
    ctx.create_config_dir()?;

    let entry = anyhow::Context::context(
        keyring_core::Entry::new("vaultwarden-cli", "client-readerr:keys"),
        "mock keyring entry",
    )?;
    fail_keyring_password(&entry)?;

    let mut config = ctx.scoped_config(Config {
        client_id: Some("client-readerr".to_string()),
        ..Default::default()
    });
    let err = anyhow::Context::context(
        config.load_saved_keys().err(),
        "an unreadable keyring entry must surface instead of falling back",
    )?;

    assert!(
        err.to_string()
            .contains("Failed to load saved keys from system keyring"),
        "unexpected error: {err:#}"
    );
    Ok(())
}

#[test]
fn config_load_saved_keys_falls_back_to_legacy_file_when_keyring_read_fails_and_fallback_is_allowed()
-> anyhow::Result<()> {
    let _guard = env_lock();
    let _mock_keyring = mock_keyring()?;
    let _allow_key_file = allow_insecure_key_file_fallback();
    let ctx = TestContext::new()?;
    let expected = CryptoKeys::from_key_bytes([1u8; 32], [2u8; 32]);
    anyhow::Context::context(ctx.write_saved_user_keys(&expected), "unwrap")?;

    let entry = anyhow::Context::context(
        keyring_core::Entry::new("vaultwarden-cli", "client-readok:keys"),
        "mock keyring entry",
    )?;
    fail_keyring_password(&entry)?;

    let mut config = ctx.scoped_config(Config {
        client_id: Some("client-readok".to_string()),
        ..Default::default()
    });
    anyhow::Context::context(
        config.load_saved_keys(),
        "an explicitly allowed insecure fallback should load the legacy file",
    )?;

    let loaded = anyhow::Context::context(config.crypto_keys, "legacy keys should load")?;
    assert_eq!(*loaded.enc_key_bytes(), *expected.enc_key_bytes());
    assert_eq!(*loaded.mac_key_bytes(), *expected.mac_key_bytes());
    Ok(())
}

#[test]
fn config_load_saved_tokens_surfaces_keyring_read_failure_unless_insecure_fallback_is_allowed()
-> anyhow::Result<()> {
    let _guard = env_lock();
    let _mock_keyring = mock_keyring()?;
    let _deny_key_file = support::ScopedEnvVar::set("VAULTWARDEN_ALLOW_INSECURE_KEY_FILE", "false");
    let ctx = TestContext::new()?;
    ctx.create_config_dir()?;

    let entry = anyhow::Context::context(
        keyring_core::Entry::new("vaultwarden-cli", "client-token-readerr:tokens"),
        "mock keyring entry",
    )?;
    fail_keyring_password(&entry)?;

    let mut config = ctx.scoped_config(Config {
        client_id: Some("client-token-readerr".to_string()),
        ..Default::default()
    });
    let err = anyhow::Context::context(
        config.load_saved_tokens().err(),
        "an unreadable token entry must surface instead of falling back",
    )?;

    assert!(
        err.to_string()
            .contains("Failed to load saved tokens from system keyring"),
        "unexpected error: {err:#}"
    );
    Ok(())
}

#[test]
fn config_load_saved_tokens_falls_back_to_legacy_file_when_keyring_read_fails_and_fallback_is_allowed()
-> anyhow::Result<()> {
    let _guard = env_lock();
    let _mock_keyring = mock_keyring()?;
    let _allow_key_file = allow_insecure_key_file_fallback();
    let ctx = TestContext::new()?;
    ctx.create_config_dir()?;
    anyhow::Context::context(
        std::fs::write(
            ctx.tokens_path(),
            r#"{
        "access_token": "legacy-token",
        "refresh_token": "legacy-refresh",
        "token_expiry": 1234567890
    }"#,
        ),
        "unwrap",
    )?;

    let entry = anyhow::Context::context(
        keyring_core::Entry::new("vaultwarden-cli", "client-token-readok:tokens"),
        "mock keyring entry",
    )?;
    fail_keyring_password(&entry)?;

    let mut config = ctx.scoped_config(Config {
        client_id: Some("client-token-readok".to_string()),
        ..Default::default()
    });
    anyhow::Context::context(
        config.load_saved_tokens(),
        "an explicitly allowed insecure fallback should load legacy tokens",
    )?;

    assert_eq!(config.access_token.as_deref(), Some("legacy-token"));
    assert_eq!(config.refresh_token.as_deref(), Some("legacy-refresh"));
    assert_eq!(config.token_expiry, Some(1_234_567_890));
    Ok(())
}

#[test]
fn keyring_access_attempts_native_store_install_before_reporting_no_default_store() {
    let _guard = env_lock();
    let previous = keyring_core::unset_default_store();
    let _restore = RestoreDefaultStore(previous);

    let result = vaultwarden_cli::config::store_client_secret("client-native-install", "secret");
    let store_installed = keyring_core::get_default_store().is_some();
    let reported_no_default_store = result
        .as_ref()
        .err()
        .is_some_and(|err| err.to_string().contains("No default store has been set"));

    assert!(
        store_installed || !reported_no_default_store,
        "keyring access must attempt native store installation; store_installed={store_installed}, result={result:?}"
    );
}

#[test]
fn config_clear_removes_tokens() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;

    let mut config = ctx.scoped_config(Config {
        server: Some("https://vault.example.com".to_string()),
        access_token: Some("to-be-cleared".to_string()),
        refresh_token: Some("refresh-to-be-cleared".to_string()),
        ..Default::default()
    });
    anyhow::Context::context(config.save(), "unwrap")?; // persists tokens to tokens.json (no keyring in tests)

    assert!(
        ctx.tokens_path().exists(),
        "tokens.json should exist after save"
    );

    anyhow::Context::context(config.clear(), "unwrap")?;

    assert!(
        !ctx.tokens_path().exists(),
        "tokens.json should be removed after clear"
    );

    let loaded = anyhow::Context::context(ctx.load_config(), "unwrap")?;
    assert!(
        loaded.access_token.is_none(),
        "access_token should be absent after clear"
    );
    assert!(
        loaded.refresh_token.is_none(),
        "refresh_token should be absent after clear"
    );
    Ok(())
}
