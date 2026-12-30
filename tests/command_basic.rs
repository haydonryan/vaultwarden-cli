pub mod support;

use assert_cmd::Command;
use predicates::prelude::*;
use support::{
    TestContext, allow_insecure_key_file_fallback, encrypt_string_for_test, encrypted_user_key,
    env_lock, test_crypto_keys,
};
use vaultwarden_cli::config::Config;
use vaultwarden_cli::crypto::{CryptoKeys, KdfIterations};
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[test]
fn status_reports_logged_out_when_no_config_exists() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;

    ctx.binary()
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("Status: Not logged in"));
    Ok(())
}

#[test]
fn logout_is_a_no_op_when_not_logged_in() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;

    ctx.binary()
        .arg("logout")
        .assert()
        .success()
        .stdout(predicate::str::contains("Not currently logged in."));
    Ok(())
}

#[test]
fn run_requires_a_selector_when_not_searching_by_uri() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;

    ctx.binary()
        .arg("run")
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "At least one of --name, --org, --folder, or --collection must be specified.",
        ));
    Ok(())
}

#[test]
fn status_reports_logged_in_locked_details_from_saved_config() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some("https://vault.example.com".to_string()),
            client_id: Some("client-id".to_string()),
            email: Some("user@example.com".to_string()),
            access_token: Some("token".to_string()),
            token_expiry: Some(1),
            ..Default::default()
        }),
        "unwrap",
    )?;

    ctx.binary()
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("Status: Logged in"))
        .stdout(predicate::str::contains(
            "Server: https://vault.example.com",
        ))
        .stdout(predicate::str::contains("Client ID: client-id"))
        .stdout(predicate::str::contains("Email: user@example.com"))
        .stdout(predicate::str::contains("Token: Expired"))
        .stdout(predicate::str::contains("Vault: Locked"));
    Ok(())
}

#[test]
fn status_reports_unlocked_when_saved_keys_exist() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some("https://vault.example.com".to_string()),
            access_token: Some("token".to_string()),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_user_keys(&test_crypto_keys()), "unwrap")?;

    ctx.binary()
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("Status: Logged in"))
        .stdout(predicate::str::contains("Vault: Unlocked"));
    Ok(())
}

#[test]
fn unlock_reads_password_from_environment() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let email = "user@example.com";
    let password = "MySecurePassword123!"; // secrets-ignore: test fixture
    let keys = test_crypto_keys();

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some("https://vault.example.com".to_string()),
            email: Some(email.to_string()),
            access_token: Some("token".to_string()),
            token_expiry: Some(i64::MAX),
            encrypted_key: Some(encrypted_user_key(password, email, 600_000, &keys)?),
            kdf_iterations: KdfIterations::new(600_000),
            ..Default::default()
        }),
        "unwrap",
    )?;

    ctx.binary()
        .arg("unlock")
        .env("VAULTWARDEN_PASSWORD", password)
        .assert()
        .success()
        .stdout(predicate::str::contains("Vault unlocked successfully!"));

    let _guard = env_lock();
    let _allow_key_file = allow_insecure_key_file_fallback();
    let saved = anyhow::Context::context(ctx.load_config(), "unwrap")?;
    let saved_keys = anyhow::Context::context(saved.crypto_keys, "saved user keys")?;
    assert_eq!(*saved_keys.enc_key_bytes(), *keys.enc_key_bytes());
    assert_eq!(*saved_keys.mac_key_bytes(), *keys.mac_key_bytes());
    Ok(())
}

#[test]
fn unlock_fails_when_keys_cannot_be_persisted() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let email = "user@example.com";
    let password = "MySecurePassword123!"; // secrets-ignore: test fixture
    let keys = test_crypto_keys();

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some("https://vault.example.com".to_string()),
            email: Some(email.to_string()),
            access_token: Some("token".to_string()),
            token_expiry: Some(i64::MAX),
            encrypted_key: Some(encrypted_user_key(password, email, 600_000, &keys)?),
            kdf_iterations: KdfIterations::new(600_000),
            ..Default::default()
        }),
        "unwrap",
    )?;

    let mut cmd = anyhow::Context::context(Command::cargo_bin("vaultwarden-cli"), "unwrap")?;
    cmd.env("HOME", ctx.home_dir())
        .env("XDG_CONFIG_HOME", ctx.config_root())
        .env("VAULTWARDEN_PASSWORD", password)
        .env_remove("VAULTWARDEN_ALLOW_INSECURE_KEY_FILE")
        .arg("unlock")
        .assert()
        .failure()
        .stdout(predicate::str::contains("Vault unlocked successfully!").not())
        .stderr(predicate::str::contains("Vault keys were not persisted"));

    let saved = anyhow::Context::context(ctx.load_config(), "unwrap")?;
    assert!(
        saved.crypto_keys.is_none(),
        "unlock must not leave reusable saved keys when persistence failed"
    );
    assert!(
        !ctx.keys_path().exists(),
        "keys.json should not be written without explicit fallback"
    );
    Ok(())
}

#[tokio::test]
async fn run_with_collection_scope_injects_all_matching_items() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let keys = test_crypto_keys();
    let mock_server = MockServer::start().await;

    let sync_response = serde_json::json!({
        "Ciphers": [],
        "Folders": [],
        "Collections": [
            {
                "Id": "DZ1",
                "Name": "ignored-for-id-match",
                "OrganizationId": "org-1"
            }
        ],
        "Profile": {
            "Id": "user-1",
            "Email": "user@example.com",
            "Organizations": []
        }
    });

    let ciphers_response = serde_json::json!({
        "object": "list",
        "data": [
            {
                "Id": "cipher-1",
                "Type": 1,
                "Name": encrypt_string_for_test("Alpha", &keys),
                "Login": {
                    "Username": encrypt_string_for_test("alice", &keys),
                    "Password": encrypt_string_for_test("alpha-secret", &keys)
                },
                "CollectionIds": ["DZ1"]
            },
            {
                "Id": "cipher-2",
                "Type": 1,
                "Name": encrypt_string_for_test("Beta", &keys),
                "Login": {
                    "Username": encrypt_string_for_test("bob", &keys),
                    "Password": encrypt_string_for_test("beta-secret", &keys)
                },
                "CollectionIds": ["DZ1"]
            }
        ]
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/ciphers"))
        .and(query_param("collectionId", "DZ1"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&ciphers_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some(mock_server.uri()),
            access_token: Some("access-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_user_keys(&keys), "unwrap")?;

    ctx.binary()
        .arg("--allow-insecure-http")
        .arg("run")
        .arg("--collection")
        .arg("DZ1")
        .arg("--info")
        .assert()
        .success()
        .stdout(predicate::str::contains("ALPHA_USERNAME"))
        .stdout(predicate::str::contains("ALPHA_PASSWORD"))
        .stdout(predicate::str::contains("BETA_USERNAME"))
        .stdout(predicate::str::contains("BETA_PASSWORD"));
    Ok(())
}

#[tokio::test]
async fn run_with_org_scope_includes_ssh_key_env_vars() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let keys = test_crypto_keys();
    let mock_server = MockServer::start().await;

    let sync_response = serde_json::json!({
        "Ciphers": [],
        "Folders": [],
        "Collections": [],
        "Profile": {
            "Id": "user-1",
            "Email": "user@example.com",
            "Organizations": [
                {
                    "Id": "org-1",
                    "Name": "HNR Global"
                }
            ]
        }
    });

    let ciphers_response = serde_json::json!({
        "object": "list",
        "data": [
            {
                "Id": "cipher-login",
                "Type": 1,
                "Name": encrypt_string_for_test("Deploy Login", &keys),
                "Login": {
                    "Username": encrypt_string_for_test("alice", &keys),
                    "Password": encrypt_string_for_test("login-secret", &keys)
                },
                "OrganizationId": "org-1",
                "CollectionIds": []
            },
            {
                "Id": "cipher-ssh",
                "Type": 5,
                "Name": encrypt_string_for_test("Deploy Key", &keys),
                "SshKey": {
                    "PublicKey": encrypt_string_for_test("ssh-ed25519 AAAA", &keys),
                    "PrivateKey": encrypt_string_for_test("PRIVATE-KEY", &keys),
                    "Fingerprint": encrypt_string_for_test("SHA256:abc123", &keys)
                },
                "OrganizationId": "org-1",
                "CollectionIds": []
            }
        ]
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/ciphers"))
        .and(query_param("organizationId", "org-1"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&ciphers_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some(mock_server.uri()),
            access_token: Some("access-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_keys(&keys, &[("org-1", &keys)]), "unwrap")?;

    ctx.binary()
        .arg("--allow-insecure-http")
        .arg("run")
        .arg("--org")
        .arg("HNR Global")
        .arg("--info")
        .arg("--")
        .arg("echo")
        .arg("test")
        .assert()
        .success()
        .stdout(predicate::str::contains("DEPLOY_LOGIN_USERNAME"))
        .stdout(predicate::str::contains("DEPLOY_LOGIN_PASSWORD"))
        .stdout(predicate::str::contains("DEPLOY_KEY_SSH_PUBLIC_KEY"))
        .stdout(predicate::str::contains("DEPLOY_KEY_SSH_PRIVATE_KEY"))
        .stdout(predicate::str::contains("DEPLOY_KEY_SSH_FINGERPRINT"));
    Ok(())
}

#[tokio::test]
async fn run_with_multiple_name_flags_injects_multiple_items() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let keys = test_crypto_keys();
    let mock_server = MockServer::start().await;

    let sync_response = serde_json::json!({
        "Ciphers": [
            {
                "Id": "cipher-1",
                "Type": 1,
                "Name": encrypt_string_for_test("Alpha", &keys),
                "Login": {
                    "Username": encrypt_string_for_test("alice", &keys),
                    "Password": encrypt_string_for_test("alpha-secret", &keys)
                },
                "CollectionIds": []
            },
            {
                "Id": "cipher-2",
                "Type": 1,
                "Name": encrypt_string_for_test("Beta", &keys),
                "Login": {
                    "Username": encrypt_string_for_test("bob", &keys),
                    "Password": encrypt_string_for_test("beta-secret", &keys)
                },
                "CollectionIds": []
            }
        ],
        "Folders": [],
        "Collections": [],
        "Profile": {
            "Id": "user-1",
            "Email": "user@example.com",
            "Organizations": []
        }
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some(mock_server.uri()),
            access_token: Some("access-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_user_keys(&keys), "unwrap")?;

    ctx.binary()
        .arg("--allow-insecure-http")
        .arg("run")
        .arg("--name")
        .arg("Alpha")
        .arg("--name")
        .arg("Beta")
        .arg("--info")
        .assert()
        .success()
        .stdout(predicate::str::contains("ALPHA_USERNAME"))
        .stdout(predicate::str::contains("ALPHA_PASSWORD"))
        .stdout(predicate::str::contains("BETA_USERNAME"))
        .stdout(predicate::str::contains("BETA_PASSWORD"));
    Ok(())
}

#[tokio::test]
async fn run_with_implicit_name_injects_matching_item() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let keys = test_crypto_keys();
    let mock_server = MockServer::start().await;

    let sync_response = serde_json::json!({
        "Ciphers": [
            {
                "Id": "cipher-1",
                "Type": 1,
                "Name": encrypt_string_for_test("Alpha", &keys),
                "Login": {
                    "Username": encrypt_string_for_test("alice", &keys),
                    "Password": encrypt_string_for_test("alpha-secret", &keys)
                },
                "CollectionIds": []
            }
        ],
        "Folders": [],
        "Collections": [],
        "Profile": {
            "Id": "user-1",
            "Email": "user@example.com",
            "Organizations": []
        }
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some(mock_server.uri()),
            access_token: Some("access-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_user_keys(&keys), "unwrap")?;

    ctx.binary()
        .arg("--allow-insecure-http")
        .arg("run")
        .arg("Alpha")
        .arg("--info")
        .assert()
        .success()
        .stdout(predicate::str::contains("ALPHA_USERNAME"))
        .stdout(predicate::str::contains("ALPHA_PASSWORD"));
    Ok(())
}

#[tokio::test]
async fn run_injects_env_vars_into_child_process() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let keys = test_crypto_keys();
    let mock_server = MockServer::start().await;

    let sync_response = serde_json::json!({
        "Ciphers": [
            {
                "Id": "cipher-1",
                "Type": 1,
                "Name": encrypt_string_for_test("Alpha", &keys),
                "Login": {
                    "Username": encrypt_string_for_test("alice", &keys),
                    "Password": encrypt_string_for_test("alpha-secret", &keys)
                },
                "CollectionIds": []
            }
        ],
        "Folders": [],
        "Collections": [],
        "Profile": {
            "Id": "user-1",
            "Email": "user@example.com",
            "Organizations": []
        }
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some(mock_server.uri()),
            access_token: Some("access-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_user_keys(&keys), "unwrap")?;

    ctx.binary()
        .arg("--allow-insecure-http")
        .arg("run")
        .arg("Alpha")
        .arg("--")
        .arg("sh")
        .arg("-c")
        .arg("printf '%s\\n%s\\n' \"$ALPHA_USERNAME\" \"$ALPHA_PASSWORD\"")
        .assert()
        .success()
        .stdout(predicate::str::contains("alice"))
        .stdout(predicate::str::contains("alpha-secret"));
    Ok(())
}

#[tokio::test]
async fn run_injects_portable_env_vars_for_edge_case_item_names() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let keys = test_crypto_keys();
    let mock_server = MockServer::start().await;

    let sync_response = serde_json::json!({
        "Ciphers": [
            {
                "Id": "cipher-1",
                "Type": 1,
                "Name": encrypt_string_for_test("123 café !!!", &keys),
                "Login": {
                    "Username": encrypt_string_for_test("alice", &keys),
                    "Password": encrypt_string_for_test("edge-secret", &keys)
                },
                "CollectionIds": []
            }
        ],
        "Folders": [],
        "Collections": [],
        "Profile": {
            "Id": "user-1",
            "Email": "user@example.com",
            "Organizations": []
        }
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some(mock_server.uri()),
            access_token: Some("access-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_user_keys(&keys), "unwrap")?;

    ctx.binary()
        .arg("--allow-insecure-http")
        .arg("run")
        .arg("123 café !!!")
        .arg("--")
        .arg("sh")
        .arg("-c")
        .arg("printf '%s\\n%s\\n' \"$ITEM_123_CAF_USERNAME\" \"$ITEM_123_CAF_PASSWORD\"")
        .assert()
        .success()
        .stdout(predicate::str::contains("alice"))
        .stdout(predicate::str::contains("edge-secret"));
    Ok(())
}

#[tokio::test]
async fn run_with_multiple_implicit_names_injects_multiple_items() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let keys = test_crypto_keys();
    let mock_server = MockServer::start().await;

    let sync_response = serde_json::json!({
        "Ciphers": [
            {
                "Id": "cipher-1",
                "Type": 1,
                "Name": encrypt_string_for_test("Alpha", &keys),
                "Login": {
                    "Username": encrypt_string_for_test("alice", &keys),
                    "Password": encrypt_string_for_test("alpha-secret", &keys)
                },
                "CollectionIds": []
            },
            {
                "Id": "cipher-2",
                "Type": 1,
                "Name": encrypt_string_for_test("Beta", &keys),
                "Login": {
                    "Username": encrypt_string_for_test("bob", &keys),
                    "Password": encrypt_string_for_test("beta-secret", &keys)
                },
                "CollectionIds": []
            }
        ],
        "Folders": [],
        "Collections": [],
        "Profile": {
            "Id": "user-1",
            "Email": "user@example.com",
            "Organizations": []
        }
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some(mock_server.uri()),
            access_token: Some("access-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_user_keys(&keys), "unwrap")?;

    ctx.binary()
        .arg("--allow-insecure-http")
        .arg("run")
        .arg("Alpha")
        .arg("Beta")
        .arg("--info")
        .assert()
        .success()
        .stdout(predicate::str::contains("ALPHA_USERNAME"))
        .stdout(predicate::str::contains("ALPHA_PASSWORD"))
        .stdout(predicate::str::contains("BETA_USERNAME"))
        .stdout(predicate::str::contains("BETA_PASSWORD"));
    Ok(())
}

#[tokio::test]
async fn run_with_comma_separated_implicit_names_injects_multiple_items() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let keys = test_crypto_keys();
    let mock_server = MockServer::start().await;

    let sync_response = serde_json::json!({
        "Ciphers": [
            {
                "Id": "cipher-1",
                "Type": 1,
                "Name": encrypt_string_for_test("Alpha", &keys),
                "Login": {
                    "Username": encrypt_string_for_test("alice", &keys),
                    "Password": encrypt_string_for_test("alpha-secret", &keys)
                },
                "CollectionIds": []
            },
            {
                "Id": "cipher-2",
                "Type": 1,
                "Name": encrypt_string_for_test("Beta", &keys),
                "Login": {
                    "Username": encrypt_string_for_test("bob", &keys),
                    "Password": encrypt_string_for_test("beta-secret", &keys)
                },
                "CollectionIds": []
            }
        ],
        "Folders": [],
        "Collections": [],
        "Profile": {
            "Id": "user-1",
            "Email": "user@example.com",
            "Organizations": []
        }
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some(mock_server.uri()),
            access_token: Some("access-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_user_keys(&keys), "unwrap")?;

    ctx.binary()
        .arg("--allow-insecure-http")
        .arg("run")
        .arg("Alpha,Beta")
        .arg("--info")
        .assert()
        .success()
        .stdout(predicate::str::contains("ALPHA_USERNAME"))
        .stdout(predicate::str::contains("ALPHA_PASSWORD"))
        .stdout(predicate::str::contains("BETA_USERNAME"))
        .stdout(predicate::str::contains("BETA_PASSWORD"));
    Ok(())
}

#[tokio::test]
async fn interpolate_skip_missing_reports_unmatched_placeholders_on_stderr() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let keys = test_crypto_keys();
    let mock_server = MockServer::start().await;
    let input_path = ctx.root().join("config.yml");

    anyhow::Context::context(
        std::fs::write(
            &input_path,
            "username: ((Alpha.username))\npassword: ((Missing.password))\n",
        ),
        "unwrap",
    )?;

    let sync_response = serde_json::json!({
        "Ciphers": [
            {
                "Id": "cipher-1",
                "Type": 1,
                "Name": encrypt_string_for_test("Alpha", &keys),
                "Login": {
                    "Username": encrypt_string_for_test("alice", &keys),
                    "Password": encrypt_string_for_test("alpha-secret", &keys)
                },
                "CollectionIds": []
            }
        ],
        "Folders": [],
        "Collections": [],
        "Profile": {
            "Id": "user-1",
            "Email": "user@example.com",
            "Organizations": []
        }
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some(mock_server.uri()),
            access_token: Some("access-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_user_keys(&keys), "unwrap")?;

    ctx.binary()
        .arg("--allow-insecure-http")
        .arg("interpolate")
        .arg("--file")
        .arg(&input_path)
        .arg("--skip-missing")
        .assert()
        .success()
        .stdout(predicate::str::contains("username: alice"))
        .stdout(predicate::str::contains("password: ((Missing.password))"))
        .stderr(predicate::str::contains(
            "Unmatched placeholders left unchanged:",
        ))
        .stderr(predicate::str::contains("((Missing.password))"));
    Ok(())
}

#[tokio::test]
async fn list_with_type_filter_shows_only_matching_items() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let keys = test_crypto_keys();
    let mock_server = MockServer::start().await;

    let sync_response = serde_json::json!({
        "Ciphers": [
            {
                "Id": "cipher-1",
                "Type": 1,
                "Name": encrypt_string_for_test("Alpha Login", &keys),
                "Login": {
                    "Username": encrypt_string_for_test("alice", &keys)
                }
            },
            {
                "Id": "cipher-2",
                "Type": 2,
                "Name": encrypt_string_for_test("Beta Note", &keys),
                "SecureNote": { "Type": 0 }
            },
            {
                "Id": "cipher-3",
                "Type": 1,
                "Name": encrypt_string_for_test("Gamma Login", &keys),
                "Login": {
                    "Username": encrypt_string_for_test("bob", &keys)
                }
            }
        ],
        "Folders": [],
        "Collections": [],
        "Profile": {
            "Id": "user-1",
            "Email": "user@example.com",
            "Organizations": []
        }
    });
    let ciphers_response = serde_json::json!({
        "object": "list",
        "data": sync_response["Ciphers"].clone()
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/ciphers"))
        .and(query_param("type", "1"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&ciphers_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some(mock_server.uri()),
            access_token: Some("access-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_user_keys(&keys), "unwrap")?;

    ctx.binary()
        .arg("--allow-insecure-http")
        .arg("list")
        .arg("--type")
        .arg("login")
        .assert()
        .success()
        .stdout(predicate::str::contains("ALPHA_LOGIN_USERNAME"))
        .stdout(predicate::str::contains("GAMMA_LOGIN_USERNAME"))
        .stdout(predicate::str::contains("BETA_NOTE_USERNAME").not());
    Ok(())
}

#[tokio::test]
async fn list_with_search_filter_matches_decrypted_data() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let keys = test_crypto_keys();
    let mock_server = MockServer::start().await;

    let sync_response = serde_json::json!({
        "Ciphers": [
            {
                "Id": "cipher-1",
                "Type": 1,
                "Name": encrypt_string_for_test("Alpha Login", &keys),
                "Login": {
                    "Username": encrypt_string_for_test("alice", &keys)
                }
            },
            {
                "Id": "cipher-2",
                "Type": 1,
                "Name": encrypt_string_for_test("Beta Login", &keys),
                "Login": {
                    "Username": encrypt_string_for_test("bob", &keys)
                }
            }
        ],
        "Folders": [],
        "Collections": [],
        "Profile": {
            "Id": "user-1",
            "Email": "user@example.com",
            "Organizations": []
        }
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some(mock_server.uri()),
            access_token: Some("access-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_user_keys(&keys), "unwrap")?;

    ctx.binary()
        .arg("--allow-insecure-http")
        .arg("list")
        .arg("--search")
        .arg("alice")
        .assert()
        .success()
        .stdout(predicate::str::contains("ALPHA_LOGIN_USERNAME"))
        .stdout(predicate::str::contains("BETA_LOGIN_USERNAME").not());
    Ok(())
}

#[tokio::test]
async fn list_with_no_filters_shows_all_items() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let keys = test_crypto_keys();
    let mock_server = MockServer::start().await;

    let sync_response = serde_json::json!({
        "Ciphers": [
            {
                "Id": "cipher-1",
                "Type": 1,
                "Name": encrypt_string_for_test("Alpha Login", &keys),
                "Login": {
                    "Username": encrypt_string_for_test("alice", &keys)
                }
            },
            {
                "Id": "cipher-2",
                "Type": 2,
                "Name": encrypt_string_for_test("Beta Note", &keys),
                "SecureNote": { "Type": 0 }
            }
        ],
        "Folders": [],
        "Collections": [],
        "Profile": {
            "Id": "user-1",
            "Email": "user@example.com",
            "Organizations": []
        }
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some(mock_server.uri()),
            access_token: Some("access-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_user_keys(&keys), "unwrap")?;

    ctx.binary()
        .arg("--allow-insecure-http")
        .arg("list")
        .assert()
        .success()
        .stdout(predicate::str::contains("ALPHA_LOGIN_USERNAME"))
        .stdout(predicate::str::contains("BETA_NOTE").not());
    Ok(())
}

#[tokio::test]
async fn list_with_json_flag_includes_complete_items() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let keys = test_crypto_keys();
    let mock_server = MockServer::start().await;

    let sync_response = serde_json::json!({
        "Ciphers": [
            {
                "Id": "cipher-1",
                "Type": 1,
                "Name": encrypt_string_for_test("Alpha Login", &keys),
                "Login": {
                    "Username": encrypt_string_for_test("alice", &keys)
                }
            },
            {
                "Id": "cipher-2",
                "Type": 2,
                "Name": encrypt_string_for_test("Beta Note", &keys),
                "SecureNote": { "Type": 0 }
            }
        ],
        "Folders": [],
        "Collections": [],
        "Profile": {
            "Id": "user-1",
            "Email": "user@example.com",
            "Organizations": []
        }
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(2)
        .mount(&mock_server)
        .await;

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some(mock_server.uri()),
            access_token: Some("access-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_user_keys(&keys), "unwrap")?;

    ctx.binary()
        .arg("--allow-insecure-http")
        .arg("list")
        .arg("--json")
        .assert()
        .success()
        .stdout(predicate::str::starts_with("["))
        .stdout(predicate::str::contains("\"name\": \"Alpha Login\""))
        .stdout(predicate::str::contains("\"name\": \"Beta Note\""));

    ctx.binary()
        .arg("--allow-insecure-http")
        .arg("list")
        .arg("items")
        .arg("--search")
        .arg("alpha")
        .assert()
        .success()
        .stdout(predicate::str::starts_with("["))
        .stdout(predicate::str::contains("\"type\": \"login\""))
        .stdout(predicate::str::contains("\"name\": \"Alpha Login\""))
        .stdout(predicate::str::contains("\"name\": \"Beta Note\"").not());
    Ok(())
}

#[tokio::test]
async fn list_json_requires_opt_in_when_stdout_is_captured() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let keys = test_crypto_keys();
    let mock_server = MockServer::start().await;

    let sync_response = serde_json::json!({
        "Ciphers": [
            {
                "Id": "cipher-1",
                "Type": 1,
                "Name": encrypt_string_for_test("Alpha Login", &keys),
                "Login": {
                    "Username": encrypt_string_for_test("alice", &keys),
                    "Password": encrypt_string_for_test("alpha-secret", &keys)
                }
            }
        ],
        "Folders": [],
        "Collections": [],
        "Profile": {
            "Id": "user-1",
            "Email": "user@example.com",
            "Organizations": []
        }
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(3)
        .mount(&mock_server)
        .await;

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some(mock_server.uri()),
            access_token: Some("access-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_user_keys(&keys), "unwrap")?;

    ctx.binary()
        .env_remove("VAULTWARDEN_ALLOW_PLAINTEXT_JSON")
        .arg("--allow-insecure-http")
        .arg("list")
        .arg("--json")
        .assert()
        .failure()
        .stderr(predicate::str::contains("Plaintext JSON output"))
        .stderr(predicate::str::contains("--allow-plaintext-json"));

    ctx.binary()
        .env_remove("VAULTWARDEN_ALLOW_PLAINTEXT_JSON")
        .arg("--allow-insecure-http")
        .arg("--allow-plaintext-json")
        .arg("list")
        .arg("--json")
        .assert()
        .success()
        .stdout(predicate::str::contains("\"password\": \"alpha-secret\""));

    ctx.binary()
        .env_remove("VAULTWARDEN_ALLOW_PLAINTEXT_JSON")
        .arg("--allow-insecure-http")
        .arg("list")
        .arg("items")
        .assert()
        .failure()
        .stderr(predicate::str::contains("Plaintext JSON output"))
        .stderr(predicate::str::contains("--allow-plaintext-json"));
    Ok(())
}

#[tokio::test]
async fn list_items_returns_empty_json_array() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let keys = test_crypto_keys();
    let mock_server = MockServer::start().await;

    let sync_response = serde_json::json!({
        "Ciphers": [],
        "Folders": [],
        "Collections": [],
        "Profile": {
            "Id": "user-1",
            "Email": "user@example.com",
            "Organizations": []
        }
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some(mock_server.uri()),
            access_token: Some("access-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_user_keys(&keys), "unwrap")?;

    ctx.binary()
        .arg("--allow-insecure-http")
        .arg("list")
        .arg("items")
        .assert()
        .success()
        .stdout("[]\n");
    Ok(())
}

#[tokio::test]
async fn list_with_type_filter_uses_server_side_type_query() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let keys = test_crypto_keys();
    let mock_server = MockServer::start().await;

    let sync_response = serde_json::json!({
        "Ciphers": [
            {
                "Id": "cipher-login",
                "Type": 1,
                "Name": encrypt_string_for_test("Alpha Login", &keys),
                "Login": {
                    "Username": encrypt_string_for_test("alice", &keys)
                }
            },
            {
                "Id": "cipher-ssh",
                "Type": 5,
                "Name": encrypt_string_for_test("Deploy Key", &keys),
                "SshKey": {
                    "PrivateKey": encrypt_string_for_test("PRIVATE-KEY", &keys),
                    "PublicKey": encrypt_string_for_test("PUBLIC-KEY", &keys)
                }
            }
        ],
        "Folders": [],
        "Collections": [],
        "Profile": {
            "Id": "user-1",
            "Email": "user@example.com",
            "Organizations": []
        }
    });
    let ciphers_response = serde_json::json!({
        "object": "list",
        "data": sync_response["Ciphers"].clone()
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/ciphers"))
        .and(query_param("type", "5"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&ciphers_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some(mock_server.uri()),
            access_token: Some("access-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_user_keys(&keys), "unwrap")?;

    ctx.binary()
        .arg("--allow-insecure-http")
        .arg("list")
        .arg("--type")
        .arg("ssh")
        .assert()
        .success()
        .stdout(predicate::str::contains("DEPLOY_KEY_SSH_PUBLIC_KEY"))
        .stdout(predicate::str::contains("DEPLOY_KEY_SSH_PRIVATE_KEY"))
        .stdout(predicate::str::contains("ALPHA_LOGIN_USERNAME").not())
        .stdout(predicate::str::contains("No items found.").not());
    Ok(())
}

#[tokio::test]
async fn list_with_org_filter_uses_server_side_org_query() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let keys = test_crypto_keys();
    let mock_server = MockServer::start().await;

    let filtered_cipher = serde_json::json!({
        "Id": "cipher-org",
        "Type": 1,
        "Name": encrypt_string_for_test("Org Login", &keys),
        "Login": {
            "Username": encrypt_string_for_test("org-user", &keys)
        },
        "OrganizationId": "org-1",
        "CollectionIds": []
    });
    let sync_response = serde_json::json!({
        "Ciphers": [],
        "Folders": [],
        "Collections": [],
        "Profile": {
            "Id": "user-1",
            "Email": "user@example.com",
            "Organizations": [
                {
                    "Id": "org-1",
                    "Name": "Engineering"
                }
            ]
        }
    });
    let ciphers_response = serde_json::json!({
        "object": "list",
        "data": [filtered_cipher]
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/ciphers"))
        .and(query_param("organizationId", "org-1"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&ciphers_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some(mock_server.uri()),
            access_token: Some("access-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_keys(&keys, &[("org-1", &keys)]), "unwrap")?;

    ctx.binary()
        .arg("--allow-insecure-http")
        .arg("list")
        .arg("--org")
        .arg("org-1")
        .assert()
        .success()
        .stdout(predicate::str::contains("ORG_LOGIN_USERNAME"));
    Ok(())
}

#[tokio::test]
async fn list_with_collection_filter_uses_server_side_collection_query() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let keys = test_crypto_keys();
    let mock_server = MockServer::start().await;

    let filtered_cipher = serde_json::json!({
        "Id": "cipher-collection",
        "Type": 1,
        "Name": encrypt_string_for_test("Collection Login", &keys),
        "Login": {
            "Username": encrypt_string_for_test("collection-user", &keys)
        },
        "OrganizationId": null,
        "CollectionIds": ["collection-1"]
    });
    let sync_response = serde_json::json!({
        "Ciphers": [],
        "Folders": [],
        "Collections": [
            {
                "Id": "collection-1",
                "Name": "ignored-for-id-match",
                "OrganizationId": "org-1"
            }
        ],
        "Profile": {
            "Id": "user-1",
            "Email": "user@example.com",
            "Organizations": []
        }
    });
    let ciphers_response = serde_json::json!({
        "object": "list",
        "data": [filtered_cipher]
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/ciphers"))
        .and(query_param("collectionId", "collection-1"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&ciphers_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some(mock_server.uri()),
            access_token: Some("access-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_user_keys(&keys), "unwrap")?;

    ctx.binary()
        .arg("--allow-insecure-http")
        .arg("list")
        .arg("--collection")
        .arg("collection-1")
        .assert()
        .success()
        .stdout(predicate::str::contains("COLLECTION_LOGIN_USERNAME"));
    Ok(())
}

#[tokio::test]
async fn list_skips_cipher_when_org_keys_are_missing() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let keys = test_crypto_keys();
    let mock_server = MockServer::start().await;

    let sync_response = serde_json::json!({
        "Ciphers": [
            {
                "Id": "cipher-good",
                "Type": 1,
                "Name": encrypt_string_for_test("Alpha Login", &keys),
                "Login": {
                    "Username": encrypt_string_for_test("alice", &keys)
                },
                "OrganizationId": null,
                "CollectionIds": []
            },
            {
                "Id": "cipher-org",
                "Type": 1,
                "Name": encrypt_string_for_test("Org Login", &keys),
                "Login": {
                    "Username": encrypt_string_for_test("org-user", &keys)
                },
                "OrganizationId": "org-1",
                "CollectionIds": []
            }
        ],
        "Folders": [],
        "Collections": [],
        "Profile": {
            "Id": "user-1",
            "Email": "user@example.com",
            "Organizations": []
        }
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some(mock_server.uri()),
            access_token: Some("access-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_user_keys(&keys), "unwrap")?;

    ctx.binary()
        .arg("--allow-insecure-http")
        .arg("list")
        .assert()
        .success()
        .stdout(predicate::str::contains("ALPHA_LOGIN_USERNAME"))
        .stdout(predicate::str::contains("ORG_LOGIN_USERNAME").not())
        .stderr(
            predicate::str::contains("Warning: No keys for cipher cipher-org").and(
                predicate::str::contains("Organization key not available for org org-1"),
            ),
        );
    Ok(())
}

#[tokio::test]
async fn list_skips_cipher_when_decryption_fails() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let keys = test_crypto_keys();
    let mock_server = MockServer::start().await;

    let sync_response = serde_json::json!({
        "Ciphers": [
            {
                "Id": "cipher-good",
                "Type": 1,
                "Name": encrypt_string_for_test("Alpha Login", &keys),
                "Login": {
                    "Username": encrypt_string_for_test("alice", &keys)
                },
                "OrganizationId": null,
                "CollectionIds": []
            },
            {
                "Id": "cipher-bad",
                "Type": 1,
                "Name": "not-encrypted",
                "Login": {
                    "Username": encrypt_string_for_test("bad-user", &keys)
                },
                "OrganizationId": null,
                "CollectionIds": []
            }
        ],
        "Folders": [],
        "Collections": [],
        "Profile": {
            "Id": "user-1",
            "Email": "user@example.com",
            "Organizations": []
        }
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some(mock_server.uri()),
            access_token: Some("access-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_user_keys(&keys), "unwrap")?;

    ctx.binary()
        .arg("--allow-insecure-http")
        .arg("list")
        .assert()
        .success()
        .stdout(predicate::str::contains("ALPHA_LOGIN_USERNAME"))
        .stdout(predicate::str::contains("BAD_USER").not())
        .stderr(predicate::str::contains(
            "Warning: Failed to decrypt cipher cipher-bad",
        ));
    Ok(())
}

#[tokio::test]
async fn list_uses_sync_ciphers_without_ciphers_endpoint_fallback() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let keys = test_crypto_keys();
    let mock_server = MockServer::start().await;

    let sync_response = serde_json::json!({
        "Ciphers": [
            {
                "Id": "cipher-login",
                "Type": 1,
                "Name": encrypt_string_for_test("Alpha Login", &keys),
                "Login": {
                    "Username": encrypt_string_for_test("alice", &keys)
                }
            }
        ],
        "Folders": [],
        "Collections": [],
        "Profile": {
            "Id": "user-1",
            "Email": "user@example.com",
            "Organizations": []
        }
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some(mock_server.uri()),
            access_token: Some("access-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_user_keys(&keys), "unwrap")?;

    ctx.binary()
        .arg("--allow-insecure-http")
        .arg("list")
        .arg("--json")
        .assert()
        .success()
        .stdout(predicate::str::contains("\"name\": \"Alpha Login\""))
        .stderr(predicate::str::contains("Could not load /api/ciphers").not());
    Ok(())
}

#[test]
fn get_rejects_unknown_two_position_form_before_vault_access() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;

    ctx.binary()
        .args(["get", "password", "some-item"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Unknown two-position get form"))
        .stderr(predicate::str::contains("get totp <id-or-search>"))
        .stderr(predicate::str::contains("Not logged in").not());
    Ok(())
}

#[tokio::test]
async fn get_totp_fallback_ignores_whitespace_only_seed() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let keys = test_crypto_keys();
    let mock_server = MockServer::start().await;
    let seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    let sync_response = serde_json::json!({
        "Ciphers": [
            {
                "Id": "valid-totp-id",
                "Type": 1,
                "Name": encrypt_string_for_test("Matching Account", &keys),
                "Login": { "Totp": encrypt_string_for_test(seed, &keys) }
            },
            {
                "Id": "blank-totp-id",
                "Type": 1,
                "Name": encrypt_string_for_test("Matching Account", &keys),
                "Login": { "Totp": encrypt_string_for_test(" \t\n", &keys) }
            }
        ],
        "Folders": [],
        "Collections": [],
        "Profile": {
            "Id": "user-1",
            "Email": "user@example.com",
            "Organizations": []
        }
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some(mock_server.uri()),
            access_token: Some("access-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_user_keys(&keys), "unwrap")?;

    ctx.binary()
        .arg("--allow-insecure-http")
        .args(["get", "totp", "Matching Account"])
        .assert()
        .success()
        .stdout(anyhow::Context::context(
            predicate::str::is_match(r"^[0-9]{6}\n$"),
            "unwrap",
        )?);
    Ok(())
}

fn totp_sync_fixture(keys: &CryptoKeys) -> serde_json::Value {
    let seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let ciphers = vec![
        serde_json::json!({"Id": "totp-id", "Type": 1, "Name": encrypt_string_for_test("Primary Account", keys), "Login": {"Username": "deliberately-not-encrypted", "Password": "deliberately-not-encrypted", "Totp": encrypt_string_for_test(seed, keys)}}),
        serde_json::json!({"Id": "team-1", "Type": 1, "Name": encrypt_string_for_test("Team Alpha", keys), "Login": {"Totp": encrypt_string_for_test(seed, keys)}}),
        serde_json::json!({"Id": "team-2", "Type": 1, "Name": encrypt_string_for_test("Team Beta", keys), "Login": {"Totp": encrypt_string_for_test(seed, keys)}}),
        serde_json::json!({"Id": "username-search-id", "Type": 1, "Name": encrypt_string_for_test("Username Account", keys), "Login": {"Username": encrypt_string_for_test("CaseUser@example.com", keys), "Totp": encrypt_string_for_test(seed, keys)}}),
        serde_json::json!({"Id": "uri-search-id", "Type": 1, "Name": encrypt_string_for_test("URI Account", keys), "Login": {"Totp": encrypt_string_for_test(seed, keys), "Uris": [{"Uri": encrypt_string_for_test("https://first.invalid", keys)}, {"Uri": encrypt_string_for_test("https://Second.Example.com/login", keys)}]}}),
        serde_json::json!({"Id": "abcdef12-3456-7890-abcd-ef1234567890", "Type": 1, "Name": encrypt_string_for_test("Prefix Account", keys), "Login": {"Totp": encrypt_string_for_test(seed, keys)}}),
        serde_json::json!({"Id": "mixed-usable", "Type": 1, "Name": encrypt_string_for_test("Mixed Result", keys), "Login": {"Totp": encrypt_string_for_test(seed, keys)}}),
        serde_json::json!({"Id": "mixed-no-seed", "Type": 1, "Name": encrypt_string_for_test("Mixed Result", keys), "Login": {}}),
        serde_json::json!({"Id": "mixed-whitespace-seed", "Type": 1, "Name": encrypt_string_for_test("Mixed Result", keys), "Login": {"Totp": encrypt_string_for_test(" \t\n", keys)}}),
        serde_json::json!({"Id": "mixed-note", "Type": 2, "Name": encrypt_string_for_test("Mixed Result", keys), "SecureNote": {"Type": 0}}),
        serde_json::json!({"Id": "deleted-active", "Type": 1, "Name": encrypt_string_for_test("Deleted Collision", keys), "Login": {"Totp": encrypt_string_for_test(seed, keys)}}),
        serde_json::json!({"Id": "deleted-trashed", "Type": 1, "DeletedDate": "2026-07-29T12:00:00.000Z", "Name": encrypt_string_for_test("Deleted Collision", keys), "Login": {"Totp": encrypt_string_for_test(seed, keys)}}),
        serde_json::json!({"Id": "note-id", "Type": 2, "Name": encrypt_string_for_test("TOTP Note", keys), "SecureNote": {"Type": 0}}),
        serde_json::json!({"Id": "no-seed-id", "Type": 1, "Name": encrypt_string_for_test("No Seed", keys), "Login": {}}),
        serde_json::json!({"Id": "whitespace-seed-id", "Type": 1, "Name": encrypt_string_for_test("Whitespace Seed", keys), "Login": {"Totp": encrypt_string_for_test(" \t\n", keys)}}),
        serde_json::json!({"Id": "invalid-seed-id", "Type": 1, "Name": encrypt_string_for_test("Invalid Seed", keys), "Login": {"Totp": encrypt_string_for_test("0189-+/=", keys)}}),
        serde_json::json!({"Id": "legacy-totp-item", "Type": 1, "Name": encrypt_string_for_test("totp", keys), "Login": {"Username": encrypt_string_for_test("legacy-user", keys), "Password": encrypt_string_for_test("legacy-password", keys)}}),
    ];
    serde_json::json!({
        "Ciphers": ciphers,
        "Folders": [],
        "Collections": [],
        "Profile": {"Id": "user-1", "Email": "user@example.com", "Organizations": []}
    })
}

fn assert_totp_query_succeeds(ctx: &TestContext, query: &str) -> anyhow::Result<()> {
    ctx.binary()
        .arg("--allow-insecure-http")
        .args(["get", "totp", query])
        .assert()
        .success()
        .stdout(anyhow::Context::context(
            predicate::str::is_match(r"^[0-9]{6}\n$"),
            "unwrap",
        )?);
    Ok(())
}

fn assert_totp_query_fails(ctx: &TestContext, query: &str, expected: &str) {
    ctx.binary()
        .arg("--allow-insecure-http")
        .args(["get", "totp", query])
        .assert()
        .failure()
        .stderr(predicate::str::contains(expected));
}

#[tokio::test]
async fn get_totp_supports_id_and_search_errors_without_changing_legacy_get() -> anyhow::Result<()>
{
    let ctx = TestContext::new()?;
    let keys = test_crypto_keys();
    let mock_server = MockServer::start().await;
    let sync_response = totp_sync_fixture(&keys);

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(14)
        .mount(&mock_server)
        .await;

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some(mock_server.uri()),
            access_token: Some("access-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_user_keys(&keys), "unwrap")?;

    for query in [
        "totp-id",
        "Primary",
        "CASEUSER@EXAMPLE.COM",
        "SECOND.EXAMPLE.COM",
        "ABCDEF12",
        "Mixed Result",
        "Deleted Collision",
    ] {
        assert_totp_query_succeeds(&ctx, query)?;
    }

    assert_totp_query_fails(&ctx, "Team", "TOTP search 'Team' is ambiguous");
    assert_totp_query_fails(&ctx, "abcdef1", "TOTP item 'abcdef1' not found");
    assert_totp_query_fails(&ctx, "note-id", "Selected item is not a login");
    assert_totp_query_fails(&ctx, "no-seed-id", "Selected login has no TOTP seed");
    assert_totp_query_fails(
        &ctx,
        "whitespace-seed-id",
        "Selected login has no TOTP seed",
    );

    ctx.binary()
        .arg("--allow-insecure-http")
        .args(["get", "totp", "invalid-seed-id"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Failed to generate TOTP code"))
        .stderr(predicate::str::contains("0189-+/=").not());

    ctx.binary()
        .arg("--allow-insecure-http")
        .args(["get", "totp"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"name\": \"totp\""))
        .stdout(predicate::str::contains(
            "\"password\": \"legacy-password\"",
        ));
    Ok(())
}

#[tokio::test]
async fn get_json_output_is_newline_terminated() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let keys = test_crypto_keys();
    let mock_server = MockServer::start().await;

    let sync_response = serde_json::json!({
        "ciphers": [
            {
                "id": "cipher-1",
                "type": 1,
                "name": encrypt_string_for_test("GitHub", &keys),
                "login": {
                    "username": encrypt_string_for_test("user", &keys),
                    "password": encrypt_string_for_test("pass", &keys),
                    "uris": null,
                    "totp": null
                },
                "collectionIds": [],
                "organizationId": null
            }
        ],
        "folders": [],
        "collections": [],
        "profile": {
            "id": "user-1",
            "email": "user@example.com",
            "organizations": []
        }
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some(mock_server.uri()),
            access_token: Some("access-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_user_keys(&keys), "unwrap")?;

    let output = anyhow::Context::context(
        ctx.binary()
            .arg("--allow-insecure-http")
            .args(["get", "GitHub"])
            .output(),
        "unwrap",
    )?;

    assert!(output.status.success(), "get should succeed");
    assert!(
        output.stdout.ends_with(b"\n"),
        "JSON output must be newline-terminated: {:?}",
        output.stdout
    );
    let json: serde_json::Value =
        anyhow::Context::context(serde_json::from_slice(&output.stdout), "unwrap")?;
    assert_eq!(json["name"].as_str().unwrap_or(""), "GitHub");
    Ok(())
}

#[tokio::test]
async fn run_strips_inherited_credential_env_vars_from_child() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let keys = test_crypto_keys();
    let mock_server = MockServer::start().await;

    let sync_response = serde_json::json!({
        "ciphers": [
            {
                "id": "cipher-1",
                "type": 1,
                "name": encrypt_string_for_test("Alpha", &keys),
                "login": {
                    "username": encrypt_string_for_test("alice", &keys),
                    "password": encrypt_string_for_test("alpha-secret", &keys),
                    "uris": null,
                    "totp": null
                },
                "collectionIds": [],
                "organizationId": null
            }
        ],
        "folders": [],
        "collections": [],
        "profile": {
            "id": "user-1",
            "email": "user@example.com",
            "organizations": []
        }
    });

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sync_response))
        .expect(1)
        .mount(&mock_server)
        .await;

    anyhow::Context::context(
        ctx.write_config(&Config {
            server: Some(mock_server.uri()),
            access_token: Some("access-token".to_string()),
            token_expiry: Some(i64::MAX),
            ..Default::default()
        }),
        "unwrap",
    )?;
    anyhow::Context::context(ctx.write_saved_user_keys(&keys), "unwrap")?;

    let output = anyhow::Context::context(
        ctx.binary()
            .env("VAULTWARDEN_LEAK", "vault-leak")
            .env("BITWARDEN_LEAK", "bit-leak")
            .arg("--allow-insecure-http")
            .args([
                "run",
                "Alpha",
                "--",
                "sh",
                "-c",
                "printf '%s|%s' \"$VAULTWARDEN_LEAK\" \"$BITWARDEN_LEAK\"",
            ])
            .output(),
        "unwrap",
    )?;

    assert!(output.status.success(), "run should succeed");
    assert_eq!(
        output.stdout, b"|",
        "credential env vars must be stripped before spawning the child: {:?}",
        output.stdout
    );
    Ok(())
}
