pub mod support;

use support::TestContext;
use vaultwarden_cli::api::{ApiClient, HttpPolicy};
use vaultwarden_cli::config::Config;
use vaultwarden_cli::models::{CipherData, CipherType};
use wiremock::matchers::{body_string_contains, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn api_client_new_trims_trailing_slash_for_requests() -> anyhow::Result<()> {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/alive"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = anyhow::Context::context(
        ApiClient::new_with_flags(
            &format!("{}/", mock_server.uri()),
            HttpPolicy::AllowInsecure,
        ),
        "unwrap",
    )?;

    let is_alive = anyhow::Context::context(client.check_server().await, "unwrap")?;
    assert!(is_alive);
    Ok(())
}

#[test]
fn api_client_from_config_requires_server() -> anyhow::Result<()> {
    let config = Config::default();

    let Err(err) = ApiClient::from_config(&config) else {
        return Err(anyhow::anyhow!("missing server"));
    };
    assert!(err.to_string().contains("No server configured"));
    Ok(())
}

#[tokio::test]
async fn api_client_from_config_uses_server_from_config() -> anyhow::Result<()> {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/alive"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = Config {
        server: Some(mock_server.uri()),
        ..Default::default()
    };

    let client = anyhow::Context::context(
        ApiClient::from_config_with_flags(&config, HttpPolicy::AllowInsecure),
        "unwrap",
    )?;

    let is_alive = anyhow::Context::context(client.check_server().await, "unwrap")?;
    assert!(is_alive);
    Ok(())
}

#[test]
fn support_test_context_builds_binary_command() -> anyhow::Result<()> {
    let ctx = TestContext::new()?;
    let _cmd = ctx.binary();
    Ok(())
}

#[tokio::test]
async fn api_client_login_sends_expected_form_fields() -> anyhow::Result<()> {
    let mock_server = MockServer::start().await;
    let response = serde_json::json!({
        "access_token": "access-token",
        "expires_in": 3600,
        "token_type": "Bearer",
        "refresh_token": "refresh-token",
        "scope": "api",
        "Key": "2.encrypted-key",
        "KdfIterations": 600_000
    });

    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .and(body_string_contains("grant_type=client_credentials"))
        .and(body_string_contains("scope=api"))
        .and(body_string_contains("client_id=test-client"))
        .and(body_string_contains("client_secret=test-secret"))
        .and(body_string_contains("deviceType=14"))
        .and(body_string_contains("deviceIdentifier=vaultwarden-cli"))
        .and(body_string_contains("deviceName=Vaultwarden+CLI"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = anyhow::Context::context(
        ApiClient::new_with_flags(&mock_server.uri(), HttpPolicy::AllowInsecure),
        "unwrap",
    )?;
    let token =
        anyhow::Context::context(client.login("test-client", "test-secret").await, "unwrap")?;

    assert_eq!(token.access_token, "access-token");
    assert_eq!(token.refresh_token.as_deref(), Some("refresh-token"));
    assert_eq!(token.kdf_iterations, Some(600_000));
    Ok(())
}

#[tokio::test]
async fn api_client_login_surfaces_non_success_responses() -> anyhow::Result<()> {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(
            ResponseTemplate::new(400)
                .set_body_string("{\"error\":\"invalid_grant\",\"detail\":\"bad client\"}"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = anyhow::Context::context(
        ApiClient::new_with_flags(&mock_server.uri(), HttpPolicy::AllowInsecure),
        "unwrap",
    )?;
    let err = anyhow::Context::context(
        client.login("bad-client", "bad-secret").await.err(),
        "login should fail",
    )?;

    let message = err.to_string();
    assert!(message.contains("Login failed (400 Bad Request)"));
    assert!(message.contains("invalid_grant"));
    Ok(())
}

#[tokio::test]
async fn api_client_error_bodies_are_bounded_and_marked_truncated() -> anyhow::Result<()> {
    let mock_server = MockServer::start().await;
    let body = format!("{}TAIL-SHOULD-NOT-APPEAR", "A".repeat(5000));

    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(500).set_body_string(body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = anyhow::Context::context(
        ApiClient::new_with_flags(&mock_server.uri(), HttpPolicy::AllowInsecure),
        "unwrap",
    )?;
    let err = anyhow::Context::context(
        client.login("bad-client", "bad-secret").await.err(),
        "login should fail",
    )?;

    let message = err.to_string();
    assert!(message.contains("Login failed (500 Internal Server Error)"));
    assert!(message.contains("[truncated after 4096 bytes]"));
    assert!(!message.contains("TAIL-SHOULD-NOT-APPEAR"));
    Ok(())
}

#[tokio::test]
async fn api_client_error_bodies_escape_control_characters() -> anyhow::Result<()> {
    let mock_server = MockServer::start().await;
    let body = "bad\u{1b}[31m\nline\u{0}end";

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(503).set_body_string(body))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = anyhow::Context::context(
        ApiClient::new_with_flags(&mock_server.uri(), HttpPolicy::AllowInsecure),
        "unwrap",
    )?;
    let err =
        anyhow::Context::context(client.sync("access-token").await.err(), "sync should fail")?;

    let message = err.to_string();
    assert!(message.contains("Sync failed (503 Service Unavailable)"));
    assert!(message.contains(r"bad\u{1b}[31m\nline\u{0}end"));
    assert!(!message.contains('\u{1b}'));
    assert!(!message.contains('\0'));
    Ok(())
}

#[tokio::test]
async fn api_client_login_reports_malformed_json() -> anyhow::Result<()> {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{not-json"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = anyhow::Context::context(
        ApiClient::new_with_flags(&mock_server.uri(), HttpPolicy::AllowInsecure),
        "unwrap",
    )?;
    let err = anyhow::Context::context(
        client.login("test-client", "test-secret").await.err(),
        "parse should fail",
    )?;

    assert!(err.to_string().contains("Failed to parse token response"));
    Ok(())
}

#[tokio::test]
async fn api_client_refresh_token_sends_expected_form_fields() -> anyhow::Result<()> {
    let mock_server = MockServer::start().await;
    let response = serde_json::json!({
        "access_token": "new-access-token",
        "expires_in": 1800,
        "token_type": "Bearer",
        "refresh_token": "new-refresh-token"
    });

    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .and(body_string_contains("refresh_token=old-refresh-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = anyhow::Context::context(
        ApiClient::new_with_flags(&mock_server.uri(), HttpPolicy::AllowInsecure),
        "unwrap",
    )?;
    let token =
        anyhow::Context::context(client.refresh_token("old-refresh-token").await, "unwrap")?;

    assert_eq!(token.access_token, "new-access-token");
    assert_eq!(token.refresh_token.as_deref(), Some("new-refresh-token"));
    assert_eq!(token.expires_in, 1800);
    Ok(())
}

#[tokio::test]
async fn api_client_refresh_token_surfaces_non_success_responses() -> anyhow::Result<()> {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(401).set_body_string("{\"error\":\"invalid_token\"}"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = anyhow::Context::context(
        ApiClient::new_with_flags(&mock_server.uri(), HttpPolicy::AllowInsecure),
        "unwrap",
    )?;
    let err = anyhow::Context::context(
        client.refresh_token("expired-refresh-token").await.err(),
        "refresh should fail",
    )?;

    let message = err.to_string();
    assert!(message.contains("Token refresh failed (401 Unauthorized)"));
    assert!(message.contains("invalid_token"));
    Ok(())
}

#[tokio::test]
async fn api_client_refresh_token_reports_malformed_json() -> anyhow::Result<()> {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/identity/connect/token"))
        .respond_with(ResponseTemplate::new(200).set_body_string("[]"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = anyhow::Context::context(
        ApiClient::new_with_flags(&mock_server.uri(), HttpPolicy::AllowInsecure),
        "unwrap",
    )?;
    let err = anyhow::Context::context(
        client.refresh_token("refresh-token").await.err(),
        "parse should fail",
    )?;

    assert!(err.to_string().contains("Failed to parse token response"));
    Ok(())
}

#[tokio::test]
async fn api_client_sync_sends_bearer_token_and_parses_response() -> anyhow::Result<()> {
    let mock_server = MockServer::start().await;
    let response = serde_json::json!({
        "Ciphers": [
            {
                "Id": "cipher-1",
                "Type": 1,
                "Name": "2.encrypted-name",
                "Login": {
                    "Username": "2.encrypted-username",
                    "Password": "2.encrypted-password",
                    "Uris": [
                        { "Uri": "2.encrypted-uri", "Match": 0 }
                    ]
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
        .respond_with(ResponseTemplate::new(200).set_body_json(&response))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = anyhow::Context::context(
        ApiClient::new_with_flags(&mock_server.uri(), HttpPolicy::AllowInsecure),
        "unwrap",
    )?;
    let sync = anyhow::Context::context(client.sync("access-token").await, "unwrap")?;

    assert_eq!(sync.ciphers.len(), 1);
    assert_eq!(sync.profile.email, "user@example.com");
    Ok(())
}

#[tokio::test]
async fn api_client_sync_surfaces_non_success_responses() -> anyhow::Result<()> {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(403).set_body_string("{\"error\":\"forbidden\"}"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = anyhow::Context::context(
        ApiClient::new_with_flags(&mock_server.uri(), HttpPolicy::AllowInsecure),
        "unwrap",
    )?;
    let err =
        anyhow::Context::context(client.sync("access-token").await.err(), "sync should fail")?;

    let message = err.to_string();
    assert!(message.contains("Sync failed (403 Forbidden)"));
    assert!(message.contains("forbidden"));
    Ok(())
}

#[tokio::test]
async fn api_client_sync_reports_malformed_json() -> anyhow::Result<()> {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/api/sync"))
        .respond_with(ResponseTemplate::new(200).set_body_string("null"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = anyhow::Context::context(
        ApiClient::new_with_flags(&mock_server.uri(), HttpPolicy::AllowInsecure),
        "unwrap",
    )?;
    let err =
        anyhow::Context::context(client.sync("access-token").await.err(), "parse should fail")?;

    assert!(err.to_string().contains("Failed to parse sync response"));
    Ok(())
}

#[tokio::test]
async fn api_client_ciphers_sends_bearer_token_and_parses_response() -> anyhow::Result<()> {
    let mock_server = MockServer::start().await;
    let response = serde_json::json!({
        "object": "list",
        "data": [
            {
                "id": "cipher-ssh",
                "type": 5,
                "name": "2.encrypted-name",
                "sshKey": {
                    "privateKey": "2.encrypted-private-key",
                    "publicKey": "2.encrypted-public-key",
                    "fingerprint": "2.encrypted-fingerprint"
                }
            }
        ]
    });

    Mock::given(method("GET"))
        .and(path("/api/ciphers"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = anyhow::Context::context(
        ApiClient::new_with_flags(&mock_server.uri(), HttpPolicy::AllowInsecure),
        "unwrap",
    )?;
    let ciphers = anyhow::Context::context(client.ciphers("access-token").await, "unwrap")?;

    assert_eq!(ciphers.data.len(), 1);
    assert_eq!(ciphers.data[0].id, "cipher-ssh");
    assert_eq!(
        ciphers.data[0]
            .cipher_data
            .as_ref()
            .map(vaultwarden_cli::models::CipherData::cipher_type),
        Some(CipherType::SshKey)
    );
    assert!(
        ciphers.data[0]
            .cipher_data
            .as_ref()
            .is_some_and(|cd| matches!(cd, CipherData::SshKey(_)))
    );
    Ok(())
}

#[tokio::test]
async fn api_client_cipher_by_id_sends_bearer_token_and_parses_response() -> anyhow::Result<()> {
    let mock_server = MockServer::start().await;
    let response = serde_json::json!({
        "id": "cipher-ssh",
        "type": 5,
        "name": "2.encrypted-name",
        "sshKey": {
            "privateKey": "2.encrypted-private-key",
            "publicKey": "2.encrypted-public-key",
            "fingerprint": "2.encrypted-fingerprint"
        }
    });

    Mock::given(method("GET"))
        .and(path("/api/ciphers/cipher-ssh"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = anyhow::Context::context(
        ApiClient::new_with_flags(&mock_server.uri(), HttpPolicy::AllowInsecure),
        "unwrap",
    )?;
    let cipher = anyhow::Context::context(
        client.cipher_by_id("access-token", "cipher-ssh").await,
        "unwrap",
    )?;

    assert_eq!(cipher.id, "cipher-ssh");
    assert_eq!(
        cipher
            .cipher_data
            .as_ref()
            .map(vaultwarden_cli::models::CipherData::cipher_type),
        Some(CipherType::SshKey)
    );
    assert!(
        cipher
            .cipher_data
            .as_ref()
            .is_some_and(|cd| matches!(cd, CipherData::SshKey(_)))
    );
    Ok(())
}

#[tokio::test]
async fn api_client_ciphers_filtered_sends_query_params() -> anyhow::Result<()> {
    let mock_server = MockServer::start().await;
    let response = serde_json::json!({
        "object": "list",
        "data": []
    });

    Mock::given(method("GET"))
        .and(path("/api/ciphers"))
        .and(query_param("organizationId", "org-1"))
        .and(query_param("collectionId", "col-1"))
        .and(query_param("type", "5"))
        .and(header("authorization", "Bearer access-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = anyhow::Context::context(
        ApiClient::new_with_flags(&mock_server.uri(), HttpPolicy::AllowInsecure),
        "unwrap",
    )?;
    let ciphers = anyhow::Context::context(
        client
            .ciphers_filtered(
                "access-token",
                Some("org-1"),
                Some("col-1"),
                Some(CipherType::SshKey),
            )
            .await,
        "unwrap",
    )?;

    assert!(ciphers.data.is_empty());
    Ok(())
}

#[tokio::test]
async fn api_client_check_server_returns_false_for_non_success_status() -> anyhow::Result<()> {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/alive"))
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = anyhow::Context::context(
        ApiClient::new_with_flags(&mock_server.uri(), HttpPolicy::AllowInsecure),
        "unwrap",
    )?;
    let is_alive = anyhow::Context::context(client.check_server().await, "unwrap")?;

    assert!(!is_alive);
    Ok(())
}

#[tokio::test]
async fn api_client_check_server_reports_transport_errors() -> anyhow::Result<()> {
    let client = anyhow::Context::context(
        ApiClient::new_with_flags("http://127.0.0.1:9", HttpPolicy::AllowInsecure),
        "unwrap",
    )?;

    let err = anyhow::Context::context(client.check_server().await.err(), "transport should fail")?;

    assert!(err.to_string().contains("Failed to check server status"));
    Ok(())
}

#[tokio::test]
async fn api_client_sends_client_identification_headers() -> anyhow::Result<()> {
    let mock_server = MockServer::start().await;

    // The mock only matches when the request carries both client-identification
    // headers, so `.expect(1)` fails at teardown if either is missing. The
    // expected values come from crate metadata, matching how `ApiClient` builds
    // them (`CARGO_PKG_VERSION` / `CARGO_PKG_NAME`) rather than hardcoded strings.
    Mock::given(method("GET"))
        .and(path("/alive"))
        .and(header(
            "bitwarden-client-version",
            env!("CARGO_PKG_VERSION"),
        ))
        .and(header(
            "user-agent",
            concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION")),
        ))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = anyhow::Context::context(
        ApiClient::new_with_flags(&mock_server.uri(), HttpPolicy::AllowInsecure),
        "unwrap",
    )?;
    let is_alive = anyhow::Context::context(client.check_server().await, "unwrap")?;

    assert!(is_alive);
    Ok(())
}
