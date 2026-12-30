use crate::config::Config;
use crate::models::CipherType;
use crate::models::{CipherListResponse, SyncResponse, TokenResponse};
use anyhow::{Context, Result};
use reqwest::{Client, Response, Url};

/// Percent-encode set for interpolating a raw id into a single URL path
/// segment. Encodes every byte that is not a valid RFC 3986 path-segment
/// character (`pchar`), so reserved delimiters like `/`, `?`, and `#` in an id
/// cannot redirect the request to a different endpoint, while leaving normal
/// id characters (alphanumerics, `-`, `_`, `.`, `~`, sub-delims, `:`, `@`)
/// untouched.
static CIPHER_ID_PATH_ENCODE_SET: &percent_encoding::AsciiSet = &percent_encoding::CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'/')
    .add(b'\\')
    .add(b'^')
    .add(b'[')
    .add(b']')
    .add(b'|')
    .add(b'%');

const API_ERROR_BODY_LIMIT_BYTES: usize = 4096;
/// Upper bound (in bytes) on a deserialized success response body. Guards
/// against memory exhaustion from a malicious or compromised server streaming
/// an unbounded JSON body into memory. Error bodies are already capped at
/// [`API_ERROR_BODY_LIMIT_BYTES`]; success bodies previously were not.
const API_SUCCESS_BODY_LIMIT_BYTES: usize = 16 * 1024 * 1024;
/// Upper bound (in bytes) on a deserialized auth/token response body
/// (login and `refresh_token` via `post_form`). These carry the most sensitive
/// inputs and legitimately never approach the general success bound, so a
/// tighter cap is applied to the token endpoint as well.
const API_TOKEN_RESPONSE_BODY_LIMIT_BYTES: usize = 1024 * 1024;

fn sanitize_error_body_snippet(body: &str) -> String {
    body.chars().flat_map(char::escape_default).collect()
}

async fn bounded_error_body_snippet(mut response: Response) -> String {
    let mut body = Vec::new();
    let mut truncated = false;

    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = API_ERROR_BODY_LIMIT_BYTES.saturating_sub(body.len());
                if remaining == 0 {
                    truncated = true;
                    break;
                }
                if chunk.len() > remaining {
                    body.extend_from_slice(&chunk[..remaining]);
                    truncated = true;
                    break;
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(err) => return format!("<failed to read error response body: {err}>"),
        }
    }

    let snippet = String::from_utf8_lossy(&body);
    let sanitized = sanitize_error_body_snippet(&snippet);
    if truncated {
        format!("{sanitized} [truncated after {API_ERROR_BODY_LIMIT_BYTES} bytes]")
    } else {
        sanitized
    }
}

/// Read a full response body into memory, failing if it exceeds `limit` bytes.
/// Used for success responses before deserialization so an oversized body is
/// rejected instead of being buffered unboundedly.
async fn read_bounded_body(mut response: Response, limit: usize, kind: &str) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = limit.saturating_sub(body.len());
                if remaining == 0 || chunk.len() > remaining {
                    anyhow::bail!("{kind} response body exceeded the {limit}-byte limit");
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(err) => anyhow::bail!("failed to read {kind} response body: {err}"),
        }
    }
    Ok(body)
}

pub struct ApiClient {
    client: Client,
    base_url: String,
}

/// Policy for insecure `http://` server URLs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HttpPolicy {
    /// Permit `http://` URLs (secrets sent unencrypted).
    AllowInsecure,
    /// Require `https://` URLs.
    #[default]
    RequireHttps,
}

impl HttpPolicy {
    /// Return whether insecure HTTP URLs are permitted.
    #[must_use]
    pub const fn allows_insecure_http(self) -> bool {
        matches!(self, Self::AllowInsecure)
    }
}

impl ApiClient {
    /// Create a new API client with default security flags.
    ///
    /// # Errors
    ///
    /// Returns an error if the server URL does not start with `https://` or
    /// `http://`, if an insecure `http://` URL is rejected, or if the HTTP
    /// client cannot be built.
    pub fn new(base_url: &str) -> Result<Self> {
        Self::new_with_flags(base_url, HttpPolicy::RequireHttps)
    }

    /// Create a new API client with explicit security flags.
    ///
    /// `http_policy`: [`HttpPolicy::AllowInsecure`] permits http:// URLs (CLI
    /// flag overrides env var). [`HttpPolicy::RequireHttps`] falls back to the
    /// `VAULTWARDEN_ALLOW_HTTP` env var.
    ///
    /// # Errors
    ///
    /// Returns an error if the server URL does not start with `https://` or
    /// `http://`, if an insecure `http://` URL is rejected without the
    /// `--allow-insecure-http` flag or `VAULTWARDEN_ALLOW_HTTP=1`, or if the
    /// HTTP client cannot be built (including an invalid `CARGO_PKG_VERSION`
    /// header value).
    pub fn new_with_flags(base_url: &str, http_policy: HttpPolicy) -> Result<Self> {
        crate::install_rustls_crypto_provider();

        // Validate server URL scheme to prevent SSRF and credential leakage
        let trimmed = base_url.trim_end_matches('/');
        if !trimmed.starts_with("https://") && !trimmed.starts_with("http://") {
            anyhow::bail!(
                "Invalid server URL: must start with https:// or http://. Got: {base_url}"
            );
        }
        if trimmed.starts_with("http://") {
            // CLI flag takes precedence; fall back to env var
            let allow_http = http_policy.allows_insecure_http()
                || std::env::var("VAULTWARDEN_ALLOW_HTTP")
                    .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            if !allow_http {
                anyhow::bail!(
                    "Insecure server URL rejected: only https:// is allowed in production. \
                     Got: {base_url}\n\
                     To permit http:// URLs, use --allow-insecure-http or set VAULTWARDEN_ALLOW_HTTP=1."
                );
            }
            eprintln!(
                "Warning: Using insecure HTTP connection. Secrets will be sent unencrypted. Use https:// in production."
            );
        }

        // Identify this client to the server. Some Bitwarden-compatible servers
        // (e.g. Vaultwarden) expect a `Bitwarden-Client-Version` header and log an
        // error for every request that omits it; the request still succeeds, but the
        // server's error log fills up. Send our crate version (a valid semver, which
        // such servers parse) plus a User-Agent — both sourced from Cargo.toml so they
        // track the crate with no hardcoded strings.
        let mut default_headers = reqwest::header::HeaderMap::new();
        default_headers.insert(
            reqwest::header::HeaderName::from_static("bitwarden-client-version"),
            // `from_str` (not `from_static`) so a malformed version fails gracefully
            // through this constructor's `Result` instead of panicking at runtime.
            reqwest::header::HeaderValue::from_str(env!("CARGO_PKG_VERSION"))
                .context("CARGO_PKG_VERSION is not a valid HTTP header value")?,
        );

        let client = Client::builder()
            .user_agent(concat!(
                env!("CARGO_PKG_NAME"),
                "/",
                env!("CARGO_PKG_VERSION")
            ))
            .default_headers(default_headers)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(60))
            .connect_timeout(std::time::Duration::from_secs(15))
            .build()
            .context("Failed to create HTTP client")?;

        // Normalize base URL (remove trailing slash)
        let base_url = trimmed.to_string();

        Ok(Self { client, base_url })
    }

    /// Create an API client from the given config with default security flags.
    ///
    /// # Errors
    ///
    /// Returns an error if no server is configured, or if [`ApiClient::new`]
    /// fails (e.g. an invalid or rejected server URL, or an HTTP client build
    /// failure).
    pub fn from_config(config: &Config) -> Result<Self> {
        let server = config.get_server().context("No server configured")?;
        Self::new(server)
    }

    /// Create an API client from config with explicit security flags.
    ///
    /// # Errors
    ///
    /// Returns an error if no server is configured, or if
    /// [`ApiClient::new_with_flags`] fails (e.g. an invalid or rejected server
    /// URL, or an HTTP client build failure).
    pub fn from_config_with_flags(config: &Config, http_policy: HttpPolicy) -> Result<Self> {
        let server = config.get_server().context("No server configured")?;
        Self::new_with_flags(server, http_policy)
    }

    /// Log in using the `OAuth2` client-credentials token endpoint.
    ///
    /// # Errors
    ///
    /// Returns an error if the token request cannot be sent, if the server
    /// returns a non-success status, or if the response body cannot be parsed
    /// as a [`TokenResponse`].
    pub async fn login(&self, client_id: &str, client_secret: &str) -> Result<TokenResponse> {
        let params = [
            ("grant_type", "client_credentials"),
            ("scope", "api"),
            ("client_id", client_id),
            ("client_secret", client_secret),
            ("deviceType", "14"), // CLI device type
            ("deviceIdentifier", "vaultwarden-cli"),
            ("deviceName", "Vaultwarden CLI"),
        ];

        self.post_form(
            "/identity/connect/token",
            &params,
            "login",
            "Login",
            "Failed to parse token response",
        )
        .await
    }

    /// Refresh the access token using the `OAuth2` refresh-token endpoint.
    ///
    /// # Errors
    ///
    /// Returns an error if the token refresh request cannot be sent, if the
    /// server returns a non-success status, or if the response body cannot be
    /// parsed as a [`TokenResponse`].
    pub async fn refresh_token(&self, refresh_token: &str) -> Result<TokenResponse> {
        let params = [
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ];

        self.post_form(
            "/identity/connect/token",
            &params,
            "token refresh",
            "Token refresh",
            "Failed to parse token response",
        )
        .await
    }

    /// Sync vault data for the authenticated user.
    ///
    /// # Errors
    ///
    /// Returns an error if the sync request cannot be sent, if the server
    /// returns a non-success status, or if the response body cannot be parsed
    /// as a [`SyncResponse`].
    pub async fn sync(&self, access_token: &str) -> Result<SyncResponse> {
        self.get_json(
            "/api/sync",
            access_token,
            "sync",
            "Sync",
            "Failed to parse sync response",
        )
        .await
    }

    /// List all ciphers for the authenticated user.
    ///
    /// # Errors
    ///
    /// Returns an error if the cipher list request cannot be sent, if the
    /// server returns a non-success status, or if the response body cannot be
    /// parsed as a [`CipherListResponse`].
    pub async fn ciphers(&self, access_token: &str) -> Result<CipherListResponse> {
        self.get_json(
            "/api/ciphers",
            access_token,
            "cipher list",
            "Cipher list",
            "Failed to parse cipher list response",
        )
        .await
    }

    /// Fetch a single cipher by its ID.
    ///
    /// # Errors
    ///
    /// Returns an error if the request cannot be sent, if the server returns a
    /// non-success status, or if the response body cannot be parsed as a
    /// [`crate::models::Cipher`].
    pub async fn cipher_by_id(
        &self,
        access_token: &str,
        cipher_id: &str,
    ) -> Result<crate::models::Cipher> {
        // Percent-encode cipher_id as a single path segment so characters such
        // as `/`, `?`, or `#` in an id cannot alter the request target (the
        // path is interpolated into the URL before parsing, unlike query values
        // which are percent-encoded via query_pairs_mut).
        let encoded_id =
            percent_encoding::utf8_percent_encode(cipher_id, CIPHER_ID_PATH_ENCODE_SET);
        let path = format!("/api/ciphers/{encoded_id}");
        self.get_json(
            &path,
            access_token,
            "cipher",
            "Cipher",
            "Failed to parse cipher response",
        )
        .await
    }

    /// List ciphers filtered by organization, collection, and/or cipher type.
    ///
    /// # Errors
    ///
    /// Returns an error if the request cannot be sent, if the server returns a
    /// non-success status, or if the response body cannot be parsed as a
    /// [`CipherListResponse`].
    pub async fn ciphers_filtered(
        &self,
        access_token: &str,
        organization_id: Option<&str>,
        collection_id: Option<&str>,
        cipher_type: Option<CipherType>,
    ) -> Result<CipherListResponse> {
        let mut params = Vec::new();
        if let Some(value) = organization_id {
            params.push(("organizationId", value.to_string()));
        }
        if let Some(value) = collection_id {
            params.push(("collectionId", value.to_string()));
        }
        if let Some(value) = cipher_type {
            params.push(("type", (value as u8).to_string()));
        }

        self.get_json_with_query(
            "/api/ciphers",
            &params,
            access_token,
            "filtered cipher list",
            "Filtered cipher list",
            "Failed to parse cipher list response",
        )
        .await
    }

    /// Check whether the server is reachable and healthy.
    ///
    /// Returns `true` if the server responds with a success status to its
    /// `/alive` endpoint.
    ///
    /// # Errors
    ///
    /// Returns an error if the health-check request cannot be sent.
    pub async fn check_server(&self) -> Result<bool> {
        let url = format!("{}/alive", self.base_url);

        let response = self
            .client
            .get(&url)
            .send()
            .await
            .context("Failed to check server status")?;

        Ok(response.status().is_success())
    }

    async fn post_form<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        params: &[(&str, &str)],
        operation: &str,
        error_prefix: &str,
        parse_context: &str,
    ) -> Result<T> {
        let url = format!("{}{}", self.base_url, path);
        let response = self
            .client
            .post(&url)
            .form(params)
            .send()
            .await
            .with_context(|| format!("Failed to send {operation} request"))?;

        if !response.status().is_success() {
            let status = response.status();
            let body = bounded_error_body_snippet(response).await;
            anyhow::bail!("{error_prefix} failed ({status}): {body}");
        }

        let bytes = read_bounded_body(response, API_TOKEN_RESPONSE_BODY_LIMIT_BYTES, "token")
            .await
            .with_context(|| format!("Failed to read {operation} response"))?;
        serde_json::from_slice::<T>(&bytes).with_context(|| parse_context.to_string())
    }

    async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        access_token: &str,
        operation: &str,
        error_prefix: &str,
        parse_context: &str,
    ) -> Result<T> {
        self.get_json_with_query(
            path,
            &[],
            access_token,
            operation,
            error_prefix,
            parse_context,
        )
        .await
    }

    async fn get_json_with_query<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
        access_token: &str,
        operation: &str,
        error_prefix: &str,
        parse_context: &str,
    ) -> Result<T> {
        let mut url = Url::parse(&format!("{}{}", self.base_url, path))
            .context("Failed to build request URL")?;
        {
            let mut query_pairs = url.query_pairs_mut();
            for (key, value) in query {
                query_pairs.append_pair(key, value);
            }
        }
        let response = self
            .client
            .get(url)
            .bearer_auth(access_token)
            .send()
            .await
            .with_context(|| format!("Failed to send {operation} request"))?;

        if !response.status().is_success() {
            let status = response.status();
            let body = bounded_error_body_snippet(response).await;
            anyhow::bail!("{error_prefix} failed ({status}): {body}");
        }

        let bytes = read_bounded_body(response, API_SUCCESS_BODY_LIMIT_BYTES, "success")
            .await
            .with_context(|| format!("Failed to read {operation} response"))?;
        serde_json::from_slice::<T>(&bytes).with_context(|| parse_context.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn client_for(server: &MockServer) -> anyhow::Result<ApiClient> {
        // wiremock serves plain http; allow_insecure_http permits it for the client.
        anyhow::Context::context(
            ApiClient::new_with_flags(&server.uri(), HttpPolicy::AllowInsecure),
            "unwrap",
        )
    }

    #[tokio::test]
    async fn rejects_oversized_success_response_body() -> anyhow::Result<()> {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/sync"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("x".repeat(API_SUCCESS_BODY_LIMIT_BYTES + 1)),
            )
            .mount(&server)
            .await;

        let client = client_for(&server)?;
        let err = anyhow::Context::context(
            client
                .get_json::<SyncResponse>("/api/sync", "token", "sync", "sync", "sync response")
                .await
                .err(),
            "expected error",
        )?;

        let msg = format!("{err:#}");
        assert!(
            msg.contains(&format!("{API_SUCCESS_BODY_LIMIT_BYTES}-byte limit")),
            "expected a limit error, got: {msg}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn rejects_oversized_token_response_body_during_login() -> anyhow::Result<()> {
        // Mirrors a malicious/compromised identity endpoint streaming a
        // multi-GB /identity/connect/token body: the client must reject once
        // the token bound is exceeded instead of buffering the whole body.
        // We send `limit + 1` bytes — the smallest payload that trips the
        // bound — so the assertion proves bounded rejection without allocating
        // a multi-GB test payload.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/identity/connect/token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("x".repeat(API_TOKEN_RESPONSE_BODY_LIMIT_BYTES + 1)),
            )
            .mount(&server)
            .await;

        let client = client_for(&server)?;
        let err = anyhow::Context::context(
            client.login("client-id", "client-secret").await.err(),
            "expected error",
        )?;

        let msg = format!("{err:#}");
        assert!(
            msg.contains(&format!("{API_TOKEN_RESPONSE_BODY_LIMIT_BYTES}-byte limit")),
            "expected a token-body limit error, got: {msg}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn accepts_success_response_within_limit() -> anyhow::Result<()> {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/sync"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ciphers": [],
                "folders": [],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            })))
            .mount(&server)
            .await;

        let client = client_for(&server)?;
        let sync = anyhow::Context::context(
            client
                .get_json::<SyncResponse>("/api/sync", "token", "sync", "sync", "sync response")
                .await,
            "valid response within limit should deserialize",
        )?;

        assert!(sync.ciphers.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn hostile_redirect_does_not_resend_credential_body() -> anyhow::Result<()> {
        // A hostile identity server that redirects the credential-bearing login
        // POST to a second host. Redirects are disabled on the client, so the
        // 307 is surfaced as an error and the client_secret body is never
        // re-sent to the target host.
        let target = MockServer::start().await;
        let hostile = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/identity/connect/token"))
            .respond_with(ResponseTemplate::new(307).append_header("Location", target.uri()))
            .mount(&hostile)
            .await;

        let client = client_for(&hostile)?;
        let err = anyhow::Context::context(
            client
                .login("client-id", "super-secret-client-secret")
                .await
                .err(),
            "expected error",
        )?;

        let msg = format!("{err:#}");
        assert!(
            msg.contains("Login failed (307"),
            "expected the 307 redirect to surface as a login error, got: {msg}"
        );

        let target_requests = anyhow::Context::context(target.received_requests().await, "unwrap")?;
        assert!(
            target_requests.is_empty(),
            "credential body must not be re-sent to the redirect target, got {} requests",
            target_requests.len()
        );
        Ok(())
    }

    #[tokio::test]
    async fn cipher_by_id_percent_encodes_special_characters_in_path() -> anyhow::Result<()> {
        let id = "abc/def?x=1#y";
        // `/`, `?`, and `#` are encoded; `=` is a valid path sub-delim and is left as-is.
        let encoded = "abc%2Fdef%3Fx=1%23y";
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": id,
                "Type": 1
            })))
            .mount(&server)
            .await;

        let client = client_for(&server)?;
        let cipher = anyhow::Context::context(
            client.cipher_by_id("token", id).await,
            "encoded-id request should hit the correct endpoint",
        )?;

        assert_eq!(cipher.id.as_str(), id);

        // The id must be sent as a single percent-encoded path segment, not
        // split into `/api/ciphers/abc/def` with a query/fragment appended.
        let received = anyhow::Context::context(server.received_requests().await, "unwrap")?;
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].url.path(), format!("/api/ciphers/{encoded}"));
        Ok(())
    }

    fn json_padded_to(value: &serde_json::Value, len: usize) -> anyhow::Result<String> {
        let mut body = anyhow::Context::context(serde_json::to_string(value), "serialize json")?;
        assert!(body.len() <= len, "base json exceeds the padding target");
        body.push_str(&" ".repeat(len - body.len()));
        Ok(body)
    }

    #[tokio::test]
    async fn accepts_success_response_body_above_weakened_constant() -> anyhow::Result<()> {
        // `API_SUCCESS_BODY_LIMIT_BYTES` is `16 * 1024 * 1024`. Mutating either
        // multiplication into an addition yields a bound far below the real one
        // (1_048_592 or 17_408 bytes). A valid success body just above those
        // weakened bounds must still deserialize.
        let server = MockServer::start().await;
        let body = json_padded_to(
            &serde_json::json!({
                "ciphers": [],
                "folders": [],
                "collections": [],
                "profile": {
                    "id": "user-1",
                    "email": "user@example.com",
                    "organizations": []
                }
            }),
            1_048_593,
        )?;
        Mock::given(method("GET"))
            .and(path("/api/sync"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&server)
            .await;

        let client = client_for(&server)?;
        let sync = anyhow::Context::context(
            client
                .get_json::<SyncResponse>("/api/sync", "token", "sync", "sync", "sync response")
                .await,
            "a success body above the weakened bound should deserialize",
        )?;

        assert!(sync.ciphers.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn accepts_token_response_body_above_weakened_constant() -> anyhow::Result<()> {
        // `API_TOKEN_RESPONSE_BODY_LIMIT_BYTES` is `1024 * 1024`; mutating it to
        // `1024 + 1024` yields a 2_048-byte bound. A valid token body above that
        // weakened bound must still deserialize.
        let server = MockServer::start().await;
        let body = json_padded_to(
            &serde_json::json!({
                "access_token": "access-token",
                "expires_in": 1800,
                "token_type": "Bearer",
                "refresh_token": "refresh-token"
            }),
            3_000,
        )?;
        Mock::given(method("POST"))
            .and(path("/identity/connect/token"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&server)
            .await;

        let client = client_for(&server)?;
        let token = anyhow::Context::context(
            client.login("client-id", "client-secret").await,
            "a token body above the weakened bound should deserialize",
        )?;

        assert_eq!(token.access_token, "access-token");
        Ok(())
    }

    #[tokio::test]
    async fn error_body_exactly_at_limit_is_not_marked_truncated() -> anyhow::Result<()> {
        // A body of exactly `API_ERROR_BODY_LIMIT_BYTES` bytes fits the bound
        // exactly; only bodies beyond it are truncated and marked.
        let server = MockServer::start().await;
        let body = "A".repeat(API_ERROR_BODY_LIMIT_BYTES);
        Mock::given(method("POST"))
            .and(path("/identity/connect/token"))
            .respond_with(ResponseTemplate::new(500).set_body_string(body.clone()))
            .mount(&server)
            .await;

        let client = client_for(&server)?;
        let err = anyhow::Context::context(
            client.login("client-id", "client-secret").await.err(),
            "expected error",
        )?;
        let message = err.to_string();

        assert!(
            message.contains(&body),
            "expected the full exactly-sized body, got: {message}"
        );
        assert!(
            !message.contains("[truncated"),
            "an exactly-sized error body must not be marked truncated: {message}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn accepts_token_response_body_exactly_at_limit() -> anyhow::Result<()> {
        // A token body of exactly `API_TOKEN_RESPONSE_BODY_LIMIT_BYTES` bytes is
        // within the bound and must be accepted; rejecting it would turn the
        // inclusive limit into an exclusive one.
        let server = MockServer::start().await;
        let body = json_padded_to(
            &serde_json::json!({
                "access_token": "access-token",
                "expires_in": 1800,
                "token_type": "Bearer",
                "refresh_token": "refresh-token"
            }),
            API_TOKEN_RESPONSE_BODY_LIMIT_BYTES,
        )?;
        Mock::given(method("POST"))
            .and(path("/identity/connect/token"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&server)
            .await;

        let client = client_for(&server)?;
        let token = anyhow::Context::context(
            client.login("client-id", "client-secret").await,
            "an exactly-sized token body is within the limit",
        )?;

        assert_eq!(token.access_token, "access-token");
        Ok(())
    }
}
