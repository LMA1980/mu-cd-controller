//! Authorization adapter bridging edge proxy / service tokens with `mu-auth` policy folios
//! and live `step-ca` mTLS session introspection + SSE invalidation from `mu-ci-controller`.

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use mu_auth::{
    canonical_super_operator_folios, AuthAuthority, FolioCatalog, FolioError, FolioId, Principal,
    RoleActivation, RoleCatalog, RoleFolioIndex, RoleId, RoleLease, RoleLeases, RoleSpec,
    SessionEvaluation, SessionIntrospectionResponse, SessionInvalidationEvent, StepUpRequirement,
    SubsystemId, SUPER_OPERATOR_ROLE_ID,
};
pub use mu_auth::{
    POLICY_AB_UNREDACTED_READ, POLICY_CD_UNREDACTED_READ, POLICY_SYSTEM_UNREDACTED_READ,
};
use rustls::pki_types::ServerName;
use serde_json::json;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::error::TlsError;
use crate::tls::TlsConfig;

/// Canonical policy identifier required to read ecosystem-agnostic CD runs (`GET /api/cd/runs`).
pub const POLICY_CD_RUNS_READ: &str = "cd:runs.read";
/// Canonical policy identifier controlling step-level CD trace visibility (`GET /api/cd/runs`).
pub const POLICY_CD_STEPS_READ: &str = "cd:steps.read";
/// Canonical policy identifier required to read A/B slots, gates, leases, and SSE events.
pub const POLICY_AB_SLOTS_READ: &str = "ab:slots.read";
/// Canonical policy identifier required to view unredacted integration-test `log_excerpt` fields.
pub const POLICY_AB_GATE_LOGS_READ: &str = "ab:gate.logs.read";
/// Canonical policy identifier required to invoke emergency `POST /api/cd/deployments/{id}/rollback`.
pub const POLICY_AB_ROLLBACK: &str = "ab:rollback";

/// Service-only capability gating automated `POST /api/cd/deploy` triggers from `mu-ci-controller`.
pub const POLICY_CD_SERVICE_DEPLOY: &str = "cd:service.deploy";

/// Canonical pinned baseline role (`cd:runs.read`, `cd:steps.read`, `ab:slots.read` — redacted logs, no rollback).
pub const ROLE_MEMBER: &str = "member";
/// Elective role unlocking unredacted `ab:gate.logs.read` diagnostic excerpts.
pub const ROLE_GATE_INSPECTOR: &str = "gate-inspector";
/// Time-bounded emergency role unlocking `ab:rollback` (`folio:ab:operate`) + gate logs.
pub const ROLE_AB_EMERGENCY: &str = "ab-emergency";
/// Time-bounded platform admin role with full CD/A|B read + emergency rollback visibility.
pub const ROLE_PLATFORM_ADMIN: &str = "platform-admin";
/// Time-bounded Passkey-gated diagnostic inspector unlocking unredacted CD & A/B logs/paths.
pub const ROLE_DIAGNOSTIC_INSPECTOR: &str = "diagnostic-inspector";
/// Passkey-gated renewable all-access role (2m idle, 15m hard, single +15m last-2m renewal).
pub const ROLE_SUPER_OPERATOR: &str = SUPER_OPERATOR_ROLE_ID;

/// Default TTL for cached mTLS session introspection lookups (bounded further by lease expiry).
pub const DEFAULT_INTROSPECTION_CACHE_TTL: Duration = Duration::from_secs(30);
/// Default HTTP timeout for mTLS introspection requests.
pub const DEFAULT_INTROSPECTION_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Default reconnect delay for the mTLS SSE session-invalidation listener.
pub const DEFAULT_SSE_RECONNECT_DELAY: Duration = Duration::from_secs(1);

const HEADER_PROXY_SECRET: &str = "x-proxy-secret";
const HEADER_FORWARDED_USER: &str = "x-forwarded-user";

/// Reads and trims a secret file (e.g. `MU_CD_CONTROLLER_API_TOKEN_FILE` /
/// `MUCONDE_CD_API_TOKEN_FILE` or `MU_CD_CONTROLLER_PROXY_SECRET_FILE` / `MUCONDE_PROXY_SECRET_FILE`),
/// failing closed (`None`) if the path does not exist, cannot be read, or trims to empty.
#[must_use]
pub fn load_secret_file(path: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Constant-time string equality check avoiding early exits when comparing tokens/secrets.
#[must_use]
pub fn constant_time_str_eq(lhs: &str, rhs: &str) -> bool {
    let a = lhs.as_bytes();
    let b = rhs.as_bytes();
    let max_len = a.len().max(b.len());
    let mut diff = 0u8;
    for i in 0..max_len {
        let ba = if i < a.len() { a[i] } else { 0 };
        let bb = if i < b.len() { b[i] } else { 0 };
        diff |= ba ^ bb;
    }
    bool::from(diff.ct_eq(&0u8) & (a.len() as u64).ct_eq(&(b.len() as u64)))
}

fn validate_github_login(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 39 {
        return None;
    }
    if trimmed.starts_with('-') || trimmed.ends_with('-') {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn role_id(raw: &str) -> RoleId {
    RoleId::new(raw).expect("static canonical role id must be valid")
}

fn folio_id(raw: &str) -> FolioId {
    FolioId::new(raw).expect("static canonical folio id must be valid")
}

/// Constructs the default `mu-auth` [`AuthAuthority`] for `mu-cd-controller` using
/// canonical CD and A|B deployment manifests (`zero ab:promote`).
#[must_use]
pub fn default_authority() -> AuthAuthority {
    let folio_catalog = FolioCatalog::with_canonical_manifests();
    let role_catalog = RoleCatalog::from_roles([
        RoleSpec::pinned_baseline(
            role_id(ROLE_MEMBER),
            Some("Member"),
            "Baseline authenticated read-only CD and A/B slot visibility (redacted logs)",
        )
        .expect("valid baseline role"),
        RoleSpec::elective(
            role_id(ROLE_GATE_INSPECTOR),
            Some("Gate Inspector"),
            "Unlocks unredacted A/B integration gate log excerpts",
            StepUpRequirement::None,
        )
        .expect("valid elective role"),
        RoleSpec::timed(
            role_id(ROLE_AB_EMERGENCY),
            Some("AB Emergency Operator"),
            "Time-bounded Passkey-gated permission to execute emergency A/B rollback",
            900,
            300,
        )
        .expect("valid timed ab-emergency role"),
        RoleSpec::timed(
            role_id(ROLE_PLATFORM_ADMIN),
            Some("Platform Admin"),
            "Time-bounded Passkey-gated platform emergency operator role",
            1800,
            300,
        )
        .expect("valid timed platform-admin role"),
        RoleSpec::timed(
            role_id(ROLE_DIAGNOSTIC_INSPECTOR),
            Some("Diagnostic Inspector"),
            "Time-bounded Passkey-gated unredacted CD and A/B diagnostic log inspection",
            900,
            300,
        )
        .expect("valid timed diagnostic-inspector role"),
        RoleSpec::super_operator(),
    ])
    .expect("canonical controller roles must validate");

    let mut index = RoleFolioIndex::new();
    index
        .set_role_folios(
            role_id(ROLE_MEMBER),
            BTreeSet::from([folio_id("folio:cd:read"), folio_id("folio:ab:read")]),
            &folio_catalog,
            &role_catalog,
        )
        .expect("member folios must validate");
    index
        .set_role_folios(
            role_id(ROLE_GATE_INSPECTOR),
            BTreeSet::from([
                folio_id("folio:cd:read"),
                folio_id("folio:ab:read"),
                folio_id("folio:ab:gate-logs"),
            ]),
            &folio_catalog,
            &role_catalog,
        )
        .expect("gate-inspector folios must validate");
    index
        .set_role_folios(
            role_id(ROLE_AB_EMERGENCY),
            BTreeSet::from([
                folio_id("folio:cd:read"),
                folio_id("folio:ab:read"),
                folio_id("folio:ab:gate-logs"),
                folio_id("folio:ab:operate"),
            ]),
            &folio_catalog,
            &role_catalog,
        )
        .expect("ab-emergency folios must validate");
    index
        .set_role_folios(
            role_id(ROLE_PLATFORM_ADMIN),
            BTreeSet::from([
                folio_id("folio:cd:read"),
                folio_id("folio:ab:read"),
                folio_id("folio:ab:gate-logs"),
                folio_id("folio:ab:operate"),
            ]),
            &folio_catalog,
            &role_catalog,
        )
        .expect("platform-admin folios must validate");
    index
        .set_role_folios(
            role_id(ROLE_DIAGNOSTIC_INSPECTOR),
            BTreeSet::from([
                folio_id("folio:cd:read"),
                folio_id("folio:ab:read"),
                folio_id("folio:ab:gate-logs"),
                folio_id("folio:cd:unredacted"),
                folio_id("folio:ab:unredacted"),
            ]),
            &folio_catalog,
            &role_catalog,
        )
        .expect("diagnostic-inspector folios must validate");
    index
        .set_role_folios(
            role_id(ROLE_SUPER_OPERATOR),
            BTreeSet::from(canonical_super_operator_folios()),
            &folio_catalog,
            &role_catalog,
        )
        .expect("super-operator folios must validate");

    AuthAuthority::new(folio_catalog, role_catalog, index)
        .expect("default canonical AuthAuthority must validate")
}

/// Registered operator principal and active `RoleLeases` evaluated by `mu-auth`.
#[derive(Debug, Clone)]
pub struct BoundOperatorSession {
    pub principal: Principal,
    pub leases: RoleLeases,
}

/// Evaluated authorization context returned to HTTP handlers after policy checks succeed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedCaller {
    /// Authenticated GitHub login when verified through edge proxy headers.
    pub principal_login: Option<String>,
    /// `true` when authenticated exclusively by service-to-service bearer token.
    pub service_only: bool,
    /// `true` when authenticated via the strictly read-only service bearer token.
    pub readonly_service: bool,
    /// `true` when the caller holds `"cd:steps.read"`.
    pub can_read_steps: bool,
    /// `true` when the caller holds `"ab:gate.logs.read"`.
    pub can_read_gate_logs: bool,
    /// `true` when the caller holds `"ab:rollback"`.
    pub can_rollback: bool,
    /// `true` when the caller holds `"cd:unredacted.read"` or `"system:unredacted.read"`.
    pub can_read_unredacted_cd: bool,
    /// `true` when the caller holds `"ab:unredacted.read"` or `"system:unredacted.read"`.
    pub can_read_unredacted_ab: bool,
}

/// Fail-closed authorization denial converted into `401 Unauthorized` or `403 Forbidden`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthRejection {
    pub status: StatusCode,
    pub error: &'static str,
    pub detail: String,
    pub www_authenticate: bool,
}

impl AuthRejection {
    fn unauthorized(detail: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            error: "unauthorized",
            detail: detail.into(),
            www_authenticate: true,
        }
    }

    fn forbidden(error: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            error,
            detail: detail.into(),
            www_authenticate: false,
        }
    }
}

impl IntoResponse for AuthRejection {
    fn into_response(self) -> Response {
        let mut resp = (
            self.status,
            Json(json!({
                "error": self.error,
                "detail": self.detail,
            })),
        )
            .into_response();
        if self.www_authenticate {
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                header::HeaderValue::from_static("Bearer realm=\"mu-cd-controller\""),
            );
        }
        resp
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServiceTokenKind {
    None,
    FullService,
    ReadOnlyService,
}

fn is_readonly_service_policy(policy: &str) -> bool {
    matches!(
        policy,
        POLICY_CD_RUNS_READ | POLICY_CD_STEPS_READ | POLICY_AB_SLOTS_READ
    )
}

fn is_full_service_policy(policy: &str) -> bool {
    is_readonly_service_policy(policy) || policy == POLICY_CD_SERVICE_DEPLOY
}

#[derive(Debug, Clone)]
struct ParsedHttpsEndpoint {
    base_url: String,
    host: String,
    host_header: String,
    port: u16,
    base_path: String,
}

fn parse_https_endpoint(raw: &str) -> Option<ParsedHttpsEndpoint> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let parsed = reqwest::Url::parse(trimmed).ok()?;
    if parsed.scheme() != "https" {
        return None;
    }
    let raw_host = parsed.host_str()?;
    let host = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if host.is_empty() {
        return None;
    }
    let port = parsed.port_or_known_default().unwrap_or(443);
    let host_header = match parsed.port() {
        Some(explicit_port) => format!("{raw_host}:{explicit_port}"),
        None => raw_host.to_string(),
    };
    let raw_path = parsed.path().trim_end_matches('/');
    let base_path = raw_path
        .strip_suffix("/internal/auth/v1/sessions")
        .or_else(|| raw_path.strip_suffix("/internal/auth/v1/events"))
        .or_else(|| raw_path.strip_suffix("/internal/auth/v1"))
        .unwrap_or(raw_path)
        .trim_end_matches('/')
        .to_string();
    let base_url = format!("https://{host_header}{base_path}");
    Some(ParsedHttpsEndpoint {
        base_url,
        host,
        host_header,
        port,
        base_path,
    })
}

fn normalize_introspection_base_url(raw: &str) -> Option<String> {
    parse_https_endpoint(raw).map(|ep| ep.base_url)
}

/// Configuration for `mu-ci-controller` `step-ca` mTLS session introspection and SSE invalidation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthIntrospectionConfig {
    /// Base URL of `mu-ci-controller` serving `/internal/auth/v1/sessions/{login}` and `/internal/auth/v1/events`.
    pub introspection_url: Option<String>,
    /// Client mTLS certificate PEM path (`MU_CD_CONTROLLER_MTLS_CERT` / `MU_AUTH_MTLS_CERT`).
    pub mtls_cert_path: Option<PathBuf>,
    /// Client mTLS private key PEM path (`MU_CD_CONTROLLER_MTLS_KEY` / `MU_AUTH_MTLS_KEY`).
    pub mtls_key_path: Option<PathBuf>,
    /// Root CA certificate PEM path (`MU_CD_CONTROLLER_MTLS_CA` / `MU_AUTH_MTLS_CA`).
    pub mtls_ca_path: Option<PathBuf>,
    /// Maximum cache TTL for introspected session responses (clamped by `expires_at_ms`).
    pub cache_ttl: Duration,
    /// Per-request HTTP timeout for session introspection queries.
    pub request_timeout: Duration,
}

impl Default for AuthIntrospectionConfig {
    fn default() -> Self {
        Self {
            introspection_url: None,
            mtls_cert_path: None,
            mtls_key_path: None,
            mtls_ca_path: None,
            cache_ttl: DEFAULT_INTROSPECTION_CACHE_TTL,
            request_timeout: DEFAULT_INTROSPECTION_REQUEST_TIMEOUT,
        }
    }
}

impl AuthIntrospectionConfig {
    /// Reads mTLS introspection configuration from process environment variables.
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_env_lookup(&|key| std::env::var(key).ok())
    }

    /// Pure parser reading mTLS introspection settings via caller-supplied environment lookup.
    #[must_use]
    pub fn from_env_lookup(lookup: &dyn Fn(&str) -> Option<String>) -> Self {
        let introspection_url = crate::first_non_empty_var(
            lookup,
            &[
                "MU_CD_CONTROLLER_AUTH_INTROSPECTION_URL",
                "MU_AUTH_INTROSPECTION_URL",
                "MU_CD_AUTH_INTROSPECTION_URL",
                "MUCONDE_AUTH_INTROSPECTION_URL",
            ],
        )
        .and_then(|raw| normalize_introspection_base_url(&raw));

        let mtls_cert_path = crate::first_non_empty_var(
            lookup,
            &[
                "MU_CD_CONTROLLER_MTLS_CERT",
                "MU_AUTH_MTLS_CERT",
                "MU_CD_CONTROLLER_TLS_CLIENT_CERT",
                "MU_CD_TLS_CLIENT_CERT",
                "MUCONDE_TLS_CLIENT_CERT",
                "TLS_CLIENT_CERT",
            ],
        )
        .map(PathBuf::from);

        let mtls_key_path = crate::first_non_empty_var(
            lookup,
            &[
                "MU_CD_CONTROLLER_MTLS_KEY",
                "MU_AUTH_MTLS_KEY",
                "MU_CD_CONTROLLER_TLS_CLIENT_KEY",
                "MU_CD_TLS_CLIENT_KEY",
                "MUCONDE_TLS_CLIENT_KEY",
                "TLS_CLIENT_KEY",
            ],
        )
        .map(PathBuf::from);

        let mtls_ca_path = crate::first_non_empty_var(
            lookup,
            &[
                "MU_CD_CONTROLLER_MTLS_CA",
                "MU_AUTH_MTLS_CA",
                "MU_CD_CONTROLLER_TLS_CA_CERT",
                "MU_CD_TLS_CA_CERT",
                "MUCONDE_TLS_CA_CERT",
                "TLS_CA_CERT",
            ],
        )
        .map(PathBuf::from);

        Self {
            introspection_url,
            mtls_cert_path,
            mtls_key_path,
            mtls_ca_path,
            ..Default::default()
        }
    }

    /// Returns `true` when an introspection URL is configured.
    #[must_use]
    pub fn is_configured(&self) -> bool {
        self.introspection_url.is_some()
    }

    /// Returns the [`TlsConfig`] assembled from configured mTLS certificate paths.
    #[must_use]
    pub fn tls_config(&self) -> TlsConfig {
        TlsConfig {
            ca_cert_path: self.mtls_ca_path.clone(),
            client_cert_path: self.mtls_cert_path.clone(),
            client_key_path: self.mtls_key_path.clone(),
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone)]
struct CachedIntrospection {
    response: SessionIntrospectionResponse,
    cache_until_ms: u64,
}

#[derive(Debug, Default)]
struct IntrospectionCacheState {
    global_gen: u64,
    user_gens: HashMap<String, u64>,
    entries: HashMap<String, CachedIntrospection>,
}

impl IntrospectionCacheState {
    fn generation_for(&self, key: &str) -> (u64, u64) {
        (
            self.global_gen,
            self.user_gens.get(key).copied().unwrap_or(0),
        )
    }

    fn invalidate(&mut self, key: &str) {
        self.entries.remove(key);
        let entry = self.user_gens.entry(key.to_string()).or_insert(0);
        *entry = entry.saturating_add(1);
    }

    fn clear_all(&mut self) {
        self.entries.clear();
        self.global_gen = self.global_gen.saturating_add(1);
    }
}

const MAX_INTROSPECTION_BODY_BYTES: usize = 256 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum ChunkParseState {
    #[default]
    SizeLine,
    Data(usize),
    DataCrLf,
    Done,
}

#[derive(Debug, Default)]
struct ChunkedStreamDecoder {
    buf: Vec<u8>,
    state: ChunkParseState,
}

impl ChunkedStreamDecoder {
    fn feed(&mut self, incoming: &[u8]) -> Result<(Vec<u8>, bool), String> {
        if !incoming.is_empty() {
            self.buf.extend_from_slice(incoming);
        }
        let mut out = Vec::new();
        loop {
            match self.state {
                ChunkParseState::SizeLine => {
                    let Some(rel_end) = self.buf.windows(2).position(|w| w == b"\r\n") else {
                        break;
                    };
                    let line_bytes = &self.buf[..rel_end];
                    let line = std::str::from_utf8(line_bytes)
                        .map_err(|_| "invalid UTF-8 in HTTP chunk size line".to_string())?;
                    let hex_len = line.split(';').next().unwrap_or("").trim();
                    let chunk_len = usize::from_str_radix(hex_len, 16)
                        .map_err(|_| format!("invalid HTTP chunk length '{hex_len}'"))?;
                    self.buf.drain(..rel_end + 2);
                    if chunk_len == 0 {
                        self.state = ChunkParseState::Done;
                        return Ok((out, true));
                    }
                    self.state = ChunkParseState::Data(chunk_len);
                }
                ChunkParseState::Data(rem) => {
                    let take = rem.min(self.buf.len());
                    if take == 0 {
                        break;
                    }
                    out.extend_from_slice(&self.buf[..take]);
                    self.buf.drain(..take);
                    if take == rem {
                        self.state = ChunkParseState::DataCrLf;
                    } else {
                        self.state = ChunkParseState::Data(rem - take);
                    }
                }
                ChunkParseState::DataCrLf => {
                    if self.buf.len() < 2 {
                        break;
                    }
                    if &self.buf[..2] != b"\r\n" {
                        return Err("missing CRLF after HTTP chunk payload".to_string());
                    }
                    self.buf.drain(..2);
                    self.state = ChunkParseState::SizeLine;
                }
                ChunkParseState::Done => {
                    return Ok((out, true));
                }
            }
        }
        Ok((out, false))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HttpResponseHead {
    status_code: u16,
    chunked: bool,
    content_length: Option<usize>,
}

fn parse_http_response_head(raw_head: &[u8]) -> Result<HttpResponseHead, String> {
    let head_str =
        std::str::from_utf8(raw_head).map_err(|_| "non-UTF-8 HTTP response headers".to_string())?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "empty HTTP response status line".to_string())?;
    let mut parts = status_line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| "missing HTTP version".to_string())?;
    if !version.starts_with("HTTP/1.") {
        return Err(format!("unsupported HTTP response version '{version}'"));
    }
    let status_code: u16 = parts
        .next()
        .ok_or_else(|| "missing HTTP status code".to_string())?
        .parse()
        .map_err(|_| "invalid HTTP status code".to_string())?;

    let mut chunked = false;
    let mut content_length = None;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let lname = name.trim().to_ascii_lowercase();
            let tval = val.trim();
            if lname == "transfer-encoding" && tval.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            } else if lname == "content-length" {
                content_length = tval.parse::<usize>().ok();
            }
        }
    }

    Ok(HttpResponseHead {
        status_code,
        chunked,
        content_length,
    })
}

struct SessionIntrospectionInner {
    endpoint: ParsedHttpsEndpoint,
    connector: TlsConnector,
    resolve_addr: Option<SocketAddr>,
    cache_ttl: Duration,
    request_timeout: Duration,
    sse_reconnect_delay: Duration,
    cache: RwLock<IntrospectionCacheState>,
    fetch_count: AtomicU64,
}

impl std::fmt::Debug for SessionIntrospectionInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionIntrospectionInner")
            .field("base_url", &self.endpoint.base_url)
            .field("resolve_addr", &self.resolve_addr)
            .field("cache_ttl", &self.cache_ttl)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

/// Asynchronous `step-ca` mTLS client querying `mu-ci-controller`'s `/internal/auth/v1/sessions/{login}`
/// endpoint over `tokio_rustls` with an SSE-invalidated local cache (`/internal/auth/v1/events`).
#[derive(Clone, Debug)]
pub struct SessionIntrospectionClient {
    inner: Arc<SessionIntrospectionInner>,
}

impl SessionIntrospectionClient {
    /// Builds a [`SessionIntrospectionClient`] from [`AuthIntrospectionConfig`], returning `Ok(None)`
    /// when `introspection_url` is unset.
    pub fn from_config(cfg: &AuthIntrospectionConfig) -> Result<Option<Self>, TlsError> {
        let Some(ref url) = cfg.introspection_url else {
            return Ok(None);
        };
        let tls = cfg.tls_config();
        let client = Self::with_options(
            url,
            &tls,
            cfg.cache_ttl,
            cfg.request_timeout,
            DEFAULT_SSE_RECONNECT_DELAY,
            None,
        )?;
        Ok(Some(client))
    }

    /// Constructs a [`SessionIntrospectionClient`] with explicit `https://` `base_url` and [`TlsConfig`].
    pub fn new(base_url: impl Into<String>, tls: &TlsConfig) -> Result<Self, TlsError> {
        Self::with_options(
            base_url,
            tls,
            DEFAULT_INTROSPECTION_CACHE_TTL,
            DEFAULT_INTROSPECTION_REQUEST_TIMEOUT,
            DEFAULT_SSE_RECONNECT_DELAY,
            None,
        )
    }

    /// Constructs a [`SessionIntrospectionClient`] with explicit `https://` `base_url`, [`TlsConfig`],
    /// cache/timeout bounds, and optional `SocketAddr` override for synthetic test servers.
    pub fn with_options(
        base_url: impl Into<String>,
        tls: &TlsConfig,
        cache_ttl: Duration,
        request_timeout: Duration,
        sse_reconnect_delay: Duration,
        resolve_addr: Option<SocketAddr>,
    ) -> Result<Self, TlsError> {
        let raw = base_url.into();
        let endpoint = parse_https_endpoint(&raw).ok_or_else(|| {
            TlsError::InvalidCertificate(
                "Auth introspection URL must be a valid https:// URL".into(),
            )
        })?;
        ServerName::try_from(endpoint.host.clone()).map_err(|_| {
            TlsError::InvalidCertificate(format!(
                "Invalid TLS server name '{}' in auth introspection URL",
                endpoint.host
            ))
        })?;
        let connector = tls.build_tls_connector()?;
        Ok(Self {
            inner: Arc::new(SessionIntrospectionInner {
                endpoint,
                connector,
                resolve_addr,
                cache_ttl,
                request_timeout,
                sse_reconnect_delay,
                cache: RwLock::new(IntrospectionCacheState::default()),
                fetch_count: AtomicU64::new(0),
            }),
        })
    }

    /// Normalized introspection base URL.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.inner.endpoint.base_url
    }

    fn session_path(&self, login: &str) -> String {
        format!(
            "{}/internal/auth/v1/sessions/{login}",
            self.inner.endpoint.base_path
        )
    }

    fn events_path(&self) -> String {
        format!("{}/internal/auth/v1/events", self.inner.endpoint.base_path)
    }

    /// Endpoint URL queried for `login`: `{base_url}/internal/auth/v1/sessions/{login}`.
    #[must_use]
    pub fn session_url(&self, login: &str) -> String {
        format!(
            "{}/internal/auth/v1/sessions/{login}",
            self.inner.endpoint.base_url
        )
    }

    /// Endpoint URL queried for SSE invalidation events: `{base_url}/internal/auth/v1/events`.
    #[must_use]
    pub fn events_url(&self) -> String {
        format!("{}/internal/auth/v1/events", self.inner.endpoint.base_url)
    }

    /// Number of remote HTTP introspection queries issued by this client (diagnostics/tests).
    #[must_use]
    pub fn fetch_count(&self) -> u64 {
        self.inner.fetch_count.load(Ordering::Relaxed)
    }

    /// Number of currently cached session entries.
    #[must_use]
    pub fn cached_len(&self) -> usize {
        self.inner
            .cache
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    /// Evicts a single login from the local introspection cache.
    pub fn invalidate_login(&self, login: &str) {
        let key = login.trim().to_ascii_lowercase();
        if !key.is_empty() {
            self.inner
                .cache
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .invalidate(&key);
        }
    }

    /// Clears all cached introspection entries (e.g. on SSE stream disconnect).
    pub fn clear_cache(&self) {
        self.inner
            .cache
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear_all();
    }

    /// Applies an incoming [`SessionInvalidationEvent`] immediately to the local cache.
    pub fn apply_invalidation_event(&self, event: &SessionInvalidationEvent) {
        let trimmed = event.login.trim();
        if trimmed == "*" || trimmed.eq_ignore_ascii_case("all") {
            self.clear_cache();
        } else {
            self.invalidate_login(trimmed);
        }
    }

    async fn connect_mtls(&self) -> Result<TlsStream<TcpStream>, String> {
        let timeout = self.inner.request_timeout;
        let tcp = match self.inner.resolve_addr {
            Some(addr) => tokio::time::timeout(timeout, TcpStream::connect(addr))
                .await
                .map_err(|_| "mTLS TCP connect timed out".to_string())?
                .map_err(|e| format!("mTLS TCP connect failed: {e}"))?,
            None => tokio::time::timeout(
                timeout,
                TcpStream::connect((self.inner.endpoint.host.as_str(), self.inner.endpoint.port)),
            )
            .await
            .map_err(|_| "mTLS TCP connect timed out".to_string())?
            .map_err(|e| format!("mTLS TCP connect failed: {e}"))?,
        };
        let server_name = ServerName::try_from(self.inner.endpoint.host.clone())
            .map_err(|_| "invalid TLS server name".to_string())?;
        tokio::time::timeout(timeout, self.inner.connector.connect(server_name, tcp))
            .await
            .map_err(|_| "mTLS handshake timed out".to_string())?
            .map_err(|e| format!("mTLS handshake failed: {e}"))
    }

    async fn send_mtls_get(
        &self,
        stream: &mut TlsStream<TcpStream>,
        path: &str,
        accept: &str,
    ) -> Result<(HttpResponseHead, Vec<u8>), String> {
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\nAccept: {accept}\r\nConnection: close\r\n\r\n",
            self.inner.endpoint.host_header
        );
        tokio::time::timeout(self.inner.request_timeout, stream.write_all(req.as_bytes()))
            .await
            .map_err(|_| "mTLS HTTP request write timed out".to_string())?
            .map_err(|e| format!("mTLS HTTP request write failed: {e}"))?;
        tokio::time::timeout(self.inner.request_timeout, stream.flush())
            .await
            .map_err(|_| "mTLS HTTP request flush timed out".to_string())?
            .map_err(|e| format!("mTLS HTTP request flush failed: {e}"))?;

        let mut buf = Vec::with_capacity(1024);
        let mut tmp = [0u8; 4096];
        loop {
            let n = tokio::time::timeout(self.inner.request_timeout, stream.read(&mut tmp))
                .await
                .map_err(|_| "mTLS HTTP response header read timed out".to_string())?
                .map_err(|e| format!("mTLS HTTP response header read failed: {e}"))?;
            if n == 0 {
                return Err("mTLS peer closed connection before HTTP headers".to_string());
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = parse_http_response_head(&buf[..pos])?;
                let leftover = buf[pos + 4..].to_vec();
                return Ok((head, leftover));
            }
            if buf.len() > MAX_HTTP_HEADER_BYTES {
                return Err("mTLS HTTP response headers exceeded maximum size".to_string());
            }
        }
    }

    async fn fetch_session_over_mtls(&self, login: &str) -> Result<(u16, Vec<u8>), String> {
        let mut stream = self.connect_mtls().await?;
        let path = self.session_path(login);
        let (head, leftover) = self
            .send_mtls_get(&mut stream, &path, "application/json")
            .await?;

        if head.chunked {
            let mut decoder = ChunkedStreamDecoder::default();
            let (mut body, mut done) = decoder.feed(&leftover)?;
            let mut tmp = [0u8; 4096];
            while !done {
                let n = tokio::time::timeout(self.inner.request_timeout, stream.read(&mut tmp))
                    .await
                    .map_err(|_| "mTLS HTTP body read timed out".to_string())?
                    .map_err(|e| format!("mTLS HTTP body read failed: {e}"))?;
                if n == 0 {
                    break;
                }
                let (chunk_out, chunk_done) = decoder.feed(&tmp[..n])?;
                body.extend_from_slice(&chunk_out);
                if body.len() > MAX_INTROSPECTION_BODY_BYTES {
                    return Err("mTLS introspection response exceeded size limit".to_string());
                }
                done = chunk_done;
            }
            return Ok((head.status_code, body));
        }

        let mut body = leftover;
        if let Some(expected_len) = head.content_length {
            if expected_len > MAX_INTROSPECTION_BODY_BYTES {
                return Err("mTLS introspection response exceeded size limit".to_string());
            }
            let mut tmp = [0u8; 4096];
            while body.len() < expected_len {
                let n = tokio::time::timeout(self.inner.request_timeout, stream.read(&mut tmp))
                    .await
                    .map_err(|_| "mTLS HTTP body read timed out".to_string())?
                    .map_err(|e| format!("mTLS HTTP body read failed: {e}"))?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&tmp[..n]);
            }
            body.truncate(expected_len);
            return Ok((head.status_code, body));
        }

        let mut tmp = [0u8; 4096];
        loop {
            let n = tokio::time::timeout(self.inner.request_timeout, stream.read(&mut tmp))
                .await
                .map_err(|_| "mTLS HTTP body read timed out".to_string())?
                .map_err(|e| format!("mTLS HTTP body read failed: {e}"))?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
            if body.len() > MAX_INTROSPECTION_BODY_BYTES {
                return Err("mTLS introspection response exceeded size limit".to_string());
            }
        }
        Ok((head.status_code, body))
    }

    /// Resolves `login` from the SSE-invalidated cache or queries `GET /internal/auth/v1/sessions/{login}`
    /// over `step-ca` mTLS.
    ///
    /// Fails closed (`403 Forbidden`) whenever the session is missing, expired, revoked, mismatched,
    /// or the introspection endpoint is unreachable.
    pub async fn lookup_or_fetch(
        &self,
        login: &str,
        now_ms: u64,
    ) -> Result<SessionIntrospectionResponse, AuthRejection> {
        let Some(valid_login) = validate_github_login(login) else {
            return Err(AuthRejection::unauthorized(
                "invalid X-Forwarded-User login",
            ));
        };
        let key = valid_login.to_ascii_lowercase();

        let gen_before = {
            let guard = self.inner.cache.read().unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = guard.entries.get(&key) {
                if now_ms < cached.cache_until_ms && cached.response.is_valid_at(now_ms) {
                    return Ok(cached.response.clone());
                }
            }
            guard.generation_for(&key)
        };

        self.inner.fetch_count.fetch_add(1, Ordering::Relaxed);
        let (status_code, body) =
            self.fetch_session_over_mtls(&valid_login)
                .await
                .map_err(|err| {
                    self.invalidate_login(&key);
                    AuthRejection::forbidden(
                        "authorization_denied",
                        format!("session introspection request failed: {err}"),
                    )
                })?;

        if !(200..300).contains(&status_code) {
            self.invalidate_login(&key);
            return Err(AuthRejection::forbidden(
                "authorization_denied",
                format!(
                    "session introspection rejected operator '{valid_login}' with status {status_code}"
                ),
            ));
        }

        let parsed: SessionIntrospectionResponse =
            serde_json::from_slice(&body).map_err(|err| {
                self.invalidate_login(&key);
                AuthRejection::forbidden(
                    "authorization_denied",
                    format!("invalid session introspection payload: {err}"),
                )
            })?;

        if !parsed.principal.trim().eq_ignore_ascii_case(&valid_login) {
            self.invalidate_login(&key);
            return Err(AuthRejection::forbidden(
                "authorization_denied",
                "session introspection principal mismatch",
            ));
        }

        if !parsed.is_valid_at(now_ms) {
            self.invalidate_login(&key);
            return Err(AuthRejection::forbidden(
                "session_expired_or_revoked",
                format!("operator '{valid_login}' session is expired or revoked"),
            ));
        }

        let ttl_ms = u64::try_from(self.inner.cache_ttl.as_millis()).unwrap_or(u64::MAX);
        let cache_until_ms = now_ms
            .saturating_add(ttl_ms)
            .min(parsed.expires_at_ms.unwrap_or(u64::MAX));

        {
            let mut guard = self.inner.cache.write().unwrap_or_else(|e| e.into_inner());
            if guard.generation_for(&key) != gen_before {
                guard.invalidate(&key);
                return Err(AuthRejection::forbidden(
                    "session_invalidated",
                    format!("operator '{valid_login}' session was invalidated during lookup"),
                ));
            }
            guard.entries.insert(
                key,
                CachedIntrospection {
                    response: parsed.clone(),
                    cache_until_ms,
                },
            );
        }

        Ok(parsed)
    }

    fn process_sse_bytes(&self, bytes: &[u8], sse_buffer: &mut String) {
        let chunk_text = String::from_utf8_lossy(bytes);
        for line_chunk in chunk_text.split_inclusive('\n') {
            if let Some(stripped) = line_chunk.strip_suffix("\r\n") {
                sse_buffer.push_str(stripped);
                sse_buffer.push('\n');
            } else {
                sse_buffer.push_str(line_chunk);
            }
        }
        parse_sse_chunk_buffer(sse_buffer, |ev| {
            self.apply_invalidation_event(&ev);
        });
    }

    /// Connects once to `GET /internal/auth/v1/events` over `step-ca` mTLS and processes SSE
    /// invalidation frames until the stream closes or errors, clearing cached entries on disconnect.
    pub async fn run_sse_stream_once(&self) -> Result<(), String> {
        let mut stream = self.connect_mtls().await.inspect_err(|_| {
            self.clear_cache();
        })?;
        let path = self.events_path();
        let (head, leftover) = self
            .send_mtls_get(&mut stream, &path, "text/event-stream")
            .await
            .inspect_err(|_| {
                self.clear_cache();
            })?;

        if !(200..300).contains(&head.status_code) {
            self.clear_cache();
            return Err(format!("SSE endpoint returned status {}", head.status_code));
        }

        let mut sse_buffer = String::new();
        let mut chunked = if head.chunked {
            Some(ChunkedStreamDecoder::default())
        } else {
            None
        };

        if !leftover.is_empty() {
            if let Some(ref mut decoder) = chunked {
                let (decoded, done) = decoder.feed(&leftover).inspect_err(|_| {
                    self.clear_cache();
                })?;
                if !decoded.is_empty() {
                    self.process_sse_bytes(&decoded, &mut sse_buffer);
                }
                if done {
                    self.clear_cache();
                    return Ok(());
                }
            } else {
                self.process_sse_bytes(&leftover, &mut sse_buffer);
            }
        }

        let mut tmp = [0u8; 4096];
        loop {
            match stream.read(&mut tmp).await {
                Ok(0) => {
                    self.clear_cache();
                    return Ok(());
                }
                Ok(n) => {
                    if let Some(ref mut decoder) = chunked {
                        let (decoded, done) = decoder.feed(&tmp[..n]).inspect_err(|_| {
                            self.clear_cache();
                        })?;
                        if !decoded.is_empty() {
                            self.process_sse_bytes(&decoded, &mut sse_buffer);
                        }
                        if done {
                            self.clear_cache();
                            return Ok(());
                        }
                    } else {
                        self.process_sse_bytes(&tmp[..n], &mut sse_buffer);
                    }
                }
                Err(e) => {
                    self.clear_cache();
                    return Err(format!("SSE stream read error: {e}"));
                }
            }
        }
    }

    /// Spawns a background tokio task maintaining the SSE invalidation stream with automatic reconnect.
    pub fn spawn_sse_invalidation_listener(&self) -> tokio::task::JoinHandle<()> {
        let client = self.clone();
        tokio::spawn(async move {
            loop {
                if let Err(err) = client.run_sse_stream_once().await {
                    tracing::warn!(
                        error = %err,
                        url = %client.events_url(),
                        "Auth invalidation SSE stream disconnected; cleared cache and retrying"
                    );
                }
                tokio::time::sleep(client.inner.sse_reconnect_delay).await;
            }
        })
    }
}

fn parse_sse_chunk_buffer(buffer: &mut String, mut on_event: impl FnMut(SessionInvalidationEvent)) {
    while let Some(sep_idx) = buffer.find("\n\n") {
        let block = buffer[..sep_idx].to_string();
        buffer.drain(..sep_idx + 2);

        let mut event_name: Option<&str> = None;
        let mut data_lines: Vec<&str> = Vec::new();
        for raw_line in block.lines() {
            let line = raw_line.trim_end_matches('\r');
            if line.is_empty() || line.starts_with(':') {
                continue;
            }
            if let Some(ev) = line.strip_prefix("event:") {
                event_name = Some(ev.trim());
            } else if let Some(data) = line.strip_prefix("data:") {
                let value = data.strip_prefix(' ').unwrap_or(data);
                data_lines.push(value);
            }
        }

        if data_lines.is_empty() {
            continue;
        }

        let accept_event = event_name.is_none_or(|name| {
            matches!(
                name,
                "message" | "session_invalidated" | "session_invalidation" | "invalidation"
            )
        });
        if !accept_event {
            continue;
        }

        let payload = data_lines.join("\n");
        if let Ok(event) = serde_json::from_str::<SessionInvalidationEvent>(&payload) {
            on_event(event);
        } else {
            tracing::debug!("Ignoring non-invalidation SSE payload on auth events stream");
        }
    }
}

#[derive(Debug, Clone)]
enum TransportIdentity {
    ForwardedUser {
        login: String,
        readonly_attenuated: bool,
    },
    ServiceOnly(ServiceTokenKind),
    AnonymousProxy,
}

fn eval_has_required_policy(eval: &SessionEvaluation, required_policy: &str) -> bool {
    if matches!(
        required_policy,
        POLICY_CD_UNREDACTED_READ | POLICY_AB_UNREDACTED_READ
    ) {
        eval.policies.has_unredacted_read(required_policy)
    } else {
        eval.has_policy_str(required_policy)
    }
}

fn introspection_has_required_policy(
    resp: &SessionIntrospectionResponse,
    required_policy: &str,
    now_ms: u64,
) -> bool {
    if matches!(
        required_policy,
        POLICY_CD_UNREDACTED_READ | POLICY_AB_UNREDACTED_READ
    ) {
        resp.has_unredacted_read_at(required_policy, now_ms)
    } else {
        resp.has_policy_at(required_policy, now_ms)
    }
}

/// Combined service-token + `mu-auth` policy-folio authorizer used by [`crate::api::CdApiState`].
#[derive(Clone)]
pub struct CdAuthorizer {
    service_bearer: Option<String>,
    readonly_service_token: Option<String>,
    proxy_secret: Option<String>,
    authority: Arc<RwLock<AuthAuthority>>,
    operators: Arc<RwLock<HashMap<String, BoundOperatorSession>>>,
    introspection: Option<SessionIntrospectionClient>,
}

impl std::fmt::Debug for CdAuthorizer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let operator_count = self.operators.read().map(|ops| ops.len()).unwrap_or(0);
        f.debug_struct("CdAuthorizer")
            .field(
                "service_bearer",
                &self.service_bearer.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "readonly_service_token",
                &self.readonly_service_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "proxy_secret",
                &self.proxy_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("operator_count", &operator_count)
            .field(
                "introspection_url",
                &self.introspection.as_ref().map(|c| c.base_url()),
            )
            .finish()
    }
}

impl CdAuthorizer {
    /// Creates an authorizer backed by the canonical CD + A|B `mu-auth` policy folios.
    #[must_use]
    pub fn new(service_bearer: Option<String>) -> Self {
        Self {
            service_bearer: service_bearer
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty()),
            readonly_service_token: None,
            proxy_secret: None,
            authority: Arc::new(RwLock::new(default_authority())),
            operators: Arc::new(RwLock::new(HashMap::new())),
            introspection: None,
        }
    }

    /// Configures a live `step-ca` mTLS [`SessionIntrospectionClient`] for dynamic user session evaluation.
    #[must_use]
    pub fn with_introspection_client(mut self, client: SessionIntrospectionClient) -> Self {
        self.introspection = Some(client);
        self
    }

    /// Returns the configured [`SessionIntrospectionClient`], if any.
    #[must_use]
    pub fn introspection_client(&self) -> Option<&SessionIntrospectionClient> {
        self.introspection.as_ref()
    }

    /// Configures an optional dedicated strictly read-only service bearer token scoped exclusively
    /// to read-only inspection policies (`cd:runs.read`, `cd:steps.read`, `ab:slots.read`).
    #[must_use]
    pub fn with_readonly_service_token(mut self, token: Option<String>) -> Self {
        self.readonly_service_token = token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
        if let (Some(full), Some(ro)) = (
            self.service_bearer.as_deref(),
            self.readonly_service_token.as_deref(),
        ) {
            if constant_time_str_eq(full, ro) {
                tracing::warn!(
                    "Read-only service token matches primary service token; attenuating matching bearer requests to read-only scope (fail closed)"
                );
            }
        }
        self
    }

    /// Replaces the backing `mu-auth` [`AuthAuthority`] (folios, roles, and index).
    #[must_use]
    pub fn with_authority(mut self, authority: AuthAuthority) -> Self {
        self.authority = Arc::new(RwLock::new(authority));
        self
    }

    /// Configures the expected `X-Proxy-Secret` shared between an authenticating edge proxy
    /// (such as `mu-console` or `oauth2-proxy`) and `mu-cd-controller`.
    #[must_use]
    pub fn with_proxy_secret(mut self, secret: Option<String>) -> Self {
        self.proxy_secret = secret
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self
    }

    /// Returns whether a full-access service bearer token is configured.
    #[must_use]
    pub fn has_service_bearer(&self) -> bool {
        self.service_bearer.is_some()
    }

    /// Returns whether a dedicated read-only service bearer token is configured.
    #[must_use]
    pub fn has_readonly_service_token(&self) -> bool {
        self.readonly_service_token.is_some()
    }

    /// Suppresses all grants belonging to `subsystem` (maintenance mode / fail-closed).
    pub fn disable_subsystem(&self, subsystem: SubsystemId) {
        self.authority
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .disable_subsystem(subsystem);
    }

    /// Re-enables grants belonging to `subsystem`.
    pub fn enable_subsystem(&self, subsystem: SubsystemId) -> bool {
        self.authority
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .enable_subsystem(subsystem)
    }

    /// Registers a principal and explicit [`RoleLeases`] directly for a GitHub `login`.
    pub fn bind_principal(&self, login: &str, principal: Principal, leases: RoleLeases) {
        let key = login.trim().to_ascii_lowercase();
        self.operators
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, BoundOperatorSession { principal, leases });
    }

    /// Binds a GitHub operator with Passkey enrollment count, bound roles, and initially active
    /// roles, validating activations through `mu-auth` (`RoleLeases`).
    pub fn bind_operator(
        &self,
        login: &str,
        passkey_count: usize,
        bound_roles: &[&str],
        active_roles: &[&str],
        step_up_verified: bool,
        now_ms: u64,
    ) -> Result<(), FolioError> {
        let authority = self.authority.read().unwrap_or_else(|e| e.into_inner());
        let mut parsed_bound = BTreeSet::new();
        for role in bound_roles {
            parsed_bound.insert(RoleId::new(*role)?);
        }
        let principal = Principal::Authenticated {
            login: login.trim().to_string(),
            passkey_count,
            bound_roles: parsed_bound,
        };
        let mut leases = RoleLeases::for_login(&authority.role_catalog, &principal);
        for active in active_roles {
            let rid = RoleId::new(*active)?;
            if rid == authority.role_catalog.pinned_baseline().id {
                continue;
            }
            let Some(spec) = authority.role_catalog.get(&rid) else {
                return Err(FolioError::UnknownRole(active.to_string()));
            };
            match spec.activation {
                RoleActivation::PinnedBaseline => {}
                RoleActivation::Elective => {
                    leases.enable_elective(
                        &authority.role_catalog,
                        &principal,
                        &rid,
                        step_up_verified,
                    )?;
                }
                RoleActivation::Timed { .. } => {
                    leases.activate_timed(
                        &authority.role_catalog,
                        &principal,
                        &rid,
                        now_ms,
                        step_up_verified,
                    )?;
                }
            }
        }
        drop(authority);
        self.bind_principal(login, principal, leases);
        Ok(())
    }

    /// Renews a bound operator's active renewable `Timed` role lease (e.g. `super-operator`)
    /// during its final renewal window after fresh Passkey step-up confirmation.
    pub fn renew_operator_role(
        &self,
        login: &str,
        role: &str,
        step_up_verified: bool,
        now_ms: u64,
    ) -> Result<RoleLease, FolioError> {
        let authority = self.authority.read().unwrap_or_else(|e| e.into_inner());
        let rid = RoleId::new(role)?;
        let key = login.trim().to_ascii_lowercase();
        let mut ops = self.operators.write().unwrap_or_else(|e| e.into_inner());
        let session = ops
            .get_mut(&key)
            .ok_or_else(|| FolioError::UnauthorizedActivation {
                role: role.to_string(),
            })?;
        let lease = session.leases.renew_timed(
            &authority.role_catalog,
            &session.principal,
            &rid,
            now_ms,
            step_up_verified,
        )?;
        Ok(lease.clone())
    }

    /// Records explicit user activity to extend active `Timed` idle timers up to hard limits.
    pub fn touch_operator_activity(&self, login: &str, now_ms: u64) {
        let key = login.trim().to_ascii_lowercase();
        if let Some(session) = self
            .operators
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(&key)
        {
            let _ = session.leases.record_activity(now_ms);
        }
    }

    /// Removes a previously registered operator session binding.
    pub fn revoke_operator(&self, login: &str) {
        self.operators
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&login.trim().to_ascii_lowercase());
    }

    /// Bootstraps configured operator GitHub logins (from `MU_CD_CONTROLLER_OPERATOR_USERS` /
    /// `MUCONDE_OPERATOR_USERS`) with baseline and elective gate-inspector read/step/gate-log folios
    /// while keeping `ab:rollback` gated behind explicit timed elevation.
    #[must_use]
    pub fn with_operator_users<I, S>(self, logins: I, now_ms: u64) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for raw in logins {
            let trimmed = raw.as_ref().trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some(valid_login) = validate_github_login(trimmed) else {
                tracing::warn!(
                    login = trimmed,
                    "Ignoring invalid GitHub login in MU_CD_CONTROLLER_OPERATOR_USERS / MUCONDE_OPERATOR_USERS"
                );
                continue;
            };
            if let Err(err) = self.bind_operator(
                &valid_login,
                1,
                &[
                    ROLE_MEMBER,
                    ROLE_GATE_INSPECTOR,
                    ROLE_AB_EMERGENCY,
                    ROLE_PLATFORM_ADMIN,
                    ROLE_SUPER_OPERATOR,
                ],
                &[ROLE_GATE_INSPECTOR],
                false,
                now_ms,
            ) {
                tracing::warn!(
                    login = %valid_login,
                    error = %err,
                    "Failed to bootstrap MU_CD_CONTROLLER_OPERATOR_USERS / MUCONDE_OPERATOR_USERS operator binding"
                );
            }
        }
        self
    }

    fn verify_bearer_token(&self, headers: &HeaderMap) -> Result<ServiceTokenKind, AuthRejection> {
        let raw_headers: Vec<_> = headers.get_all(header::AUTHORIZATION).iter().collect();
        if raw_headers.len() > 1 {
            return Err(AuthRejection::unauthorized(
                "duplicate Authorization header",
            ));
        }
        let Some(raw_value) = raw_headers.first() else {
            return Ok(ServiceTokenKind::None);
        };
        let Ok(raw_auth) = raw_value.to_str() else {
            return Err(AuthRejection::unauthorized("invalid Authorization header"));
        };
        let Some(presented) = raw_auth
            .strip_prefix("Bearer ")
            .or_else(|| raw_auth.strip_prefix("bearer "))
        else {
            return Err(AuthRejection::unauthorized("missing Bearer scheme"));
        };
        let trimmed = presented.trim();
        if self.service_bearer.is_none() && self.readonly_service_token.is_none() {
            return Err(AuthRejection::unauthorized("bearer token not accepted"));
        }
        // Evaluate both slots in constant time without short-circuiting so callers cannot
        // distinguish which token slot matched via response timing.
        let matches_full = self
            .service_bearer
            .as_deref()
            .is_some_and(|expected| constant_time_str_eq(trimmed, expected));
        let matches_readonly = self
            .readonly_service_token
            .as_deref()
            .is_some_and(|expected| constant_time_str_eq(trimmed, expected));
        if matches_readonly {
            Ok(ServiceTokenKind::ReadOnlyService)
        } else if matches_full {
            Ok(ServiceTokenKind::FullService)
        } else {
            Err(AuthRejection::unauthorized("invalid bearer token"))
        }
    }

    fn authenticate_transport(
        &self,
        headers: &HeaderMap,
        required_policy: &str,
    ) -> Result<TransportIdentity, AuthRejection> {
        let service_token_kind = self.verify_bearer_token(headers)?;

        let proxy_secret_headers: Vec<_> = headers.get_all(HEADER_PROXY_SECRET).iter().collect();
        if proxy_secret_headers.len() > 1 {
            return Err(AuthRejection::unauthorized(
                "duplicate X-Proxy-Secret header",
            ));
        }
        let proxy_secret_value = match proxy_secret_headers.first() {
            Some(v) => Some(
                v.to_str()
                    .map_err(|_| AuthRejection::unauthorized("invalid X-Proxy-Secret header"))?,
            ),
            None => None,
        };

        let forwarded_user_headers: Vec<_> =
            headers.get_all(HEADER_FORWARDED_USER).iter().collect();
        if forwarded_user_headers.len() > 1 {
            return Err(AuthRejection::unauthorized(
                "duplicate X-Forwarded-User header",
            ));
        }
        let forwarded_user_value = match forwarded_user_headers.first() {
            Some(v) => Some(
                v.to_str()
                    .map_err(|_| AuthRejection::unauthorized("invalid X-Forwarded-User header"))?,
            ),
            None => None,
        };

        let proxy_verified = if let Some(presented_secret) = proxy_secret_value {
            let Some(expected) = self.proxy_secret.as_deref() else {
                return Err(AuthRejection::unauthorized("unconfigured X-Proxy-Secret"));
            };
            if !constant_time_str_eq(presented_secret.trim(), expected) {
                return Err(AuthRejection::unauthorized("invalid X-Proxy-Secret"));
            }
            true
        } else {
            false
        };

        // Proxy Identity Precedence: whenever a verified edge proxy forwards X-Forwarded-User,
        // authorize strictly under the forwarded user's evaluated folios/policies rather than any
        // accompanying service Authorization: Bearer header (monotonic read-only attenuation still
        // caps privileges when a ReadOnlyService token is also present).
        if let Some(raw_user) = forwarded_user_value {
            if !proxy_verified {
                return Err(AuthRejection::unauthorized(
                    "X-Forwarded-User without verified X-Proxy-Secret",
                ));
            }
            let Some(login) = validate_github_login(raw_user) else {
                return Err(AuthRejection::unauthorized(
                    "invalid X-Forwarded-User login",
                ));
            };

            let readonly_attenuated = service_token_kind == ServiceTokenKind::ReadOnlyService;
            if readonly_attenuated && !is_readonly_service_policy(required_policy) {
                return Err(AuthRejection::forbidden(
                    "insufficient_policy_folio",
                    format!("read-only service token lacks permission for '{required_policy}'"),
                ));
            }

            return Ok(TransportIdentity::ForwardedUser {
                login,
                readonly_attenuated,
            });
        }

        // Service Bearer auth is reserved strictly for non-proxy service calls without X-Forwarded-User.
        match service_token_kind {
            ServiceTokenKind::ReadOnlyService | ServiceTokenKind::FullService => {
                Ok(TransportIdentity::ServiceOnly(service_token_kind))
            }
            ServiceTokenKind::None if proxy_verified => Ok(TransportIdentity::AnonymousProxy),
            ServiceTokenKind::None => Err(AuthRejection::unauthorized(
                "missing or invalid credentials",
            )),
        }
    }

    fn authorize_local_user_at(
        &self,
        login: &str,
        readonly_attenuated: bool,
        required_policy: &str,
        now_ms: u64,
    ) -> Result<AuthorizedCaller, AuthRejection> {
        let bound = self
            .operators
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&login.to_ascii_lowercase())
            .cloned();

        let Some(session) = bound else {
            return Err(AuthRejection::forbidden(
                "authorization_denied",
                format!("operator '{login}' has no bound role folio"),
            ));
        };

        let eval = self
            .authority
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .evaluate_session(&session.principal, &session.leases, now_ms)
            .map_err(|e| AuthRejection::forbidden("authorization_denied", e.to_string()))?;

        if eval.passkey_enrollment_required {
            return Err(AuthRejection::forbidden(
                "passkey_enrollment_required",
                "enroll at least one Passkey before accessing protected resources",
            ));
        }

        if !eval_has_required_policy(&eval, required_policy) {
            return Err(AuthRejection::forbidden(
                "insufficient_policy_folio",
                format!("missing required policy '{required_policy}'"),
            ));
        }

        Ok(AuthorizedCaller {
            principal_login: eval.principal_login.clone(),
            service_only: false,
            readonly_service: readonly_attenuated,
            can_read_steps: eval.has_policy_str(POLICY_CD_STEPS_READ),
            can_read_gate_logs: !readonly_attenuated
                && eval.has_policy_str(POLICY_AB_GATE_LOGS_READ),
            can_rollback: !readonly_attenuated && eval.has_policy_str(POLICY_AB_ROLLBACK),
            can_read_unredacted_cd: !readonly_attenuated
                && eval.policies.has_unredacted_read(POLICY_CD_UNREDACTED_READ),
            can_read_unredacted_ab: !readonly_attenuated
                && eval.policies.has_unredacted_read(POLICY_AB_UNREDACTED_READ),
        })
    }

    fn authorize_introspected_user(
        resp: &SessionIntrospectionResponse,
        readonly_attenuated: bool,
        required_policy: &str,
        now_ms: u64,
    ) -> Result<AuthorizedCaller, AuthRejection> {
        if !resp.is_valid_at(now_ms) {
            return Err(AuthRejection::forbidden(
                "session_expired_or_revoked",
                "operator session is expired or revoked",
            ));
        }
        if !introspection_has_required_policy(resp, required_policy, now_ms) {
            return Err(AuthRejection::forbidden(
                "insufficient_policy_folio",
                format!("missing required policy '{required_policy}'"),
            ));
        }
        Ok(AuthorizedCaller {
            principal_login: Some(resp.principal.clone()),
            service_only: false,
            readonly_service: readonly_attenuated,
            can_read_steps: resp.has_policy_at(POLICY_CD_STEPS_READ, now_ms),
            can_read_gate_logs: !readonly_attenuated
                && resp.has_policy_at(POLICY_AB_GATE_LOGS_READ, now_ms),
            can_rollback: !readonly_attenuated && resp.has_policy_at(POLICY_AB_ROLLBACK, now_ms),
            can_read_unredacted_cd: !readonly_attenuated
                && resp.has_unredacted_read_at(POLICY_CD_UNREDACTED_READ, now_ms),
            can_read_unredacted_ab: !readonly_attenuated
                && resp.has_unredacted_read_at(POLICY_AB_UNREDACTED_READ, now_ms),
        })
    }

    fn authorize_service_or_anonymous_at(
        &self,
        identity: TransportIdentity,
        required_policy: &str,
        now_ms: u64,
    ) -> Result<AuthorizedCaller, AuthRejection> {
        match identity {
            TransportIdentity::ServiceOnly(ServiceTokenKind::ReadOnlyService) => {
                if !is_readonly_service_policy(required_policy) {
                    return Err(AuthRejection::forbidden(
                        "insufficient_policy_folio",
                        format!("read-only service token lacks permission for '{required_policy}'"),
                    ));
                }
                Ok(AuthorizedCaller {
                    principal_login: None,
                    service_only: true,
                    readonly_service: true,
                    can_read_steps: true,
                    can_read_gate_logs: false,
                    can_rollback: false,
                    can_read_unredacted_cd: false,
                    can_read_unredacted_ab: false,
                })
            }
            TransportIdentity::ServiceOnly(ServiceTokenKind::FullService) => {
                if !is_full_service_policy(required_policy) {
                    return Err(AuthRejection::forbidden(
                        "insufficient_policy_folio",
                        format!(
                            "service token lacks user folio permission for '{required_policy}'"
                        ),
                    ));
                }
                Ok(AuthorizedCaller {
                    principal_login: None,
                    service_only: true,
                    readonly_service: false,
                    can_read_steps: true,
                    can_read_gate_logs: false,
                    can_rollback: false,
                    can_read_unredacted_cd: false,
                    can_read_unredacted_ab: false,
                })
            }
            TransportIdentity::AnonymousProxy => {
                let eval = self
                    .authority
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .evaluate_session(&Principal::Anonymous, &RoleLeases::new(), now_ms)
                    .map_err(|e| AuthRejection::forbidden("authorization_denied", e.to_string()))?;
                if eval_has_required_policy(&eval, required_policy) {
                    return Ok(AuthorizedCaller {
                        principal_login: None,
                        service_only: false,
                        readonly_service: false,
                        can_read_steps: eval.has_policy_str(POLICY_CD_STEPS_READ),
                        can_read_gate_logs: eval.has_policy_str(POLICY_AB_GATE_LOGS_READ),
                        can_rollback: eval.has_policy_str(POLICY_AB_ROLLBACK),
                        can_read_unredacted_cd: eval
                            .policies
                            .has_unredacted_read(POLICY_CD_UNREDACTED_READ),
                        can_read_unredacted_ab: eval
                            .policies
                            .has_unredacted_read(POLICY_AB_UNREDACTED_READ),
                    });
                }
                Err(AuthRejection::forbidden(
                    "insufficient_policy_folio",
                    format!("anonymous principal lacks policy '{required_policy}'"),
                ))
            }
            TransportIdentity::ServiceOnly(ServiceTokenKind::None)
            | TransportIdentity::ForwardedUser { .. } => Err(AuthRejection::unauthorized(
                "missing or invalid credentials",
            )),
        }
    }

    /// Synchronously authenticates transport credentials (`Authorization: Bearer` /
    /// `X-Proxy-Secret` + `X-Forwarded-User`) against local `AuthAuthority` bindings at `now_ms`.
    ///
    /// When a live mTLS [`SessionIntrospectionClient`] is configured, callers should use
    /// [`Self::authorize_request_at`]; synchronous calls fail closed for forwarded users if
    /// remote introspection is enabled.
    pub fn authorize_at(
        &self,
        headers: &HeaderMap,
        required_policy: &str,
        now_ms: u64,
    ) -> Result<AuthorizedCaller, AuthRejection> {
        match self.authenticate_transport(headers, required_policy)? {
            TransportIdentity::ForwardedUser {
                login,
                readonly_attenuated,
            } => {
                if self.introspection.is_some() {
                    return Err(AuthRejection::forbidden(
                        "authorization_denied",
                        "live mTLS session introspection requires async authorize_request_at",
                    ));
                }
                self.authorize_local_user_at(&login, readonly_attenuated, required_policy, now_ms)
            }
            other => self.authorize_service_or_anonymous_at(other, required_policy, now_ms),
        }
    }

    /// Asynchronously authenticates transport credentials (`Authorization: Bearer` /
    /// `X-Proxy-Secret` + `X-Forwarded-User`) using the `step-ca` mTLS introspection cache when
    /// configured, or the local `AuthAuthority` fallback store when unconfigured.
    pub async fn authorize_request_at(
        &self,
        headers: &HeaderMap,
        required_policy: &str,
        now_ms: u64,
    ) -> Result<AuthorizedCaller, AuthRejection> {
        match self.authenticate_transport(headers, required_policy)? {
            TransportIdentity::ForwardedUser {
                login,
                readonly_attenuated,
            } => {
                if let Some(ref client) = self.introspection {
                    let introspected = client.lookup_or_fetch(&login, now_ms).await?;
                    Self::authorize_introspected_user(
                        &introspected,
                        readonly_attenuated,
                        required_policy,
                        now_ms,
                    )
                } else {
                    self.authorize_local_user_at(
                        &login,
                        readonly_attenuated,
                        required_policy,
                        now_ms,
                    )
                }
            }
            other => self.authorize_service_or_anonymous_at(other, required_policy, now_ms),
        }
    }
}

/// Returns whether a string looks like a non-empty subsystem token helper check if needed.
#[cfg(test)]
mod tests {
    use super::*;

    fn headers_with(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                axum::http::HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn test_constant_time_str_eq() {
        assert!(constant_time_str_eq("alpha", "alpha"));
        assert!(!constant_time_str_eq("alpha", "alphb"));
        assert!(!constant_time_str_eq("alpha", "alpha-longer"));
    }

    #[test]
    fn test_canonical_authority_grants_without_ab_promote() {
        let auth =
            CdAuthorizer::new(Some("svc-tok".into())).with_proxy_secret(Some("proxy-sec".into()));
        let now = 1_700_000_000_000;
        auth.bind_operator("alice", 1, &[ROLE_MEMBER], &[], false, now)
            .unwrap();
        auth.bind_operator(
            "bob",
            1,
            &[ROLE_GATE_INSPECTOR],
            &[ROLE_GATE_INSPECTOR],
            false,
            now,
        )
        .unwrap();
        auth.bind_operator(
            "carol",
            1,
            &[ROLE_AB_EMERGENCY],
            &[ROLE_AB_EMERGENCY],
            true,
            now,
        )
        .unwrap();
        auth.bind_operator("nopass", 0, &[ROLE_AB_EMERGENCY], &[], false, now)
            .unwrap();

        // Unauthenticated fails with 401
        let err = auth
            .authorize_at(&HeaderMap::new(), POLICY_CD_RUNS_READ, now)
            .unwrap_err();
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);

        // Spoofed X-Forwarded-User without proxy secret fails with 401
        let spoof = headers_with(&[
            ("authorization", "Bearer svc-tok"),
            ("x-forwarded-user", "carol"),
        ]);
        assert_eq!(
            auth.authorize_at(&spoof, POLICY_AB_ROLLBACK, now)
                .unwrap_err()
                .status,
            StatusCode::UNAUTHORIZED
        );

        // Service token only: reads allowed, gate logs redacted, rollback forbidden (403)
        let svc = headers_with(&[("authorization", "Bearer svc-tok")]);
        let svc_read = auth.authorize_at(&svc, POLICY_AB_SLOTS_READ, now).unwrap();
        assert!(svc_read.service_only);
        assert!(!svc_read.can_read_gate_logs);
        assert_eq!(
            auth.authorize_at(&svc, POLICY_AB_ROLLBACK, now)
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );

        // Member baseline: runs & slots allowed, gate logs redacted, rollback forbidden (403)
        let alice = headers_with(&[
            ("x-proxy-secret", "proxy-sec"),
            ("x-forwarded-user", "alice"),
        ]);
        assert!(auth.authorize_at(&alice, POLICY_CD_RUNS_READ, now).is_ok());
        let alice_slots = auth
            .authorize_at(&alice, POLICY_AB_SLOTS_READ, now)
            .unwrap();
        assert!(!alice_slots.can_read_gate_logs);
        assert_eq!(
            auth.authorize_at(&alice, POLICY_AB_ROLLBACK, now)
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );

        // Gate inspector: unredacted logs allowed, rollback still forbidden (403)
        let bob = headers_with(&[("x-proxy-secret", "proxy-sec"), ("x-forwarded-user", "bob")]);
        let bob_slots = auth.authorize_at(&bob, POLICY_AB_SLOTS_READ, now).unwrap();
        assert!(bob_slots.can_read_gate_logs);
        assert_eq!(
            auth.authorize_at(&bob, POLICY_AB_ROLLBACK, now)
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );

        // AB emergency with active timed lease: rollback allowed, then denied after expiry
        let carol = headers_with(&[
            ("x-proxy-secret", "proxy-sec"),
            ("x-forwarded-user", "carol"),
        ]);
        let ok = auth.authorize_at(&carol, POLICY_AB_ROLLBACK, now + 10_000);
        assert!(ok.unwrap().can_rollback);
        assert_eq!(
            auth.authorize_at(&carol, POLICY_AB_ROLLBACK, now + 301_000)
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );

        // Zero passkeys held back with 403
        let nopass = headers_with(&[
            ("x-proxy-secret", "proxy-sec"),
            ("x-forwarded-user", "nopass"),
        ]);
        assert_eq!(
            auth.authorize_at(&nopass, POLICY_CD_RUNS_READ, now)
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );

        // MUCONDE_OPERATOR_USERS bootstrap binds valid logins (case-insensitively) and ignores invalid ones,
        // allowing combined Authorization: Bearer + X-Proxy-Secret/X-Forwarded-User reads while keeping
        // ab:rollback gated behind timed elevation.
        let bootstrapped = CdAuthorizer::new(Some("svc-tok".into()))
            .with_proxy_secret(Some("proxy-sec".into()))
            .with_operator_users(["Operator-One", " invalid user ", "-bad"], now);
        let op_hdrs = headers_with(&[
            ("authorization", "Bearer svc-tok"),
            ("x-proxy-secret", "proxy-sec"),
            ("x-forwarded-user", "operator-one"),
        ]);
        let op_caller = bootstrapped
            .authorize_at(&op_hdrs, POLICY_AB_SLOTS_READ, now)
            .unwrap();
        assert_eq!(op_caller.principal_login.as_deref(), Some("Operator-One"));
        assert!(!op_caller.service_only);
        assert!(op_caller.can_read_steps);
        assert!(op_caller.can_read_gate_logs);
        assert!(!op_caller.can_rollback);
        assert!(bootstrapped
            .authorize_at(&op_hdrs, POLICY_CD_RUNS_READ, now)
            .is_ok());
        assert_eq!(
            bootstrapped
                .authorize_at(&op_hdrs, POLICY_AB_ROLLBACK, now)
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );

        // Super-operator: Passkey required, 2m idle, 15m hard, single +15m last-2m Passkey renewal.
        bootstrapped
            .bind_operator(
                "alice",
                1,
                &[ROLE_MEMBER, ROLE_SUPER_OPERATOR],
                &[ROLE_SUPER_OPERATOR],
                true,
                0,
            )
            .unwrap();
        let alice_hdrs = headers_with(&[
            ("x-proxy-secret", "proxy-sec"),
            ("x-forwarded-user", "alice"),
        ]);
        let caller = bootstrapped
            .authorize_at(&alice_hdrs, POLICY_AB_ROLLBACK, 1_000)
            .unwrap();
        assert!(caller.can_read_steps);
        assert!(caller.can_read_gate_logs);
        assert!(caller.can_rollback);

        for t in [
            90_000, 180_000, 270_000, 360_000, 450_000, 540_000, 630_000, 720_000, 779_000,
        ] {
            bootstrapped.touch_operator_activity("alice", t);
        }
        assert!(matches!(
            bootstrapped.renew_operator_role("alice", ROLE_SUPER_OPERATOR, true, 779_000),
            Err(FolioError::RenewalWindowNotReached { .. })
        ));
        assert!(matches!(
            bootstrapped.renew_operator_role("alice", ROLE_SUPER_OPERATOR, false, 780_000),
            Err(FolioError::StepUpRequired { .. })
        ));
        let renewed = bootstrapped
            .renew_operator_role("alice", ROLE_SUPER_OPERATOR, true, 780_000)
            .unwrap();
        assert_eq!(renewed.hard_expires_at_ms, 1_800_000);
        bootstrapped.touch_operator_activity("alice", 880_000);
        bootstrapped.touch_operator_activity("alice", 920_000);
        assert!(
            bootstrapped
                .authorize_at(&alice_hdrs, POLICY_AB_ROLLBACK, 920_000)
                .unwrap()
                .can_rollback
        );
        assert!(matches!(
            bootstrapped.renew_operator_role("alice", ROLE_SUPER_OPERATOR, true, 920_000),
            Err(FolioError::RenewalLimitReached { .. })
        ));
        // Leaving idle >= 120s after last activity (at 1_040_000ms) expires super-operator cleanly.
        assert_eq!(
            bootstrapped
                .authorize_at(&alice_hdrs, POLICY_AB_ROLLBACK, 1_040_000)
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn test_readonly_service_token_scoping_and_zero_leakage() {
        let full_tok = "full-svc-secret-9999";
        let ro_tok = "ro-canary-secret-1111";
        let proxy_sec = "edge-proxy-secret-2222";
        let wrong_tok = "wrong-presented-secret-3333";
        let now = 1_700_000_000_000;

        let auth = CdAuthorizer::new(Some(full_tok.into()))
            .with_readonly_service_token(Some(format!("  {ro_tok}\n")))
            .with_proxy_secret(Some(proxy_sec.into()));
        assert!(auth.has_service_bearer());
        assert!(auth.has_readonly_service_token());

        // Debug representation must redact every configured secret.
        let dbg = format!("{auth:?}");
        assert!(!dbg.contains(full_tok), "Debug leaked full token: {dbg}");
        assert!(!dbg.contains(ro_tok), "Debug leaked readonly token: {dbg}");
        assert!(!dbg.contains(proxy_sec), "Debug leaked proxy secret: {dbg}");
        assert!(dbg.contains("[REDACTED]"));

        // Whitespace-only readonly token fails closed to unconfigured.
        let empty_ro = CdAuthorizer::new(None).with_readonly_service_token(Some("  \n\t ".into()));
        assert!(!empty_ro.has_readonly_service_token());
        assert_eq!(
            empty_ro
                .authorize_at(
                    &headers_with(&[("authorization", "Bearer ")]),
                    POLICY_AB_SLOTS_READ,
                    now,
                )
                .unwrap_err()
                .status,
            StatusCode::UNAUTHORIZED
        );

        let ro_hdrs = headers_with(&[("authorization", &format!("Bearer {ro_tok}"))]);
        let full_hdrs = headers_with(&[("authorization", &format!("Bearer {full_tok}"))]);
        let wrong_hdrs = headers_with(&[("authorization", &format!("Bearer {wrong_tok}"))]);

        // Read-only service token permits ONLY strictly read-only inspection policies.
        for policy in [
            POLICY_CD_RUNS_READ,
            POLICY_CD_STEPS_READ,
            POLICY_AB_SLOTS_READ,
        ] {
            let caller = auth.authorize_at(&ro_hdrs, policy, now).unwrap();
            assert!(caller.service_only);
            assert!(caller.readonly_service);
            assert!(caller.principal_login.is_none());
            assert!(caller.can_read_steps);
            assert!(!caller.can_read_gate_logs);
            assert!(!caller.can_rollback);
        }

        // Read-only service token MUST fail with 403 Forbidden (not 401) on ALL mutating/privileged policies.
        for policy in [
            POLICY_CD_SERVICE_DEPLOY,
            POLICY_AB_ROLLBACK,
            POLICY_AB_GATE_LOGS_READ,
            "ab:promote",
            "cd:policy.refresh",
        ] {
            let err = auth.authorize_at(&ro_hdrs, policy, now).unwrap_err();
            assert_eq!(
                err.status,
                StatusCode::FORBIDDEN,
                "RO token must return 403 Forbidden for {policy}"
            );
            assert!(!err.www_authenticate);
            assert!(!err.detail.contains(ro_tok));
            assert!(!err.detail.contains(full_tok));
        }

        // Full service token retains deploy authority while still denying user-only rollback/gate-logs.
        let full_deploy = auth
            .authorize_at(&full_hdrs, POLICY_CD_SERVICE_DEPLOY, now)
            .unwrap();
        assert!(full_deploy.service_only);
        assert!(!full_deploy.readonly_service);
        assert_eq!(
            auth.authorize_at(&full_hdrs, POLICY_AB_ROLLBACK, now)
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );

        // Wrong token returns 401 Unauthorized without leaking any token value.
        let bad_err = auth
            .authorize_at(&wrong_hdrs, POLICY_AB_SLOTS_READ, now)
            .unwrap_err();
        assert_eq!(bad_err.status, StatusCode::UNAUTHORIZED);
        assert!(bad_err.www_authenticate);
        assert!(!bad_err.detail.contains(wrong_tok));
        assert!(!bad_err.detail.contains(ro_tok));
        assert!(!bad_err.detail.contains(full_tok));

        // Standalone readonly slot (primary service token unset) still accepts RO reads & rejects mutations with 403.
        let ro_only = CdAuthorizer::new(None).with_readonly_service_token(Some(ro_tok.into()));
        assert!(!ro_only.has_service_bearer());
        assert!(ro_only.has_readonly_service_token());
        assert!(ro_only
            .authorize_at(&ro_hdrs, POLICY_AB_SLOTS_READ, now)
            .is_ok());
        assert_eq!(
            ro_only
                .authorize_at(&ro_hdrs, POLICY_CD_SERVICE_DEPLOY, now)
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            ro_only
                .authorize_at(&full_hdrs, POLICY_AB_SLOTS_READ, now)
                .unwrap_err()
                .status,
            StatusCode::UNAUTHORIZED
        );

        // Misconfigured identical full + readonly tokens attenuate fail-closed to read-only scope.
        let duplicate_tok =
            CdAuthorizer::new(Some(ro_tok.into())).with_readonly_service_token(Some(ro_tok.into()));
        assert!(
            duplicate_tok
                .authorize_at(&ro_hdrs, POLICY_AB_SLOTS_READ, now)
                .unwrap()
                .readonly_service
        );
        assert_eq!(
            duplicate_tok
                .authorize_at(&ro_hdrs, POLICY_CD_SERVICE_DEPLOY, now)
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );

        // Monotonic attenuation: RO bearer token combined with elevated proxied operator headers
        // cannot escalate to ab:rollback or unredacted gate logs.
        auth.bind_operator(
            "carol",
            1,
            &[ROLE_AB_EMERGENCY],
            &[ROLE_AB_EMERGENCY],
            true,
            now,
        )
        .unwrap();
        let ro_plus_op = headers_with(&[
            ("authorization", &format!("Bearer {ro_tok}")),
            ("x-proxy-secret", proxy_sec),
            ("x-forwarded-user", "carol"),
        ]);
        let attenuated = auth
            .authorize_at(&ro_plus_op, POLICY_AB_SLOTS_READ, now)
            .unwrap();
        assert!(attenuated.readonly_service);
        assert!(!attenuated.can_read_gate_logs);
        assert!(!attenuated.can_rollback);
        assert_eq!(
            auth.authorize_at(&ro_plus_op, POLICY_AB_ROLLBACK, now)
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            auth.authorize_at(&ro_plus_op, POLICY_AB_GATE_LOGS_READ, now)
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );

        // Spoofed X-Forwarded-User without X-Proxy-Secret still fails with 401 even with RO token.
        let ro_spoof = headers_with(&[
            ("authorization", &format!("Bearer {ro_tok}")),
            ("x-forwarded-user", "carol"),
        ]);
        assert_eq!(
            auth.authorize_at(&ro_spoof, POLICY_AB_SLOTS_READ, now)
                .unwrap_err()
                .status,
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn test_auth_introspection_config_env_precedence_and_fallbacks() {
        let canonical = HashMap::from([
            (
                "MU_CD_CONTROLLER_AUTH_INTROSPECTION_URL",
                "https://node-a.example.invalid:8443/internal/auth/v1/",
            ),
            (
                "MU_AUTH_INTROSPECTION_URL",
                "https://fallback.example.invalid:8443",
            ),
            ("MU_CD_CONTROLLER_MTLS_CERT", "/etc/mu-cd/mtls.crt"),
            ("MU_AUTH_MTLS_CERT", "/etc/mu-auth/mtls.crt"),
            ("MU_CD_CONTROLLER_MTLS_KEY", "/etc/mu-cd/mtls.key"),
            ("MU_AUTH_MTLS_KEY", "/etc/mu-auth/mtls.key"),
            ("MU_CD_CONTROLLER_MTLS_CA", "/etc/mu-cd/mtls-ca.crt"),
            ("MU_AUTH_MTLS_CA", "/etc/mu-auth/mtls-ca.crt"),
        ]);
        let cfg =
            AuthIntrospectionConfig::from_env_lookup(&|k| canonical.get(k).map(|v| (*v).into()));
        assert!(cfg.is_configured());
        assert_eq!(
            cfg.introspection_url.as_deref(),
            Some("https://node-a.example.invalid:8443")
        );
        assert_eq!(
            cfg.mtls_cert_path,
            Some(PathBuf::from("/etc/mu-cd/mtls.crt"))
        );
        assert_eq!(
            cfg.mtls_key_path,
            Some(PathBuf::from("/etc/mu-cd/mtls.key"))
        );
        assert_eq!(
            cfg.mtls_ca_path,
            Some(PathBuf::from("/etc/mu-cd/mtls-ca.crt"))
        );

        let fallback = HashMap::from([
            (
                "MU_AUTH_INTROSPECTION_URL",
                "https://node-b.example.invalid:8443/internal/auth/v1/sessions",
            ),
            ("MUCONDE_TLS_CLIENT_CERT", "/etc/muconde/client.crt"),
            ("MUCONDE_TLS_CLIENT_KEY", "/etc/muconde/client.key"),
            ("MUCONDE_TLS_CA_CERT", "/etc/muconde/ca.crt"),
        ]);
        let cfg_fb =
            AuthIntrospectionConfig::from_env_lookup(&|k| fallback.get(k).map(|v| (*v).into()));
        assert_eq!(
            cfg_fb.introspection_url.as_deref(),
            Some("https://node-b.example.invalid:8443")
        );
        assert_eq!(
            cfg_fb.mtls_cert_path,
            Some(PathBuf::from("/etc/muconde/client.crt"))
        );
        assert_eq!(
            cfg_fb.mtls_key_path,
            Some(PathBuf::from("/etc/muconde/client.key"))
        );
        assert_eq!(
            cfg_fb.mtls_ca_path,
            Some(PathBuf::from("/etc/muconde/ca.crt"))
        );

        let unset = AuthIntrospectionConfig::from_env_lookup(&|_| None);
        assert!(!unset.is_configured());

        // Plaintext http:// introspection URLs must fail closed.
        let plaintext = HashMap::from([(
            "MU_CD_CONTROLLER_AUTH_INTROSPECTION_URL",
            "http://node-a.example.invalid:8443",
        )]);
        assert!(!AuthIntrospectionConfig::from_env_lookup(&|k| {
            plaintext.get(k).map(|v| (*v).into())
        })
        .is_configured());
        assert!(SessionIntrospectionClient::new(
            "http://node-a.example.invalid:8443",
            &TlsConfig::default()
        )
        .is_err());
    }

    #[test]
    fn test_proxy_identity_precedence_dual_headers_and_unredacted_roles() {
        let now = 1_700_000_000_000;
        let auth =
            CdAuthorizer::new(Some("svc-tok".into())).with_proxy_secret(Some("proxy-sec".into()));
        auth.bind_operator("alice", 1, &[ROLE_MEMBER], &[], false, now)
            .unwrap();
        auth.bind_operator(
            "carol",
            1,
            &[ROLE_AB_EMERGENCY],
            &[ROLE_AB_EMERGENCY],
            true,
            now,
        )
        .unwrap();
        auth.bind_operator(
            "diag",
            1,
            &[ROLE_DIAGNOSTIC_INSPECTOR],
            &[ROLE_DIAGNOSTIC_INSPECTOR],
            true,
            now,
        )
        .unwrap();

        // Dual headers (full service Bearer + valid proxy + member alice):
        // must authorize strictly as alice, NOT grant cd:service.deploy from the service Bearer!
        let dual_alice = headers_with(&[
            ("authorization", "Bearer svc-tok"),
            ("x-proxy-secret", "proxy-sec"),
            ("x-forwarded-user", "alice"),
        ]);
        assert_eq!(
            auth.authorize_at(&dual_alice, POLICY_CD_SERVICE_DEPLOY, now)
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );
        let alice_runs = auth
            .authorize_at(&dual_alice, POLICY_CD_RUNS_READ, now)
            .unwrap();
        assert_eq!(alice_runs.principal_login.as_deref(), Some("alice"));
        assert!(!alice_runs.service_only);
        assert!(!alice_runs.can_read_unredacted_cd);
        assert!(!alice_runs.can_read_unredacted_ab);

        // Dual headers (full service Bearer + valid proxy + emergency carol):
        // carol unlocks ab:rollback even though service Bearer alone forbids ab:rollback!
        let dual_carol = headers_with(&[
            ("authorization", "Bearer svc-tok"),
            ("x-proxy-secret", "proxy-sec"),
            ("x-forwarded-user", "carol"),
        ]);
        let carol_rb = auth
            .authorize_at(&dual_carol, POLICY_AB_ROLLBACK, now + 5_000)
            .unwrap();
        assert_eq!(carol_rb.principal_login.as_deref(), Some("carol"));
        assert!(!carol_rb.service_only);
        assert!(carol_rb.can_rollback);
        // Once carol's timed lease expires, dual headers still fail closed.
        assert_eq!(
            auth.authorize_at(&dual_carol, POLICY_AB_ROLLBACK, now + 301_000)
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );

        // Dual headers with diagnostic-inspector unlocks cd:unredacted.read and ab:unredacted.read.
        let dual_diag = headers_with(&[
            ("authorization", "Bearer svc-tok"),
            ("x-proxy-secret", "proxy-sec"),
            ("x-forwarded-user", "diag"),
        ]);
        let diag_caller = auth
            .authorize_at(&dual_diag, POLICY_CD_UNREDACTED_READ, now + 1_000)
            .unwrap();
        assert!(diag_caller.can_read_unredacted_cd);
        assert!(diag_caller.can_read_unredacted_ab);
        assert!(diag_caller.can_read_gate_logs);

        // Service-only request (no X-Forwarded-User) permits cd:service.deploy.
        let svc_only = headers_with(&[("authorization", "Bearer svc-tok")]);
        let svc_caller = auth
            .authorize_at(&svc_only, POLICY_CD_SERVICE_DEPLOY, now)
            .unwrap();
        assert!(svc_caller.service_only);
        assert!(!svc_caller.can_read_unredacted_cd);
        assert!(!svc_caller.can_read_unredacted_ab);
    }

    #[test]
    fn test_sse_invalidation_parser_handles_split_chunks_and_events() {
        let mut buf = String::new();
        let mut received = Vec::new();

        buf.push_str(": heartbeat\n\nevent: session_invalidated\ndata: {\"login\":\"Alice\",");
        parse_sse_chunk_buffer(&mut buf, |ev| received.push(ev));
        assert!(received.is_empty());

        buf.push_str("\"reason\":\"revoked\",\"effective_at_ms\":1700000000000}\n\n");
        buf.push_str("event: ping\ndata: ignore-me\n\n");
        buf.push_str("data: {\"login\":\"bob\",\"reason\":\"lease_expired\",\"effective_at_ms\":1700000005000}\n\n");
        parse_sse_chunk_buffer(&mut buf, |ev| received.push(ev));

        assert_eq!(received.len(), 2);
        assert_eq!(received[0].login, "Alice");
        assert_eq!(received[0].reason, "revoked");
        assert_eq!(received[1].login, "bob");
        assert_eq!(received[1].reason, "lease_expired");
        assert!(buf.is_empty());
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_mtls_introspection_cache_invalidation_and_revocation() {
        use axum::extract::Path as AxPath;
        use axum::response::sse::{Event, KeepAlive, Sse};
        use axum::routing::get;
        use axum::Router;
        use std::convert::Infallible;
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use tokio::sync::broadcast;
        use tokio_rustls::TlsAcceptor;

        TlsConfig::ensure_crypto_provider();

        let mut ca_params = rcgen::CertificateParams::new(vec!["Test Step CA".into()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

        let srv_params =
            rcgen::CertificateParams::new(vec!["node-a.example.invalid".into()]).unwrap();
        let srv_key = rcgen::KeyPair::generate().unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

        let cli_params = rcgen::CertificateParams::new(vec!["mu-cd-controller".into()]).unwrap();
        let cli_key = rcgen::KeyPair::generate().unwrap();
        let cli_cert = cli_params.signed_by(&cli_key, &ca_issuer).unwrap();

        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(ca_cert.der().clone()).unwrap();
        let client_verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(root_store))
            .build()
            .unwrap();
        let server_cfg = rustls::ServerConfig::builder()
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(
                vec![srv_cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(srv_key.serialize_der()),
                ),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let sessions: Arc<RwLock<HashMap<String, SessionIntrospectionResponse>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let now = 1_700_000_000_000u64;
        {
            let mut map = sessions.write().unwrap();
            map.insert(
                "alice".into(),
                SessionIntrospectionResponse {
                    principal: "alice".into(),
                    active_roles: BTreeSet::from(["member".into()]),
                    active_policies: BTreeSet::from([
                        POLICY_CD_RUNS_READ.into(),
                        POLICY_CD_STEPS_READ.into(),
                        POLICY_AB_SLOTS_READ.into(),
                    ]),
                    issued_at_ms: now - 1_000,
                    expires_at_ms: Some(now + 60_000),
                    revoked: false,
                },
            );
            map.insert(
                "bob".into(),
                SessionIntrospectionResponse {
                    principal: "bob".into(),
                    active_roles: BTreeSet::from(["super-operator".into()]),
                    active_policies: BTreeSet::from([
                        POLICY_CD_RUNS_READ.into(),
                        POLICY_CD_STEPS_READ.into(),
                        POLICY_AB_SLOTS_READ.into(),
                        POLICY_AB_GATE_LOGS_READ.into(),
                        POLICY_AB_ROLLBACK.into(),
                        POLICY_CD_UNREDACTED_READ.into(),
                        POLICY_AB_UNREDACTED_READ.into(),
                    ]),
                    issued_at_ms: now - 1_000,
                    expires_at_ms: Some(now + 60_000),
                    revoked: false,
                },
            );
        }
        let (inv_tx, _) = broadcast::channel::<SessionInvalidationEvent>(16);

        let sessions_route = sessions.clone();
        let tx_route = inv_tx.clone();
        let app = Router::new()
            .route(
                "/internal/auth/v1/sessions/{login}",
                get(move |AxPath(login): AxPath<String>| {
                    let map = sessions_route.clone();
                    async move {
                        let key = login.to_ascii_lowercase();
                        match map.read().unwrap().get(&key).cloned() {
                            Some(s) => (StatusCode::OK, Json(s)).into_response(),
                            None => StatusCode::NOT_FOUND.into_response(),
                        }
                    }
                }),
            )
            .route(
                "/internal/auth/v1/events",
                get(move || {
                    let rx = tx_route.subscribe();
                    async move {
                        let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                            match rx.recv().await {
                                Ok(ev) => {
                                    let data = serde_json::to_string(&ev).unwrap();
                                    let sse =
                                        Event::default().event("session_invalidated").data(data);
                                    Some((Ok::<Event, Infallible>(sse), rx))
                                }
                                Err(_) => None,
                            }
                        });
                        Sse::new(stream)
                            .keep_alive(KeepAlive::new().interval(Duration::from_secs(10)))
                    }
                }),
            );

        let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_listener.local_addr().unwrap();
        let backend_handle = tokio::spawn(async move {
            let _ = axum::serve(backend_listener, app).await;
        });

        let mtls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mtls_addr = mtls_listener.local_addr().unwrap();
        let mtls_handle = tokio::spawn(async move {
            while let Ok((tcp, _)) = mtls_listener.accept().await {
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls_stream) = acc.accept(tcp).await else {
                        return;
                    };
                    if let Ok(mut backend) = tokio::net::TcpStream::connect(backend_addr).await {
                        let _ = tokio::io::copy_bidirectional(&mut tls_stream, &mut backend).await;
                    }
                    let _ = tls_stream.shutdown().await;
                });
            }
        });

        let tls_cfg =
            TlsConfig::from_pem_strings(ca_cert.pem(), cli_cert.pem(), cli_key.serialize_pem());
        let base_url = format!("https://node-a.example.invalid:{}", mtls_addr.port());
        let client = SessionIntrospectionClient::with_options(
            base_url.clone(),
            &tls_cfg,
            Duration::from_secs(30),
            Duration::from_secs(5),
            Duration::from_millis(50),
            Some(mtls_addr),
        )
        .unwrap();

        // Client without mTLS client certificate must fail closed at TLS handshake.
        let ca_only_tls = TlsConfig {
            ca_cert_pem: Some(ca_cert.pem()),
            ..Default::default()
        };
        let no_cert_client = SessionIntrospectionClient::with_options(
            base_url,
            &ca_only_tls,
            Duration::from_secs(30),
            Duration::from_secs(5),
            Duration::from_millis(50),
            Some(mtls_addr),
        )
        .unwrap();
        assert!(no_cert_client.lookup_or_fetch("bob", now).await.is_err());

        let sse_handle = client.spawn_sse_invalidation_listener();
        tokio::time::sleep(Duration::from_millis(100)).await;

        let authorizer = CdAuthorizer::new(Some("svc-tok".into()))
            .with_proxy_secret(Some("proxy-sec".into()))
            .with_introspection_client(client.clone());

        // Dual headers (Bearer svc-tok + proxy + bob) authorize strictly under bob's introspected session.
        let bob_hdrs = headers_with(&[
            ("authorization", "Bearer svc-tok"),
            ("x-proxy-secret", "proxy-sec"),
            ("x-forwarded-user", "bob"),
        ]);
        let caller = authorizer
            .authorize_request_at(&bob_hdrs, POLICY_AB_ROLLBACK, now)
            .await
            .unwrap();
        assert_eq!(caller.principal_login.as_deref(), Some("bob"));
        assert!(!caller.service_only);
        assert!(caller.can_rollback);
        assert!(caller.can_read_unredacted_cd);
        assert!(caller.can_read_unredacted_ab);
        assert_eq!(client.fetch_count(), 1);
        assert_eq!(client.cached_len(), 1);

        // Cached hit does not re-query the mTLS endpoint.
        let _cached = authorizer
            .authorize_request_at(&bob_hdrs, POLICY_CD_RUNS_READ, now + 5_000)
            .await
            .unwrap();
        assert_eq!(client.fetch_count(), 1);

        // Dual headers for alice cannot trigger cd:service.deploy despite Bearer svc-tok.
        let alice_hdrs = headers_with(&[
            ("authorization", "Bearer svc-tok"),
            ("x-proxy-secret", "proxy-sec"),
            ("x-forwarded-user", "alice"),
        ]);
        assert_eq!(
            authorizer
                .authorize_request_at(&alice_hdrs, POLICY_CD_SERVICE_DEPLOY, now)
                .await
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );

        // Expired lease fails closed even when cached!
        assert_eq!(
            authorizer
                .authorize_request_at(&alice_hdrs, POLICY_CD_RUNS_READ, now + 61_000)
                .await
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );

        // Revoke bob and emit SSE invalidation event -> cache evicted and next request fails closed.
        sessions.write().unwrap().get_mut("bob").unwrap().revoked = true;
        inv_tx
            .send(SessionInvalidationEvent {
                login: "bob".into(),
                reason: "revoked".into(),
                effective_at_ms: now + 10_000,
            })
            .unwrap();

        let mut evicted = false;
        for _ in 0..40 {
            if authorizer
                .authorize_request_at(&bob_hdrs, POLICY_AB_ROLLBACK, now + 10_000)
                .await
                .is_err()
            {
                evicted = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(evicted, "SSE invalidation must evict bob and fail closed");

        sse_handle.abort();
        mtls_handle.abort();
        backend_handle.abort();
    }

    #[test]
    fn test_chunked_stream_decoder_handles_split_chunks() {
        let mut dec = ChunkedStreamDecoder::default();
        let (out1, done1) = dec.feed(b"5\r\nhello").unwrap();
        assert_eq!(out1, b"hello");
        assert!(!done1);
        let (out2, done2) = dec.feed(b"\r\n6;ext=1\r\n world\r\n0\r\n\r\n").unwrap();
        assert_eq!(out2, b" world");
        assert!(done2);
    }
}
