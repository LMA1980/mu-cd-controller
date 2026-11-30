//! Continuous Delivery and A/B Gate HTTP API (`/api/cd/*`) guarded by `mu-auth` policy folios.
//!
//! Served by axum on a **separate listener**, disabled unless `MU_CD_CONTROLLER_API_ADDR` (or
//! `MUCONDE_CD_API_ADDR`) is set.
//! Interactive operator sessions authenticate through the edge reverse proxy (`X-Proxy-Secret` and
//! `X-Forwarded-User`) and are evaluated against `mu-auth` policy folios (`cd:runs.read`,
//! `cd:steps.read`, `ab:slots.read`, `ab:gate.logs.read`, and `ab:rollback`, with zero manual
//! `ab:promote` endpoint). Service-to-service callers use `MU_CD_CONTROLLER_API_TOKEN_FILE` (or
//! `MUCONDE_CD_API_TOKEN_FILE`) strictly for service-scoped reads and CI-to-CD triggers, or an
//! optional dedicated read-only service bearer token (`MU_CD_CONTROLLER_READONLY_TOKEN_FILE` /
//! `MU_CD_READONLY_TOKEN_FILE`) scoped exclusively to read-only inspection endpoints, failing
//! closed (`401`/`403`) whenever credentials or required policy folios are missing.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path as AxPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::stream::Stream;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio_rustls::TlsAcceptor;
use tower::Service as TowerService;

use crate::auth::{
    load_secret_file, AuthIntrospectionConfig, AuthRejection, AuthorizedCaller, CdAuthorizer,
    SessionIntrospectionClient, POLICY_AB_ROLLBACK, POLICY_AB_SLOTS_READ, POLICY_CD_RUNS_READ,
    POLICY_CD_SERVICE_DEPLOY,
};
use crate::cd_state::{
    evaluate_gate, now_epoch_ms, AbRollbackRequestDto, CdEvent, CdStateStore, DeploymentRecord,
    GateOutcome, GateTestView, GateVerdict, LeaseView, RollbackReason, SkipReasonDto, Slot,
};
use crate::contract::MuConDeConfig;
use crate::error::{OrchestratorError, PolicyRepoError};
use crate::orchestrator::{is_controller_self_upgrade_service, DeploymentOrchestrator};
use crate::policy_repo::{
    normalize_arch_digest_map, validate_git_commit_sha, validate_service_identifier,
    validate_sha256_hex, ArchDigestMaps, PolicyRepository,
};
use mu_observable_ipc::{
    DeterministicSecretRedactor, SecretRedactor, TraceContext, REDACTED_PLACEHOLDER,
};

/// Default `limit` for `GET /api/cd/deployments` and `GET /api/cd/runs`.
pub const DEFAULT_DEPLOYMENTS_LIMIT: usize = 20;
/// Maximum accepted `limit`.
pub const MAX_DEPLOYMENTS_LIMIT: usize = 256;
/// Default SSE heartbeat interval.
pub const DEFAULT_SSE_KEEP_ALIVE: Duration = Duration::from_secs(15);

/// Default `step-ca` CA certificate path for the CD mTLS API listener.
pub const DEFAULT_CONTROLLER_TLS_CA_CERT: &str = "/etc/mu-cd-controller/tls/ca.crt";
/// Default `step-ca` server certificate path for the CD mTLS API listener.
pub const DEFAULT_CONTROLLER_TLS_SERVER_CERT: &str = "/etc/mu-cd-controller/tls/server.crt";
/// Default `step-ca` server private key path for the CD mTLS API listener.
pub const DEFAULT_CONTROLLER_TLS_SERVER_KEY: &str = "/etc/mu-cd-controller/tls/server.key";

/// Listener configuration for the CD API.
#[derive(Clone, PartialEq, Eq)]
pub struct CdApiConfig {
    /// Loopback/plaintext bind address (e.g. `127.0.0.1:8444` for local reverse proxy); `None` disables it.
    pub bind_addr: Option<String>,
    /// Optional `step-ca` mTLS bind address (e.g. `0.0.0.0:8445` for cross-node callers); `None` disables it.
    pub mtls_bind_addr: Option<String>,
    /// Path to `step-ca` CA certificate PEM for verifying mTLS client certificates.
    pub tls_ca_path: PathBuf,
    /// Path to server certificate PEM for the mTLS API listener.
    pub tls_server_cert_path: PathBuf,
    /// Path to server private key PEM for the mTLS API listener.
    pub tls_server_key_path: PathBuf,
    /// File containing the service-to-service bearer token.
    pub token_file: Option<PathBuf>,
    /// Optional strictly read-only service bearer token resolved fail-closed via
    /// [`load_token_file`] from `MU_CD_CONTROLLER_READONLY_TOKEN_FILE` /
    /// `MU_CD_READONLY_TOKEN_FILE`.
    pub readonly_api_token: Option<String>,
    /// File containing the shared edge proxy secret (`X-Proxy-Secret`).
    pub proxy_secret_file: Option<PathBuf>,
    /// GitHub logins bootstrapped with baseline CD/A|B read + gate-inspector folios
    /// (`MU_CD_CONTROLLER_OPERATOR_USERS` / `MUCONDE_OPERATOR_USERS`, comma-separated).
    pub operator_users: Vec<String>,
    /// Live `step-ca` mTLS session introspection + SSE invalidation configuration.
    pub auth_introspection: AuthIntrospectionConfig,
}

impl Default for CdApiConfig {
    fn default() -> Self {
        Self {
            bind_addr: None,
            mtls_bind_addr: None,
            tls_ca_path: PathBuf::from(DEFAULT_CONTROLLER_TLS_CA_CERT),
            tls_server_cert_path: PathBuf::from(DEFAULT_CONTROLLER_TLS_SERVER_CERT),
            tls_server_key_path: PathBuf::from(DEFAULT_CONTROLLER_TLS_SERVER_KEY),
            token_file: None,
            readonly_api_token: None,
            proxy_secret_file: None,
            operator_users: Vec::new(),
            auth_introspection: AuthIntrospectionConfig::default(),
        }
    }
}

impl std::fmt::Debug for CdApiConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CdApiConfig")
            .field("bind_addr", &self.bind_addr)
            .field("mtls_bind_addr", &self.mtls_bind_addr)
            .field("tls_ca_path", &self.tls_ca_path)
            .field("tls_server_cert_path", &self.tls_server_cert_path)
            .field("tls_server_key_path", &self.tls_server_key_path)
            .field("token_file", &self.token_file)
            .field(
                "readonly_api_token",
                &self.readonly_api_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("proxy_secret_file", &self.proxy_secret_file)
            .field("operator_users", &self.operator_users)
            .field("auth_introspection", &self.auth_introspection)
            .finish()
    }
}

impl CdApiConfig {
    /// Reads `MU_CD_CONTROLLER_*` / `MU_CD_*` environment variables with fallback to legacy
    /// `MUCONDE_*` names.
    pub fn from_env() -> Self {
        Self::from_env_lookup(&|key| std::env::var(key).ok())
    }

    /// Pure parser reading CD API configuration via a caller-supplied environment lookup.
    pub fn from_env_lookup(lookup: &dyn Fn(&str) -> Option<String>) -> Self {
        let operator_users = crate::first_non_empty_var(
            lookup,
            &[
                "MU_CD_CONTROLLER_OPERATOR_USERS",
                "MU_CD_OPERATOR_USERS",
                "MUCONDE_OPERATOR_USERS",
            ],
        )
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
        let readonly_api_token = crate::first_non_empty_var(
            lookup,
            &[
                "MU_CD_CONTROLLER_READONLY_TOKEN_FILE",
                "MU_CD_READONLY_TOKEN_FILE",
            ],
        )
        .and_then(|path| load_token_file(Path::new(&path)));
        Self {
            bind_addr: crate::first_non_empty_var(
                lookup,
                &[
                    "MU_CD_CONTROLLER_API_ADDR",
                    "MU_CD_API_ADDR",
                    "MUCONDE_CD_API_ADDR",
                ],
            ),
            mtls_bind_addr: crate::first_non_empty_var(
                lookup,
                &[
                    "MU_CD_CONTROLLER_MTLS_API_ADDR",
                    "MU_CD_MTLS_API_ADDR",
                    "MUCONDE_CD_MTLS_API_ADDR",
                ],
            ),
            tls_ca_path: crate::first_non_empty_var(
                lookup,
                &[
                    "MU_CD_CONTROLLER_TLS_CA_CERT",
                    "MU_CD_TLS_CA_CERT",
                    "MUCONDE_TLS_CA_CERT",
                    "TLS_CA_CERT",
                ],
            )
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CONTROLLER_TLS_CA_CERT)),
            tls_server_cert_path: crate::first_non_empty_var(
                lookup,
                &[
                    "MU_CD_CONTROLLER_TLS_SERVER_CERT",
                    "MU_CD_TLS_SERVER_CERT",
                    "MUCONDE_TLS_SERVER_CERT",
                    "TLS_SERVER_CERT",
                ],
            )
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CONTROLLER_TLS_SERVER_CERT)),
            tls_server_key_path: crate::first_non_empty_var(
                lookup,
                &[
                    "MU_CD_CONTROLLER_TLS_SERVER_KEY",
                    "MU_CD_TLS_SERVER_KEY",
                    "MUCONDE_TLS_SERVER_KEY",
                    "TLS_SERVER_KEY",
                ],
            )
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CONTROLLER_TLS_SERVER_KEY)),
            token_file: crate::first_non_empty_var(
                lookup,
                &[
                    "MU_CD_CONTROLLER_API_TOKEN_FILE",
                    "MU_CD_API_TOKEN_FILE",
                    "MUCONDE_CD_API_TOKEN_FILE",
                ],
            )
            .map(PathBuf::from),
            readonly_api_token,
            proxy_secret_file: crate::first_non_empty_var(
                lookup,
                &[
                    "MU_CD_CONTROLLER_PROXY_SECRET_FILE",
                    "MU_CD_PROXY_SECRET_FILE",
                    "MUCONDE_PROXY_SECRET_FILE",
                ],
            )
            .map(PathBuf::from),
            operator_users,
            auth_introspection: AuthIntrospectionConfig::from_env_lookup(lookup),
        }
    }
}

/// Reads and trims the bearer token from `path`.
///
/// Returns `None` (fail closed) if the file is missing, unreadable, not UTF-8 or empty after
/// trimming. Never falls back to the path string.
pub fn load_token_file(path: &Path) -> Option<String> {
    match std::fs::read_to_string(path) {
        Ok(s) => {
            let t = s.trim();
            if t.is_empty() {
                tracing::error!(
                    path = %path.display(),
                    "CD API token file is empty; failing closed (token slot disabled)"
                );
                None
            } else {
                Some(t.to_string())
            }
        }
        Err(e) => {
            tracing::error!(
                path = %path.display(),
                error = %e,
                "CD API token file unreadable; failing closed (token slot disabled)"
            );
            None
        }
    }
}

/// Shared handler state.
#[derive(Clone)]
pub struct CdApiState {
    pub store: Arc<CdStateStore>,
    pub orchestrator: Option<Arc<DeploymentOrchestrator>>,
    pub policy_repo: Option<Arc<PolicyRepository>>,
    pub authorizer: CdAuthorizer,
    keep_alive: Duration,
}

impl CdApiState {
    /// `token = None` (with no configured edge proxy secret) fails closed with `401`.
    pub fn new(store: Arc<CdStateStore>, token: Option<String>) -> Self {
        Self {
            store,
            orchestrator: None,
            policy_repo: None,
            authorizer: CdAuthorizer::new(token),
            keep_alive: DEFAULT_SSE_KEEP_ALIVE,
        }
    }

    /// Attaches a [`DeploymentOrchestrator`] for `POST /api/cd/deploy` and emergency rollback.
    #[must_use]
    pub fn with_orchestrator(mut self, orchestrator: Arc<DeploymentOrchestrator>) -> Self {
        if self.policy_repo.is_none() {
            self.policy_repo = orchestrator.policy_repo().cloned();
        }
        self.orchestrator = Some(orchestrator);
        self
    }

    /// Attaches an authoritative signature-verified [`PolicyRepository`] for zero-trust
    /// `POST /api/cd/deploy` resolution and `POST /api/cd/policy/refresh`.
    #[must_use]
    pub fn with_policy_repo(mut self, policy_repo: Arc<PolicyRepository>) -> Self {
        self.policy_repo = Some(policy_repo);
        self
    }

    /// Replaces the `mu-auth` policy-folio [`CdAuthorizer`].
    #[must_use]
    pub fn with_authorizer(mut self, authorizer: CdAuthorizer) -> Self {
        self.authorizer = authorizer;
        self
    }

    /// Configures an optional dedicated strictly read-only service bearer token on the underlying
    /// [`CdAuthorizer`].
    #[must_use]
    pub fn with_readonly_service_token(mut self, token: Option<String>) -> Self {
        self.authorizer = self.authorizer.with_readonly_service_token(token);
        self
    }

    /// Configures the expected `X-Proxy-Secret` header for authenticated `X-Forwarded-User` calls.
    #[must_use]
    pub fn with_proxy_secret(mut self, secret: Option<String>) -> Self {
        self.authorizer = self.authorizer.with_proxy_secret(secret);
        self
    }

    /// Configures live `step-ca` mTLS session introspection + SSE invalidation on the underlying
    /// [`CdAuthorizer`].
    #[must_use]
    pub fn with_auth_introspection(mut self, client: SessionIntrospectionClient) -> Self {
        self.authorizer = self.authorizer.with_introspection_client(client);
        self
    }

    /// Bootstraps configured operator logins (e.g. from `MU_CD_CONTROLLER_OPERATOR_USERS` or
    /// `MUCONDE_OPERATOR_USERS`) on the underlying [`CdAuthorizer`].
    #[must_use]
    pub fn with_operator_users<I, S>(mut self, logins: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.authorizer = self.authorizer.with_operator_users(logins, now_epoch_ms());
        self
    }

    /// Overrides the SSE heartbeat interval.
    #[must_use]
    pub fn with_keep_alive(mut self, keep_alive: Duration) -> Self {
        self.keep_alive = keep_alive;
        self
    }
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: &'static str,
}

async fn authorize(
    state: &CdApiState,
    headers: &HeaderMap,
    required_policy: &str,
) -> Result<AuthorizedCaller, AuthRejection> {
    state
        .authorizer
        .authorize_request_at(headers, required_policy, now_epoch_ms())
        .await
}

/// Canonical placeholder replacing redacted local host paths when `*:unredacted.read` is absent.
pub const REDACTED_PATH_PLACEHOLDER: &str = "[REDACTED_PATH]";
/// Canonical placeholder replacing redacted IPv4/IPv6 addresses when `*:unredacted.read` is absent.
pub const REDACTED_IP_PLACEHOLDER: &str = "[REDACTED_IP]";

const COMPOUND_SECRET_SUFFIXES: &[&str] = &[
    "_secret",
    "-secret",
    "_token",
    "-token",
    "_password",
    "-password",
    "private_key",
    "private-key",
    "signing_key",
    "signing-key",
    "secret_key",
    "secret-key",
    "encryption_key",
    "encryption-key",
    "api_key",
    "api-key",
];

const LOCAL_HOST_PATH_ROOTS: &[&str] = &[
    "/var/",
    "/etc/",
    "/srv/",
    "/tmp/",
    "/home/",
    "/Users/",
    "/opt/",
    "/run/",
    "/usr/",
    "/root/",
    "/mnt/",
    "/proc/",
    "/sys/",
    "/dev/",
    "/lib/",
    "/lib64/",
    "/bin/",
    "/sbin/",
    "/private/",
    "/Volumes/",
    "/System/",
    "/Library/",
];

fn scrub_url_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_idx) = rest.find("://") {
        let after_scheme = scheme_idx + 3;
        out.push_str(&rest[..after_scheme]);
        let tail = &rest[after_scheme..];
        let auth_end = tail
            .find(|c: char| c.is_ascii_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\''))
            .unwrap_or(tail.len());
        let authority = &tail[..auth_end];
        if let Some(at_rel) = authority.rfind('@') {
            if authority[..at_rel].contains(':') {
                out.push_str(REDACTED_PLACEHOLDER);
                out.push('@');
                out.push_str(&authority[at_rel + 1..]);
                rest = &tail[auth_end..];
                continue;
            }
        }
        rest = tail;
    }
    out.push_str(rest);
    out
}

fn scrub_compound_secret_kvs(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
            let start = i;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-')
            {
                i += 1;
            }
            let ident = &input[start..i];
            let lower = ident.to_ascii_lowercase();
            let is_secret_key = COMPOUND_SECRET_SUFFIXES
                .iter()
                .any(|suffix| lower.ends_with(suffix));
            if is_secret_key && i < len && (bytes[i] == b'=' || bytes[i] == b':') {
                let mut cursor = i + 1;
                while cursor < len && bytes[cursor] == b' ' {
                    cursor += 1;
                }
                let quote = if cursor < len && (bytes[cursor] == b'"' || bytes[cursor] == b'\'') {
                    let q = bytes[cursor];
                    cursor += 1;
                    Some(q)
                } else {
                    None
                };
                out.push_str(&input[start..cursor]);
                if input[cursor..].starts_with(REDACTED_PLACEHOLDER) {
                    out.push_str(REDACTED_PLACEHOLDER);
                    cursor += REDACTED_PLACEHOLDER.len();
                } else {
                    let val_start = cursor;
                    if let Some(q) = quote {
                        while cursor < len && bytes[cursor] != q {
                            cursor += 1;
                        }
                    } else {
                        while cursor < len
                            && !bytes[cursor].is_ascii_whitespace()
                            && !matches!(
                                bytes[cursor],
                                b',' | b';' | b'&' | b'"' | b'\'' | b')' | b'}' | b']'
                            )
                        {
                            cursor += 1;
                        }
                    }
                    if cursor > val_start {
                        out.push_str(REDACTED_PLACEHOLDER);
                    }
                }
                if let Some(q) = quote {
                    if cursor < len && bytes[cursor] == q {
                        out.push(q as char);
                        cursor += 1;
                    }
                }
                i = cursor;
                continue;
            }
            out.push_str(ident);
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Unconditionally scrubs tokens, passwords, private keys, and URL credentials from diagnostic
/// text regardless of `*:unredacted.read` grants.
#[must_use]
pub fn scrub_secrets(input: &str) -> String {
    let url_scrubbed = scrub_url_userinfo(input);
    let base_scrubbed = DeterministicSecretRedactor::new().redact(&url_scrubbed);
    scrub_compound_secret_kvs(&base_scrubbed)
}

fn is_path_terminator(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'"' | b'\'' | b')' | b']' | b'>' | b',' | b';' | b'`' | b'{' | b'}'
        )
}

fn is_valid_path_boundary_before(prefix: &str) -> bool {
    let Some(prev) = prefix.as_bytes().last().copied() else {
        return true;
    };
    if prefix.ends_with(":/") || prefix.ends_with("://") {
        return false;
    }
    for method in [
        "GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS ",
    ] {
        if prefix.ends_with(method) {
            return false;
        }
    }
    prev.is_ascii_whitespace()
        || matches!(
            prev,
            b'=' | b':' | b'(' | b'[' | b'"' | b'\'' | b',' | b'<' | b';'
        )
}

fn is_local_unix_path_candidate(path: &str) -> bool {
    if path.len() < 2 || !path.starts_with('/') {
        return false;
    }
    if LOCAL_HOST_PATH_ROOTS
        .iter()
        .any(|root| path.starts_with(root) && path.len() > root.len())
    {
        return true;
    }
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() < 2 {
        return false;
    }
    segments.iter().all(|seg| {
        !seg.starts_with("REDACTED")
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b'@'))
    })
}

fn parse_ipv4_at(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut idx = 0usize;
    for octet_idx in 0..4 {
        let start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() && idx - start < 3 {
            idx += 1;
        }
        if idx == start {
            return None;
        }
        let octet_str = &s[start..idx];
        if octet_str.len() > 1 && octet_str.starts_with('0') {
            return None;
        }
        let val: u16 = octet_str.parse().ok()?;
        if val > 255 {
            return None;
        }
        if octet_idx < 3 {
            if idx >= bytes.len() || bytes[idx] != b'.' {
                return None;
            }
            idx += 1;
        }
    }
    if idx < bytes.len()
        && (bytes[idx].is_ascii_alphanumeric() || bytes[idx] == b'.' || bytes[idx] == b'_')
    {
        return None;
    }
    Some(idx)
}

fn is_ipv6_body(candidate: &str) -> bool {
    if !candidate.contains("::") && candidate.matches(':').count() < 2 {
        return false;
    }
    if candidate.contains("REDACTED") {
        return false;
    }
    candidate
        .bytes()
        .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        && candidate.parse::<std::net::Ipv6Addr>().is_ok()
}

/// Redacts local filesystem paths (`[REDACTED_PATH]`) and IPv4/IPv6 addresses (`[REDACTED_IP]`)
/// from diagnostic logs when the viewer lacks `cd:unredacted.read` / `ab:unredacted.read`.
#[must_use]
pub fn redact_host_paths_and_ips(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        // 1. file:// URI
        if input[i..].starts_with("file://") {
            let mut end = i + 7;
            while end < len && !is_path_terminator(bytes[end]) {
                end += 1;
            }
            out.push_str(REDACTED_PATH_PLACEHOLDER);
            i = end;
            continue;
        }

        // 2. Bracketed IPv6 literal, e.g. [::1] or [2001:db8::1]
        if bytes[i] == b'[' {
            if let Some(close_rel) = input[i + 1..].find(']') {
                let inner = &input[i + 1..i + 1 + close_rel];
                if is_ipv6_body(inner) {
                    out.push_str(REDACTED_IP_PLACEHOLDER);
                    i = i + 1 + close_rel + 1;
                    continue;
                }
            }
        }

        // 3. Windows drive path, e.g. C:\Users\runner\app
        if i + 3 <= len
            && bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && bytes[i + 2] == b'\\'
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let mut end = i + 3;
            while end < len && !is_path_terminator(bytes[end]) {
                end += 1;
            }
            if end > i + 3 {
                out.push_str(REDACTED_PATH_PLACEHOLDER);
                i = end;
                continue;
            }
        }

        // 4. Local Unix absolute path
        if bytes[i] == b'/' && is_valid_path_boundary_before(&input[..i]) {
            let mut end = i + 1;
            while end < len && !is_path_terminator(bytes[end]) {
                end += 1;
            }
            let candidate = &input[i..end];
            if is_local_unix_path_candidate(candidate) {
                out.push_str(REDACTED_PATH_PLACEHOLDER);
                i = end;
                continue;
            }
        }

        // 5. IPv4 literal
        let ipv4_boundary = i == 0
            || (!bytes[i - 1].is_ascii_alphanumeric()
                && bytes[i - 1] != b'.'
                && bytes[i - 1] != b'_');
        if ipv4_boundary && bytes[i].is_ascii_digit() {
            if let Some(ip_len) = parse_ipv4_at(&input[i..]) {
                out.push_str(REDACTED_IP_PLACEHOLDER);
                i += ip_len;
                continue;
            }
        }

        // 6. Unbracketed IPv6 literal (must contain "::" or >= 3 colons to avoid false positives on words/times)
        let ipv6_boundary =
            i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b':');
        if ipv6_boundary && (bytes[i].is_ascii_hexdigit() || bytes[i] == b':') {
            let mut end = i;
            while end < len && (bytes[end].is_ascii_hexdigit() || bytes[end] == b':') {
                end += 1;
            }
            let candidate = &input[i..end];
            if candidate.contains("::") && is_ipv6_body(candidate) {
                out.push_str(REDACTED_IP_PLACEHOLDER);
                i = end;
                continue;
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// Applies unconditional secret scrubbing and, unless `allow_unredacted_paths_and_ips` is true,
/// redacts local host paths and IP addresses.
#[must_use]
pub fn sanitize_diagnostic_text(input: &str, allow_unredacted_paths_and_ips: bool) -> String {
    let scrubbed = scrub_secrets(input);
    if allow_unredacted_paths_and_ips {
        scrubbed
    } else {
        redact_host_paths_and_ips(&scrubbed)
    }
}

/// `GET /api/cd/deployments` entry (newest first).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentSummary {
    pub deployment_id: String,
    pub owner: String,
    pub repo: String,
    pub service: String,
    pub artifact_digest: String,
    pub target_node: String,
    /// Slot currently serving traffic on the target.
    pub active_slot: Slot,
    /// Slot the candidate was staged into.
    pub staged_slot: Slot,
    pub outcome: GateOutcome,
    pub verdict: GateVerdict,
    pub it_passed: u32,
    pub it_failed: u32,
    pub it_total: u32,
    pub critical_failed: u32,
    pub rollback_reason: Option<RollbackReason>,
    pub tainted: bool,
    pub started_epoch_ms: u64,
    pub finished_epoch_ms: Option<u64>,
}

/// `GET /api/cd/deployments/{id}/gate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentGate {
    pub deployment_id: String,
    pub owner: String,
    pub repo: String,
    pub service: String,
    pub artifact_digest: String,
    pub target_node: String,
    pub active_slot: Slot,
    pub staged_slot: Slot,
    pub restore_slot: Slot,
    pub lease_id: String,
    pub lease_expires_epoch_ms: u64,
    /// Remaining lease TTL at response time (0 once expired or finished).
    pub lease_ttl_remaining_ms: u64,
    pub outcome: GateOutcome,
    pub verdict: GateVerdict,
    pub rollback_reason: Option<RollbackReason>,
    pub rollback_detail: Option<String>,
    pub tainted: bool,
    pub started_epoch_ms: u64,
    pub finished_epoch_ms: Option<u64>,
    /// Contract order (verified policy service contract -> `integration_tests`, `"all"` expanded by the agent).
    pub tests: Vec<GateTestView>,
}

fn count(tests: &[GateTestView], f: impl Fn(&GateTestView) -> bool) -> u32 {
    u32::try_from(tests.iter().filter(|t| f(t)).count()).unwrap_or(u32::MAX)
}

fn lease_expired_now(d: &DeploymentRecord, now: u64) -> bool {
    d.lease_expired
        || (d.outcome == GateOutcome::Pending
            && d.lease_expires_epoch_ms != 0
            && d.lease_expires_epoch_ms <= now)
}

fn verdict_of(d: &DeploymentRecord, now: u64) -> GateVerdict {
    match d.outcome {
        GateOutcome::Promoted => GateVerdict::Promote,
        GateOutcome::RolledBack | GateOutcome::Tainted => GateVerdict::Rollback,
        GateOutcome::Pending => evaluate_gate(&d.tests, lease_expired_now(d, now)),
    }
}

impl DeploymentSummary {
    pub fn from_record(d: &DeploymentRecord, now: u64) -> Self {
        use mu_cd_ipc::TestState;
        Self {
            deployment_id: d.deployment_id.clone(),
            owner: d.owner.clone(),
            repo: d.repo.clone(),
            service: d.service.clone(),
            artifact_digest: d.artifact_digest.clone(),
            target_node: d.target_node.clone(),
            active_slot: d.active_slot,
            staged_slot: d.staged_slot,
            outcome: d.outcome,
            verdict: verdict_of(d, now),
            it_passed: count(&d.tests, |t| t.state == TestState::Passed),
            it_failed: count(&d.tests, |t| t.state == TestState::Failed),
            it_total: count(&d.tests, |_| true),
            critical_failed: count(&d.tests, |t| t.critical && t.state == TestState::Failed),
            rollback_reason: d.rollback_reason,
            tainted: d.tainted,
            started_epoch_ms: d.started_epoch_ms,
            finished_epoch_ms: d.finished_epoch_ms,
        }
    }
}

impl DeploymentGate {
    pub fn from_record(d: &DeploymentRecord, now: u64) -> Self {
        let ttl = if d.outcome == GateOutcome::Pending {
            d.lease_expires_epoch_ms.saturating_sub(now)
        } else {
            0
        };
        Self {
            deployment_id: d.deployment_id.clone(),
            owner: d.owner.clone(),
            repo: d.repo.clone(),
            service: d.service.clone(),
            artifact_digest: d.artifact_digest.clone(),
            target_node: d.target_node.clone(),
            active_slot: d.active_slot,
            staged_slot: d.staged_slot,
            restore_slot: d.restore_slot,
            lease_id: d.lease_id.clone(),
            lease_expires_epoch_ms: d.lease_expires_epoch_ms,
            lease_ttl_remaining_ms: ttl,
            outcome: d.outcome,
            verdict: verdict_of(d, now),
            rollback_reason: d.rollback_reason,
            rollback_detail: d.rollback_detail.clone(),
            tainted: d.tainted,
            started_epoch_ms: d.started_epoch_ms,
            finished_epoch_ms: d.finished_epoch_ms,
            tests: d.tests.clone(),
        }
    }
}

/// Query of `GET /api/cd/deployments`.
#[derive(Debug, Default, Deserialize)]
pub struct DeploymentsQuery {
    /// `owner/repo`, bare repo name, or service name.
    pub repo: Option<String>,
    pub limit: Option<usize>,
}

fn matches_repo(d: &DeploymentRecord, q: &str) -> bool {
    let full = format!("{}/{}", d.owner, d.repo);
    full.eq_ignore_ascii_case(q)
        || (!d.repo.is_empty() && d.repo.eq_ignore_ascii_case(q))
        || d.service.eq_ignore_ascii_case(q)
}

/// Query of `GET /api/cd/runs`.
#[derive(Debug, Default, Deserialize)]
pub struct CdRunsQuery {
    /// Ecosystem filter (`cargo`, `dotnet`/`.net`, `maven`, or custom).
    pub ecosystem: Option<String>,
    /// `owner/repo` or bare repo name filter.
    pub repo: Option<String>,
    pub limit: Option<usize>,
}

async fn get_cd_runs(
    State(state): State<CdApiState>,
    headers: HeaderMap,
    Query(q): Query<CdRunsQuery>,
) -> Response {
    let caller = match authorize(&state, &headers, POLICY_CD_RUNS_READ).await {
        Ok(c) => c,
        Err(rej) => return rej.into_response(),
    };
    let limit = q
        .limit
        .unwrap_or(DEFAULT_DEPLOYMENTS_LIMIT)
        .clamp(1, MAX_DEPLOYMENTS_LIMIT);
    let mut runs = state
        .store
        .list_cd_runs(q.ecosystem.as_deref(), q.repo.as_deref(), Some(limit));
    let allow_unredacted = caller.can_read_unredacted_cd;
    for run in &mut runs {
        if !caller.can_read_steps {
            run.steps.clear();
        } else {
            for step in &mut run.steps {
                step.error_summary = step
                    .error_summary
                    .take()
                    .map(|s| sanitize_diagnostic_text(&s, allow_unredacted));
                if let Some(SkipReasonDto::Other(ref mut reason)) = step.skip_reason {
                    *reason = sanitize_diagnostic_text(reason, allow_unredacted);
                }
            }
        }
        if let Some(ref mut failure) = run.failure {
            failure.reason = sanitize_diagnostic_text(&failure.reason, allow_unredacted);
            failure.log_excerpt = failure
                .log_excerpt
                .take()
                .map(|s| sanitize_diagnostic_text(&s, allow_unredacted));
        }
    }
    Json(runs).into_response()
}

async fn get_deployments(
    State(state): State<CdApiState>,
    headers: HeaderMap,
    Query(q): Query<DeploymentsQuery>,
) -> Response {
    if let Err(rej) = authorize(&state, &headers, POLICY_AB_SLOTS_READ).await {
        return rej.into_response();
    }
    let snap = state.store.snapshot();
    let now = now_epoch_ms();
    let limit = q
        .limit
        .unwrap_or(DEFAULT_DEPLOYMENTS_LIMIT)
        .clamp(1, MAX_DEPLOYMENTS_LIMIT);
    let repo = q.repo.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let out: Vec<DeploymentSummary> = snap
        .deployments
        .iter()
        .filter(|d| repo.is_none_or(|r| matches_repo(d, r)))
        .take(limit)
        .map(|d| DeploymentSummary::from_record(d, now))
        .collect();
    Json(out).into_response()
}

async fn get_gate(
    State(state): State<CdApiState>,
    headers: HeaderMap,
    AxPath(id): AxPath<String>,
) -> Response {
    let caller = match authorize(&state, &headers, POLICY_AB_SLOTS_READ).await {
        Ok(c) => c,
        Err(rej) => return rej.into_response(),
    };
    let snap = state.store.snapshot();
    match snap.deployment(&id) {
        Some(d) => {
            let mut gate = DeploymentGate::from_record(d, now_epoch_ms());
            let allow_unredacted = caller.can_read_unredacted_ab;
            gate.rollback_detail = gate
                .rollback_detail
                .take()
                .map(|s| sanitize_diagnostic_text(&s, allow_unredacted));
            for test in &mut gate.tests {
                if !caller.can_read_gate_logs {
                    test.log_excerpt = None;
                } else {
                    test.log_excerpt = test
                        .log_excerpt
                        .take()
                        .map(|s| sanitize_diagnostic_text(&s, allow_unredacted));
                }
            }
            Json(gate).into_response()
        }
        None => (
            StatusCode::NOT_FOUND,
            Json(ErrorBody {
                error: "deployment_not_found",
            }),
        )
            .into_response(),
    }
}

async fn post_rollback(
    State(state): State<CdApiState>,
    headers: HeaderMap,
    AxPath(id): AxPath<String>,
    body: Bytes,
) -> Response {
    if let Err(rej) = authorize(&state, &headers, POLICY_AB_ROLLBACK).await {
        return rej.into_response();
    }
    let req: AbRollbackRequestDto = if body.iter().all(|b| b.is_ascii_whitespace()) {
        AbRollbackRequestDto::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(parsed) => parsed,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": format!("invalid_rollback_payload: {e}") })),
                )
                    .into_response();
            }
        }
    };
    let Some(orchestrator) = state.orchestrator.clone() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorBody {
                error: "orchestrator_unavailable",
            }),
        )
            .into_response();
    };
    match orchestrator
        .emergency_rollback(&id, req.note.as_deref())
        .await
    {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(OrchestratorError::DeploymentNotFound(_)) => (
            StatusCode::NOT_FOUND,
            Json(ErrorBody {
                error: "deployment_not_found",
            }),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({
                "error": "rollback_failed",
                "detail": e.to_string(),
            })),
        )
            .into_response(),
    }
}

async fn get_leases(State(state): State<CdApiState>, headers: HeaderMap) -> Response {
    if let Err(rej) = authorize(&state, &headers, POLICY_AB_SLOTS_READ).await {
        return rej.into_response();
    }
    let snap = state.store.snapshot();
    let now = now_epoch_ms();
    let out: Vec<LeaseView> = snap
        .leases
        .iter()
        .cloned()
        .map(|mut l| {
            l.ttl_remaining_ms = l.expires_epoch_ms.saturating_sub(now);
            l
        })
        .collect();
    Json(out).into_response()
}

/// Converts a broadcast receiver into an SSE stream with unconditional secret scrubbing and
/// redacted host paths/IPs.
pub fn cd_event_stream(
    rx: broadcast::Receiver<CdEvent>,
) -> impl Stream<Item = Result<Event, Infallible>> + Send + 'static {
    cd_event_stream_filtered(rx, false)
}

/// Converts a broadcast receiver into an SSE stream applying `ab:unredacted.read` visibility.
pub fn cd_event_stream_filtered(
    rx: broadcast::Receiver<CdEvent>,
    allow_unredacted_ab: bool,
) -> impl Stream<Item = Result<Event, Infallible>> + Send + 'static {
    futures_util::stream::unfold(
        (rx, allow_unredacted_ab),
        |(mut rx, allow_unredacted)| async move {
            match rx.recv().await {
                Ok(mut ev) => {
                    match &mut ev {
                        CdEvent::RolledBack(rb) => {
                            rb.detail = sanitize_diagnostic_text(&rb.detail, allow_unredacted);
                        }
                        CdEvent::Tainted(t) => {
                            t.reason = sanitize_diagnostic_text(&t.reason, allow_unredacted);
                        }
                        CdEvent::ItProgress(_)
                        | CdEvent::Promoted(_)
                        | CdEvent::LeaseExpired(_) => {}
                    }
                    let sse = Event::default().event(ev.event_name()).data(ev.to_json());
                    Some((Ok(sse), (rx, allow_unredacted)))
                }
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    tracing::warn!(
                        skipped = n,
                        "Dropping slow /api/cd/events consumer (lagged)"
                    );
                    None
                }
                Err(broadcast::error::RecvError::Closed) => None,
            }
        },
    )
}

async fn get_events(State(state): State<CdApiState>, headers: HeaderMap) -> Response {
    let caller = match authorize(&state, &headers, POLICY_AB_SLOTS_READ).await {
        Ok(c) => c,
        Err(rej) => return rej.into_response(),
    };
    let stream = cd_event_stream_filtered(state.store.subscribe(), caller.can_read_unredacted_ab);
    Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(state.keep_alive)
                .text("heartbeat"),
        )
        .into_response()
}

/// Request payload for `POST /api/cd/deploy`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployTriggerRequest {
    pub repo: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub artifact_sha256: Option<String>,
    pub config: Option<MuConDeConfig>,
    pub manifest_yaml: Option<String>,
    pub repo_path: Option<String>,
    #[serde(default)]
    pub wait: bool,
    #[serde(default)]
    pub git_commit: Option<String>,
    #[serde(default)]
    pub binary_digest: Option<String>,
    #[serde(default)]
    pub it_archive_digest: Option<String>,
    #[serde(default)]
    pub binary_digests_by_arch: Option<HashMap<String, String>>,
    #[serde(default)]
    pub it_archive_digests_by_arch: Option<HashMap<String, String>>,
    #[serde(default)]
    pub bundle_id: Option<String>,
}

/// Response payload for `POST /api/cd/deploy`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployTriggerResponse {
    pub accepted: bool,
    pub service: String,
    pub target_nodes: Vec<String>,
    pub artifact_sha256: String,
    pub promoted_nodes: Vec<String>,
    pub rolled_back_nodes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_id: Option<String>,
}

fn collect_legacy_fields(req: &DeployTriggerRequest) -> Vec<&'static str> {
    let mut present = Vec::new();
    if req.config.is_some() {
        present.push("config");
    }
    if req.manifest_yaml.is_some() {
        present.push("manifest_yaml");
    }
    if req.repo_path.is_some() {
        present.push("repo_path");
    }
    present
}

fn resolve_requested_service(req: &DeployTriggerRequest) -> Option<String> {
    if let Some(svc) = req
        .service
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(svc.to_string());
    }
    req.repo
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|repo| repo.rsplit('/').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn resolve_effective_digest(req: &DeployTriggerRequest) -> Result<Option<String>, &'static str> {
    let bin = req
        .binary_digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let legacy = req
        .artifact_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let (Some(b), Some(a)) = (bin, legacy) {
        if !b.eq_ignore_ascii_case(a) {
            return Err("digest_mismatch");
        }
    }
    Ok(bin.or(legacy).map(ToOwned::to_owned))
}

fn rollout_outcomes_response(
    outcomes_res: Result<Vec<crate::orchestrator::DeploymentOutcome>, OrchestratorError>,
    service: String,
    target_nodes: Vec<String>,
    digest: String,
) -> Response {
    match outcomes_res {
        Ok(outcomes) => {
            let mut promoted_nodes = Vec::new();
            let mut rolled_back_nodes = Vec::new();
            for o in &outcomes {
                match o {
                    crate::orchestrator::DeploymentOutcome::Promoted { target_node, .. } => {
                        promoted_nodes.push(target_node.clone());
                    }
                    crate::orchestrator::DeploymentOutcome::RolledBack { target_node, .. } => {
                        rolled_back_nodes.push(target_node.clone());
                    }
                }
            }
            let status = if rolled_back_nodes.is_empty() {
                StatusCode::OK
            } else {
                StatusCode::UNPROCESSABLE_ENTITY
            };
            (
                status,
                Json(DeployTriggerResponse {
                    accepted: rolled_back_nodes.is_empty(),
                    service,
                    target_nodes,
                    artifact_sha256: digest,
                    promoted_nodes,
                    rolled_back_nodes,
                    deployment_id: outcomes.first().map(|o| match o {
                        crate::orchestrator::DeploymentOutcome::Promoted {
                            deployment_id, ..
                        }
                        | crate::orchestrator::DeploymentOutcome::RolledBack {
                            deployment_id,
                            ..
                        } => deployment_id.clone(),
                    }),
                }),
            )
                .into_response()
        }
        Err(OrchestratorError::ArtifactTainted(d)) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": "artifact_tainted", "digest": d })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn post_deploy_with_policy_repo(
    orchestrator: Arc<DeploymentOrchestrator>,
    policy_repo: Arc<PolicyRepository>,
    req: DeployTriggerRequest,
    incoming_trace: Option<TraceContext>,
    raw_digest: Option<String>,
) -> Response {
    let Some(raw_service) = resolve_requested_service(&req) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "invalid_service" })),
        )
            .into_response();
    };
    let service = match validate_service_identifier(&raw_service) {
        Ok(s) => s,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "invalid_service" })),
            )
                .into_response();
        }
    };

    let arch_binary_map = match req.binary_digests_by_arch.as_ref() {
        Some(raw) => match normalize_arch_digest_map("binary_digests_by_arch", raw) {
            Ok(map) => Some(map),
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "invalid_binary_digests_by_arch",
                        "detail": err.to_string(),
                    })),
                )
                    .into_response();
            }
        },
        None => None,
    };

    let arch_it_map = match req.it_archive_digests_by_arch.as_ref() {
        Some(raw) => match normalize_arch_digest_map("it_archive_digests_by_arch", raw) {
            Ok(map) => Some(map),
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "invalid_it_archive_digests_by_arch",
                        "detail": err.to_string(),
                    })),
                )
                    .into_response();
            }
        },
        None => None,
    };

    let single_digest = match raw_digest.as_deref() {
        Some(raw) => match validate_sha256_hex(raw) {
            Ok(hex) => Some(hex),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": "invalid_digest" })),
                )
                    .into_response();
            }
        },
        None if arch_binary_map.is_some() => None,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "invalid_digest" })),
            )
                .into_response();
        }
    };

    let git_commit_trimmed = req
        .git_commit
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match git_commit_trimmed.map(validate_git_commit_sha) {
        Some(Ok(_)) => {}
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "invalid_git_commit" })),
            )
                .into_response();
        }
    }

    let verified = match policy_repo.ensure_verified().await {
        Ok(bundle) => bundle,
        Err(err) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "error": "deploy_repo_unverified",
                    "detail": err.to_string(),
                })),
            )
                .into_response();
        }
    };

    let Some(contract) = verified.service_contracts.get(&service) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": "service_contract_not_found",
                "service": service,
            })),
        )
            .into_response();
    };

    let it_archive_digest = match req
        .it_archive_digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match validate_sha256_hex(raw) {
            Ok(hex) => Some(hex),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": "invalid_it_archive_digest" })),
                )
                    .into_response();
            }
        },
        None if arch_it_map.is_some() => None,
        None if contract.requires_it_archive() => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "invalid_it_archive_digest" })),
            )
                .into_response();
        }
        None => None,
    };

    // Resolve and validate every target node's architecture digest before touching node 1.
    let mut participating_digests: Vec<String> = Vec::new();
    for node_id in contract.effective_target_nodes() {
        let Some(node_spec) = verified.nodes_inventory.find_node(node_id) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "unknown_target_node",
                    "node_id": node_id,
                })),
            )
                .into_response();
        };
        let node_bin_digest = if let Some(ref bin_map) = arch_binary_map {
            let Some(hex) = bin_map.get(&node_spec.arch) else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "missing_arch_binary_digest",
                        "node_id": node_id,
                        "arch": node_spec.arch.as_canonical_str(),
                    })),
                )
                    .into_response();
            };
            hex.clone()
        } else if let Some(ref single) = single_digest {
            single.clone()
        } else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "invalid_digest" })),
            )
                .into_response();
        };
        if let Some(ref it_map) = arch_it_map {
            if !it_map.contains_key(&node_spec.arch) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "missing_arch_it_archive_digest",
                        "node_id": node_id,
                        "arch": node_spec.arch.as_canonical_str(),
                    })),
                )
                    .into_response();
            }
        }
        if !participating_digests.contains(&node_bin_digest) {
            participating_digests.push(node_bin_digest);
        }
    }

    let summary_digest = single_digest
        .or_else(|| participating_digests.first().cloned())
        .unwrap_or_default();

    for participating in &participating_digests {
        match orchestrator.is_digest_tainted(participating).await {
            Ok(true) => {
                return (
                    StatusCode::CONFLICT,
                    Json(serde_json::json!({
                        "error": "artifact_tainted",
                        "digest": participating,
                    })),
                )
                    .into_response();
            }
            Ok(false) => {}
            Err(err) => {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({
                        "error": "registry_unavailable",
                        "detail": err.to_string(),
                    })),
                )
                    .into_response();
            }
        }
    }

    let rollout_id = if is_controller_self_upgrade_service(&service) {
        format!("dep-{}", uuid::Uuid::new_v4())
    } else {
        format!("rollout-{}", uuid::Uuid::new_v4())
    };
    let bundle_id = req
        .bundle_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let snapshot = match policy_repo.pin_deployment_snapshot_from_verified_with_arch_it(
        &verified,
        &rollout_id,
        &service,
        it_archive_digest.as_deref(),
        arch_it_map.as_ref(),
        bundle_id,
    ) {
        Ok(snap) => snap,
        Err(PolicyRepoError::ServiceContractNotFound(svc)) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({
                    "error": "service_contract_not_found",
                    "service": svc,
                })),
            )
                .into_response();
        }
        Err(err) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "error": "deploy_repo_unverified",
                    "detail": err.to_string(),
                })),
            )
                .into_response();
        }
    };

    let arch_maps = if arch_binary_map.is_some() || arch_it_map.is_some() {
        Some(ArchDigestMaps {
            binary_digests: arch_binary_map.unwrap_or_default(),
            it_archive_digests: arch_it_map.unwrap_or_default(),
        })
    } else {
        None
    };

    let target_nodes = snapshot.service_contract.effective_target_nodes().to_vec();
    if req.wait {
        let res = orchestrator
            .orchestrate_rollout_with_snapshot_and_arch_digests(
                snapshot,
                &summary_digest,
                arch_maps.as_ref(),
                req.repo.as_deref(),
                incoming_trace,
            )
            .await;
        rollout_outcomes_response(res, service, target_nodes, summary_digest)
    } else {
        let digest_bg = summary_digest.clone();
        let repo_bg = req.repo.clone();
        let svc_bg = service.clone();
        tokio::spawn(async move {
            if let Err(e) = orchestrator
                .orchestrate_rollout_with_snapshot_and_arch_digests(
                    snapshot,
                    &digest_bg,
                    arch_maps.as_ref(),
                    repo_bg.as_deref(),
                    incoming_trace,
                )
                .await
            {
                tracing::error!(
                    service = %svc_bg,
                    digest = %digest_bg,
                    error = %e,
                    "Asynchronous verified-policy CD rollout failed"
                );
            }
        });
        (
            StatusCode::ACCEPTED,
            Json(DeployTriggerResponse {
                accepted: true,
                service,
                target_nodes,
                artifact_sha256: summary_digest,
                promoted_nodes: Vec::new(),
                rolled_back_nodes: Vec::new(),
                deployment_id: Some(rollout_id),
            }),
        )
            .into_response()
    }
}

async fn post_deploy(State(state): State<CdApiState>, headers: HeaderMap, body: Bytes) -> Response {
    if let Err(rej) = authorize(&state, &headers, POLICY_CD_SERVICE_DEPLOY).await {
        return rej.into_response();
    }
    let req: DeployTriggerRequest = match serde_json::from_slice(&body) {
        Ok(parsed) => parsed,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": format!("invalid_deploy_payload: {e}") })),
            )
                .into_response();
        }
    };
    let Some(orchestrator) = state.orchestrator.clone() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": "orchestrator_unavailable" })),
        )
            .into_response();
    };

    let incoming_trace = headers
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| mu_observable_ipc::TraceContext::parse_traceparent(s).ok());

    let rejected_fields = collect_legacy_fields(&req);
    if !rejected_fields.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "legacy_policy_fields_forbidden",
                "rejected_fields": rejected_fields,
            })),
        )
            .into_response();
    }

    let raw_digest = match resolve_effective_digest(&req) {
        Ok(d) => d,
        Err(code) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": code })),
            )
                .into_response();
        }
    };

    if let Some(policy_repo) = state
        .policy_repo
        .clone()
        .or_else(|| orchestrator.policy_repo().cloned())
    {
        return post_deploy_with_policy_repo(
            orchestrator,
            policy_repo,
            req,
            incoming_trace,
            raw_digest,
        )
        .await;
    }

    if let Some(raw_service) = resolve_requested_service(&req) {
        if validate_service_identifier(&raw_service).is_err() {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "invalid_service" })),
            )
                .into_response();
        }
    }
    if raw_digest
        .as_deref()
        .is_none_or(|d| validate_sha256_hex(d).is_err())
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "invalid_digest" })),
        )
            .into_response();
    }
    if req
        .git_commit
        .as_deref()
        .is_none_or(|c| validate_git_commit_sha(c).is_err())
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "invalid_git_commit" })),
        )
            .into_response();
    }
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({
            "error": "deploy_repo_unverified",
            "detail": "deployment policy repository is not configured",
        })),
    )
        .into_response()
}

async fn post_policy_refresh(State(state): State<CdApiState>, headers: HeaderMap) -> Response {
    if let Err(rej) = authorize(&state, &headers, POLICY_CD_SERVICE_DEPLOY).await {
        return rej.into_response();
    }
    let Some(policy_repo) = state.policy_repo.clone().or_else(|| {
        state
            .orchestrator
            .as_ref()
            .and_then(|o| o.policy_repo().cloned())
    }) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": "policy_repo_unconfigured" })),
        )
            .into_response();
    };
    match policy_repo.refresh_and_verify().await {
        Ok(summary) => (StatusCode::OK, Json(summary)).into_response(),
        Err(err) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "deploy_repo_unverified",
                "detail": err.to_string(),
            })),
        )
            .into_response(),
    }
}

async fn get_health() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({
            "status": "ok",
            "service": "mu-cd-controller",
        })),
    )
}

/// Builds the `/api/cd/*` router; every `/api/cd/*` route sits behind the bearer-token gate.
pub fn router(state: CdApiState) -> Router {
    Router::new()
        .route("/health", get(get_health))
        .route("/api/cd/runs", get(get_cd_runs))
        .route("/api/cd/deployments", get(get_deployments))
        .route("/api/cd/deployments/{id}/gate", get(get_gate))
        .route("/api/cd/deployments/{id}/rollback", post(post_rollback))
        .route("/api/cd/leases", get(get_leases))
        .route("/api/cd/events", get(get_events))
        .route("/api/cd/deploy", post(post_deploy))
        .route("/api/cd/policy/refresh", post(post_policy_refresh))
        .with_state(state)
}

/// Serves the router on an already-bound listener until the task is dropped.
pub async fn serve(listener: TcpListener, state: CdApiState) -> std::io::Result<()> {
    axum::serve(listener, router(state)).await
}

/// Serves the `/api/cd/*` router over `tokio-rustls` `TlsAcceptor` (`step-ca` mTLS).
pub async fn serve_mtls(
    listener: TcpListener,
    tls_acceptor: TlsAcceptor,
    state: CdApiState,
) -> std::io::Result<()> {
    let app = router(state);
    loop {
        let (tcp_stream, peer_addr) = listener.accept().await?;
        let acceptor = tls_acceptor.clone();
        let router = app.clone();
        tokio::spawn(async move {
            match acceptor.accept(tcp_stream).await {
                Ok(tls_stream) => {
                    let service = service_fn(move |req: Request<Incoming>| {
                        let mut svc = router.clone();
                        async move {
                            let _ = std::future::poll_fn(|cx| {
                                <Router as TowerService<Request<Incoming>>>::poll_ready(
                                    &mut svc, cx,
                                )
                            })
                            .await;
                            <Router as TowerService<Request<Incoming>>>::call(&mut svc, req).await
                        }
                    });
                    let builder = AutoConnBuilder::new(TokioExecutor::new());
                    if let Err(err) = builder
                        .serve_connection_with_upgrades(TokioIo::new(tls_stream), service)
                        .await
                    {
                        tracing::debug!(peer = %peer_addr, error = %err, "CD mTLS connection ended");
                    }
                }
                Err(err) => {
                    tracing::warn!(peer = %peer_addr, error = %err, "CD API mTLS handshake failed");
                }
            }
        });
    }
}

/// Binds and spawns the CD API when `config.bind_addr` and/or `config.mtls_bind_addr` is set.
/// Returns the primary bound address and listener handle.
pub async fn spawn_cd_api(
    config: &CdApiConfig,
    store: Arc<CdStateStore>,
) -> std::io::Result<Option<(SocketAddr, tokio::task::JoinHandle<()>)>> {
    spawn_cd_api_with_orchestrator(config, store, None).await
}

/// Binds and spawns the CD API (`bind_addr` loopback HTTP and/or `mtls_bind_addr` `step-ca` mTLS)
/// with an attached [`DeploymentOrchestrator`] for `POST /api/cd/deploy`.
pub async fn spawn_cd_api_with_orchestrator(
    config: &CdApiConfig,
    store: Arc<CdStateStore>,
    orchestrator: Option<Arc<DeploymentOrchestrator>>,
) -> std::io::Result<Option<(SocketAddr, tokio::task::JoinHandle<()>)>> {
    if config.bind_addr.is_none() && config.mtls_bind_addr.is_none() {
        return Ok(None);
    }

    let token = match config.token_file.as_deref() {
        Some(p) => load_token_file(p),
        None => {
            if config.readonly_api_token.is_none() {
                tracing::error!(
                    "MU_CD_CONTROLLER_API_TOKEN_FILE / MUCONDE_CD_API_TOKEN_FILE not set; /api/cd/* will reject all bearer requests"
                );
            } else {
                tracing::warn!(
                    "MU_CD_CONTROLLER_API_TOKEN_FILE / MUCONDE_CD_API_TOKEN_FILE not set; only read-only service bearer token slot is enabled"
                );
            }
            None
        }
    };

    let plain_listener = match config.bind_addr.as_deref() {
        Some(addr) => Some(TcpListener::bind(addr).await?),
        None => None,
    };
    let mtls_pair = match config.mtls_bind_addr.as_deref() {
        Some(addr) => {
            let server_cfg = crate::tls::build_tls_server_config(
                &config.tls_ca_path,
                &config.tls_server_cert_path,
                &config.tls_server_key_path,
            )
            .map_err(|err| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("Failed to initialize CD API mTLS server config: {err}"),
                )
            })?;
            let listener = TcpListener::bind(addr).await?;
            Some((listener, TlsAcceptor::from(Arc::new(server_cfg))))
        }
        None => None,
    };

    let primary_local = match (&plain_listener, &mtls_pair) {
        (Some(l), _) => l.local_addr()?,
        (None, Some((l, _))) => l.local_addr()?,
        (None, None) => return Ok(None),
    };
    let plain_local = plain_listener.as_ref().and_then(|l| l.local_addr().ok());
    let mtls_local = mtls_pair.as_ref().and_then(|(l, _)| l.local_addr().ok());

    let proxy_secret = config
        .proxy_secret_file
        .as_deref()
        .and_then(load_secret_file);
    let mut state = CdApiState::new(store, token)
        .with_readonly_service_token(config.readonly_api_token.clone())
        .with_proxy_secret(proxy_secret)
        .with_operator_users(&config.operator_users);
    if let Some(client) = SessionIntrospectionClient::from_config(&config.auth_introspection)
        .map_err(|err| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("Failed to initialize auth introspection mTLS client: {err}"),
            )
        })?
    {
        state = state.with_auth_introspection(client);
    }
    if let Some(orch) = orchestrator {
        state = state.with_orchestrator(orch);
    }
    let sse_client = state.authorizer.introspection_client().cloned();
    let handle = tokio::spawn(async move {
        let sse_handle = sse_client.map(|client| client.spawn_sse_invalidation_listener());
        match (plain_listener, mtls_pair) {
            (Some(plain), Some((mtls_listener, acceptor))) => {
                let plain_state = state.clone();
                tokio::select! {
                    res = serve(plain, plain_state) => {
                        if let Err(e) = res {
                            tracing::error!(error = %e, "CD plaintext API listener stopped");
                        }
                    }
                    res = serve_mtls(mtls_listener, acceptor, state) => {
                        if let Err(e) = res {
                            tracing::error!(error = %e, "CD mTLS API listener stopped");
                        }
                    }
                }
            }
            (Some(plain), None) => {
                if let Err(e) = serve(plain, state).await {
                    tracing::error!(error = %e, "CD plaintext API listener stopped");
                }
            }
            (None, Some((mtls_listener, acceptor))) => {
                if let Err(e) = serve_mtls(mtls_listener, acceptor, state).await {
                    tracing::error!(error = %e, "CD mTLS API listener stopped");
                }
            }
            (None, None) => {}
        }
        if let Some(h) = sse_handle {
            h.abort();
        }
    });
    if let Some(addr) = plain_local {
        tracing::info!(addr = %addr, "mu-cd-controller CD API listening (loopback HTTP, mu-auth folio + bearer auth)");
    }
    if let Some(addr) = mtls_local {
        tracing::info!(addr = %addr, "mu-cd-controller CD mTLS API listening (step-ca WebPkiClientVerifier)");
    }
    Ok(Some((primary_local, handle)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_load_token_file_trims_and_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("token");
        std::fs::File::create(&p)
            .unwrap()
            .write_all(b"  s3cret-token\n")
            .unwrap();
        assert_eq!(load_token_file(&p).as_deref(), Some("s3cret-token"));

        let empty = dir.path().join("empty");
        std::fs::write(&empty, "  \n").unwrap();
        assert_eq!(load_token_file(&empty), None);

        let missing = dir.path().join("missing");
        assert_eq!(load_token_file(&missing), None);
    }

    #[test]
    fn test_config_disabled_by_default() {
        let c = CdApiConfig::default();
        assert!(c.bind_addr.is_none());
        assert!(c.token_file.is_none());
        assert!(c.readonly_api_token.is_none());
        assert!(c.proxy_secret_file.is_none());
        assert!(c.operator_users.is_empty());
    }

    #[test]
    fn test_cd_api_config_readonly_token_env_precedence_and_fail_closed() {
        use std::collections::HashMap;

        let dir = tempfile::tempdir().unwrap();
        let primary_path = dir.path().join("cd-readonly-primary.token");
        let fallback_path = dir.path().join("cd-readonly-fallback.token");
        let empty_path = dir.path().join("cd-readonly-empty.token");
        let missing_path = dir.path().join("cd-readonly-missing.token");
        std::fs::write(&primary_path, "  ro-primary-secret-777 \n").unwrap();
        std::fs::write(&fallback_path, "\tro-fallback-secret-888\n").unwrap();
        std::fs::write(&empty_path, "   \n\t ").unwrap();

        // MU_CD_CONTROLLER_READONLY_TOKEN_FILE takes precedence over MU_CD_READONLY_TOKEN_FILE.
        let both = HashMap::from([
            (
                "MU_CD_CONTROLLER_READONLY_TOKEN_FILE",
                primary_path.to_str().unwrap().to_string(),
            ),
            (
                "MU_CD_READONLY_TOKEN_FILE",
                fallback_path.to_str().unwrap().to_string(),
            ),
        ]);
        let cfg_both = CdApiConfig::from_env_lookup(&|k| both.get(k).cloned());
        assert_eq!(
            cfg_both.readonly_api_token.as_deref(),
            Some("ro-primary-secret-777")
        );
        let dbg = format!("{cfg_both:?}");
        assert!(
            !dbg.contains("ro-primary-secret-777"),
            "Debug must redact readonly_api_token: {dbg}"
        );
        assert!(dbg.contains("[REDACTED]"));

        // MU_CD_READONLY_TOKEN_FILE resolves when canonical var is unset.
        let fallback_only = HashMap::from([(
            "MU_CD_READONLY_TOKEN_FILE",
            fallback_path.to_str().unwrap().to_string(),
        )]);
        let cfg_fallback = CdApiConfig::from_env_lookup(&|k| fallback_only.get(k).cloned());
        assert_eq!(
            cfg_fallback.readonly_api_token.as_deref(),
            Some("ro-fallback-secret-888")
        );

        // Missing file path fails closed (None); never falls back to literal path or secondary var.
        let missing_primary = HashMap::from([
            (
                "MU_CD_CONTROLLER_READONLY_TOKEN_FILE",
                missing_path.to_str().unwrap().to_string(),
            ),
            (
                "MU_CD_READONLY_TOKEN_FILE",
                fallback_path.to_str().unwrap().to_string(),
            ),
        ]);
        let cfg_missing = CdApiConfig::from_env_lookup(&|k| missing_primary.get(k).cloned());
        assert_eq!(cfg_missing.readonly_api_token, None);

        // Empty/whitespace-only file fails closed (None).
        let empty_only = HashMap::from([(
            "MU_CD_CONTROLLER_READONLY_TOKEN_FILE",
            empty_path.to_str().unwrap().to_string(),
        )]);
        let cfg_empty = CdApiConfig::from_env_lookup(&|k| empty_only.get(k).cloned());
        assert_eq!(cfg_empty.readonly_api_token, None);
    }

    #[test]
    fn test_cd_api_config_env_precedence_and_legacy_fallback() {
        use std::collections::HashMap;

        let canonical = HashMap::from([
            ("MU_CD_CONTROLLER_API_ADDR", "127.0.0.1:9447"),
            ("MU_CD_API_ADDR", "127.0.0.1:8448"),
            ("MUCONDE_CD_API_ADDR", "127.0.0.1:8447"),
            (
                "MU_CD_CONTROLLER_API_TOKEN_FILE",
                "/etc/mu-cd-controller/api.token",
            ),
            ("MUCONDE_CD_API_TOKEN_FILE", "/etc/muconde/api.token"),
            ("MU_CD_PROXY_SECRET_FILE", "/etc/mu-cd/proxy.secret"),
            ("MUCONDE_PROXY_SECRET_FILE", "/etc/muconde/proxy.secret"),
            ("MU_CD_CONTROLLER_OPERATOR_USERS", "alice, bob"),
            ("MUCONDE_OPERATOR_USERS", "legacy"),
        ]);
        let cfg = CdApiConfig::from_env_lookup(&|k| canonical.get(k).map(|v| (*v).to_string()));
        assert_eq!(cfg.bind_addr.as_deref(), Some("127.0.0.1:9447"));
        assert_eq!(
            cfg.token_file,
            Some(PathBuf::from("/etc/mu-cd-controller/api.token"))
        );
        assert_eq!(
            cfg.proxy_secret_file,
            Some(PathBuf::from("/etc/mu-cd/proxy.secret"))
        );
        assert_eq!(cfg.operator_users, vec!["alice", "bob"]);

        let legacy = HashMap::from([
            ("MUCONDE_CD_API_ADDR", "127.0.0.1:8447"),
            ("MUCONDE_CD_API_TOKEN_FILE", "/etc/muconde/api.token"),
            ("MUCONDE_PROXY_SECRET_FILE", "/etc/muconde/proxy.secret"),
            ("MUCONDE_OPERATOR_USERS", "carol"),
        ]);
        let cfg_legacy = CdApiConfig::from_env_lookup(&|k| legacy.get(k).map(|v| (*v).to_string()));
        assert_eq!(cfg_legacy.bind_addr.as_deref(), Some("127.0.0.1:8447"));
        assert_eq!(
            cfg_legacy.token_file,
            Some(PathBuf::from("/etc/muconde/api.token"))
        );
        assert_eq!(
            cfg_legacy.proxy_secret_file,
            Some(PathBuf::from("/etc/muconde/proxy.secret"))
        );
        assert_eq!(cfg_legacy.operator_users, vec!["carol"]);
    }

    #[test]
    fn test_sanitize_diagnostic_text_scrubs_secrets_and_conditionally_redacts_paths_and_ips() {
        let raw =
            "deploy failed at /var/lib/mu-cd/slots/b on 192.0.2.42:8446 and [2001:db8::9]:8443 \
            via file:///srv/muconde/app.yml using https://ops:super-pw@example.invalid/repo \
            Authorization: Bearer jwt-secret-123 token=ghp_1234567890abcdef1234 \
            proxy_secret=edge-42 aws=AKIAIOSFODNN7EXAMPLE";

        let redacted = sanitize_diagnostic_text(raw, false);
        assert!(!redacted.contains("/var/lib/mu-cd/slots/b"));
        assert!(!redacted.contains("/srv/muconde/app.yml"));
        assert!(!redacted.contains("192.0.2.42"));
        assert!(!redacted.contains("2001:db8::9"));
        assert!(!redacted.contains("super-pw"));
        assert!(!redacted.contains("jwt-secret-123"));
        assert!(!redacted.contains("ghp_1234567890abcdef1234"));
        assert!(!redacted.contains("edge-42"));
        assert!(!redacted.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(redacted.contains(REDACTED_PATH_PLACEHOLDER));
        assert!(redacted.contains(REDACTED_IP_PLACEHOLDER));
        assert!(redacted.contains(REDACTED_PLACEHOLDER));

        // With unredacted grant: local paths and IPs stay visible, secrets remain scrubbed!
        let unredacted = sanitize_diagnostic_text(raw, true);
        assert!(unredacted.contains("/var/lib/mu-cd/slots/b"));
        assert!(unredacted.contains("192.0.2.42:8446"));
        assert!(unredacted.contains("[2001:db8::9]:8443"));
        assert!(!unredacted.contains("super-pw"));
        assert!(!unredacted.contains("jwt-secret-123"));
        assert!(!unredacted.contains("ghp_1234567890abcdef1234"));
        assert!(!unredacted.contains("edge-42"));
        assert!(!unredacted.contains("AKIAIOSFODNN7EXAMPLE"));

        // Benign log lines and version strings must not be falsely redacted.
        for benign in [
            "assertion failed: smoke probe returned 503",
            "Response status code: 409",
            "LMA1980/mu-cd-controller v0.1.1",
            "GET /api/cd/runs returned 200",
        ] {
            assert_eq!(sanitize_diagnostic_text(benign, false), benign);
        }
    }

    #[test]
    fn test_cd_api_config_auth_introspection_env_precedence() {
        use std::collections::HashMap;

        let env = HashMap::from([
            (
                "MU_CD_CONTROLLER_AUTH_INTROSPECTION_URL",
                "https://node-a.example.invalid:8443",
            ),
            ("MU_CD_CONTROLLER_MTLS_CERT", "/etc/mu-cd/client.crt"),
            ("MU_CD_CONTROLLER_MTLS_KEY", "/etc/mu-cd/client.key"),
            ("MU_CD_CONTROLLER_MTLS_CA", "/etc/mu-cd/ca.crt"),
        ]);
        let cfg = CdApiConfig::from_env_lookup(&|k| env.get(k).map(|v| (*v).to_string()));
        assert!(cfg.auth_introspection.is_configured());
        assert_eq!(
            cfg.auth_introspection.introspection_url.as_deref(),
            Some("https://node-a.example.invalid:8443")
        );
        assert_eq!(
            cfg.auth_introspection.mtls_cert_path,
            Some(PathBuf::from("/etc/mu-cd/client.crt"))
        );
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_cd_api_mtls_listener_accepts_valid_step_ca_client_and_rejects_unauthenticated() {
        use http_body_util::BodyExt;

        let mut ca_params = rcgen::CertificateParams::new(vec!["Test Step CA".into()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();
        let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

        let mut srv_params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        srv_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let srv_key = rcgen::KeyPair::generate().unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

        let mut cli_params =
            rcgen::CertificateParams::new(vec!["mu-ci-controller".into()]).unwrap();
        cli_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let cli_key = rcgen::KeyPair::generate().unwrap();
        let cli_cert = cli_params.signed_by(&cli_key, &ca_issuer).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("ca.crt");
        let srv_cert_path = dir.path().join("server.crt");
        let srv_key_path = dir.path().join("server.key");
        let tok_path = dir.path().join("api.token");
        std::fs::write(&ca_path, &ca_pem).unwrap();
        std::fs::write(&srv_cert_path, srv_cert.pem()).unwrap();
        std::fs::write(&srv_key_path, srv_key.serialize_pem()).unwrap();
        std::fs::write(&tok_path, "cd-mtls-token\n").unwrap();

        let cfg = CdApiConfig {
            bind_addr: None,
            mtls_bind_addr: Some("127.0.0.1:0".to_string()),
            tls_ca_path: ca_path.clone(),
            tls_server_cert_path: srv_cert_path,
            tls_server_key_path: srv_key_path,
            token_file: Some(tok_path),
            ..Default::default()
        };

        let store = Arc::new(CdStateStore::default());
        let (addr, handle) = spawn_cd_api(&cfg, store)
            .await
            .unwrap()
            .expect("mTLS listener bound");

        // 1. Authenticated step-ca client succeeds on /api/cd/runs
        let valid_tls = crate::tls::TlsConfig::from_pem_strings(
            &ca_pem,
            cli_cert.pem(),
            cli_key.serialize_pem(),
        )
        .build_tls_connector()
        .unwrap();
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls_stream = valid_tls.connect(server_name.clone(), tcp).await.unwrap();

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = hyper::Request::builder()
            .method("GET")
            .uri("/api/cd/runs")
            .header("host", "localhost")
            .header("authorization", "Bearer cd-mtls-token")
            .body(http_body_util::Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect().await.unwrap();

        // 2. Unauthenticated TLS client (no client cert) is rejected at TLS handshake or first read
        let no_cert_tls = crate::tls::TlsConfig {
            ca_cert_pem: Some(ca_pem),
            ..Default::default()
        }
        .build_tls_connector()
        .unwrap();
        let tcp_unauth = tokio::net::TcpStream::connect(addr).await.unwrap();
        let unauth_res = no_cert_tls.connect(server_name, tcp_unauth).await;
        if let Ok(stream) = unauth_res {
            let (mut bad_sender, bad_conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .unwrap();
            tokio::spawn(async move {
                let _ = bad_conn.await;
            });
            let bad_req = hyper::Request::builder()
                .method("GET")
                .uri("/health")
                .header("host", "localhost")
                .body(http_body_util::Empty::<Bytes>::new())
                .unwrap();
            assert!(
                bad_sender.send_request(bad_req).await.is_err(),
                "unauthenticated TLS client without client cert must be rejected"
            );
        }

        handle.abort();
    }
}
