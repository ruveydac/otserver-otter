//! Outbound controller v1 client. Local scans still use the shared safety/pacing path.
mod install;
mod log;
pub(crate) mod store;
#[cfg(test)]
mod tests;

use crate::{HttpOptions, ScanArgs, ScanOptions, ScannerConfig, resolve_scan, scan};
use clap::Args;
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::Duration;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::time::Instant;

#[derive(Args)]
pub struct ControllerArgs {
    /// Controller URL (HTTPS, or HTTP loopback). Reuses the enrolled URL when omitted.
    #[arg(long, default_value = "", hide_default_value = true)]
    server_url: String,
    /// Read the single-use enrollment token from stdin (never from process arguments).
    #[arg(long)]
    enroll: bool,
    /// Install and start a background controller for this OS user, then exit.
    #[arg(long)]
    install: bool,
    /// Enroll and save credentials without polling (also used by the GUI).
    #[arg(long, requires = "enroll", conflicts_with = "install")]
    enroll_only: bool,
    /// Private state directory; when supplied, append warnings/errors to controller.log here.
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Replace saved enrollment and run state after enrolling with a new controller; retained exports are kept.
    #[arg(long, requires = "enroll")]
    overwrite_state_dir: bool,
    /// Minimum idle polling interval in seconds (default: saved value, initially 30).
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=300))]
    poll_seconds: Option<u64>,
    #[arg(long, required = true, action = clap::ArgAction::SetTrue)]
    ack_authorized: bool,
    /// Use the permission-restricted credential file instead of the OS secret store.
    #[arg(long)]
    file_credentials: bool,
    /// Request queued imports (must be enabled in the manager's Application settings).
    #[arg(long)]
    queued_imports: bool,
    /// Disable TLS certificate and hostname validation for HTTP clients.
    #[arg(long)]
    ignore_self_signed: bool,
    #[arg(long, hide = true, conflicts_with = "apply_update")]
    check_update_helper: bool,
    #[arg(long, hide = true, requires_all = ["update_id", "parent_pid"])]
    apply_update: bool,
    #[arg(long, hide = true, requires = "apply_update")]
    update_id: Option<String>,
    #[arg(long, hide = true, requires = "apply_update")]
    parent_pid: Option<u32>,
    /// Proxy HTTP requests through URL. HTTPS requests remain direct unless --https-proxy is supplied.
    #[arg(long, value_name = "URL")]
    http_proxy: Option<String>,
    /// Proxy HTTPS requests through URL. HTTP requests remain direct unless --http-proxy is supplied.
    #[arg(long, value_name = "URL")]
    https_proxy: Option<String>,
}

impl ControllerArgs {
    pub(super) fn is_apply_update(&self) -> bool {
        self.apply_update
    }

    pub(super) fn is_check_update_helper(&self) -> bool {
        self.check_update_helper
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct Settings {
    poll_seconds: u64,
    file_credentials: bool,
    queued_imports: bool,
    http: HttpOptions,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            poll_seconds: 30,
            file_credentials: false,
            queued_imports: false,
            http: HttpOptions::default(),
        }
    }
}

#[cfg(feature = "gui")]
pub(super) struct EnrollmentInfo {
    pub server_url: String,
    pub name: String,
    pub site: String,
    pub http: HttpOptions,
}

#[cfg(feature = "gui")]
pub(super) fn enrollment_info(
    directory: Option<PathBuf>,
) -> Result<Option<EnrollmentInfo>, String> {
    let directory = store::Store::directory(directory).map_err(|e| e.to_string())?;
    let state = store::Store::read_state(&directory).map_err(|e| e.to_string())?;
    Ok(state.scanner.map(|scanner| EnrollmentInfo {
        server_url: state.server_url,
        name: scanner.name,
        site: scanner.site,
        http: state.settings.http,
    }))
}

// No Debug on objects containing controller or protocol credentials.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Credential {
    credential: String,
    credential_expires_at: String,
}

#[derive(Deserialize, Serialize)]
struct Scanner {
    id: String,
    name: String,
    site: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Enrollment {
    #[serde(flatten)]
    credential: Credential,
    scanner: Scanner,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScannerReport {
    version: &'static str,
    build_target: &'static str,
    os_version: String,
    binary_digest: String,
    capabilities: [&'static str; 4],
    interfaces: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    computer_name: Option<String>,
    network_adapters: Vec<NetworkAdapterReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    passive_dropped: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    passive_status: Option<&'static str>,
}

#[cfg(target_os = "linux")]
fn os_version() -> String {
    std::fs::read_to_string("/etc/os-release")
        .ok()
        .map(|release| linux_os_version(&release))
        .unwrap_or_else(|| "Linux".into())
}

#[cfg(target_os = "linux")]
fn linux_os_version(release: &str) -> String {
    release
        .lines()
        .find_map(|line| line.strip_prefix("PRETTY_NAME="))
        .map(|value| value.trim().trim_matches(['"', '\'']))
        .filter(|value| {
            !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
        })
        .unwrap_or("Linux")
        .to_owned()
}

#[cfg(windows)]
fn os_version() -> String {
    use windows_sys::Win32::System::SystemInformation::OSVERSIONINFOW;

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn RtlGetVersion(version: *mut OSVERSIONINFOW) -> i32;
    }

    let mut version = OSVERSIONINFOW {
        dwOSVersionInfoSize: std::mem::size_of::<OSVERSIONINFOW>() as u32,
        dwMajorVersion: 0,
        dwMinorVersion: 0,
        dwBuildNumber: 0,
        dwPlatformId: 0,
        szCSDVersion: [0; 128],
    };
    if unsafe { RtlGetVersion(&mut version) } == 0 {
        format!(
            "Windows {}.{}.{}",
            version.dwMajorVersion, version.dwMinorVersion, version.dwBuildNumber
        )
    } else {
        "Windows".into()
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
fn os_version() -> String {
    std::env::consts::OS.into()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NetworkAdapterReport {
    name: String,
    friendly_name: String,
    description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    mac_address: Option<String>,
    ip_addresses: Vec<String>,
}

fn network_adapter_report(
    adapter: otserver_otter::profinet::CaptureInterface,
) -> NetworkAdapterReport {
    NetworkAdapterReport {
        mac_address: otserver_otter::profinet::interface_mac(&adapter),
        ip_addresses: adapter
            .addresses
            .iter()
            .filter_map(|address| address.parse::<IpAddr>().ok())
            .map(|address| address.to_string())
            .take(16)
            .collect(),
        name: adapter.name,
        friendly_name: adapter.friendly_name,
        description: adapter.description,
    }
}

fn scanner_report() -> Result<ScannerReport, Error> {
    let adapters =
        otserver_otter::profinet::interfaces().map_err(|_| Error::InterfacesUnavailable)?;
    let computer_name = ["COMPUTERNAME", "HOSTNAME"]
        .into_iter()
        .find_map(|key| std::env::var(key).ok())
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty() && name.len() <= 256);
    let interfaces = adapters
        .iter()
        .map(|adapter| adapter.name.clone())
        .take(32)
        .collect();
    let network_adapters = adapters
        .into_iter()
        .take(32)
        .map(network_adapter_report)
        .collect();
    Ok(ScannerReport {
        version: otserver_otter::VERSION,
        build_target: otserver_otter::update::BUILD_TARGET,
        os_version: os_version(),
        binary_digest: current_binary_digest()?,
        capabilities: ["scan-v2", "controller-v1", "update-v1", "passive-v1"],
        interfaces,
        computer_name,
        network_adapters,
        passive_dropped: None,
        passive_status: None,
    })
}

fn current_binary_digest() -> Result<String, Error> {
    let path = std::env::current_exe().map_err(|_| Error::Invalid)?;
    file_digest(&path)
}

fn file_digest(path: &std::path::Path) -> Result<String, Error> {
    let mut file = File::open(path).map_err(|_| Error::Invalid)?;
    let mut digest = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let length = file.read(&mut buffer).map_err(|_| Error::Invalid)?;
        if length == 0 {
            break;
        }
        digest.update(&buffer[..length]);
    }
    Ok(digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "camelCase")]
enum Poll {
    Idle {
        #[serde(rename = "retryAfterSeconds")]
        retry_after_seconds: u64,
        #[serde(default)]
        passive: Option<otserver_otter::passive::PassivePolicy>,
    },
    Run {
        run: Assignment,
    },
    Update {
        update: UpdateAssignment,
    },
    Cancel {
        #[serde(rename = "runID")]
        run_id: String,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UpdateAssignment {
    id: String,
    version: String,
    target: String,
    binary_digest: String,
    binary_size: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Assignment {
    id: String,
    configuration: Value,
    credentials: Value,
    upload_path: String,
    lease_expires_at: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Heartbeat {
    cancel_requested: bool,
    lease_expires_at: Option<String>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum Phase {
    Assigned,
    Scanning,
    Ready,
    Finishing,
    Terminal,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct RunState {
    id: String,
    phase: Phase,
    status: String,
    import_id: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    upload_attempts: u8,
}

#[derive(Deserialize, Serialize)]
struct PendingImport {
    id: String,
    status: String,
    #[serde(default)]
    retries: u8,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct State {
    server_url: String,
    scanner: Option<Scanner>,
    credential_key: Option<String>,
    file_credential: Option<Credential>,
    credential_expires_at: String,
    assignment: Option<RunState>,
    #[serde(default)]
    pending_imports: Vec<PendingImport>,
    #[serde(default)]
    settings: Settings,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct UpdateState {
    version_floor: Option<String>,
    pending: Option<PendingUpdate>,
    rolled_back: Option<String>,
    failed: Option<String>,
    #[serde(default)]
    failed_reason: Option<UpdateFailureReason>,
    #[serde(default)]
    cleanup_helpers: Vec<String>,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
enum UpdateFailureReason {
    DownloadFailed,
    SignatureRejected,
    InstallationFailed,
    StartupFailed,
}

impl UpdateFailureReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::DownloadFailed => "downloadFailed",
            Self::SignatureRejected => "signatureRejected",
            Self::InstallationFailed => "installationFailed",
            Self::StartupFailed => "startupFailed",
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct PendingUpdate {
    id: String,
    version: String,
    target: String,
    binary_digest: String,
    binary_size: u64,
    previous_version: String,
    previous_digest: String,
}

#[derive(Debug, PartialEq, Eq)]
enum Error {
    Retry,
    InterfacesUnavailable,
    UploadRetriesExhausted,
    Auth,
    Forbidden,
    PassiveConflict,
    NotFound,
    Terminal,
    UpdateHandoff,
    UpdateLaunch(String),
    Invalid,
    Local(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Retry => "Controller unavailable; retrying in 5 minutes.",
            Self::InterfacesUnavailable => "Could not enumerate capture interfaces; retrying in 5 minutes.",
            Self::UploadRetriesExhausted => "Scan result upload failed after the initial attempt and 5 retries. Local scan result retained.",
            Self::Auth => "Scanner credential is expired or not accepted. Verify --server-url, OS account, and --state-dir; re-enroll if the controller revoked it.",
            Self::Forbidden => "Controller denied this operation (HTTP 403). The scanner credential may still be valid; check server-side permissions and logs.",
            Self::PassiveConflict => "Controller rejected a passive batch ID because its content conflicted with an earlier submission.",
            Self::NotFound => "Queued import no longer exists on the controller.",
            Self::Terminal => "Run is no longer active; local results retained.",
            Self::UpdateHandoff => "The verified update helper is applying this release; the controller will restart.",
            Self::Invalid => "Controller response or configuration is invalid.",
            Self::Local(message) => message,
            Self::UpdateLaunch(message) => return write!(f, "Could not prepare or start the verified Otter update helper: {message}"),
        })
    }
}

struct Api {
    base: Url,
    client: Client,
    credential: String,
    queued_imports: bool,
    log: log::Log,
    // Server clock minus local clock in seconds, estimated from HTTP Date headers.
    clock_skew_seconds: std::sync::atomic::AtomicI64,
    retry_after_seconds: AtomicU64,
}

fn base_url(input: &str) -> Result<Url, Error> {
    let mut url = if input.contains("://") {
        Url::parse(input)
    } else {
        Url::parse(&format!("http://{input}"))
    }
    .map_err(|_| {
        Error::Local(
            "Controller URL is invalid; use https://otserver.example or http://127.0.0.1:3000.",
        )
    })?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.cannot_be_a_base()
        || !(url.scheme() == "https"
            || url.scheme() == "http"
                && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))
    {
        return Err(Error::Local(
            "Controller URL requires HTTPS (HTTP is limited to loopback) and must not contain credentials, a query, or a fragment.",
        ));
    }
    url.set_path(&format!("{}/", url.path().trim_end_matches('/')));
    Ok(url)
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn expires_at(input: &str) -> Result<OffsetDateTime, Error> {
    OffsetDateTime::parse(input, &Rfc3339).map_err(|_| Error::Invalid)
}

fn validate_credential(credential: &Credential) -> Result<(), Error> {
    if !(40..=512).contains(&credential.credential.len())
        || !credential
            .credential
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        || expires_at(&credential.credential_expires_at)? <= OffsetDateTime::now_utc()
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

fn lease_deadline(input: &str, skew_seconds: i64) -> Result<Instant, Error> {
    // A scanner clock running behind the server must not extend the lease past the
    // server-side deadline; estimate the offset from HTTP Date response headers.
    let now = OffsetDateTime::now_utc() + time::Duration::seconds(skew_seconds);
    let remaining = expires_at(input)? - now;
    // Fail closed before the server deadline; never trust a lease longer than v1's 30 minutes.
    let seconds = remaining.as_seconds_f64().min(30.0 * 60.0) - 5.0;
    if seconds <= 0.0 {
        return Err(Error::Terminal);
    }
    Ok(Instant::now() + Duration::from_secs_f64(seconds))
}

/// Estimate server-minus-local clock offset in seconds from an RFC 7231
/// IMF-fixdate `Date` header value. Returns `None` for anything unexpected.
fn http_date_offset(header: &str) -> Option<i64> {
    let rest = header.split_once(", ").map_or(header, |(_, rest)| rest);
    let mut parts = rest.split(' ');
    let day: u8 = parts.next()?.parse().ok()?;
    let month = match parts.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i32 = parts.next()?.parse().ok()?;
    let mut clock = parts.next()?.split(':');
    let hour: u8 = clock.next()?.parse().ok()?;
    let minute: u8 = clock.next()?.parse().ok()?;
    let second: u8 = clock.next()?.parse().ok()?;
    if parts.next()? != "GMT" || clock.next().is_some() || parts.next().is_some() {
        return None;
    }
    let date =
        time::Date::from_calendar_date(year, time::Month::try_from(month).ok()?, day).ok()?;
    let server =
        time::OffsetDateTime::new_utc(date, time::Time::from_hms(hour, minute, second).ok()?);
    Some((server - OffsetDateTime::now_utc()).whole_seconds())
}

impl Api {
    fn new(base: Url, http: &HttpOptions) -> Result<Self, Error> {
        let client = http
            .apply(
                Client::builder()
                    .connect_timeout(Duration::from_secs(10))
                    .timeout(Duration::from_secs(10))
                    // Never forward machine credentials or enrollment data to a redirect target.
                    .redirect(reqwest::redirect::Policy::none()),
            )
            .map_err(Error::Local)?
            .build()
            .map_err(|_| Error::Local("Could not initialize controller TLS client."))?;
        Ok(Self {
            base,
            credential: String::new(),
            queued_imports: false,
            log: log::Log::default(),
            clock_skew_seconds: std::sync::atomic::AtomicI64::new(0),
            retry_after_seconds: AtomicU64::new(0),
            client,
        })
    }

    fn request(
        &self,
        method: reqwest::Method,
        path: &str,
    ) -> Result<reqwest::RequestBuilder, Error> {
        let url = self
            .base
            .join(path.trim_start_matches('/'))
            .map_err(|_| Error::Invalid)?;
        let mut request = self.client.request(method, url);
        if !self.credential.is_empty() {
            let mut header =
                reqwest::header::HeaderValue::from_str(&format!("Otter {}", self.credential))
                    .map_err(|_| Error::Invalid)?;
            header.set_sensitive(true);
            request = request.header(reqwest::header::AUTHORIZATION, header);
        }
        Ok(request)
    }

    async fn post<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: Value,
    ) -> Result<T, Error> {
        let request = self
            .request(reqwest::Method::POST, path)?
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.to_string());
        let response = self.send("POST", path, request).await?;
        self.decode("POST", path, response).await
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        request: reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, Error> {
        self.send_with_missing(method, path, request, false).await
    }

    async fn send_import_status(
        &self,
        method: &str,
        path: &str,
        request: reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, Error> {
        self.send_with_missing(method, path, request, true).await
    }

    async fn send_with_missing(
        &self,
        method: &str,
        path: &str,
        request: reqwest::RequestBuilder,
        missing_import: bool,
    ) -> Result<reqwest::Response, Error> {
        let response = request.send().await.map_err(|error| {
            let reason = if error.is_timeout() {
                "Request timed out; check connectivity and controller load."
            } else if error.is_connect() {
                "Connection failed; check DNS, routing, proxy settings, and TLS certificates."
            } else {
                "Request transport failed before a usable response was received; check the controller connection."
            };
            self.log.warn(&format!("{method} /{path}: {reason}"));
            Error::Retry
        })?;
        let status = response.status();
        if matches!(status.as_u16(), 408 | 425 | 429 | 500..=599) {
            let retry_after = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| {
                    value.parse::<u64>().ok().or_else(|| {
                        http_date_offset(value).and_then(|seconds| u64::try_from(seconds).ok())
                    })
                })
                .unwrap_or_default()
                .min(3600);
            self.retry_after_seconds
                .store(retry_after, Ordering::Relaxed);
        }
        if let Some(header) = response.headers().get(reqwest::header::DATE)
            && let Ok(value) = header.to_str()
            && let Some(offset) = http_date_offset(value)
        {
            self.clock_skew_seconds
                .store(offset, std::sync::atomic::Ordering::Relaxed);
        }
        if status.is_success() {
            return Ok(response);
        }
        let (error, reason) = match status.as_u16() {
            401 => (
                Error::Auth,
                "Authentication was rejected. Check enrollment and credential expiry or revocation.",
            ),
            403 => (
                Error::Forbidden,
                "Operation denied. The credential may still be valid; check server-side permissions and management logs.",
            ),
            404 if missing_import => (
                Error::NotFound,
                "Queued import no longer exists; remaining import statuses will still be checked.",
            ),
            409 if path == "api/otter/v1/passive-status" => (
                Error::PassiveConflict,
                "Passive batch ID conflicts with content already received; no scan was started.",
            ),
            404 | 409 | 410 => (
                Error::Terminal,
                "Assignment or resource is unavailable or no longer active; local results are retained.",
            ),
            408 | 425 | 429 | 500..=599 => (
                Error::Retry,
                "Controller could not accept the request; the operation may be retried within its retry/lease limits.",
            ),
            _ => (
                Error::Invalid,
                "Unexpected HTTP response; check the controller URL, configuration, and management logs.",
            ),
        };
        let message = format!("{method} /{path}: HTTP {}. {reason}", status.as_u16());
        if matches!(error, Error::Retry | Error::NotFound | Error::Terminal) {
            self.log.warn(&message);
        } else {
            self.log.error(&message);
        }
        Err(error)
    }

    async fn decode<T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        response: reqwest::Response,
    ) -> Result<T, Error> {
        let status = response.status().as_u16();
        decode(response).await.inspect_err(|error| {
            let message = format!("{method} /{path}: HTTP {status}, {}", if *error == Error::Retry {
                "response body transfer failed; check the controller connection."
            } else {
                "response body was oversized or invalid for this operation; check management compatibility and logs."
            });
            if *error == Error::Retry { self.log.warn(&message); } else { self.log.error(&message); }
        })
    }

    async fn update_status(
        &self,
        id: &str,
        status: &str,
        reason: Option<&str>,
    ) -> Result<(), Error> {
        if !valid_id(id) {
            return Err(Error::Invalid);
        }
        let mut value = json!({"status": status});
        if let Some(reason) = reason {
            value["reason"] = json!(reason);
        }
        let _: Value = self
            .post(&format!("api/otter/v1/updates/{id}/status"), value)
            .await?;
        Ok(())
    }

    async fn download_update(
        &self,
        id: &str,
        size: u64,
        expected_digest: &str,
        path: &std::path::Path,
    ) -> Result<(), Error> {
        if !valid_id(id)
            || !(313..=512 * 1024 * 1024).contains(&size)
            || expected_digest.len() != 64
            || !expected_digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(Error::Invalid);
        }
        let endpoint = format!("api/otter/v1/updates/{id}/binary");
        let request = self
            .request(reqwest::Method::GET, &endpoint)?
            .timeout(Duration::from_secs(300));
        let response = self.send("GET", &endpoint, request).await?;
        let status = response.status().as_u16();
        if response
            .content_length()
            .is_some_and(|length| length != size)
        {
            self.log.error(&format!("GET /{endpoint}: HTTP {status}, update size differs from the assigned size; download rejected."));
            return Err(Error::Invalid);
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(path)
            .map_err(|_| Error::Local("Could not stage signed Otter update."))?;
        let mut digest = Sha256::new();
        let mut response = response;
        let result = async {
            let mut received = 0_u64;
            while let Some(chunk) = response.chunk().await.map_err(|_| Error::Retry)? {
                received = received
                    .checked_add(chunk.len() as u64)
                    .ok_or(Error::Invalid)?;
                if received > size {
                    return Err(Error::Invalid);
                }
                digest.update(&chunk);
                file.write_all(&chunk)
                    .map_err(|_| Error::Local("Could not stage signed Otter update."))?;
            }
            file.sync_all()
                .map_err(|_| Error::Local("Could not synchronize signed Otter update."))?;
            let actual_digest = digest
                .finalize()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            if received != size || actual_digest != expected_digest.to_ascii_lowercase() {
                return Err(Error::Invalid);
            }
            Ok(())
        }
        .await;
        drop(file);
        if result.is_err() {
            self.log.error(&format!("GET /{endpoint}: HTTP {status}, update download, staging, or integrity verification failed; update will not be installed."));
            let _ = std::fs::remove_file(path);
        }
        result
    }

    async fn heartbeat(&self, id: &str, progress: u8) -> Result<Instant, Error> {
        let response: Heartbeat = self
            .post(
                &format!("api/otter/v1/runs/{id}/heartbeat"),
                json!({"progress": progress}),
            )
            .await?;
        if response.cancel_requested {
            return Err(Error::Local("cancelled"));
        }
        lease_deadline(
            response.lease_expires_at.as_deref().ok_or(Error::Invalid)?,
            self.clock_skew_seconds
                .load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    async fn upload(
        &self,
        id: &str,
        path: &std::path::Path,
        queued: bool,
    ) -> Result<crate::ImportDocument, Error> {
        let data = tokio::fs::read(path)
            .await
            .map_err(|_| Error::Local("Could not read retained scan result."))?;
        let metadata = import_metadata(id, queued);
        let form = reqwest::multipart::Form::new()
            .text("_payload", metadata.to_string())
            .part(
                "file",
                reqwest::multipart::Part::bytes(data)
                    .file_name("otserver-scan.json")
                    .mime_str("application/json")
                    .map_err(|_| Error::Invalid)?,
            );
        let request = self
            .request(reqwest::Method::POST, "api/asset-imports")?
            .timeout(Duration::from_secs(300))
            .multipart(form);
        let response = self.send("POST", "api/asset-imports", request).await?;
        let response: crate::CreateImportResponse =
            self.decode("POST", "api/asset-imports", response).await?;
        Ok(response.doc)
    }
}

struct PassiveCapture {
    cancel: Arc<AtomicBool>,
    worker: tokio::task::JoinHandle<Result<(), String>>,
    policy: Arc<RwLock<otserver_otter::passive::PassivePolicy>>,
    generation: String,
    local_mac: String,
    interface: String,
    attached_ranges: Vec<String>,
    expiry_local_ms: Arc<AtomicI64>,
}

struct PendingPassiveBatch {
    frozen: otserver_otter::passive::FrozenBatch,
    body: Value,
}

struct PassiveSession {
    capture: Option<PassiveCapture>,
    accumulator: Arc<Mutex<otserver_otter::passive::Accumulator>>,
    clock: Arc<Mutex<PassiveClock>>,
    pending: Option<PendingPassiveBatch>,
    next_attempt: Option<Instant>,
    retry_count: u8,
    policy: Option<otserver_otter::passive::PassivePolicy>,
    window_from: Option<String>,
    window_started: Option<Instant>,
    status: &'static str,
}

impl Drop for PassiveSession {
    fn drop(&mut self) {
        if let Some(capture) = self.capture.as_ref() {
            capture.cancel.store(true, Ordering::Relaxed);
        }
    }
}

struct PassiveClock {
    last: Option<OffsetDateTime>,
    offset: time::Duration,
}

impl PassiveClock {
    fn now(&mut self) -> OffsetDateTime {
        let local = OffsetDateTime::now_utc();
        let mut current = local + self.offset;
        if let Some(last) = self.last {
            if current < last {
                self.offset += last - current;
                current = last;
            } else if local >= last {
                self.offset = time::Duration::ZERO;
            }
            if current <= last {
                current = last + time::Duration::nanoseconds(1);
            }
        }
        self.last = Some(current);
        current
    }

    fn now_string(&mut self) -> String {
        self.now()
            .format(&Rfc3339)
            .expect("RFC 3339 formatting is infallible")
    }
}

impl Default for PassiveSession {
    fn default() -> Self {
        Self {
            capture: None,
            accumulator: Arc::new(Mutex::new(otserver_otter::passive::Accumulator::default())),
            clock: Arc::new(Mutex::new(PassiveClock {
                last: None,
                offset: time::Duration::ZERO,
            })),
            pending: None,
            next_attempt: None,
            retry_count: 0,
            policy: None,
            window_from: None,
            window_started: None,
            status: "disabled",
        }
    }
}

impl PassiveSession {
    fn decorate_report(&self, report: &mut ScannerReport) {
        report.passive_status = Some(self.status);
        report.passive_dropped = Some(
            self.accumulator
                .lock()
                .map(|state| state.dropped())
                .unwrap_or_default(),
        );
    }

    async fn stop_capture(&mut self, log: &log::Log) -> Result<(), String> {
        let Some(capture) = self.capture.take() else {
            return Ok(());
        };
        capture.cancel.store(true, Ordering::Relaxed);
        match capture.worker.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => {
                log.warn(&format!("Passive capture stopped: {error}"));
                Err(error)
            }
            Err(error) => {
                log.warn(&format!(
                    "Passive capture task stopped unexpectedly: {error}"
                ));
                Err("Passive capture task stopped unexpectedly.".into())
            }
        }
    }

    async fn discard(&mut self, log: &log::Log, status: &'static str) {
        let _ = self.stop_capture(log).await;
        if let Ok(mut state) = self.accumulator.lock() {
            state.discard_window();
        }
        self.pending = None;
        self.next_attempt = None;
        self.retry_count = 0;
        self.policy = None;
        self.window_from = None;
        self.window_started = None;
        self.status = status;
    }

    fn local_adapter(
        policy: &otserver_otter::passive::PassivePolicy,
    ) -> Result<(String, Vec<String>, String), String> {
        let interfaces = otserver_otter::profinet::interfaces()?;
        let selected = crate::selected_interface(&policy.interface, &interfaces)
            .ok_or_else(|| "The passive capture interface is unavailable.".to_owned())?;
        let local_mac = otserver_otter::profinet::interface_mac(selected)
            .and_then(|mac| otserver_otter::contract::normalize_mac(&mac))
            .ok_or_else(|| "The passive capture interface has no usable adapter MAC.".to_owned())?;
        let expected = policy
            .adapter_mac
            .as_deref()
            .and_then(otserver_otter::contract::normalize_mac)
            .ok_or_else(|| "The passive policy has no adapter identity.".to_owned())?;
        if expected != local_mac {
            return Err("The passive capture adapter identity changed.".into());
        }
        let prefixes = otserver_otter::profinet::interface_ipv4_prefixes(&selected.name)?;
        Ok((selected.name.clone(), prefixes, local_mac))
    }

    fn spawn_capture(
        policy: otserver_otter::passive::PassivePolicy,
        interface: String,
        attached_ranges: Vec<String>,
        local_mac: String,
        skew_seconds: i64,
        accumulator: Arc<Mutex<otserver_otter::passive::Accumulator>>,
        clock: Arc<Mutex<PassiveClock>>,
    ) -> Result<PassiveCapture, String> {
        let expiry_server_ms = expires_at(&policy.expires_at)
            .map_err(|_| "The passive policy expiry is invalid.")?
            .unix_timestamp_nanos()
            / 1_000_000;
        let expiry_local_ms = i64::try_from(expiry_server_ms)
            .unwrap_or(i64::MAX)
            .saturating_sub(skew_seconds.saturating_mul(1000));
        if expiry_local_ms <= unix_millis() {
            return Err("The passive policy has expired.".into());
        }
        let policy = Arc::new(RwLock::new(policy.clone()));
        let generation = policy
            .read()
            .map_err(|_| "Passive policy lock was poisoned.")?
            .generation
            .clone();
        let expiry_local_ms = Arc::new(AtomicI64::new(expiry_local_ms));
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let worker_policy = Arc::clone(&policy);
        let worker_expiry = Arc::clone(&expiry_local_ms);
        let worker_local_mac = local_mac.clone();
        let capture_interface = interface.clone();
        let capture_ranges = attached_ranges.clone();
        let worker = tokio::task::spawn_blocking(move || {
            while !worker_cancel.load(Ordering::Relaxed) {
                let remaining_ms = worker_expiry.load(Ordering::Relaxed) - unix_millis();
                if remaining_ms <= 0 {
                    break;
                }
                let active_policy = worker_policy
                    .read()
                    .map_err(|_| "Passive policy lock was poisoned.")?
                    .clone();
                let wait = Duration::from_millis(
                    u64::try_from(remaining_ms.min(30_000).max(1)).unwrap_or(1),
                );
                let result = otserver_otter::lldp::capture_passive(
                    &interface,
                    wait,
                    &worker_cancel,
                    |frame| {
                        if worker_cancel.load(Ordering::Relaxed)
                            || unix_millis() >= worker_expiry.load(Ordering::Relaxed)
                        {
                            return;
                        }
                        let Ok(mut clock) = clock.lock() else {
                            return;
                        };
                        let observed_at = clock.now_string();
                        drop(clock);
                        if let Some(observation) = otserver_otter::passive::parse_frame_at(
                            frame,
                            &active_policy,
                            &worker_local_mac,
                            &attached_ranges,
                            &observed_at,
                        ) {
                            if let Ok(mut accumulator) = accumulator.lock() {
                                accumulator.observe(observation);
                            }
                        }
                    },
                );
                if let Err(error) = result {
                    return Err(error);
                }
            }
            Ok(())
        });
        Ok(PassiveCapture {
            cancel,
            worker,
            policy,
            generation,
            local_mac,
            interface: capture_interface,
            attached_ranges: capture_ranges,
            expiry_local_ms,
        })
    }

    async fn authorize(
        &mut self,
        api: &Api,
        store: &store::Store,
        policy: otserver_otter::passive::PassivePolicy,
    ) -> Result<(), String> {
        let server_now = OffsetDateTime::now_utc()
            + time::Duration::seconds(api.clock_skew_seconds.load(Ordering::Relaxed));
        if let Err(error) = policy.validate_at(server_now) {
            self.discard(&store.log, "policyRejected").await;
            return Err(format!("The passive policy was rejected: {error}."));
        }
        let (interface, prefixes, local_mac) = match Self::local_adapter(&policy) {
            Ok(adapter) => adapter,
            Err(error) => {
                self.discard(&store.log, "adapterUnavailable").await;
                return Err(error);
            }
        };
        let expiry = expires_at(&policy.expires_at)
            .map_err(|_| "The passive policy expiry is invalid.")?
            .unix_timestamp_nanos()
            / 1_000_000;
        let expiry_local_ms = i64::try_from(expiry).unwrap_or(i64::MAX).saturating_sub(
            api.clock_skew_seconds
                .load(Ordering::Relaxed)
                .saturating_mul(1000),
        );
        if expiry_local_ms <= unix_millis() {
            self.discard(&store.log, "policyRejected").await;
            return Err("The passive policy expired before capture could start.".into());
        }

        let same_generation = self
            .capture
            .as_ref()
            .is_some_and(|capture| capture.generation == policy.generation);
        if self.policy.as_ref().is_some_and(|current| {
            current.generation != policy.generation || current.interface != policy.interface
        }) {
            self.discard(&store.log, "policyRejected").await;
        }
        self.policy = Some(policy.clone());
        let adapter_changed = same_generation
            && self
                .capture
                .as_ref()
                .is_some_and(|capture| capture.local_mac != local_mac);
        if adapter_changed {
            self.discard(&store.log, "adapterUnavailable").await;
            return Err("The passive capture adapter identity changed.".into());
        }
        let listener_changed = same_generation
            && self.capture.as_ref().is_some_and(|capture| {
                capture.interface != interface || capture.attached_ranges != prefixes
            });
        let worker_running = if same_generation
            && !listener_changed
            && let Some(capture) = self.capture.as_mut()
        {
            capture
                .expiry_local_ms
                .store(expiry_local_ms, Ordering::Relaxed);
            *capture
                .policy
                .write()
                .map_err(|_| "Passive policy lock was poisoned.")? = policy.clone();
            !capture.worker.is_finished()
        } else {
            false
        };
        if worker_running {
            self.status = if self
                .accumulator
                .lock()
                .is_ok_and(|state| state.dropped() > 0)
            {
                "partial"
            } else {
                "listening"
            };
            return Ok(());
        }
        if same_generation {
            if let Err(error) = self.stop_capture(&store.log).await
                && !listener_changed
            {
                self.status = "captureUnavailable";
                return Err(error);
            }
        }
        let generation = policy.generation.clone();
        self.capture = Some(
            Self::spawn_capture(
                policy.clone(),
                interface,
                prefixes,
                local_mac,
                api.clock_skew_seconds.load(Ordering::Relaxed),
                Arc::clone(&self.accumulator),
                Arc::clone(&self.clock),
            )
            .map_err(|error| {
                self.status = "captureUnavailable";
                error
            })?,
        );
        self.policy = Some(policy);
        self.window_from = Some(
            self.clock
                .lock()
                .map_err(|_| "Passive clock lock was poisoned.")?
                .now_string(),
        );
        self.window_started = Some(Instant::now());
        self.status = if self
            .accumulator
            .lock()
            .is_ok_and(|state| state.dropped() > 0)
        {
            "partial"
        } else {
            "listening"
        };
        debug_assert_eq!(
            self.capture
                .as_ref()
                .map(|capture| capture.generation.as_str()),
            Some(generation.as_str())
        );
        Ok(())
    }

    fn freeze(&mut self) -> Result<bool, Error> {
        let Some(policy) = self.policy.as_ref() else {
            return Ok(false);
        };
        let from = self.window_from.as_deref().ok_or(Error::Invalid)?;
        let to = self.clock.lock().map_err(|_| Error::Invalid)?.now_string();
        let frozen = self
            .accumulator
            .lock()
            .map_err(|_| Error::Invalid)?
            .freeze(policy, from, &to);
        self.window_from = Some(to);
        self.window_started = Some(Instant::now());
        let Some(frozen) = frozen else {
            return Ok(false);
        };
        let body = serde_json::to_value(&frozen.batch).map_err(|_| Error::Invalid)?;
        self.pending = Some(PendingPassiveBatch { frozen, body });
        self.next_attempt = Some(Instant::now());
        self.retry_count = 0;
        Ok(true)
    }

    fn schedule_retry(&mut self, api: &Api) {
        let Some(pending) = &self.pending else {
            return;
        };
        let exponent = u32::from(self.retry_count.min(5));
        let base = (30_u64.saturating_mul(1_u64 << exponent)).min(600);
        let jitter = pending
            .frozen
            .batch
            .batch_id
            .bytes()
            .fold(0_u64, |sum, byte| sum.wrapping_add(u64::from(byte)))
            % 16;
        let server = api.retry_after_seconds.swap(0, Ordering::Relaxed);
        let delay = server.max(base + jitter).min(3600);
        self.retry_count = self.retry_count.saturating_add(1);
        self.next_attempt = Some(Instant::now() + Duration::from_secs(delay));
    }

    async fn send_pending(&mut self, api: &Api) -> Result<(), Error> {
        let pending = self.pending.as_ref().ok_or(Error::Invalid)?;
        let _: Value = api
            .post("api/otter/v1/passive-status", pending.body.clone())
            .await?;
        let pending = self.pending.take().ok_or(Error::Invalid)?;
        self.accumulator
            .lock()
            .map_err(|_| Error::Invalid)?
            .acknowledge(pending.frozen);
        self.next_attempt = None;
        self.retry_count = 0;
        Ok(())
    }

    fn stale_pending(&self, api: &Api) -> bool {
        self.pending.as_ref().is_some_and(|pending| {
            expires_at(&pending.frozen.batch.to)
                .ok()
                .is_some_and(|end| {
                    let now = OffsetDateTime::now_utc()
                        + time::Duration::seconds(api.clock_skew_seconds.load(Ordering::Relaxed));
                    now - end > time::Duration::hours(27)
                })
        })
    }

    async fn idle(
        &mut self,
        api: &Api,
        store: &store::Store,
        policy: Option<otserver_otter::passive::PassivePolicy>,
    ) -> Result<(), Error> {
        let Some(policy) = policy else {
            self.discard(&store.log, "disabled").await;
            return Ok(());
        };
        if let Err(reason) = self.authorize(api, store, policy).await {
            store.log.warn(&format!(
                "{reason} Passive listening is stopped until a fresh idle policy is received."
            ));
            return Ok(());
        }
        if self.stale_pending(api) {
            store.log.warn("A passive status batch exceeded the retry horizon; it and its pending window were discarded.");
            if let Ok(mut state) = self.accumulator.lock() {
                state.discard_window();
            }
            self.pending = None;
            self.next_attempt = None;
            self.window_from = Some(self.clock.lock().map_err(|_| Error::Invalid)?.now_string());
            self.window_started = Some(Instant::now());
        }
        let interval = Duration::from_secs(
            u64::from(self.policy.as_ref().ok_or(Error::Invalid)?.interval_minutes) * 60,
        );
        if self.pending.is_none()
            && self
                .window_started
                .is_some_and(|started| started.elapsed() >= interval)
        {
            self.freeze()?;
        }
        if self.pending.is_some() && self.next_attempt.is_some_and(|next| Instant::now() >= next) {
            match self.send_pending(api).await {
                Ok(()) => {}
                Err(Error::Retry) => self.schedule_retry(api),
                Err(Error::Auth) => {
                    self.discard(&store.log, "policyRejected").await;
                    return Err(Error::Auth);
                }
                Err(error) => {
                    store
                        .log
                        .warn(&format!("Passive status was rejected; pending observations were discarded ({error:?})."));
                    self.discard(&store.log, "policyRejected").await;
                }
            }
        }
        Ok(())
    }

    async fn stop_and_flush(&mut self, api: &Api) -> Result<(), Error> {
        if self.capture.is_some() {
            let _ = self.stop_capture(&api.log).await;
        }
        loop {
            if self.pending.is_none() && !self.freeze()? {
                return Ok(());
            }
            match self.send_pending(api).await {
                Ok(()) => continue,
                Err(Error::Retry) => {
                    self.schedule_retry(api);
                    let wait = self
                        .next_attempt
                        .take()
                        .map(|next| next.saturating_duration_since(Instant::now()))
                        .unwrap_or_default();
                    tokio::time::sleep(wait).await;
                }
                Err(error) => {
                    return Err(error);
                }
            }
        }
    }
}

fn unix_millis() -> i64 {
    i64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000).unwrap_or(i64::MAX)
}

fn import_metadata(id: &str, queued: bool) -> Value {
    json!({"source": "otserver-otter", "sourceVersion": otserver_otter::VERSION,
        "otterRun": id, "executionMode": if queued { "queued" } else { "sync" }})
}

async fn decode<T: serde::de::DeserializeOwned>(
    mut response: reqwest::Response,
) -> Result<T, Error> {
    let max = crate::MAX_IMPORT_RESPONSE_BYTES;
    if response
        .content_length()
        .is_some_and(|len| len > max as u64)
    {
        return Err(Error::Invalid);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::Retry)? {
        if chunk.len() > max - body.len() {
            return Err(Error::Invalid);
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&body))
        .map_err(|_| Error::Invalid)
}

fn mapped_config(
    assignment: &Assignment,
    api: &Api,
    scanner: &Scanner,
) -> Result<ScannerConfig, Error> {
    if !valid_id(&assignment.id) || assignment.upload_path != "/api/asset-imports" {
        return Err(Error::Local(
            "The controller supplied an invalid run ID or upload path.",
        ));
    }
    let configuration = assignment.configuration.as_object().ok_or(Error::Local(
        "Managed scan configuration must be an object.",
    ))?;
    const FIELDS: &[&str] = &[
        "name",
        "targets",
        "interface",
        "sourceMac",
        "passiveEnabled",
        "reportMinutes",
        "passiveIdle",
        "serverUrl",
        "site",
        "noProtocols",
        "noArp",
        "noProfinet",
        "disablePnEpm",
        "allowDcpSource",
        "noS7",
        "noEnip",
        "noIoLink",
        "noBacnet",
        "noFins",
        "noFox",
        "noDnp3",
        "noIec61850",
        "noNetbios",
        "noSmb",
        "noRpc",
        "noHttp",
        "noAds",
        "noOpcua",
        "noSnmp",
        "noLldp",
        "noCdp",
        "opcuaPorts",
        "adsSourceNetId",
        "adsTargetNetIds",
        "adsPorts",
    ];
    if configuration
        .keys()
        .any(|key| !FIELDS.contains(&key.as_str()))
    {
        return Err(Error::Local(
            "Managed scan configuration contains an unsupported option. Check that the scanner and controller versions are compatible.",
        ));
    }
    if configuration.values().any(Value::is_null) {
        return Err(Error::Local(
            "Managed scan configuration contains a null option. Optional unset fields must be omitted.",
        ));
    }
    if configuration.get("site").and_then(Value::as_str) != Some(&scanner.site) {
        return Err(Error::Local(
            "The managed scan site does not match this scanner's enrolled site.",
        ));
    }
    let server_url = configuration
        .get("serverUrl")
        .and_then(Value::as_str)
        .ok_or(Error::Local(
            "Managed scan configuration is missing its controller URL.",
        ))?;
    if base_url(server_url)? != api.base {
        return Err(Error::Local(
            "The managed scan controller URL does not match --server-url. Use the same scheme, host, port, and base path as OTSERVER_PUBLIC_URL.",
        ));
    }
    let mut scan_configuration = assignment.configuration.clone();
    if let Some(configuration) = scan_configuration.as_object_mut() {
        for key in ["passiveEnabled", "passiveIdle", "reportMinutes"] {
            configuration.remove(key);
        }
    }
    let mut config: ScannerConfig =
        serde_json::from_value(scan_configuration).map_err(|_| Error::Local("Managed scan configuration has invalid option types. Targets and AMS NetIDs must be text, protocol toggles booleans, and ports integers."))?;
    if config.interface.as_ref().is_some_and(|value| {
        value.trim().is_empty() || value.len() > 256 || value.chars().any(char::is_control)
    }) || config.name.as_ref().is_some_and(|value| {
        value.trim().is_empty() || value.len() > 120 || value.chars().any(char::is_control)
    }) {
        return Err(Error::Local(
            "The managed profile name or network interface is empty, too long, or contains control characters.",
        ));
    }
    let targets = config
        .targets
        .as_ref()
        .ok_or(Error::Local("The managed scan is missing its targets."))?;
    if targets.is_empty() || targets.len() > 1024 || targets.iter().any(|t| t.len() > 64) {
        return Err(Error::Local(
            "Managed scan targets must contain 1 to 1,024 IPv4 addresses or CIDR ranges.",
        ));
    }
    otserver_otter::discovery::expand_targets(targets).map_err(|_| {
        Error::Local("Managed scan targets are invalid or exceed the 65,536-address limit.")
    })?;
    if config
        .opcua_ports
        .as_ref()
        .is_some_and(|ports| ports.len() > 64 || ports.contains(&0))
        || config
            .source_mac
            .as_deref()
            .is_some_and(|mac| otserver_otter::contract::normalize_mac(mac).is_none())
    {
        return Err(Error::Local(
            "Managed OPC UA ports or source MAC are invalid. Ports must be 1–65535 (at most 64); source MAC must contain six colon-separated hexadecimal bytes.",
        ));
    }
    if config
        .ads_target_net_ids
        .as_ref()
        .is_some_and(|net_ids| net_ids.len() > 1024)
    {
        return Err(Error::Local(
            "Managed ADS target NetID map exceeds the 1,024-entry limit.",
        ));
    }
    let empty_net_ids = std::collections::BTreeMap::new();
    otserver_otter::protocols::AdsSettings::from_config(
        config.ads_source_net_id.as_deref(),
        config.ads_target_net_ids.as_ref().unwrap_or(&empty_net_ids),
        config.ads_ports.as_deref().unwrap_or_default(),
    )
    .map_err(|_| Error::Local("Managed ADS AMS NetID or port settings are invalid."))?;
    let credentials = assignment.credentials.as_object().ok_or(Error::Local(
        "Managed protocol credentials must be an object.",
    ))?;
    if credentials.keys().any(|key| {
        !["snmp", "opcuaCredentials", "opcuaUsername", "opcuaPassword"].contains(&key.as_str())
    }) {
        return Err(Error::Local(
            "Managed protocol credentials contain an unsupported credential option.",
        ));
    }
    let secrets: ScannerConfig = serde_json::from_value(assignment.credentials.clone())
        .map_err(|_| Error::Local("Managed protocol credentials have invalid field types."))?;
    for (key, value) in credentials {
        if matches!(key.as_str(), "snmp" | "opcuaCredentials") {
            let entries: Vec<&Value> = match value {
                Value::Array(entries) => entries.iter().collect(),
                entry => vec![entry],
            };
            if entries.len() > 32
                || entries.iter().any(|entry| {
                    entry.as_object().is_none_or(|fields| {
                        fields
                            .iter()
                            .any(|(field, value)| !bounded_secret(field, value))
                    })
                })
            {
                return Err(Error::Local(
                    "Managed SNMP or OPC UA credentials contain invalid entries or exceed their size limits.",
                ));
            }
        } else if !bounded_secret(key, value) {
            return Err(Error::Local(
                "Managed OPC UA fallback credentials must be text within the supported size limits.",
            ));
        }
    }
    config.snmp = secrets.snmp;
    config.opcua_credentials = secrets.opcua_credentials;
    config.opcua_username = secrets.opcua_username;
    config.opcua_password = secrets.opcua_password;
    if let Some(settings) = &config.snmp {
        let settings = settings.to_vec();
        if settings.len() > 32
            || settings.iter().any(|s| {
                otserver_otter::snmp::attempt_description(s).is_err()
                    || !otserver_otter::snmp::resolved_version(s).eq_ignore_ascii_case("auto")
                        && otserver_otter::snmp::auth(s).is_err()
            })
        {
            return Err(Error::Local(
                "Managed SNMP credentials are invalid. Check the version, SNMPv3 username, authentication/privacy algorithms, and required passwords.",
            ));
        }
    }
    config.server_url = None;
    config.site = None;
    Ok(config)
}

fn bounded_secret(key: &str, value: &Value) -> bool {
    value.as_str().is_some_and(|value| {
        value.len()
            <= if key.to_ascii_lowercase().contains("password") {
                4096
            } else {
                512
            }
    })
}

fn scan_options(mut config: ScannerConfig, output: PathBuf) -> Result<ScanOptions, Error> {
    let interfaces = otserver_otter::profinet::interfaces()
        .map_err(|_| Error::Local("Could not enumerate capture interfaces."))?;
    // An omitted interface is only unambiguous on a host with a single capture adapter.
    if config.interface.is_none() {
        let candidates: Vec<_> = interfaces
            .iter()
            .filter(|i| otserver_otter::profinet::interface_mac(i).is_some())
            .collect();
        if candidates.len() != 1 {
            return Err(Error::Local(
                "Select an explicit interface in the managed profile.",
            ));
        }
        config.interface = Some(candidates[0].name.clone());
    }
    let selected = crate::selected_interface(
        config.interface.as_deref().ok_or(Error::Invalid)?,
        &interfaces,
    )
    .ok_or(Error::Local(
        "The selected network interface is not available on this scanner.",
    ))?;
    if config.source_mac.is_none() {
        config.source_mac = otserver_otter::profinet::interface_mac(selected);
    }
    if config.source_mac.is_none() {
        return Err(Error::Local(
            "Could not determine the selected interface's source MAC address.",
        ));
    }
    config.output = Some(output);
    resolve_scan(
        ScanArgs {
            ack_authorized: true,
            ..ScanArgs::default()
        },
        config,
        None,
    )
    .map_err(|_| Error::Local("Could not resolve the managed scan options."))
}

// Never forward arbitrary discovery/protocol text: it may contain managed credentials.
fn scan_failure_reason(error: &str) -> &'static str {
    if error.contains("Permission denied") || error.contains("Operation not permitted") {
        "Discovery or export access was denied. Check capture privileges and scanner state-directory permissions. Linux raw capture requires root or CAP_NET_RAW."
    } else if error.starts_with("Could not determine the current MAC of interface") {
        "Could not determine the selected interface's current MAC address. Check that the adapter is available."
    } else if error.starts_with("Could not write export:") {
        "Could not write the scan export to the scanner's private state directory. Check disk space and directory permissions."
    } else if error.starts_with("Could not finalize export:") {
        "Could not finalize the scan export in the scanner's private state directory. Check disk space and directory permissions."
    } else {
        "Discovery or scan-export validation failed before a usable result could be saved."
    }
}

fn save(store: &store::Store, state: &State) -> Result<(), Error> {
    store.save(state)
}

async fn finish(
    api: &Api,
    store: &store::Store,
    state: &mut State,
    status: &str,
    message: Option<&str>,
) -> Result<(), Error> {
    let run = state.assignment.as_mut().ok_or(Error::Invalid)?;
    run.phase = Phase::Finishing;
    run.status = status.into();
    if let Some(message) = message {
        run.message.get_or_insert_with(|| message.into());
    }
    save(store, state)?;
    let run = state.assignment.as_ref().ok_or(Error::Invalid)?;
    if run.status == "failed"
        && let Some(message) = &run.message
    {
        eprintln!("Managed scan failed: {message}");
        store
            .log
            .error(&format!("Run {} failed: {message}", run.id));
    } else if run.status == "partial" {
        store.log.warn(&format!(
            "Run {} completed with incomplete discovery; review the retained scan export.",
            run.id
        ));
    } else if run.status == "cancelled" {
        store.log.warn(&format!(
            "Run {} cancelled; further uploads stopped.",
            run.id
        ));
    }
    let response: Value = api
        .post(
            &format!("api/otter/v1/runs/{}/finish", run.id),
            json!({"status": run.status, "importID": run.import_id, "message": run.message}),
        )
        .await?;
    let status = response["status"].as_str().ok_or(Error::Invalid)?;
    if !matches!(status, "completed" | "partial" | "failed" | "cancelled") {
        return Err(Error::Invalid);
    }
    let run = state.assignment.as_mut().ok_or(Error::Invalid)?;
    run.phase = Phase::Terminal;
    run.status = status.into();
    save(store, state)
}

async fn leased<T>(
    api: &Api,
    id: &str,
    mut deadline: Instant,
    progress: u8,
    future: impl std::future::Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    if Instant::now() >= deadline {
        return Err(Error::Terminal);
    }
    match tokio::time::timeout_at(deadline, api.heartbeat(id, progress)).await {
        Ok(Ok(next)) => deadline = next,
        Ok(Err(Error::Retry)) => {}
        Ok(Err(error)) => return Err(error),
        Err(_) => return Err(Error::Terminal),
    }
    tokio::pin!(future);
    let mut tick = tokio::time::interval_at(
        Instant::now() + Duration::from_secs(15),
        Duration::from_secs(15),
    );
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        if Instant::now() >= deadline {
            return Err(Error::Terminal);
        }
        tokio::select! {
            biased;
            // Prefer a completed result: the server enforces its own lease on
            // acceptance, so a ready upload must never be discarded as Terminal.
            result = &mut future => return result,
            () = tokio::time::sleep_until(deadline) => return Err(Error::Terminal),
            _ = tick.tick() => {
                match tokio::time::timeout_at(deadline, api.heartbeat(id, progress)).await {
                    Ok(Ok(next)) => deadline = next,
                    Ok(Err(Error::Retry)) => {},
                    Ok(Err(error)) => return Err(error),
                    Err(_) => return Err(Error::Terminal),
                }
            }
        }
    }
}

async fn upload_with_retries<F>(
    store: &store::Store,
    state: &mut State,
    mut upload: impl FnMut() -> F,
) -> Result<crate::ImportDocument, Error>
where
    F: std::future::Future<Output = Result<crate::ImportDocument, Error>>,
{
    loop {
        let run = state.assignment.as_mut().ok_or(Error::Invalid)?;
        let attempts = run.upload_attempts;
        if attempts >= 6 {
            return Err(Error::UploadRetriesExhausted);
        }
        if attempts > 0 {
            eprintln!("Retrying scan result upload in 2 minutes (retry {attempts} of 5).");
            store.log.warn(&format!("Run {}: retrying scan result upload in 2 minutes (retry {attempts} of 5); local export retained.", run.id));
            tokio::time::sleep(Duration::from_secs(120)).await;
        }
        // Reserve the attempt before sending so restarts cannot reset the retry limit.
        run.upload_attempts = attempts + 1;
        save(store, state)?;
        match upload().await {
            Err(Error::Retry) => continue,
            result => return result,
        }
    }
}

async fn execute(
    api: &Api,
    store: &store::Store,
    state: &mut State,
    passive: &mut PassiveSession,
    assignment: Assignment,
) -> Result<(), Error> {
    let deadline = lease_deadline(
        &assignment.lease_expires_at,
        api.clock_skew_seconds
            .load(std::sync::atomic::Ordering::Relaxed),
    )?;
    let id = &assignment.id;
    if !valid_id(id) {
        return Err(Error::Invalid);
    }
    if state.assignment.as_ref().is_none_or(|run| run.id != *id) {
        state.assignment = Some(RunState {
            id: id.clone(),
            phase: Phase::Assigned,
            status: "failed".into(),
            import_id: None,
            message: None,
            upload_attempts: 0,
        });
        save(store, state)?;
    }
    let phase = state
        .assignment
        .as_ref()
        .ok_or(Error::Invalid)?
        .phase
        .clone();
    if matches!(phase, Phase::Terminal | Phase::Finishing) {
        let status = state
            .assignment
            .as_ref()
            .ok_or(Error::Invalid)?
            .status
            .clone();
        return finish(api, store, state, &status, None).await;
    }
    if phase == Phase::Scanning {
        // A crash during discovery is uncertain work. Never replay active probes for this ID.
        return finish(api, store, state, "failed", Some("Scanner restarted during discovery. The interrupted scan was not replayed to avoid duplicate probes.")).await;
    }
    let path = store.result_path(id);
    if phase == Phase::Assigned {
        let config = match mapped_config(
            &assignment,
            api,
            state.scanner.as_ref().ok_or(Error::Invalid)?,
        ) {
            Ok(config) => config,
            Err(error) => {
                return finish(api, store, state, "failed", Some(&error.to_string())).await;
            }
        };
        let name = config.name.clone().unwrap_or_else(|| "Managed scan".into());
        let options = match scan_options(config, path.clone()) {
            Ok(options) => options,
            Err(error) => {
                return finish(api, store, state, "failed", Some(&error.to_string())).await;
            }
        };
        let flushed =
            if passive.capture.is_some() || passive.pending.is_some() || passive.policy.is_some() {
                leased(api, id, deadline, 0, passive.stop_and_flush(api)).await
            } else {
                passive.stop_and_flush(api).await
            };
        match flushed {
            Ok(()) => {}
            Err(
                error @ (Error::Retry | Error::Terminal | Error::Auth | Error::Local("cancelled")),
            ) => {
                passive.discard(&api.log, "policyRejected").await;
                return Err(error);
            }
            Err(error) => {
                passive.discard(&api.log, "policyRejected").await;
                return finish(
                    api,
                    store,
                    state,
                    "failed",
                    Some(&format!(
                        "Passive observations were rejected before the managed scan could start: {error}"
                    )),
                )
                .await;
            }
        }
        state.assignment.as_mut().ok_or(Error::Invalid)?.phase = Phase::Scanning;
        save(store, state)?;
        let start: Value = match api
            .post(&format!("api/otter/v1/runs/{id}/start"), json!({}))
            .await
        {
            Ok(start) => start,
            Err(Error::Retry) => {
                // No probe was sent, so reverting to Assigned lets the next poll
                // retry the start instead of mislabeling the run as interrupted.
                state.assignment.as_mut().ok_or(Error::Invalid)?.phase = Phase::Assigned;
                save(store, state)?;
                return Err(Error::Retry);
            }
            // The server says the run is gone or we may not act; finishing would
            // hit the same rejection, so propagate for the poll loop to handle.
            Err(error @ (Error::Terminal | Error::Auth | Error::Forbidden)) => {
                return Err(error);
            }
            Err(error) => {
                return finish(
                    api,
                    store,
                    state,
                    "failed",
                    Some(&format!(
                        "The controller could not start the managed run: {error}"
                    )),
                )
                .await;
            }
        };
        if start["status"] != "running" {
            return finish(
                api,
                store,
                state,
                "failed",
                Some("The controller did not report the managed run as running after it was started."),
            )
            .await;
        }
        let cancelled = Arc::new(AtomicBool::new(false));
        let logger = log::ScanLog {
            log: &store.log,
            run_id: id,
        };
        let scan_future = scan(&name, &options, &logger, &cancelled);
        tokio::pin!(scan_future);
        let mut completed = false;
        let outcome = leased(api, id, deadline, 0, async {
            let result = scan_future.as_mut().await;
            completed = true;
            Ok(result)
        })
        .await;
        let partial = match outcome {
            Ok(Ok(partial)) => partial,
            Ok(Err(error)) => {
                return finish(
                    api,
                    store,
                    state,
                    "failed",
                    Some(scan_failure_reason(&error)),
                )
                .await;
            }
            Err(error) => {
                cancelled.store(true, Ordering::Relaxed);
                // Raw discovery uses blocking tasks; wait for their cooperative safe stop.
                if !completed {
                    let _ = scan_future.as_mut().await;
                }
                return Err(error);
            }
        };
        store.sync_result(id)?;
        let run = state.assignment.as_mut().ok_or(Error::Invalid)?;
        run.phase = Phase::Ready;
        run.status = if partial { "partial" } else { "completed" }.into();
        save(store, state)?;
    }
    let deadline = api.heartbeat(id, 90).await?;
    if state
        .assignment
        .as_ref()
        .ok_or(Error::Invalid)?
        .import_id
        .is_none()
    {
        let imported = match leased(
            api,
            id,
            deadline,
            90,
            upload_with_retries(store, state, || api.upload(id, &path, api.queued_imports)),
        )
        .await
        {
            Err(Error::UploadRetriesExhausted) => {
                return finish(
                    api,
                    store,
                    state,
                    "failed",
                    Some(&Error::UploadRetriesExhausted.to_string()),
                )
                .await;
            }
            result => result?,
        };
        let import_id = imported
            .id
            .as_str()
            .filter(|id| valid_id(id))
            .ok_or(Error::Invalid)?
            .to_owned();
        state.assignment.as_mut().ok_or(Error::Invalid)?.import_id = Some(import_id.clone());
        if !matches!(
            imported.status.as_str(),
            "pending" | "running" | "completed" | "failed"
        ) {
            return Err(Error::Invalid);
        }
        eprintln!(
            "Scanner result uploaded; import status: {}.",
            imported.status
        );
        if imported.status == "failed" {
            store.log.error(&format!("Run {id}: import {import_id} was accepted but processing failed. Check the import details in OTserver; the local export is retained."));
        }
        if api.queued_imports && imported.status != "completed" {
            state.pending_imports.push(PendingImport {
                id: import_id,
                status: imported.status,
                retries: 0,
            });
        }
        // Scanner outcome is deliberately independent of import processing success.
        save(store, state)?;
    }
    let status = state
        .assignment
        .as_ref()
        .ok_or(Error::Invalid)?
        .status
        .clone();
    finish(api, store, state, &status, None).await
}

async fn imports(api: &Api, store: &store::Store, state: &mut State) -> Result<(), Error> {
    let mut index = 0;
    while index < state.pending_imports.len() {
        let path = format!("api/asset-imports/{}", state.pending_imports[index].id);
        let request = api.request(reqwest::Method::GET, &path)?;
        let response = match api.send_import_status("GET", &path, request).await {
            Ok(response) => response,
            Err(Error::NotFound) => {
                state.pending_imports.remove(index);
                save(store, state)?;
                continue;
            }
            Err(error) => return Err(error),
        };
        let mut document: crate::ImportDocument = api.decode("GET", &path, response).await?;
        if document.status == "failed" && state.pending_imports[index].retries == 0 {
            store.log.warn(&format!("Import {} failed processing; requesting its single queued retry without re-uploading.", state.pending_imports[index].id));
            // One bounded queued retry using the known ID; never re-upload a terminal run.
            state.pending_imports[index].retries = 1;
            save(store, state)?;
            let retried: crate::CreateImportResponse = match api
                .post(
                    &format!(
                        "api/asset-imports/{}/retry",
                        state.pending_imports[index].id
                    ),
                    json!({}),
                )
                .await
            {
                Ok(retried) => retried,
                Err(Error::Retry) => {
                    // The retry was not confirmed delivered; restore the budget so the
                    // next poll requests it again instead of silently losing the retry.
                    state.pending_imports[index].retries = 0;
                    save(store, state)?;
                    return Err(Error::Retry);
                }
                Err(error) => return Err(error),
            };
            document = retried.doc;
        }
        if !matches!(
            document.status.as_str(),
            "pending" | "running" | "completed" | "failed"
        ) {
            return Err(Error::Invalid);
        }
        if document.status != state.pending_imports[index].status {
            eprintln!("Import processing status: {}.", document.status);
        }
        if document.status == "failed" {
            store.log.error(&format!("Import {} failed processing after its queued retry. Check the import details in OTserver; no further automatic retry.", state.pending_imports[index].id));
        }
        state.pending_imports[index].status = document.status;
        index += 1;
    }
    state
        .pending_imports
        .retain(|i| matches!(i.status.as_str(), "pending" | "running"));
    save(store, state)
}

async fn report_pending_update_failure(
    api: &Api,
    store: &store::Store,
    update_state: &mut UpdateState,
) -> Result<(), Error> {
    let Some(id) = update_state.failed.as_deref() else {
        return Ok(());
    };
    let reason = update_state
        .failed_reason
        .unwrap_or(UpdateFailureReason::InstallationFailed);
    if update_state.failed_reason.is_none() {
        update_state.failed_reason = Some(reason);
        store.save_update_state(update_state)?;
    }
    match api.update_status(id, "failed", Some(reason.as_str())).await {
        Ok(()) | Err(Error::Terminal) => {
            update_state.failed = None;
            update_state.failed_reason = None;
            store.save_update_state(update_state)
        }
        Err(error) => Err(error),
    }
}

async fn fail_update(
    api: &Api,
    store: &store::Store,
    update_state: &mut UpdateState,
    id: &str,
    reason: UpdateFailureReason,
    clear_pending: bool,
) -> Result<(), Error> {
    if !valid_id(id) {
        return Err(Error::Invalid);
    }
    if clear_pending {
        update_state.pending = None;
    }
    update_state.failed = Some(id.to_owned());
    update_state.failed_reason = Some(reason);
    store.log.error(&format!(
        "Update {id} failed: {}. Previous executable and local failure state are retained.",
        reason.as_str()
    ));
    store.save_update_state(update_state)?;
    report_pending_update_failure(api, store, update_state).await
}

async fn handle_update(
    api: &mut Api,
    store: &store::Store,
    update: UpdateAssignment,
) -> Result<(), Error> {
    if !valid_id(&update.id) {
        return Err(Error::Invalid);
    }
    if update.target != otserver_otter::update::BUILD_TARGET
        || !(313..=512 * 1024 * 1024).contains(&update.binary_size)
        || update.binary_digest.len() != 64
        || !update
            .binary_digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        let mut update_state = store.load_update_state()?;
        fail_update(
            api,
            store,
            &mut update_state,
            &update.id,
            UpdateFailureReason::SignatureRejected,
            true,
        )
        .await?;
        return Err(Error::Invalid);
    }

    let mut update_state = store.load_update_state()?;
    if let Some(pending) = &update_state.pending {
        if pending.id != update.id
            || pending.version != update.version
            || pending.target != update.target
            || pending.binary_digest != update.binary_digest
            || pending.binary_size != update.binary_size
        {
            fail_update(
                api,
                store,
                &mut update_state,
                &update.id,
                UpdateFailureReason::SignatureRejected,
                false,
            )
            .await?;
            return Err(Error::Invalid);
        }
    } else {
        let current_path = std::env::current_exe().map_err(|_| Error::Invalid)?;
        let current = otserver_otter::update::verify_binary(
            &current_path,
            otserver_otter::update::BUILD_TARGET,
        )
        .map_err(|_| Error::Invalid)?;
        let current_digest = current_binary_digest()?;
        update_state
            .version_floor
            .get_or_insert_with(|| current.version().to_owned());
        update_state.pending = Some(PendingUpdate {
            id: update.id.clone(),
            version: update.version.clone(),
            target: update.target.clone(),
            binary_digest: update.binary_digest.to_ascii_lowercase(),
            binary_size: update.binary_size,
            previous_version: current.version().to_owned(),
            previous_digest: current_digest,
        });
        store.save_update_state(&update_state)?;
    }

    let candidate = store.update_path(&update.id, "bin")?;
    if !candidate.exists()
        && let Err(error) = api
            .download_update(
                &update.id,
                update.binary_size,
                &update.binary_digest,
                &candidate,
            )
            .await
    {
        if error == Error::Retry {
            return Err(error);
        }
        let reason = if error == Error::Invalid {
            UpdateFailureReason::SignatureRejected
        } else {
            UpdateFailureReason::DownloadFailed
        };
        fail_update(api, store, &mut update_state, &update.id, reason, true).await?;
        return Err(error);
    }

    let verified = match otserver_otter::update::verify_binary(
        &candidate,
        otserver_otter::update::BUILD_TARGET,
    ) {
        Ok(verified) => verified,
        Err(_) => {
            let result = fail_update(
                api,
                store,
                &mut update_state,
                &update.id,
                UpdateFailureReason::SignatureRejected,
                true,
            )
            .await;
            let _ = std::fs::remove_file(&candidate);
            result?;
            return Err(Error::Invalid);
        }
    };
    let current_path = std::env::current_exe().map_err(|_| Error::Invalid)?;
    let current =
        otserver_otter::update::verify_binary(&current_path, otserver_otter::update::BUILD_TARGET)
            .map_err(|_| Error::Invalid)?;
    let floor = update_state
        .version_floor
        .as_deref()
        .unwrap_or(current.version());
    if verified.version() != update.version || verified.target() != update.target {
        fail_update(
            api,
            store,
            &mut update_state,
            &update.id,
            UpdateFailureReason::SignatureRejected,
            true,
        )
        .await?;
        return Err(Error::Invalid);
    }
    if !matches!(
        file_digest(&candidate),
        Ok(digest) if digest == update.binary_digest.to_ascii_lowercase()
    ) {
        let result = fail_update(
            api,
            store,
            &mut update_state,
            &update.id,
            UpdateFailureReason::SignatureRejected,
            true,
        )
        .await;
        let _ = std::fs::remove_file(&candidate);
        result?;
        return Err(Error::Invalid);
    }
    if verified.require_newer_than(floor).is_err() {
        fail_update(
            api,
            store,
            &mut update_state,
            &update.id,
            UpdateFailureReason::SignatureRejected,
            true,
        )
        .await?;
        return Err(Error::Invalid);
    }
    let pending = update_state.pending.as_ref().ok_or(Error::Invalid)?;
    if current.version() != pending.previous_version
        || current_binary_digest()? != pending.previous_digest
    {
        let result = fail_update(
            api,
            store,
            &mut update_state,
            &update.id,
            UpdateFailureReason::InstallationFailed,
            true,
        )
        .await;
        let _ = std::fs::remove_file(candidate);
        result?;
        return Ok(());
    }
    api.update_status(&update.id, "verified", None).await?;
    api.update_status(&update.id, "installing", None).await?;
    if let Err(error) = install::launch_update(store.path(), &update.id, std::process::id()) {
        store.log.error(&format!(
            "Update {} helper launch failed: {error}",
            update.id
        ));
        fail_update(
            api,
            store,
            &mut update_state,
            &update.id,
            UpdateFailureReason::InstallationFailed,
            true,
        )
        .await?;
        return Err(Error::UpdateLaunch(error));
    }
    Err(Error::UpdateHandoff)
}

fn confirm_local_update(store: &store::Store) -> Result<(), Error> {
    let mut state = store.load_update_state()?;
    if state.pending.is_none() {
        return Ok(());
    }
    let executable = std::env::current_exe().map_err(|_| Error::Invalid)?;
    let verified =
        otserver_otter::update::verify_binary(&executable, otserver_otter::update::BUILD_TARGET)
            .map_err(|_| Error::Invalid)?;
    let digest = current_binary_digest()?;
    if !confirm_pending_update(&mut state, verified.version(), verified.target(), &digest) {
        return Ok(());
    }
    store.save_update_state(&state)?;
    Ok(())
}

fn confirm_pending_update(
    state: &mut UpdateState,
    version: &str,
    target: &str,
    digest: &str,
) -> bool {
    let Some(pending) = state.pending.as_ref() else {
        return false;
    };
    if version != pending.version || target != pending.target || digest != pending.binary_digest {
        return false;
    }
    if !state.cleanup_helpers.contains(&pending.id) {
        state.cleanup_helpers.push(pending.id.clone());
    }
    state.version_floor = Some(pending.version.clone());
    state.pending = None;
    true
}

pub async fn run(args: ControllerArgs) -> Result<(), String> {
    if args.check_update_helper {
        return install::check_update_helper();
    }
    if args.apply_update {
        return install::apply_update(
            args.state_dir,
            args.update_id.as_deref().ok_or("Missing update ID.")?,
            args.parent_pid.ok_or("Missing controller process ID.")?,
        );
    }
    #[cfg(windows)]
    let state_directory = args.state_dir.clone();
    match run_inner(args).await {
        Err(Error::UpdateHandoff) => Ok(()),
        Err(error) => {
            #[cfg(windows)]
            if let Ok(directory) = store::Store::directory(state_directory)
                && let Ok(state) = store::Store::read_update_state(&directory)
                && let Some(pending) = state.pending
            {
                let _ = install::recover_windows_update(&directory, &pending.id);
            }
            Err(error.to_string())
        }
        Ok(()) => Ok(()),
    }
}

pub(super) fn is_update_helper_executable() -> bool {
    install::is_update_helper_executable()
}

async fn run_inner(args: ControllerArgs) -> Result<(), Error> {
    let store = store::Store::open(args.state_dir.clone())?;
    // Confirm a pending update before any initialize work: an unrelated startup
    // error must not let the helper time out and roll back a healthy new binary.
    confirm_local_update(&store)?;
    let (state, api) = initialize_in_store(&args, None, &store)
        .await
        .inspect_err(|error| {
            store
                .log
                .error(&format!("Controller initialization failed: {error}"))
        })?;
    let log = store.log.clone();
    run_initialized(args, store, state, api)
        .await
        .inspect_err(|error| {
            if *error != Error::UpdateHandoff {
                log.error(&format!("Controller stopped: {error}"));
            }
        })
}

async fn run_initialized(
    args: ControllerArgs,
    store: store::Store,
    mut state: State,
    mut api: Api,
) -> Result<(), Error> {
    if args.install {
        let directory = store.path().to_owned();
        drop(store);
        let message = install::install(Some(directory), false).map_err(|message| {
            eprintln!("{message}");
            api.log
                .error(&format!("Controller installation failed: {message}"));
            Error::Local(
                "Controller installation failed; enrollment and retained exports are kept.",
            )
        })?;
        eprintln!("{message}");
        return Ok(());
    }
    if args.enroll_only {
        eprintln!("Scanner enrolled; credentials saved. Install or start the controller to poll.");
        return Ok(());
    }
    confirm_local_update(&store)?;
    eprintln!("Polling controller.");
    let settings = state.settings.clone();
    let mut passive = PassiveSession::default();
    loop {
        let delay = poll_once(
            &mut api,
            &store,
            &mut state,
            &mut passive,
            settings.poll_seconds,
            settings.file_credentials,
        )
        .await?;
        tokio::time::sleep(delay).await;
    }
}

async fn initialize(
    args: &ControllerArgs,
    supplied_token: Option<&str>,
) -> Result<(store::Store, State, Api), Error> {
    let store = store::Store::open(args.state_dir.clone())?;
    let (state, api) = initialize_in_store(args, supplied_token, &store)
        .await
        .inspect_err(|error| {
            store
                .log
                .error(&format!("Controller initialization failed: {error}"))
        })?;
    Ok((store, state, api))
}

async fn initialize_in_store(
    args: &ControllerArgs,
    supplied_token: Option<&str>,
    store: &store::Store,
) -> Result<(State, Api), Error> {
    if !args.ack_authorized {
        return Err(Error::Local("Managed scanning requires --ack-authorized."));
    }
    let requested_base = if args.server_url.is_empty() {
        None
    } else {
        Some(base_url(&args.server_url)?)
    };
    let mut state = store.load()?;
    let base = match requested_base {
        Some(base) => base,
        None => base_url(&state.server_url)?,
    };
    let taking_over = !state.server_url.is_empty() && state.server_url != base.as_str();
    if !state.server_url.is_empty() && taking_over && !(args.enroll && args.overwrite_state_dir) {
        return Err(Error::Local(
            "State directory belongs to a different controller URL. To replace its saved enrollment and run state, re-enroll with --enroll --overwrite-state-dir. Retained scan exports will be kept.",
        ));
    }
    let mut settings = state.settings.clone();
    settings.poll_seconds = args.poll_seconds.unwrap_or(settings.poll_seconds);
    if !(1..=300).contains(&settings.poll_seconds) {
        return Err(Error::Invalid);
    }
    settings.file_credentials |= args.file_credentials;
    settings.queued_imports |= args.queued_imports;
    if supplied_token.is_some() {
        settings.http = HttpOptions::default();
    }
    settings.http.ignore_self_signed |= args.ignore_self_signed;
    if let Some(proxy) = &args.http_proxy {
        settings.http.http_proxy = Some(proxy.clone());
    }
    if let Some(proxy) = &args.https_proxy {
        settings.http.https_proxy = Some(proxy.clone());
    }
    let mut api = Api::new(base, &settings.http)?;
    api.log = store.log.clone();
    api.queued_imports = settings.queued_imports;
    if args.enroll {
        use std::io::{BufRead, Read};
        let mut token = String::new();
        let token = if let Some(token) = supplied_token {
            token
        } else {
            eprintln!("Paste the single-use enrollment token, then press Enter:");
            std::io::stdin()
                .lock()
                .take(513)
                .read_line(&mut token)
                .map_err(|_| Error::Local("Could not read enrollment token from stdin."))?;
            &token
        };
        let token = token.trim();
        if !(40..=512).contains(&token.len())
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(Error::Local(
                "Enrollment token is invalid; copy a fresh single-use token from OTserver > Otter Scanners.",
            ));
        }
        let report = scanner_report()?;
        let mut enrollment_request = serde_json::to_value(report).map_err(|_| Error::Invalid)?;
        enrollment_request["token"] = json!(token);
        let enrollment: Enrollment = api.post("api/otter/v1/enroll", enrollment_request).await
            .map_err(|error| if error == Error::Retry {
                Error::Local("Enrollment could not complete because the controller connection or response failed. Check the controller URL, network, DNS, proxy, and TLS settings. If OTserver received the request, create a new single-use token before retrying.")
            } else { error })?;
        validate_credential(&enrollment.credential)?;
        if !valid_id(&enrollment.scanner.id) || !valid_id(&enrollment.scanner.site) {
            return Err(Error::Invalid);
        }
        state.server_url = api.base.to_string();
        state.scanner = Some(enrollment.scanner);
        state.assignment = None;
        state.pending_imports.clear();
        state.settings = settings.clone();
        store.persist_credential(
            &mut state,
            &enrollment.credential,
            settings.file_credentials,
        )?;
        if taking_over {
            // Replace the update record only once the new credential is durable;
            // a persist failure must not destroy the pending update's rollback state.
            store.clear_update_state()?;
        }
        api.credential = enrollment.credential.credential;
        eprintln!("Scanner enrolled.");
    } else {
        api.credential = store.credential(&state)?;
    }
    if state.scanner.is_none() {
        return Err(Error::Local("Enroll this scanner before polling."));
    }
    state.settings = settings;
    store.save(&state)?;
    Ok((state, api))
}

#[cfg(feature = "gui")]
pub(super) async fn enroll_from_gui(
    server_url: String,
    token: String,
    overwrite: bool,
    http: HttpOptions,
) -> Result<(), String> {
    let args = ControllerArgs {
        server_url,
        enroll: true,
        enroll_only: true,
        install: false,
        state_dir: None,
        overwrite_state_dir: overwrite,
        poll_seconds: None,
        ack_authorized: true,
        file_credentials: false,
        queued_imports: false,
        ignore_self_signed: http.ignore_self_signed,
        check_update_helper: false,
        apply_update: false,
        update_id: None,
        parent_pid: None,
        http_proxy: http.http_proxy,
        https_proxy: http.https_proxy,
    };
    initialize(&args, Some(&token))
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[cfg(feature = "gui")]
pub(super) fn install_from_gui() -> Result<String, String> {
    install::install(None, true)
}

async fn poll_once(
    api: &mut Api,
    store: &store::Store,
    state: &mut State,
    passive: &mut PassiveSession,
    poll_seconds: u64,
    file_credentials: bool,
) -> Result<Duration, Error> {
    let result = async {
        let mut update_state = store.load_update_state()?;
        if let Some(id) = update_state.rolled_back.clone() {
            store.log.warn(&format!("Update {id} was rolled back to the previous signed executable; reporting rollback to OTserver."));
            match api.update_status(&id, "rolled-back", None).await {
                Ok(()) | Err(Error::Terminal) => {
                    update_state.rolled_back = None;
                    store.save_update_state(&update_state)?;
                }
                Err(error) => return Err(error),
            }
        }
        report_pending_update_failure(api, store, &mut update_state).await?;
        let expiry = expires_at(&state.credential_expires_at)?;
        if expiry <= OffsetDateTime::now_utc() {
            return Err(Error::Auth);
        }
        if expiry - OffsetDateTime::now_utc() < time::Duration::days(30) {
            let rotated: Credential = api
                .post("api/otter/v1/credentials/rotate", json!({}))
                .await?;
            validate_credential(&rotated)?;
            // Persist first. Any storage failure exits; never fall back to the revoked credential.
            store.persist_credential(state, &rotated, file_credentials)?;
            api.credential = rotated.credential;
        }
        let mut report = scanner_report()?;
        passive.decorate_report(&mut report);
        let poll: Poll = api.post("api/otter/v1/poll", json!(report)).await?;
        match poll {
            Poll::Idle {
                retry_after_seconds,
                passive: policy,
            } => {
                if let Some(run) = &mut state.assignment {
                    run.phase = Phase::Terminal;
                }
                let mut update_state = store.load_update_state()?;
                let mut update_state_changed = false;
                if let Some(pending) = update_state.pending.take() {
                    if !install::cleanup_update_artifacts(store.path(), &pending.id) {
                        update_state.cleanup_helpers.push(pending.id);
                    }
                    update_state_changed = true;
                }
                for id in std::mem::take(&mut update_state.cleanup_helpers) {
                    if !install::cleanup_update_artifacts(store.path(), &id) {
                        update_state.cleanup_helpers.push(id);
                    } else {
                        update_state_changed = true;
                    }
                }
                if update_state_changed {
                    store.save_update_state(&update_state)?;
                }
                passive.idle(api, store, policy).await?;
                imports(api, store, state).await?;
                Ok(retry_after_seconds.clamp(poll_seconds, 300))
            }
            Poll::Cancel { run_id } => {
                passive.discard(&store.log, "disabled").await;
                if !valid_id(&run_id) {
                    return Err(Error::Invalid);
                }
                if let Some(existing) = state.assignment.as_ref() {
                    if existing.id != run_id {
                        // A cancel for a different run must not overwrite the local
                        // record and strand its export; keep the assignment and note it.
                        store.log.warn(&format!(
                            "Ignoring a cancellation for run {run_id} while run {} is active locally.",
                            existing.id
                        ));
                        return Ok(poll_seconds);
                    }
                } else {
                    state.assignment = Some(RunState {
                        id: run_id,
                        phase: Phase::Finishing,
                        status: "cancelled".into(),
                        import_id: None,
                        message: None,
                        upload_attempts: 0,
                    });
                }
                finish(api, store, state, "cancelled", None).await?;
                Ok(poll_seconds)
            }
            Poll::Run { run } => {
                let id = run.id.clone();
                match execute(api, store, state, passive, run).await {
                    Err(Error::Local("cancelled")) => {
                        passive.discard(&store.log, "disabled").await;
                        finish(api, store, state, "cancelled", None).await?
                    }
                    Err(Error::Invalid)
                        if state.assignment.as_ref().is_some_and(|run| run.id == id) =>
                    {
                        finish(
                            api,
                            store,
                            state,
                            "failed",
                            Some("Controller response or managed scan configuration is invalid."),
                        )
                        .await?
                    }
                    other => other?,
                }
                Ok(poll_seconds)
            }
            Poll::Update { update } => {
                passive.discard(&store.log, "disabled").await;
                handle_update(api, store, update).await?;
                Ok(poll_seconds)
            }
        }
    }
    .await;
    match result {
        Ok(seconds) => Ok(Duration::from_secs(seconds)),
        Err(error @ (Error::Retry | Error::InterfacesUnavailable | Error::Invalid)) => {
            // A malformed response (e.g., a proxy answering 200 with HTML) must
            // not kill the controller; log and keep polling with backoff.
            eprintln!("{error}");
            store.log.warn(&error.to_string());
            Ok(Duration::from_secs(300))
        }
        Err(Error::Terminal) => {
            store.log.warn("Run lease expired or assignment/resource is no longer active. Work stopped; local results retained. Polling will continue.");
            if let Some(run) = &mut state.assignment {
                run.phase = Phase::Terminal;
            }
            save(store, state)?;
            Ok(Duration::from_secs(poll_seconds))
        }
        Err(error) => Err(error),
    }
}
