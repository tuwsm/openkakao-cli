//! Signed send-request verification (msgcap fork of openkakao-cli).
//!
//! Replaces macOS device-owner authentication (`human_auth::require_device_owner_auth`)
//! at the two AX-send commit points. A real AX send is allowed only for a request
//! that carries a valid HMAC-SHA256 signature made by the sender host with a shared
//! key (read from the macOS login keychain), is inside its 600-second window, and has
//! not been delivered before.
//!
//! Threat model: this is an integrity / accident-prevention gate, not a security
//! boundary against a caller that already holds the key or a uid-equal attacker.
//!
//! Wire format (stdin, one JSON object, unknown fields rejected):
//! `{"v":3,"kind":"send","platform":"kakaotalk","room":"..","body":"..","id":"..","iat":<unix>,
//!   "exp":<unix>,"confirm":"<64 hex>","history":["<64 hex>",...],"sig":"<64 hex>"}`
//!
//! Legacy v1 keeps its original domain and fields (no kind or history).
//! It is reserved for the existing strict-name route. No v3 action can select it.
//! A preview uses kind "preview", empty body and confirm, and an empty history.
//! "history" reads a signed decimal row count (1..=100) in history[0].
//! "group-list" is read-only too. room is the archive ID, history carries
//! up to five sets of notification hashes (incoming text, two
//! sender-prefixed forms). Sends still use the exact display name and
//! visible bubble hashes, never an archive ID. "group-chosen" reads the
//! selected name, "group-send" rechecks that screen before writing.
//! Signed bytes: `msgcap-send-v3` followed, for each of kind, platform, room, body, id, iat,
//! exp, confirm and each history digest (in order), by `\n<byte length>:<utf-8 bytes>`. `iat`/`exp` are
//! rendered as decimal. Length prefixes make the encoding injective.
//!
//! Order guarantee: parsing, key read, signature, time window and replay checks all
//! happen in [`process_actions`] before either AX closure is called.

use std::cell::RefCell;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Request validity window: `exp == iat + TTL_SECS` and `now <= exp`.
pub const TTL_SECS: i64 = 600;
/// How far `iat` may lie ahead of this machine's clock (clock difference between
/// the two hosts; measured offset 2026-10-27 was ~0.1 s, so 60 s is generous).
pub const FUTURE_SKEW_SECS: i64 = 60;
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
pub const SUPPORTED_PLATFORM: &str = "kakaotalk";
pub const KEYCHAIN_SERVICE: &str = "msgcap-send-hmac";
pub const KEYCHAIN_ACCOUNT: &str = "openkakao-signed-send";

const DOMAIN: &str = "msgcap-send-v3";
const ID_HASH_DOMAIN: &str = "msgcap-send-id-v1\n";
const MIN_KEY_BYTES: usize = 16;
const MAX_ROOM_BYTES: usize = 512;
const MAX_BODY_BYTES: usize = 16 * 1024;

/// Result codes. The name is the only text the CLI prints (never a message, room
/// name or error chain); the number is the process exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    Sent,
    ProbeOk,
    PreviewOk,
    ChatHistoryMissing,
    AxTrusted,
    ReqMalformed,
    PlatformUnsupported,
    SigMissing,
    SigMismatch,
    SigExpired,
    SigNotYetValid,
    SigReplay,
    KeyNotFound,
    KeyAccessDenied,
    KeyUnavailable,
    LedgerError,
    NoVerifiedRequest,
    RequestMismatch,
    PhotoUnsupported,
    AllowlistDenied,
    SendUncertain,
    ChatNotFound,
    ChatAmbiguous,
    ChatHistoryMismatch,
    KakaoNotRunning,
    AxNotTrusted,
    AxFailed,
    KakaoIdentityRejected,
    MainWindowMinimized,
    MainWindowMissing,
    ChatListMissing,
    AxSnapshotBudget,
    ChatOpenFailed,
    ComposerNotReady,
    ComposerUnreadable,
    ComposerHasDraft,
    FocusFailed,
    ComposerWriteFailed,
    ComposerVerifyFailed,
}

impl Code {
    pub fn as_str(self) -> &'static str {
        match self {
            Code::Sent => "SENT",
            Code::ProbeOk => "PROBE_OK",
            Code::PreviewOk => "PREVIEW_OK",
            Code::ChatHistoryMissing => "CHAT_HISTORY_MISSING",
            Code::AxTrusted => "AX_TRUSTED",
            Code::ReqMalformed => "REQ_MALFORMED",
            Code::PlatformUnsupported => "PLATFORM_UNSUPPORTED",
            Code::SigMissing => "SIG_MISSING",
            Code::SigMismatch => "SIG_MISMATCH",
            Code::SigExpired => "SIG_EXPIRED",
            Code::SigNotYetValid => "SIG_NOT_YET_VALID",
            Code::SigReplay => "SIG_REPLAY",
            Code::KeyNotFound => "KEY_NOT_FOUND",
            Code::KeyAccessDenied => "KEY_ACCESS_DENIED",
            Code::KeyUnavailable => "KEY_UNAVAILABLE",
            Code::LedgerError => "LEDGER_ERROR",
            Code::NoVerifiedRequest => "NO_VERIFIED_REQUEST",
            Code::RequestMismatch => "REQUEST_MISMATCH",
            Code::PhotoUnsupported => "PHOTO_UNSUPPORTED",
            Code::AllowlistDenied => "ALLOWLIST_DENIED",
            Code::SendUncertain => "SEND_UNCERTAIN",
            Code::ChatNotFound => "CHAT_NOT_FOUND",
            Code::ChatAmbiguous => "CHAT_AMBIGUOUS",
            Code::ChatHistoryMismatch => "CHAT_HISTORY_MISMATCH",
            Code::KakaoNotRunning => "KAKAO_NOT_RUNNING",
            Code::AxNotTrusted => "AX_NOT_TRUSTED",
            Code::AxFailed => "AX_FAILED",
            Code::KakaoIdentityRejected => "KAKAO_IDENTITY_REJECTED",
            Code::MainWindowMinimized => "MAIN_WINDOW_MINIMIZED",
            Code::MainWindowMissing => "MAIN_WINDOW_MISSING",
            Code::ChatListMissing => "CHAT_LIST_MISSING",
            Code::AxSnapshotBudget => "AX_SNAPSHOT_BUDGET",
            Code::ChatOpenFailed => "CHAT_OPEN_FAILED",
            Code::ComposerNotReady => "COMPOSER_NOT_READY",
            Code::ComposerUnreadable => "COMPOSER_UNREADABLE",
            Code::ComposerHasDraft => "COMPOSER_HAS_DRAFT",
            Code::FocusFailed => "FOCUS_FAILED",
            Code::ComposerWriteFailed => "COMPOSER_WRITE_FAILED",
            Code::ComposerVerifyFailed => "COMPOSER_VERIFY_FAILED",
        }
    }

    pub fn exit_code(self) -> i32 {
        match self {
            Code::Sent | Code::PreviewOk | Code::ProbeOk | Code::AxTrusted => 0,
            Code::ChatHistoryMissing => 59,
            Code::ReqMalformed => 20,
            Code::PlatformUnsupported => 21,
            Code::SigMissing => 22,
            Code::SigMismatch => 23,
            Code::SigExpired => 24,
            Code::SigNotYetValid => 25,
            Code::SigReplay => 26,
            Code::KeyNotFound => 27,
            Code::KeyAccessDenied => 28,
            Code::KeyUnavailable => 29,
            Code::LedgerError => 30,
            Code::NoVerifiedRequest => 31,
            Code::RequestMismatch => 32,
            Code::PhotoUnsupported => 33,
            Code::AllowlistDenied => 34,
            Code::SendUncertain => 40,
            Code::ChatNotFound => 41,
            Code::ChatAmbiguous => 42,
            Code::ChatHistoryMismatch => 58,
            Code::KakaoNotRunning => 43,
            Code::AxNotTrusted => 44,
            Code::AxFailed => 45,
            Code::KakaoIdentityRejected => 46,
            Code::MainWindowMinimized => 47,
            Code::MainWindowMissing => 48,
            Code::ChatListMissing => 49,
            Code::AxSnapshotBudget => 50,
            Code::ChatOpenFailed => 51,
            Code::ComposerNotReady => 52,
            Code::ComposerUnreadable => 53,
            Code::ComposerHasDraft => 54,
            Code::FocusFailed => 55,
            Code::ComposerWriteFailed => 56,
            Code::ComposerVerifyFailed => 57,
        }
    }
}

/// Error carrying only a [`Code`] (so it can travel through `anyhow` from the
/// commit-point guards without any message text).
#[derive(Debug)]
pub struct SignedError(pub Code);

impl fmt::Display for SignedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.as_str())
    }
}

impl std::error::Error for SignedError {}

/// Outcome of the AX send as reported by the sender closure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    Verified,
    Uncertain(UncertainWhy),
}

/// Which branch made a delivery uncertain (plan 090 CAP-1). A closed enum on purpose:
/// the token printed for it comes from here and never from an error string, because
/// upstream messages embed the room name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UncertainWhy {
    /// The Return key event could not be delivered.
    ReturnFailed,
    /// The conversation table could not be read after Return.
    TableReadFailed,
    /// The target window could not be told apart after Return.
    WindowAmbiguous,
    /// No new outgoing bubble appeared within the verify wait.
    NoBubble,
}

impl UncertainWhy {
    pub const ALL: [UncertainWhy; 4] = [
        UncertainWhy::ReturnFailed,
        UncertainWhy::TableReadFailed,
        UncertainWhy::WindowAmbiguous,
        UncertainWhy::NoBubble,
    ];

    pub fn token(self) -> &'static str {
        match self {
            UncertainWhy::ReturnFailed => "WHY_RETURN_FAILED",
            UncertainWhy::TableReadFailed => "WHY_TABLE_READ_FAILED",
            UncertainWhy::WindowAmbiguous => "WHY_WINDOW_AMBIGUOUS",
            UncertainWhy::NoBubble => "WHY_NO_BUBBLE",
        }
    }
}

/// Which branch made opening the chat fail (plan 090 CAP-1). Chosen from the same
/// fixed substrings `classify_send_error` uses for `CHAT_OPEN_FAILED`; the error text
/// itself is discarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenWhy {
    NotAxVisible,
    RowSelectFailed,
    RowVerifyFailed,
    RowOpenFailed,
    DoubleClickFailed,
    FrontFailed,
    NotFrontmost,
}

impl OpenWhy {
    pub const ALL: [OpenWhy; 7] = [
        OpenWhy::NotAxVisible,
        OpenWhy::RowSelectFailed,
        OpenWhy::RowVerifyFailed,
        OpenWhy::RowOpenFailed,
        OpenWhy::DoubleClickFailed,
        OpenWhy::FrontFailed,
        OpenWhy::NotFrontmost,
    ];

    pub fn token(self) -> &'static str {
        match self {
            OpenWhy::NotAxVisible => "WHY_NOT_AX_VISIBLE",
            OpenWhy::RowSelectFailed => "WHY_ROW_SELECT_FAILED",
            OpenWhy::RowVerifyFailed => "WHY_ROW_VERIFY_FAILED",
            OpenWhy::RowOpenFailed => "WHY_ROW_OPEN_FAILED",
            OpenWhy::DoubleClickFailed => "WHY_DOUBLE_CLICK_FAILED",
            OpenWhy::FrontFailed => "WHY_FRONT_FAILED",
            OpenWhy::NotFrontmost => "WHY_NOT_FRONTMOST",
        }
    }
}

/// A reason token source: only the two result codes that have one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    Open(OpenWhy),
    Uncertain(UncertainWhy),
}

impl Why {
    pub fn token(self) -> &'static str {
        match self {
            Why::Open(w) => w.token(),
            Why::Uncertain(w) => w.token(),
        }
    }

    /// The only result code this reason may precede.
    pub fn code(self) -> Code {
        match self {
            Why::Open(_) => Code::ChatOpenFailed,
            Why::Uncertain(_) => Code::SendUncertain,
        }
    }
}

/// What `signed-send` prints: the result code line is always last; a `WHY_<name>` line
/// goes right before it only when the reason belongs to that code (`CHAT_OPEN_FAILED`
/// or `SEND_UNCERTAIN`). Every other code prints the code line alone.
pub fn render_result(code: Code, why: Option<Why>) -> String {
    let mut out = String::new();
    if let Some(w) = why {
        if w.code() == code {
            out.push_str(w.token());
            out.push('\n');
        }
    }
    out.push_str(code.as_str());
    out.push('\n');
    out
}

/// A parsed request. `Debug` deliberately omits room and body.
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    kind: String,
    pub platform: String,
    pub room: String,
    pub body: String,
    pub id: String,
    pub iat: i64,
    pub exp: i64,
    pub confirm: String,
    history: Vec<String>,
}

impl Request {
    pub fn history_limit(&self) -> Option<usize> {
        (self.kind == "history").then(|| self.history[0].parse().expect("validated count"))
    }

    pub fn group_list(&self) -> Option<&[String]> {
        (self.kind == "group-list").then_some(&self.history)
    }
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("platform", &self.platform)
            .field("id", &self.id)
            .field("iat", &self.iat)
            .field("exp", &self.exp)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    v: Option<i64>,
    kind: Option<String>,
    platform: Option<String>,
    room: Option<String>,
    body: Option<String>,
    id: Option<String>,
    iat: Option<i64>,
    exp: Option<i64>,
    confirm: Option<String>,
    history: Option<Vec<String>>,
    sig: Option<String>,
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Parse and shape-check a request. Returns the request and its signature.
fn parse(raw: &[u8]) -> Result<(Request, String), SignedError> {
    let bad = || SignedError(Code::ReqMalformed);
    if raw.is_empty() || raw.len() > MAX_REQUEST_BYTES {
        return Err(bad());
    }
    let parsed: Raw = serde_json::from_slice(raw).map_err(|_| bad())?;
    let sig = match parsed.sig {
        Some(s) if !s.is_empty() => s,
        _ => return Err(SignedError(Code::SigMissing)),
    };
    let (kind, history) = match parsed.v {
        Some(1) => {
            // Option maps explicit null to None. Reject even null extensions on v1.
            let doc: serde_json::Value = serde_json::from_slice(raw).map_err(|_| bad())?;
            if !doc.is_object() || doc.get("kind").is_some() || doc.get("history").is_some() {
                return Err(bad());
            }
            ("telegram".to_owned(), Vec::new())
        }
        Some(3) => (
            parsed.kind.ok_or_else(bad)?,
            parsed.history.ok_or_else(bad)?,
        ),
        _ => return Err(bad()),
    };
    let (platform, room, body, id, iat, exp, confirm) = match (
        parsed.platform,
        parsed.room,
        parsed.body,
        parsed.id,
        parsed.iat,
        parsed.exp,
        parsed.confirm,
    ) {
        (Some(p), Some(r), Some(b), Some(i), Some(t), Some(e), Some(c)) => (p, r, b, i, t, e, c),
        _ => return Err(bad()),
    };
    match kind.as_str() {
        "telegram"
            if parsed.v == Some(1) && !body.trim().is_empty() && is_lower_hex(&confirm, 64) =>
        {
            ()
        }
        "preview" | "group-chosen"
            if body.is_empty() && confirm.is_empty() && history.is_empty() =>
        {
            ()
        }
        "history"
            if body.is_empty()
                && confirm.is_empty()
                && history.len() == 1
                && history[0]
                    .parse::<usize>()
                    .is_ok_and(|n| (1..=100).contains(&n) && n.to_string() == history[0]) =>
        {
            ()
        }
        "group-list"
            if body.is_empty()
                && confirm.is_empty()
                && room.len() <= 40
                && room != "0"
                && room.bytes().all(|c| c.is_ascii_alphanumeric())
                && history.len() <= 15
                && history.len().is_multiple_of(3)
                && history.iter().all(|d| is_lower_hex(d, 64)) =>
        {
            ()
        }
        "send" | "group-send"
            if !body.trim().is_empty()
                && is_lower_hex(&confirm, 64)
                && (1..=5).contains(&history.len())
                && history.iter().all(|d| is_lower_hex(d, 64)) =>
        {
            ()
        }
        _ => return Err(bad()),
    }
    if platform.is_empty()
        || room.is_empty()
        || room.len() > MAX_ROOM_BYTES
        || body.len() > MAX_BODY_BYTES
        || !(8..=64).contains(&id.len())
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        || exp != iat.checked_add(TTL_SECS).ok_or_else(bad)?
    {
        return Err(bad());
    }
    if platform != SUPPORTED_PLATFORM {
        return Err(SignedError(Code::PlatformUnsupported));
    }
    Ok((
        Request {
            platform,
            room,
            body,
            id,
            iat,
            exp,
            confirm,
            kind,
            history,
        },
        sig,
    ))
}

/// Bytes covered by the signature (see module docs).
pub fn canonical(r: &Request) -> Vec<u8> {
    let legacy = r.kind == "telegram";
    let mut out = if legacy { "msgcap-send-v1" } else { DOMAIN }
        .as_bytes()
        .to_vec();
    let iat = r.iat.to_string();
    let exp = r.exp.to_string();
    for field in [
        r.kind.as_str(),
        r.platform.as_str(),
        r.room.as_str(),
        r.body.as_str(),
        r.id.as_str(),
        iat.as_str(),
        exp.as_str(),
        r.confirm.as_str(),
    ]
    .into_iter()
    .skip(usize::from(legacy))
    .chain(r.history.iter().map(String::as_str))
    {
        out.push(b'\n');
        out.extend_from_slice(field.len().to_string().as_bytes());
        out.push(b':');
        out.extend_from_slice(field.as_bytes());
    }
    out
}

/// Check signature (constant-time) and then the time window.
fn verify(req: &Request, sig_hex: &str, key: &[u8], now: i64) -> Result<(), SignedError> {
    if key.len() < MIN_KEY_BYTES {
        return Err(SignedError(Code::KeyUnavailable));
    }
    let sig = hex::decode(sig_hex).map_err(|_| SignedError(Code::SigMismatch))?;
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key).map_err(|_| SignedError(Code::KeyUnavailable))?;
    mac.update(&canonical(req));
    mac.verify_slice(&sig)
        .map_err(|_| SignedError(Code::SigMismatch))?;
    if now > req.exp {
        return Err(SignedError(Code::SigExpired));
    }
    if req.iat > now.saturating_add(FUTURE_SKEW_SECS) {
        return Err(SignedError(Code::SigNotYetValid));
    }
    Ok(())
}

fn id_hash(id: &str) -> String {
    let mut h = Sha256::new();
    h.update(ID_HASH_DOMAIN.as_bytes());
    h.update(id.as_bytes());
    hex::encode(h.finalize())
}

/// Replay ledger: remembers `sha256(request id)` and `iat` (nothing else) until the
/// request can no longer pass the time window, in `<dir>/seen`, mode 0600, guarded by
/// an exclusive `flock` on `<dir>/lock`. Survives fork processes and agent restarts.
/// Returns `SigReplay` if the id was already consumed.
pub fn consume_request_id(dir: &Path, id: &str, iat: i64, now: i64) -> Result<(), SignedError> {
    let err = || SignedError(Code::LedgerError);
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|_| err())?;
    let lock: File = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(dir.join("lock"))
        .map_err(|_| err())?;
    // SAFETY: valid open fd for the duration of the call; the lock is released when
    // `lock` is dropped at the end of this function.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(err());
    }
    let seen_path = dir.join("seen");
    let existing = match fs::read_to_string(&seen_path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(_) => return Err(err()),
    };
    let hash = id_hash(id);
    let mut kept: Vec<String> = Vec::new();
    for line in existing.lines() {
        let mut parts = line.split(' ');
        let (Some(h), Some(t), None) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let Ok(t) = t.parse::<i64>() else { continue };
        if !is_lower_hex(h, 64) {
            continue;
        }
        if now > t.saturating_add(TTL_SECS + FUTURE_SKEW_SECS) {
            continue; // can no longer pass the window; safe to forget
        }
        if h == hash {
            return Err(SignedError(Code::SigReplay));
        }
        kept.push(line.to_string());
    }
    kept.push(format!("{hash} {iat}"));
    let tmp_path = dir.join("seen.tmp");
    let mut tmp = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|_| err())?;
    tmp.write_all((kept.join("\n") + "\n").as_bytes())
        .map_err(|_| err())?;
    tmp.sync_all().map_err(|_| err())?;
    drop(tmp);
    fs::rename(&tmp_path, &seen_path).map_err(|_| err())?;
    Ok(())
}

thread_local! {
    static VERIFIED: RefCell<Option<Request>> = const { RefCell::new(None) };
}

struct ContextGuard;

impl ContextGuard {
    fn install(req: &Request) -> Self {
        VERIFIED.with(|v| *v.borrow_mut() = Some(req.clone()));
        ContextGuard
    }
}

impl Drop for ContextGuard {
    fn drop(&mut self) {
        VERIFIED.with(|v| *v.borrow_mut() = None);
    }
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn screen_hash(direction: &str, text: &str) -> String {
    let normalized = icu_normalizer::ComposingNormalizer::new_nfc().normalize(text);
    let text = normalized.split_whitespace().collect::<Vec<_>>().join(" ");
    hex::encode(Sha256::digest(format!(
        "msgcap-screen-v3\n{direction}\n{text}"
    )))
}

// Compare complete, ordered bubbles. A shorter render may drop a prefix only
// at the top of the table, never a changed row in the middle or at the end.
fn screen_matches<'a>(expected: &[String], rows: impl Iterator<Item = (&'a str, &'a str)>) -> bool {
    if expected.is_empty() {
        return false;
    }
    let mut visible = Vec::new();
    for (direction, text) in rows {
        if text.trim().is_empty() {
            continue;
        }
        let hash = screen_hash(direction, text);
        if matches!(text.trim(), "[사진]" | "[파일]") {
            if expected.len() == 1 && expected[0] == hash {
                return true;
            }
            continue;
        }
        visible.push(hash);
    }
    if visible.windows(expected.len()).any(|part| part == expected) {
        return true;
    }
    (1..expected.len()).any(|skip| {
        visible.starts_with(&expected[skip..])
            && !expected[..skip].iter().any(|older| visible.contains(older))
    })
}

/// Only a signed session send compares a fresh transcript with a preview.
pub fn session_send_active() -> bool {
    VERIFIED.with(|v| {
        v.borrow()
            .as_ref()
            .is_some_and(|r| matches!(r.kind.as_str(), "send" | "group-send"))
    })
}

fn require_verified_send_at<'a>(
    room: &str,
    body: &str,
    now: i64,
    rows: impl Iterator<Item = (&'a str, &'a str)>,
) -> anyhow::Result<()> {
    VERIFIED.with(|v| match v.borrow().as_ref() {
        None => Err(anyhow::Error::new(SignedError(Code::NoVerifiedRequest))),
        Some(r)
            if !matches!(r.kind.as_str(), "send" | "group-send" | "telegram")
                || r.room != room
                || r.body != body =>
        {
            Err(anyhow::Error::new(SignedError(Code::RequestMismatch)))
        }
        Some(r) if now > r.exp => Err(anyhow::Error::new(SignedError(Code::SigExpired))),
        Some(r) if r.kind != "telegram" && !screen_matches(&r.history, rows) => {
            Err(anyhow::Error::new(SignedError(Code::ChatHistoryMismatch)))
        }
        Some(_) => Ok(()),
    })
}

/// Replacement for `require_device_owner_auth` at the message commit point. Passes only
/// while [`process`] has a verified request installed for this thread, the room and
/// body about to be typed are byte-identical to it, its window has not closed,
/// and for v3 its visible history agrees with the preview.
pub fn require_verified_send<'a>(
    room: &str,
    body: &str,
    rows: impl Iterator<Item = (&'a str, &'a str)>,
) -> anyhow::Result<()> {
    require_verified_send_at(room, body, now_unix(), rows)
}

/// Replacement for `require_device_owner_auth` at the photo commit point: signed
/// requests carry text only, so a photo send is never authorised.
pub fn require_verified_photo() -> anyhow::Result<()> {
    Err(anyhow::Error::new(SignedError(Code::PhotoUnsupported)))
}

/// Map a sender-side error to a [`Code`] without exposing its text (upstream messages
/// embed the room name).
pub fn classify_send_error(err: &anyhow::Error) -> Code {
    if let Some(s) = err.downcast_ref::<SignedError>() {
        return s.0;
    }
    let text = format!("{err:#}");
    // Fixed substrings of the upstream English messages (src/ax_send.rs); the first
    // match wins, so the more specific patterns come first. Several upstream messages
    // embed the room name: only the code is ever printed, never this text.
    const RULES: &[(&[&str], Code)] = &[
        (&["KakaoTalk is not running"], Code::KakaoNotRunning),
        (
            &["Accessibility permission is not granted"],
            Code::AxNotTrusted,
        ),
        (
            &[
                "signing identity is not",
                "multiple authentic KakaoTalk processes",
            ],
            Code::KakaoIdentityRejected,
        ),
        (
            &["main chat-list window is minimized"],
            Code::MainWindowMinimized,
        ),
        (
            &["could not find KakaoTalk's main chat-list window"],
            Code::MainWindowMissing,
        ),
        (&["could not find chat list table"], Code::ChatListMissing),
        (
            &["AX snapshot exceeded its safety budget"],
            Code::AxSnapshotBudget,
        ),
        (
            &["not found in visible/loaded chat list"],
            Code::ChatNotFound,
        ),
        (&["ambiguous, refusing to guess"], Code::ChatAmbiguous),
        (
            &["did not open with a readable composer in time"],
            Code::ComposerNotReady,
        ),
        (
            &["could not read the exact target's composer"],
            Code::ComposerUnreadable,
        ),
        (
            &["composer already contains a draft"],
            Code::ComposerHasDraft,
        ),
        (
            &[
                "is not AX-focusable",
                "focus support",
                "could not focus ",
                "could not verify focus on",
                "could not make KakaoTalk frontmost",
                "could not raise exact target window",
                "could not verify exact KakaoTalk target window focus",
            ],
            Code::FocusFailed,
        ),
        (
            &["could not set the exact target composer"],
            Code::ComposerWriteFailed,
        ),
        (
            &[
                "could not verify the exact message in the target composer",
                "the exact target composer changed before commit",
            ],
            Code::ComposerVerifyFailed,
        ),
        (
            &[
                "did not become AX-visible",
                "failed to select chat row",
                "failed to verify selected chat row",
                "selected chat row could not be read back",
                "selected chat row did not match",
                "failed to open exact chat row",
                "failed to confirm the exact selected chat row",
                "double-click fallback failed",
                "could not bring KakaoTalk to the front",
                "KakaoTalk did not become frontmost",
            ],
            Code::ChatOpenFailed,
        ),
    ];
    for (needles, code) in RULES {
        if needles.iter().any(|n| text.contains(n)) {
            return *code;
        }
    }
    Code::AxFailed
}

/// For a `CHAT_OPEN_FAILED` error, which branch it was (plan 090 CAP-1). The needles are
/// the ones in the `ChatOpenFailed` rule of [`classify_send_error`]; the first listed
/// needle found wins; the error text is only searched, never kept. Call it only for an
/// error that classified as `ChatOpenFailed`.
///
/// Order: an inner cause comes before the phrase that wraps it. The two fronting
/// phrases are raised only inside `double_click_verified_row`, whose caller wraps them
/// as `...double-click fallback failed: {error}` — so they are listed **before**
/// "double-click fallback failed", or they could never be told apart from a plain
/// double-click failure (review of PR #1, reviewer disposition by the main session).
/// This differs from the order inside `classify_send_error` on purpose: the needle
/// set is the same, and only the reason token reads this order (the code does not).
const OPEN_WHY_RULES: &[(&str, OpenWhy)] = &[
    ("did not become AX-visible", OpenWhy::NotAxVisible),
    ("failed to select chat row", OpenWhy::RowSelectFailed),
    (
        "failed to verify selected chat row",
        OpenWhy::RowVerifyFailed,
    ),
    (
        "selected chat row could not be read back",
        OpenWhy::RowVerifyFailed,
    ),
    ("selected chat row did not match", OpenWhy::RowVerifyFailed),
    ("failed to open exact chat row", OpenWhy::RowOpenFailed),
    (
        "failed to confirm the exact selected chat row",
        OpenWhy::RowVerifyFailed,
    ),
    (
        "could not bring KakaoTalk to the front",
        OpenWhy::FrontFailed,
    ),
    ("KakaoTalk did not become frontmost", OpenWhy::NotFrontmost),
    ("double-click fallback failed", OpenWhy::DoubleClickFailed),
];

pub fn classify_open_why(err: &anyhow::Error) -> Option<OpenWhy> {
    let text = format!("{err:#}");
    OPEN_WHY_RULES
        .iter()
        .find(|(needle, _)| text.contains(needle))
        .map(|(_, why)| *why)
}

/// [`classify_send_error`] plus the reason branch when the code is `CHAT_OPEN_FAILED`.
/// The code is exactly what `classify_send_error` returns.
pub fn classify_send_error_why(err: &anyhow::Error) -> (Code, Option<Why>) {
    let code = classify_send_error(err);
    let why = if code == Code::ChatOpenFailed {
        classify_open_why(err).map(Why::Open)
    } else {
        None
    };
    (code, why)
}

/// Verify a request and, only if every check passes, run `send` (the sole AX contact).
///
/// * `key`: reads the verification key (called only after the request parsed and
///   carries a signature).
/// * `gate`: fills the per-request allowlist (`allowed_send_chats` = this request's
///   room) and runs the original gates; failing it burns the request id.
/// * `send`: performs the AX send; it runs with the verified request installed so the
///   commit-point guard [`require_verified_send`] can pass.
pub fn process<K, G, S>(raw: &[u8], now: i64, ledger_dir: &Path, key: K, gate: G, send: S) -> Code
where
    K: FnOnce() -> Result<Zeroizing<Vec<u8>>, Code>,
    G: FnOnce(&Request) -> anyhow::Result<()>,
    S: FnOnce(&Request) -> anyhow::Result<Delivery>,
{
    process_why(raw, now, ledger_dir, key, gate, send).0
}

/// [`process`] plus the reason branch (plan 090 CAP-1): `Some` only for
/// `CHAT_OPEN_FAILED` and `SEND_UNCERTAIN`, `None` for every other code. The code is
/// the one [`process`] returns.
pub fn process_why<K, G, S>(
    raw: &[u8],
    now: i64,
    ledger_dir: &Path,
    key: K,
    gate: G,
    send: S,
) -> (Code, Option<Why>)
where
    K: FnOnce() -> Result<Zeroizing<Vec<u8>>, Code>,
    G: FnOnce(&Request) -> anyhow::Result<()>,
    S: FnOnce(&Request) -> anyhow::Result<Delivery>,
{
    process_actions(
        raw,
        now,
        ledger_dir,
        key,
        gate,
        |_| Err(SignedError(Code::ReqMalformed).into()),
        send,
    )
}

/// Only a verified send may install the thread-local composer authorization.
pub fn process_actions<K, G, P, S>(
    raw: &[u8],
    now: i64,
    ledger_dir: &Path,
    key: K,
    gate: G,
    preview: P,
    send: S,
) -> (Code, Option<Why>)
where
    K: FnOnce() -> Result<Zeroizing<Vec<u8>>, Code>,
    G: FnOnce(&Request) -> anyhow::Result<()>,
    P: FnOnce(&Request) -> anyhow::Result<()>,
    S: FnOnce(&Request) -> anyhow::Result<Delivery>,
{
    let (req, sig) = match parse(raw) {
        Ok(v) => v,
        Err(e) => return (e.0, None),
    };
    let key = match key() {
        Ok(k) => k,
        Err(c) => return (c, None),
    };
    if let Err(e) = verify(&req, &sig, &key, now) {
        return (e.0, None);
    }
    if let Err(e) = consume_request_id(ledger_dir, &req.id, req.iat, now) {
        return (e.0, None);
    }
    if gate(&req).is_err() {
        return (Code::AllowlistDenied, None);
    }
    if matches!(
        req.kind.as_str(),
        "preview" | "group-list" | "group-chosen" | "history"
    ) {
        return match preview(&req) {
            Ok(()) => (Code::PreviewOk, None),
            Err(e) => classify_send_error_why(&e),
        };
    }
    let _ctx = ContextGuard::install(&req);
    match send(&req) {
        Ok(Delivery::Verified) => (Code::Sent, None),
        Ok(Delivery::Uncertain(why)) => (Code::SendUncertain, Some(Why::Uncertain(why))),
        Err(e) => classify_send_error_why(&e),
    }
}

/// Cap for the title list `ax-match` accepts on stdin.
pub const MAX_MATCH_TITLES: usize = 5000;

/// Counts only; never a title. See [`count_matches`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatchCounts {
    /// Distinct non-empty titles that were given.
    pub given: usize,
    /// Given titles that match exactly one chat-list row.
    pub exact: usize,
    /// Given titles that match two or more chat-list rows.
    pub dup: usize,
    /// Given titles that match no chat-list row.
    pub missing: usize,
    /// Chat-list rows that were read (loaded rows only).
    pub app_rows: usize,
    /// Distinct chat-list names that are not among the given titles.
    pub app_only: usize,
}

/// Parse the stdin of `ax-match`: one JSON string per line (blank lines ignored),
/// de-duplicated, at most [`MAX_MATCH_TITLES`] and [`MAX_REQUEST_BYTES`] * 16 bytes.
/// Any problem is `ReqMalformed`; no input text ever reaches an error.
pub fn parse_titles(raw: &[u8]) -> Result<Vec<String>, Code> {
    if raw.is_empty() || raw.len() > MAX_REQUEST_BYTES * 16 {
        return Err(Code::ReqMalformed);
    }
    let text = std::str::from_utf8(raw).map_err(|_| Code::ReqMalformed)?;
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let title: String = serde_json::from_str(line).map_err(|_| Code::ReqMalformed)?;
        if title.is_empty() || !seen.insert(title.clone()) {
            continue;
        }
        out.push(title);
        if out.len() > MAX_MATCH_TITLES {
            return Err(Code::ReqMalformed);
        }
    }
    if out.is_empty() {
        return Err(Code::ReqMalformed);
    }
    Ok(out)
}

/// Exact (byte-for-byte) comparison of given titles with the chat-list names.
pub fn count_matches(app_names: &[String], given: &[String]) -> MatchCounts {
    let mut app: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for n in app_names {
        *app.entry(n.as_str()).or_insert(0) += 1;
    }
    let given_set: std::collections::HashSet<&str> = given.iter().map(String::as_str).collect();
    let (mut exact, mut dup, mut missing) = (0, 0, 0);
    for t in &given_set {
        match app.get(t).copied().unwrap_or(0) {
            0 => missing += 1,
            1 => exact += 1,
            _ => dup += 1,
        }
    }
    let app_only = app.keys().filter(|k| !given_set.contains(*k)).count();
    MatchCounts {
        given: given_set.len(),
        exact,
        dup,
        missing,
        app_rows: app_names.len(),
        app_only,
    }
}

/// The single stdout line of a successful `ax-match`: digits and fixed words only.
pub fn format_counts(c: &MatchCounts) -> String {
    format!(
        "MATCH_COUNTS given={} exact={} dup={} missing={} app_rows={} app_only={}",
        c.given, c.exact, c.dup, c.missing, c.app_rows, c.app_only
    )
}

/// Read the HMAC key (64 hex chars stored as the generic-password data) from the
/// login keychain via the native helper. Never prompts: `Code::KeyAccessDenied` if
/// the item would need user interaction.
#[cfg(target_os = "macos")]
pub fn read_hmac_key() -> Result<Zeroizing<Vec<u8>>, Code> {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int};

    unsafe extern "C" {
        fn openkakao_read_keychain_secret(
            service_utf8: *const c_char,
            account_utf8: *const c_char,
            out: *mut u8,
            cap: usize,
            out_len: *mut usize,
        ) -> c_int;
    }

    let service = CString::new(KEYCHAIN_SERVICE).map_err(|_| Code::KeyUnavailable)?;
    let account = CString::new(KEYCHAIN_ACCOUNT).map_err(|_| Code::KeyUnavailable)?;
    let mut buf = Zeroizing::new(vec![0u8; 256]);
    let mut len: usize = 0;
    let status = unsafe {
        openkakao_read_keychain_secret(
            service.as_ptr(),
            account.as_ptr(),
            buf.as_mut_ptr(),
            buf.len(),
            &mut len,
        )
    };
    match status {
        0 => {}
        1 => return Err(Code::KeyNotFound),
        2 => return Err(Code::KeyAccessDenied),
        _ => return Err(Code::KeyUnavailable),
    }
    if len > buf.len() {
        return Err(Code::KeyUnavailable);
    }
    let text = std::str::from_utf8(&buf[..len]).map_err(|_| Code::KeyUnavailable)?;
    let decoded = hex::decode(text.trim()).map_err(|_| Code::KeyUnavailable)?;
    if decoded.len() < MIN_KEY_BYTES {
        return Err(Code::KeyUnavailable);
    }
    Ok(Zeroizing::new(decoded))
}

#[cfg(not(target_os = "macos"))]
pub fn read_hmac_key() -> Result<Zeroizing<Vec<u8>>, Code> {
    Err(Code::KeyUnavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::os::unix::fs::PermissionsExt;

    const NOW: i64 = 1_793_119_000;
    const KEY: [u8; 32] = [7u8; 32];
    const CANARY_ROOM: &str = "room-canary-\u{00e9}";
    const CANARY_BODY: &str = "msgcap-test-canary body";

    const INCOMING: &str = "합성대조 가상문자열테스트 입력표본 가나다라마바";
    const DIGEST: &str = "e180918d215849ab7a03aedd0bead73103fb252e9583501afd0640dbc2718293";

    fn request(iat: i64) -> Request {
        Request {
            platform: "kakaotalk".into(),
            room: CANARY_ROOM.into(),
            body: CANARY_BODY.into(),
            id: "req-0001-abcd".into(),
            iat,
            exp: iat + TTL_SECS,
            confirm: "ab".repeat(32),
            kind: "send".into(),
            history: vec![DIGEST.into()],
        }
    }

    fn sign(r: &Request, key: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
        mac.update(&canonical(r));
        hex::encode(mac.finalize().into_bytes())
    }

    fn wire(r: &Request, sig: Option<&str>) -> Vec<u8> {
        let mut v = serde_json::json!({
            "v": 3, "kind": r.kind, "history": r.history, "platform": r.platform, "room": r.room, "body": r.body, "id": r.id,
            "iat": r.iat, "exp": r.exp, "confirm": r.confirm,
        });
        if let Some(s) = sig {
            v["sig"] = serde_json::Value::String(s.to_string());
        }
        serde_json::to_vec(&v).unwrap()
    }

    fn signed(r: &Request) -> Vec<u8> {
        wire(r, Some(&sign(r, &KEY)))
    }

    #[derive(Default)]
    struct Counters {
        key: Cell<u32>,
        gate: Cell<u32>,
        send: Cell<u32>,
    }

    fn run(raw: &[u8], now: i64, dir: &Path, c: &Counters) -> Code {
        process(
            raw,
            now,
            dir,
            || {
                c.key.set(c.key.get() + 1);
                Ok(Zeroizing::new(KEY.to_vec()))
            },
            |_| {
                c.gate.set(c.gate.get() + 1);
                Ok(())
            },
            |r| {
                c.send.set(c.send.get() + 1);
                assert_eq!(session_send_active(), r.kind != "telegram");
                // Propagate a guard failure exactly like the real commit point would.
                require_verified_send_at(&r.room, &r.body, now, [("in", INCOMING)].into_iter())?;
                Ok(Delivery::Verified)
            },
        )
    }

    fn tmp() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn python_interop_vector() {
        // Independently computed with Python hmac/hashlib (see tasks 1.3 notes).
        let key: Vec<u8> = (0..32u8)
            .map(|i| {
                [
                    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
                    0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
                    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
                ][i as usize]
            })
            .collect();
        let r = Request {
            platform: "kakaotalk".into(),
            room: "room-\u{00e9}\u{3131}".into(),
            body: "msgcap-test-123\nline2".into(),
            id: "req-0001-abcd".into(),
            iat: 1_793_119_000,
            exp: 1_793_119_600,
            confirm: "ab".repeat(32),
            kind: "send".into(),
            history: vec![DIGEST.into()],
        };
        assert_eq!(
            sign(&r, &key),
            "8f71fff3bf697c51211eaa1de535e0fccbab51a5044f501a614520d1d394a3bc"
        );
        let mut preview = r;
        preview.kind = "telegram".into();
        preview.history.clear();
        assert_eq!(
            sign(&preview, &key),
            "25ce2471a520fc6064419be4ce7d07b0890a668e98bff5455ae3176bdcac5a2c"
        );
        preview.kind = "preview".into();
        preview.body.clear();
        preview.confirm.clear();
        preview.history.clear();
        assert_eq!(
            sign(&preview, &key),
            "82de6e098e1ff6390ae7f9867955b2b53fb488e0fc225341097358a26bffd4ff"
        );
        preview.room = "12345".into();
        preview.kind = "history".into();
        preview.history = vec!["100".into()];
        assert_eq!(
            sign(&preview, &key),
            "15c9e35700d504db960e6252f080bdab8b0d175405936a5d98d6c3e8c4559485"
        );
        preview.kind = "group-list".into();
        preview.history.clear();
        for (title, body) in [("fixture", "ok"), ("fixture2", "earlier")] {
            preview.history.extend([
                screen_hash("in", body),
                screen_hash("in", &format!("{title}: {body}")),
                screen_hash("in", &format!("{title} : {body}")),
            ]);
        }
        assert_eq!(
            sign(&preview, &key),
            "047860c31e04714215975d9dc8b78aecd8e8dceabf308fc2337cc3489a7634ff"
        );
    }

    #[test]
    fn canonical_encoding_is_injective() {
        let mut a = request(NOW);
        let mut b = request(NOW);
        a.room = "ab".into();
        a.body = "c".into();
        b.room = "a".into();
        b.body = "bc".into();
        assert_ne!(canonical(&a), canonical(&b));
    }

    #[test]
    fn valid_request_sends_once_with_context_then_clears_it() {
        let dir = tmp();
        let c = Counters::default();
        let r = request(NOW);
        assert_eq!(run(&signed(&r), NOW, dir.path(), &c), Code::Sent);
        assert_eq!((c.key.get(), c.gate.get(), c.send.get()), (1, 1, 1));
        // After process returns, the commit-point guard no longer passes.
        let after = require_verified_send_at(&r.room, &r.body, NOW, [("in", INCOMING)].into_iter())
            .unwrap_err();
        assert_eq!(
            classify_send_error(&after),
            Code::NoVerifiedRequest,
            "context must not outlive process()"
        );
    }

    #[test]
    fn uncertain_delivery_maps_to_its_own_code() {
        let dir = tmp();
        let code = process(
            &signed(&request(NOW)),
            NOW,
            dir.path(),
            || Ok(Zeroizing::new(KEY.to_vec())),
            |_| Ok(()),
            |_| Ok(Delivery::Uncertain(UncertainWhy::NoBubble)),
        );
        assert_eq!(code, Code::SendUncertain);
    }

    fn assert_rejected(raw: &[u8], now: i64, expect: Code, key_calls: u32) {
        let dir = tmp();
        let c = Counters::default();
        assert_eq!(run(raw, now, dir.path(), &c), expect);
        assert_eq!(c.send.get(), 0, "AX sender must not be reached");
        assert_eq!(c.gate.get(), 0, "gate must not be reached");
        assert_eq!(c.key.get(), key_calls);
    }

    #[test]
    fn missing_signature_is_rejected_before_key_and_ax() {
        assert_rejected(&wire(&request(NOW), None), NOW, Code::SigMissing, 0);
        assert_rejected(&wire(&request(NOW), Some("")), NOW, Code::SigMissing, 0);
    }

    #[test]
    fn wrong_key_signature_is_a_mismatch() {
        let r = request(NOW);
        let sig = sign(&r, &[9u8; 32]);
        assert_rejected(&wire(&r, Some(&sig)), NOW, Code::SigMismatch, 1);
        assert_rejected(&wire(&r, Some("zz")), NOW, Code::SigMismatch, 1);
        assert_rejected(&wire(&r, Some(&"0".repeat(64))), NOW, Code::SigMismatch, 1);
    }

    #[test]
    fn one_byte_tamper_of_any_signed_field_is_a_mismatch() {
        let r = request(NOW);
        let sig = sign(&r, &KEY);
        let mut t = r.clone();
        t.body = "msgcap-test-canary bodz".into();
        assert_rejected(&wire(&t, Some(&sig)), NOW, Code::SigMismatch, 1);
        let mut t = r.clone();
        t.room = "room-canary-f".into();
        assert_rejected(&wire(&t, Some(&sig)), NOW, Code::SigMismatch, 1);
        let mut t = r.clone();
        t.id = "req-0002-abcd".into();
        assert_rejected(&wire(&t, Some(&sig)), NOW, Code::SigMismatch, 1);
        let mut t = r.clone();
        t.confirm = format!("{}ac", "ab".repeat(31));
        assert_rejected(&wire(&t, Some(&sig)), NOW, Code::SigMismatch, 1);
        let mut t = r.clone();
        t.history[0] = "ff".repeat(32);
        assert_rejected(&wire(&t, Some(&sig)), NOW, Code::SigMismatch, 1);
        let mut t = r.clone();
        t.iat += 1;
        t.exp += 1;
        assert_rejected(&wire(&t, Some(&sig)), NOW, Code::SigMismatch, 1);
    }

    #[test]
    fn window_boundaries() {
        // Issued exactly 600 s ago: still valid. 601 s ago: expired.
        let dir = tmp();
        let c = Counters::default();
        let ok = request(NOW - 600);
        assert_eq!(run(&signed(&ok), NOW, dir.path(), &c), Code::Sent);
        assert_rejected(&signed(&request(NOW - 601)), NOW, Code::SigExpired, 1);
        // iat up to 60 s ahead of this clock is tolerated, 61 s is not.
        let dir = tmp();
        let c = Counters::default();
        assert_eq!(
            run(&signed(&request(NOW + 60)), NOW, dir.path(), &c),
            Code::Sent
        );
        assert_rejected(&signed(&request(NOW + 61)), NOW, Code::SigNotYetValid, 1);
    }

    #[test]
    fn replay_is_rejected_and_remembered_across_processes() {
        let dir = tmp();
        let r = request(NOW);
        let raw = signed(&r);
        let c1 = Counters::default();
        assert_eq!(run(&raw, NOW, dir.path(), &c1), Code::Sent);
        // "New process": fresh counters, same ledger directory.
        let c2 = Counters::default();
        assert_eq!(run(&raw, NOW + 1, dir.path(), &c2), Code::SigReplay);
        assert_eq!(c2.send.get(), 0);
        assert_eq!(c2.gate.get(), 0);
        // A different request id is independent.
        let mut other = request(NOW);
        other.id = "req-0002-abcd".into();
        assert_eq!(run(&signed(&other), NOW, dir.path(), &c2), Code::Sent);
    }

    #[test]
    fn ledger_holds_hashes_and_times_only() {
        let base = tmp();
        // A directory that does not exist yet, so the code under test creates it.
        let ledger = base.path().join("state").join("signed-requests");
        let c = Counters::default();
        assert_eq!(run(&signed(&request(NOW)), NOW, &ledger, &c), Code::Sent);
        let seen = fs::read_to_string(ledger.join("seen")).unwrap();
        for needle in [
            CANARY_ROOM,
            CANARY_BODY,
            INCOMING,
            DIGEST,
            "req-0001-abcd",
            &"ab".repeat(32),
        ] {
            assert!(!seen.contains(needle), "ledger leaked plaintext");
        }
        let line = seen.trim_end();
        let (h, t) = line.split_once(' ').unwrap();
        assert!(is_lower_hex(h, 64));
        assert_eq!(t, NOW.to_string());
        for f in ["seen", "lock"] {
            let mode = fs::metadata(ledger.join(f)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{f}");
        }
        for d in [&ledger, ledger.parent().unwrap()] {
            let mode = fs::metadata(d).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "dirs created by the ledger must be 0700");
        }
        assert!(
            !ledger.join("seen.tmp").exists(),
            "no temp file left behind"
        );
    }

    #[test]
    fn ledger_forgets_entries_after_they_can_no_longer_pass() {
        let dir = tmp();
        consume_request_id(dir.path(), "old-id-0001", NOW, NOW).unwrap();
        let later = NOW + TTL_SECS + FUTURE_SKEW_SECS + 1;
        consume_request_id(dir.path(), "new-id-0001", later, later).unwrap();
        let seen = fs::read_to_string(dir.path().join("seen")).unwrap();
        assert_eq!(seen.lines().count(), 1, "old entry should have been pruned");
        assert!(seen.contains(&id_hash("new-id-0001")));
    }

    #[test]
    fn replay_inside_window_still_rejected_at_the_edge() {
        let dir = tmp();
        consume_request_id(dir.path(), "edge-id-0001", NOW, NOW).unwrap();
        let edge = NOW + TTL_SECS + FUTURE_SKEW_SECS;
        assert_eq!(
            consume_request_id(dir.path(), "edge-id-0001", NOW, edge)
                .unwrap_err()
                .0,
            Code::SigReplay
        );
    }

    #[test]
    fn malformed_requests() {
        for raw in [
            &b""[..],
            b"not json",
            b"{}",
            br#"{"v":1,"sig":"aa","extra":1}"#,
        ] {
            let dir = tmp();
            let c = Counters::default();
            let code = run(raw, NOW, dir.path(), &c);
            assert!(
                matches!(code, Code::ReqMalformed | Code::SigMissing),
                "{code:?}"
            );
            assert_eq!(c.send.get(), 0);
            assert_eq!(c.key.get(), 0);
        }
        // Unknown extra field is rejected even if otherwise valid and signed.
        let r = request(NOW);
        let mut v: serde_json::Value = serde_json::from_slice(&signed(&r)).unwrap();
        v["extra"] = serde_json::json!(1);
        assert_rejected(&serde_json::to_vec(&v).unwrap(), NOW, Code::ReqMalformed, 0);
        // exp must equal iat + 600; whitespace-only body; bad id; bad confirm.
        let mut t = request(NOW);
        t.exp += 1;
        assert_rejected(&signed(&t), NOW, Code::ReqMalformed, 0);
        let mut t = request(NOW);
        t.body = "  \n".into();
        assert_rejected(&signed(&t), NOW, Code::ReqMalformed, 0);
        let mut t = request(NOW);
        t.id = "a b".into();
        assert_rejected(&signed(&t), NOW, Code::ReqMalformed, 0);
        let mut t = request(NOW);
        t.confirm = "AB".repeat(32);
        assert_rejected(&signed(&t), NOW, Code::ReqMalformed, 0);
        assert_rejected(
            &vec![b'x'; MAX_REQUEST_BYTES + 1],
            NOW,
            Code::ReqMalformed,
            0,
        );
    }

    #[test]
    fn other_platforms_are_not_sent_even_when_signed() {
        let mut t = request(NOW);
        t.platform = "instagram".into();
        assert_rejected(&signed(&t), NOW, Code::PlatformUnsupported, 0);
    }

    #[test]
    fn key_provider_failures_are_distinct_codes_and_block_the_send() {
        for (provided, expect) in [
            (Code::KeyNotFound, Code::KeyNotFound),
            (Code::KeyAccessDenied, Code::KeyAccessDenied),
            (Code::KeyUnavailable, Code::KeyUnavailable),
        ] {
            let dir = tmp();
            let sent = Cell::new(0);
            let code = process(
                &signed(&request(NOW)),
                NOW,
                dir.path(),
                || Err(provided),
                |_| Ok(()),
                |_| {
                    sent.set(1);
                    Ok(Delivery::Verified)
                },
            );
            assert_eq!(code, expect);
            assert_eq!(sent.get(), 0);
        }
        // A too-short key is refused.
        let dir = tmp();
        let code = process(
            &signed(&request(NOW)),
            NOW,
            dir.path(),
            || Ok(Zeroizing::new(vec![1u8; 8])),
            |_| Ok(()),
            |_| Ok(Delivery::Verified),
        );
        assert_eq!(code, Code::KeyUnavailable);
    }

    #[test]
    fn gate_denial_blocks_the_send_and_burns_the_id() {
        let dir = tmp();
        let sent = Cell::new(0);
        let raw = signed(&request(NOW));
        let code = process(
            &raw,
            NOW,
            dir.path(),
            || Ok(Zeroizing::new(KEY.to_vec())),
            |_| Err(anyhow::anyhow!("denied")),
            |_| {
                sent.set(1);
                Ok(Delivery::Verified)
            },
        );
        assert_eq!(code, Code::AllowlistDenied);
        assert_eq!(sent.get(), 0);
        let c = Counters::default();
        assert_eq!(run(&raw, NOW, dir.path(), &c), Code::SigReplay);
    }

    #[test]
    fn commit_point_guard_requires_context_and_exact_match() {
        let none =
            require_verified_send_at("r", "b", NOW, [("in", INCOMING)].into_iter()).unwrap_err();
        assert_eq!(classify_send_error(&none), Code::NoVerifiedRequest);
        assert!(!session_send_active());
        let r = request(NOW);
        let _g = ContextGuard::install(&r);
        assert!(
            require_verified_send_at(&r.room, &r.body, NOW, [("in", INCOMING)].into_iter()).is_ok()
        );
        let mismatch =
            require_verified_send_at(&r.room, "other body", NOW, [("in", INCOMING)].into_iter())
                .unwrap_err();
        assert_eq!(classify_send_error(&mismatch), Code::RequestMismatch);
        let mismatch =
            require_verified_send_at("other room", &r.body, NOW, [("in", INCOMING)].into_iter())
                .unwrap_err();
        assert_eq!(classify_send_error(&mismatch), Code::RequestMismatch);
        let late =
            require_verified_send_at(&r.room, &r.body, r.exp + 1, [("in", INCOMING)].into_iter())
                .unwrap_err();
        assert_eq!(classify_send_error(&late), Code::SigExpired);
    }

    #[test]
    fn mismatched_history_burns_the_id_without_reaching_the_write() {
        let dir = tmp();
        let raw = signed(&request(NOW));
        let code = process(
            &raw,
            NOW,
            dir.path(),
            || Ok(Zeroizing::new(KEY.to_vec())),
            |_| Ok(()),
            |r| {
                require_verified_send_at(&r.room, &r.body, NOW, [("in", "other")].into_iter())?;
                panic!("must not reach the composer")
            },
        );
        assert_eq!(code, Code::ChatHistoryMismatch);
        assert_eq!(
            run(&raw, NOW, dir.path(), &Counters::default()),
            Code::SigReplay
        );
    }

    #[test]
    fn only_original_v1_can_send_without_a_screen_check() {
        let mut r = request(NOW);
        let mut v: serde_json::Value = serde_json::from_slice(&signed(&r)).unwrap();
        v["kind"] = "telegram".into();
        assert_rejected(&serde_json::to_vec(&v).unwrap(), NOW, Code::ReqMalformed, 0);
        v["v"] = 1.into();
        v.as_object_mut().unwrap().remove("kind");
        v["history"] = serde_json::Value::Null;
        assert_rejected(&serde_json::to_vec(&v).unwrap(), NOW, Code::ReqMalformed, 0);
        v.as_object_mut().unwrap().remove("history");
        assert_rejected(&serde_json::to_vec(&v).unwrap(), NOW, Code::SigMismatch, 1);
        r.kind = "telegram".into();
        r.history.clear();
        v["sig"] = sign(&r, &KEY).into();
        let raw = serde_json::to_vec(&v).unwrap();
        let dir = tmp();
        let code = process(
            &raw,
            NOW,
            dir.path(),
            || Ok(Zeroizing::new(KEY.to_vec())),
            |_| Ok(()),
            |req| {
                assert!(!session_send_active());
                require_verified_send_at(&req.room, &req.body, NOW, std::iter::empty())?;
                Ok(Delivery::Verified)
            },
        );
        assert_eq!(code, Code::Sent);
        assert_eq!(
            run(&raw, NOW, dir.path(), &Counters::default()),
            Code::SigReplay
        );
    }

    #[test]
    fn history_is_mandatory_bounded_and_v3_only() {
        let valid: serde_json::Value = serde_json::from_slice(&signed(&request(NOW))).unwrap();
        let reject = |v: &serde_json::Value| {
            assert_rejected(&serde_json::to_vec(v).unwrap(), NOW, Code::ReqMalformed, 0)
        };
        let mut v = valid.clone();
        v.as_object_mut().unwrap().remove("history");
        reject(&v);
        v["v"] = 1.into();
        reject(&v);
        v.as_object_mut().unwrap().remove("sig");
        assert_rejected(&serde_json::to_vec(&v).unwrap(), NOW, Code::SigMissing, 0);
        let mut v = valid.clone();
        v["v"] = 1.into();
        reject(&v);
        v["v"] = 2.into();
        reject(&v);
        for history in [vec![], vec!["short"], vec![DIGEST; 6]] {
            let mut v = valid.clone();
            v["history"] = serde_json::json!(history);
            reject(&v);
        }
    }

    #[test]
    fn screen_matching_accepts_short_text_both_directions_and_new_rows() {
        assert_eq!(screen_hash("in", INCOMING), DIGEST);
        assert_eq!(
            screen_hash("in", "가 나"),
            screen_hash("in", "\u{1100}\u{1161}\r\n 나")
        );
        let a = ("in", "ㅇㅇ");
        let b = ("out", "1");
        let c = ("in", "3");
        let photo = ("in", "[사진]");
        let expected = [a, b, c].map(|(d, t)| screen_hash(d, t));
        let check = |rows: &[(&str, &str)]| screen_matches(&expected, rows.iter().copied());
        assert!(check(&[c, a, photo, b, c, a]));
        assert!(check(&[b, c, ("out", "4")]));
        assert!(check(&[c]));
        for bad in [
            vec![],
            vec![a, b],
            vec![a, c],
            vec![c, b, a],
            vec![a, ("in", "1"), c],
            vec![a, b, ("in", "34")],
        ] {
            assert!(!check(&bad));
        }
        assert!(screen_matches(&expected[..1], [a].into_iter()));
        assert!(!screen_matches(
            &expected[..1],
            [("out", "ㅇㅇ")].into_iter()
        ));
        let media = [screen_hash(photo.0, photo.1)];
        assert!(screen_matches(&media, [photo, b].into_iter()));
        assert!(!screen_matches(&media, [b].into_iter()));
        assert!(!screen_matches(
            &[expected[0].clone(), expected[0].clone()],
            [a].into_iter()
        ));
        assert!(!format!("{:?}", request(NOW)).contains(DIGEST));
    }

    #[test]
    fn signed_preview_checks_expiry_and_allowlist_before_reading() {
        let mut r = request(NOW);
        r.kind = "preview".into();
        r.body.clear();
        r.confirm.clear();
        r.history.clear();
        let dir = tmp();
        let raw = signed(&r);
        let denied = |now| {
            process_actions(
                &raw,
                now,
                dir.path(),
                || Ok(Zeroizing::new(KEY.to_vec())),
                |_| anyhow::bail!("denied"),
                |_| panic!("unauthorised preview"),
                |_| panic!("preview reached send"),
            )
            .0
        };
        assert_eq!(denied(r.exp + 1), Code::SigExpired);
        assert_eq!(denied(NOW), Code::AllowlistDenied);
        assert_eq!(denied(NOW), Code::SigReplay);
    }

    #[test]
    fn signed_history_is_read_only_and_count_is_authenticated() {
        let mut r = request(NOW);
        r.kind = "history".into();
        r.body.clear();
        r.confirm.clear();
        r.history = vec!["30".into()];
        let raw = signed(&r);
        let result = process_actions(
            &raw,
            NOW,
            tmp().path(),
            || Ok(Zeroizing::new(KEY.to_vec())),
            |_| Ok(()),
            |req| {
                assert_eq!(req.history_limit(), Some(30));
                assert!(!session_send_active());
                Ok(())
            },
            |_| panic!("history reached send"),
        );
        assert_eq!(result.0, Code::PreviewOk);
        let mut doc: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        doc["history"][0] = "31".into();
        assert_rejected(
            &serde_json::to_vec(&doc).unwrap(),
            NOW,
            Code::SigMismatch,
            1,
        );
        for count in ["0", "101", "01", "-1", ""] {
            r.history = vec![count.into()];
            assert_rejected(&signed(&r), NOW, Code::ReqMalformed, 0);
        }
        r.history = vec!["1".into()];
        r.body = "1".into();
        assert_rejected(&signed(&r), NOW, Code::ReqMalformed, 0);
    }

    #[test]
    fn signed_preview_is_read_only_replay_protected_and_cannot_become_a_send() {
        let mut r = request(NOW);
        r.kind = "preview".into();
        r.body.clear();
        r.confirm.clear();
        r.history.clear();
        let dir = tmp();
        let raw = signed(&r);
        let preview = || {
            process_actions(
                &raw,
                NOW,
                dir.path(),
                || Ok(Zeroizing::new(KEY.to_vec())),
                |_| Ok(()),
                |req| {
                    let err = require_verified_send_at(&req.room, "", NOW, std::iter::empty())
                        .unwrap_err();
                    assert_eq!(classify_send_error(&err), Code::NoVerifiedRequest);
                    Ok(())
                },
                |_| panic!("preview reached send"),
            )
        };
        assert_eq!(preview().0, Code::PreviewOk);
        assert_eq!(preview().0, Code::SigReplay);
        assert_rejected(
            &wire(&request(NOW), Some(&sign(&r, &KEY))),
            NOW,
            Code::SigMismatch,
            1,
        );
        r.kind = "send".into();
        assert_rejected(&signed(&r), NOW, Code::ReqMalformed, 0);
        let mut t = request(NOW);
        t.kind = "preview".into();
        assert_rejected(&signed(&t), NOW, Code::ReqMalformed, 0);
    }

    #[test]
    fn signed_group_list_cannot_install_send_authorization() {
        let mut r = request(NOW);
        r.kind = "group-list".into();
        r.room = "12345".into();
        r.body.clear();
        r.confirm.clear();
        r.history = vec![DIGEST.into(); 3];
        let dir = tmp();
        let raw = signed(&r);
        let run = || {
            process_actions(
                &raw,
                NOW,
                dir.path(),
                || Ok(Zeroizing::new(KEY.to_vec())),
                |_| Ok(()),
                |req| {
                    assert_eq!(req.group_list(), Some(r.history.as_slice()));
                    let err = require_verified_send_at(&req.room, "", NOW, std::iter::empty())
                        .unwrap_err();
                    assert_eq!(classify_send_error(&err), Code::NoVerifiedRequest);
                    Ok(())
                },
                |_| panic!("group preview reached send"),
            )
        };
        assert_eq!(run().0, Code::PreviewOk);
        assert_eq!(run().0, Code::SigReplay);
        let sig = sign(&r, &KEY);
        r.history[1] = "11".repeat(32);
        assert_rejected(&wire(&r, Some(&sig)), NOW, Code::SigMismatch, 1);
        r.body = CANARY_BODY.into();
        assert_rejected(&signed(&r), NOW, Code::ReqMalformed, 0);
        r.body.clear();
        r.history.pop();
        assert_rejected(&signed(&r), NOW, Code::ReqMalformed, 0);
    }

    #[test]
    fn chosen_group_needs_a_new_preview_and_verified_screen() {
        let mut r = request(NOW);
        r.kind = "group-send".into();
        assert_eq!(
            run(&signed(&r), NOW, tmp().path(), &Counters::default()),
            Code::Sent
        );
        r.history = vec!["11".repeat(32)];
        assert_eq!(
            run(&signed(&r), NOW, tmp().path(), &Counters::default()),
            Code::ChatHistoryMismatch
        );
        r.kind = "group-chosen".into();
        assert_rejected(&signed(&r), NOW, Code::ReqMalformed, 0);
        r.body.clear();
        r.confirm.clear();
        r.history.clear();
        let result = process_actions(
            &signed(&r),
            NOW,
            tmp().path(),
            || Ok(Zeroizing::new(KEY.to_vec())),
            |_| Ok(()),
            |req| {
                assert!(req.group_list().is_none());
                Ok(())
            },
            |_| panic!("chosen preview reached send"),
        );
        assert_eq!(result.0, Code::PreviewOk);
        r.room = "12345".into();
        r.kind = "group-list".into();
        assert!(parse(&signed(&r)).is_ok());
        r.kind = "group-preview".into();
        r.history = vec![DIGEST.into(); 4];
        assert_rejected(&signed(&r), NOW, Code::ReqMalformed, 0);
    }

    #[test]
    fn photo_commit_point_is_never_authorised() {
        let r = request(NOW);
        let _g = ContextGuard::install(&r);
        let e = require_verified_photo().unwrap_err();
        assert_eq!(classify_send_error(&e), Code::PhotoUnsupported);
    }

    #[test]
    fn send_errors_are_classified_without_exposing_text() {
        let cases = [
            (
                "KakaoTalk is not running (or `x` not found) — open it",
                Code::KakaoNotRunning,
            ),
            (
                "Accessibility permission is not granted to this terminal app.",
                Code::AxNotTrusted,
            ),
            (
                "chat 'X' not found in visible/loaded chat list",
                Code::ChatNotFound,
            ),
            (
                "chat name 'X' matches 2 chats in the visible list — ambiguous, refusing to guess",
                Code::ChatAmbiguous,
            ),
            ("something else entirely", Code::AxFailed),
            (
                "a process named KakaoTalk is running, but its bundle signing identity is not com.x/Y; refusing AX access",
                Code::KakaoIdentityRejected,
            ),
            (
                "multiple authentic KakaoTalk processes are running; refusing to choose an AX target",
                Code::KakaoIdentityRejected,
            ),
            (
                "KakaoTalk's main chat-list window is minimized. Restoring it automatically risks stealing your foreground focus",
                Code::MainWindowMinimized,
            ),
            (
                "could not find KakaoTalk's main chat-list window. Make sure it's open, not minimized",
                Code::MainWindowMissing,
            ),
            (
                "could not find chat list table in KakaoTalk's AX tree",
                Code::ChatListMissing,
            ),
            (
                "KakaoTalk AX snapshot exceeded its safety budget (1 nodes in 1.0s; limits: depth 128, nodes 20000, time 30s); refusing incomplete UI data.",
                Code::AxSnapshotBudget,
            ),
            (
                "chat name 'X' matches 2 open windows exactly — ambiguous, refusing to guess",
                Code::ChatAmbiguous,
            ),
            (
                "exact chat window 'X' did not open with a readable composer in time",
                Code::ComposerNotReady,
            ),
            (
                "could not read the exact target's composer before commit; refusing to type blindly",
                Code::ComposerUnreadable,
            ),
            (
                "the exact target's composer already contains a draft; refusing to overwrite or append to it",
                Code::ComposerHasDraft,
            ),
            (
                "exact target composer is not AX-focusable; refusing synthetic key delivery",
                Code::FocusFailed,
            ),
            (
                "could not focus exact target composer: AXError",
                Code::FocusFailed,
            ),
            (
                "could not verify focus on exact target composer immediately before commit; refusing synthetic key delivery",
                Code::FocusFailed,
            ),
            (
                "could not focus exact target window before composer write: could not make KakaoTalk frontmost: AXError",
                Code::FocusFailed,
            ),
            (
                "could not raise exact target window: AXError",
                Code::FocusFailed,
            ),
            (
                "could not verify exact KakaoTalk target window focus",
                Code::FocusFailed,
            ),
            (
                "could not set the exact target composer: AXError",
                Code::ComposerWriteFailed,
            ),
            (
                "could not verify the exact message in the target composer; Return was not pressed",
                Code::ComposerVerifyFailed,
            ),
            (
                "the exact target composer changed before commit; Return was not pressed",
                Code::ComposerVerifyFailed,
            ),
            (
                "exact chat selected from KakaoTalk's Window menu did not become AX-visible",
                Code::ChatOpenFailed,
            ),
            (
                "failed to open exact chat row with AXPress: AXError",
                Code::ChatOpenFailed,
            ),
            (
                "the exact selected KakaoTalk chat row exposes no element-scoped open action, and the hit-tested double-click fallback failed: x",
                Code::ChatOpenFailed,
            ),
        ];
        for (text, expect) in cases {
            assert_eq!(
                classify_send_error(&anyhow::anyhow!(text.to_string())),
                expect
            );
        }
    }

    #[test]
    fn match_counts_classify_exact_duplicate_and_missing_without_titles() {
        let app: Vec<String> = [
            "room-canary-A",
            "room-canary-B",
            "room-canary-B",
            "only-in-app",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let given: Vec<String> = ["room-canary-A", "room-canary-B", "room-canary-C"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let c = count_matches(&app, &given);
        assert_eq!(
            c,
            MatchCounts {
                given: 3,
                exact: 1,
                dup: 1,
                missing: 1,
                app_rows: 4,
                app_only: 1
            }
        );
        let line = format_counts(&c);
        assert_eq!(
            line,
            "MATCH_COUNTS given=3 exact=1 dup=1 missing=1 app_rows=4 app_only=1"
        );
        assert!(
            !line.contains("canary"),
            "title text leaked into the output line"
        );
        // Exact bytes only: no trimming or case folding.
        let c2 = count_matches(
            &["Room".to_string()],
            &["room".to_string(), "Room ".to_string()],
        );
        assert_eq!((c2.exact, c2.missing, c2.app_only), (0, 2, 1));
    }

    #[test]
    fn parse_titles_accepts_json_lines_dedupes_and_rejects_bad_input_without_text() {
        let ok = parse_titles("\"a\"\n\n\"b\"\n\"a\"\n\"\"\n".as_bytes()).unwrap();
        assert_eq!(ok, vec!["a".to_string(), "b".to_string()]);
        let unicode = parse_titles("\"\\uac00\\ub098\"\n".as_bytes()).unwrap();
        assert_eq!(unicode, vec!["\u{ac00}\u{b098}".to_string()]);
        for bad in [
            &b""[..],
            b"not json\n",
            b"1\n",
            b"[\"a\"]\n",
            b"\"\"\n",
            &[0xff, 0xfe][..],
        ] {
            assert_eq!(parse_titles(bad).unwrap_err(), Code::ReqMalformed);
        }
        let many: String = (0..=MAX_MATCH_TITLES)
            .map(|i| format!("\"t{i}\"\n"))
            .collect();
        assert_eq!(
            parse_titles(many.as_bytes()).unwrap_err(),
            Code::ReqMalformed
        );
        let at_cap: String = (0..MAX_MATCH_TITLES)
            .map(|i| format!("\"t{i}\"\n"))
            .collect();
        assert_eq!(
            parse_titles(at_cap.as_bytes()).unwrap().len(),
            MAX_MATCH_TITLES
        );
    }

    #[test]
    fn code_names_are_unique_upper_snake_and_exit_codes_distinct() {
        let all = [
            Code::Sent,
            Code::ProbeOk,
            Code::PreviewOk,
            Code::ChatHistoryMissing,
            Code::AxTrusted,
            Code::ReqMalformed,
            Code::PlatformUnsupported,
            Code::SigMissing,
            Code::SigMismatch,
            Code::SigExpired,
            Code::SigNotYetValid,
            Code::SigReplay,
            Code::KeyNotFound,
            Code::KeyAccessDenied,
            Code::KeyUnavailable,
            Code::LedgerError,
            Code::NoVerifiedRequest,
            Code::RequestMismatch,
            Code::PhotoUnsupported,
            Code::AllowlistDenied,
            Code::SendUncertain,
            Code::ChatNotFound,
            Code::ChatAmbiguous,
            Code::ChatHistoryMismatch,
            Code::KakaoNotRunning,
            Code::AxNotTrusted,
            Code::AxFailed,
            Code::KakaoIdentityRejected,
            Code::MainWindowMinimized,
            Code::MainWindowMissing,
            Code::ChatListMissing,
            Code::AxSnapshotBudget,
            Code::ChatOpenFailed,
            Code::ComposerNotReady,
            Code::ComposerUnreadable,
            Code::ComposerHasDraft,
            Code::FocusFailed,
            Code::ComposerWriteFailed,
            Code::ComposerVerifyFailed,
        ];
        let mut names = std::collections::HashSet::new();
        let mut exits = std::collections::HashSet::new();
        for c in all {
            assert!(c
                .as_str()
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b == b'_'));
            assert!(names.insert(c.as_str()));
            // Success-like codes share exit status 0; every failure has its own.
            if c.exit_code() != 0 {
                assert!(exits.insert(c.exit_code()));
            }
        }
        for ok in [Code::Sent, Code::PreviewOk, Code::ProbeOk, Code::AxTrusted] {
            assert_eq!(ok.exit_code(), 0);
        }
    }

    // --- plan 090 CAP-1: reason tokens -------------------------------------------------

    /// The plan's table, written out by hand (needle, token) — the enums are checked
    /// against it, not against themselves.
    const PLAN_OPEN_TABLE: &[(&str, &str)] = &[
        ("did not become AX-visible", "WHY_NOT_AX_VISIBLE"),
        ("failed to select chat row", "WHY_ROW_SELECT_FAILED"),
        (
            "failed to verify selected chat row",
            "WHY_ROW_VERIFY_FAILED",
        ),
        (
            "selected chat row could not be read back",
            "WHY_ROW_VERIFY_FAILED",
        ),
        ("selected chat row did not match", "WHY_ROW_VERIFY_FAILED"),
        ("failed to open exact chat row", "WHY_ROW_OPEN_FAILED"),
        (
            "failed to confirm the exact selected chat row",
            "WHY_ROW_VERIFY_FAILED",
        ),
        ("double-click fallback failed", "WHY_DOUBLE_CLICK_FAILED"),
        ("could not bring KakaoTalk to the front", "WHY_FRONT_FAILED"),
        ("KakaoTalk did not become frontmost", "WHY_NOT_FRONTMOST"),
    ];
    const PLAN_UNCERTAIN_TOKENS: [&str; 4] = [
        "WHY_RETURN_FAILED",
        "WHY_TABLE_READ_FAILED",
        "WHY_WINDOW_AMBIGUOUS",
        "WHY_NO_BUBBLE",
    ];

    #[test]
    fn why_enums_are_exactly_the_plan_table() {
        let mut from_enums: Vec<&str> = OpenWhy::ALL.iter().map(|w| w.token()).collect();
        from_enums.extend(UncertainWhy::ALL.iter().map(|w| w.token()));
        assert_eq!(from_enums.len(), 11, "the plan allows exactly 11 tokens");

        let mut from_plan: Vec<&str> = PLAN_OPEN_TABLE.iter().map(|(_, t)| *t).collect();
        from_plan.sort();
        from_plan.dedup();
        assert_eq!(from_plan.len(), 7, "seven open-failure tokens");
        from_plan.extend(PLAN_UNCERTAIN_TOKENS);

        let mut a = from_enums.clone();
        let mut b = from_plan.clone();
        a.sort();
        b.sort();
        assert_eq!(a, b);

        let mut seen = std::collections::HashSet::new();
        for t in &from_enums {
            assert!(t.starts_with("WHY_") && t.len() <= 40, "{t}");
            assert!(
                t.bytes()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_'),
                "{t}"
            );
            assert!(seen.insert(*t), "duplicate token {t}");
            // Never collides with a result code, so the code line stays unambiguous.
            assert!(!ALL_CODES.iter().any(|c| c.as_str() == *t));
        }
    }

    const ALL_CODES: &[Code] = &[
        Code::Sent,
        Code::ProbeOk,
        Code::PreviewOk,
        Code::ChatHistoryMissing,
        Code::AxTrusted,
        Code::ReqMalformed,
        Code::PlatformUnsupported,
        Code::SigMissing,
        Code::SigMismatch,
        Code::SigExpired,
        Code::SigNotYetValid,
        Code::SigReplay,
        Code::KeyNotFound,
        Code::KeyAccessDenied,
        Code::KeyUnavailable,
        Code::LedgerError,
        Code::NoVerifiedRequest,
        Code::RequestMismatch,
        Code::PhotoUnsupported,
        Code::AllowlistDenied,
        Code::SendUncertain,
        Code::ChatNotFound,
        Code::ChatAmbiguous,
        Code::ChatHistoryMismatch,
        Code::KakaoNotRunning,
        Code::AxNotTrusted,
        Code::AxFailed,
        Code::KakaoIdentityRejected,
        Code::MainWindowMinimized,
        Code::MainWindowMissing,
        Code::ChatListMissing,
        Code::AxSnapshotBudget,
        Code::ChatOpenFailed,
        Code::ComposerNotReady,
        Code::ComposerUnreadable,
        Code::ComposerHasDraft,
        Code::FocusFailed,
        Code::ComposerWriteFailed,
        Code::ComposerVerifyFailed,
    ];

    #[test]
    fn every_open_needle_maps_to_its_token_without_the_room_name() {
        for (needle, token) in PLAN_OPEN_TABLE {
            // The text embeds a room name the way the upstream messages do.
            let err = anyhow::anyhow!("'{CANARY_ROOM}': {needle} (AXError -25204)");
            let (code, why) = classify_send_error_why(&err);
            assert_eq!(code, Code::ChatOpenFailed, "{needle}");
            assert_eq!(code, classify_send_error(&err), "code must not change");
            assert_eq!(why.map(|w| w.token()), Some(*token), "{needle}");
            let out = render_result(code, why);
            assert_eq!(out, format!("{token}\nCHAT_OPEN_FAILED\n"), "{needle}");
            assert!(!out.contains("canary") && !out.contains("AXError"));
        }
    }

    /// The outer phrase `open_chat_row` (ax_send.rs, macOS-only so not importable here)
    /// wraps around whatever `double_click_verified_row` returns — copied by hand.
    const DOUBLE_CLICK_WRAP: &str = "the exact selected KakaoTalk chat row exposes no element-scoped open action, and the hit-tested double-click fallback failed: ";

    #[test]
    fn fronting_causes_inside_the_double_click_wrap_get_their_own_token() {
        // The real shape: wrapper + inner cause. The inner fronting phrases are raised
        // only inside `double_click_verified_row`, so they only ever arrive wrapped.
        let cases = [
            (
                "could not bring KakaoTalk to the front: AXError -25204",
                "WHY_FRONT_FAILED",
            ),
            ("KakaoTalk did not become frontmost", "WHY_NOT_FRONTMOST"),
        ];
        for (inner, token) in cases {
            let err = anyhow::anyhow!("{DOUBLE_CLICK_WRAP}{inner}");
            let (code, why) = classify_send_error_why(&err);
            assert_eq!(code, Code::ChatOpenFailed, "{inner}");
            assert_eq!(why.map(|w| w.token()), Some(token), "{inner}");
            assert_eq!(
                render_result(code, why),
                format!("{token}\nCHAT_OPEN_FAILED\n"),
                "{inner}"
            );
        }
    }

    #[test]
    fn double_click_failures_that_are_not_fronting_stay_double_click() {
        // Every other message `double_click_verified_row` can return (ax_send.rs):
        // the row-reachability check and the mouse-event creation.
        let inners = [
            "chat row is off-screen or covered at its center; scroll it into view and retry",
            "chat row has no readable frame",
            "chat row has an empty frame",
            "failed to create CGEventSource",
            "failed to create mouse CGEvent",
        ];
        for inner in inners {
            let err = anyhow::anyhow!("{DOUBLE_CLICK_WRAP}{inner}");
            let (code, why) = classify_send_error_why(&err);
            assert_eq!(code, Code::ChatOpenFailed, "{inner}");
            assert_eq!(
                why.map(|w| w.token()),
                Some("WHY_DOUBLE_CLICK_FAILED"),
                "{inner}"
            );
        }
    }

    #[test]
    fn first_listed_open_needle_wins_when_several_match() {
        // Order of `OPEN_WHY_RULES`: the `classify_send_error` needles, except that the
        // two fronting phrases (inner causes) come before the double-click wrapper.
        let err = anyhow::anyhow!("failed to open exact chat row; also failed to select chat row");
        assert_eq!(
            classify_send_error_why(&err).1,
            Some(Why::Open(OpenWhy::RowSelectFailed))
        );
        let err = anyhow::anyhow!("KakaoTalk did not become frontmost; did not become AX-visible");
        assert_eq!(
            classify_send_error_why(&err).1,
            Some(Why::Open(OpenWhy::NotAxVisible))
        );
        let err = anyhow::anyhow!(
            "double-click fallback failed; failed to confirm the exact selected chat row"
        );
        assert_eq!(
            classify_send_error_why(&err).1,
            Some(Why::Open(OpenWhy::RowVerifyFailed))
        );
        // Inner cause before the wrapper that names it.
        let err =
            anyhow::anyhow!("double-click fallback failed: KakaoTalk did not become frontmost");
        assert_eq!(
            classify_send_error_why(&err).1,
            Some(Why::Open(OpenWhy::NotFrontmost))
        );
    }

    #[test]
    fn open_why_table_needles_all_classify_as_chat_open_failed() {
        // Drift guard: a needle here that `classify_send_error` no longer files under
        // `ChatOpenFailed` would silently stop producing a token.
        for (needle, _) in PLAN_OPEN_TABLE {
            assert_eq!(
                classify_send_error(&anyhow::anyhow!(needle.to_string())),
                Code::ChatOpenFailed,
                "{needle}"
            );
        }
        // Same needle set and same token per needle as the plan table. Order is not
        // compared 1:1 any more — see the next test for the one ordering rule.
        assert_eq!(OPEN_WHY_RULES.len(), PLAN_OPEN_TABLE.len());
        for (needle, token) in PLAN_OPEN_TABLE {
            let hits: Vec<_> = OPEN_WHY_RULES.iter().filter(|(n, _)| n == needle).collect();
            assert_eq!(hits.len(), 1, "{needle} must be listed exactly once");
            assert_eq!(hits[0].1.token(), *token, "{needle}");
        }
    }

    #[test]
    fn inner_causes_are_listed_before_the_phrase_that_wraps_them() {
        let pos = |needle: &str| {
            OPEN_WHY_RULES
                .iter()
                .position(|(n, _)| *n == needle)
                .unwrap_or_else(|| panic!("{needle} missing"))
        };
        let wrap = pos("double-click fallback failed");
        assert!(pos("could not bring KakaoTalk to the front") < wrap);
        assert!(pos("KakaoTalk did not become frontmost") < wrap);
    }

    #[test]
    fn other_error_codes_get_no_reason_and_keep_their_code() {
        let texts = [
            "KakaoTalk is not running",
            "chat 'x' not found in visible/loaded chat list",
            "exact chat window 'x' did not open with a readable composer in time",
            "could not set the exact target composer: AXError",
            "some unclassified failure mentioning the room",
        ];
        for text in texts {
            let err = anyhow::anyhow!(text.to_string());
            let (code, why) = classify_send_error_why(&err);
            assert_eq!(code, classify_send_error(&err), "{text}");
            assert_eq!(why, None, "{text}");
            assert_eq!(render_result(code, why), format!("{}\n", code.as_str()));
        }
        let signed_err = anyhow::Error::new(SignedError(Code::NoVerifiedRequest));
        assert_eq!(
            classify_send_error_why(&signed_err),
            (Code::NoVerifiedRequest, None)
        );
        // A ChatOpenFailed with no recognizable needle cannot happen via the rules, but
        // an unknown text never invents a token.
        assert_eq!(classify_open_why(&anyhow::anyhow!("something else")), None);
    }

    #[test]
    fn uncertain_delivery_carries_its_reason_before_the_code_line() {
        for why in UncertainWhy::ALL {
            let dir = tmp();
            let (code, got) = process_why(
                &signed(&request(NOW)),
                NOW,
                dir.path(),
                || Ok(Zeroizing::new(KEY.to_vec())),
                |_| Ok(()),
                |_| Ok(Delivery::Uncertain(why)),
            );
            assert_eq!(code, Code::SendUncertain);
            assert_eq!(code.exit_code(), 40);
            assert_eq!(got, Some(Why::Uncertain(why)));
            let out = render_result(code, got);
            assert_eq!(out, format!("{}\nSEND_UNCERTAIN\n", why.token()));
            assert_eq!(out.lines().last(), Some("SEND_UNCERTAIN"));

            // `process` (the old entry point) still returns the same code.
            let dir = tmp();
            let plain = process(
                &signed(&request(NOW)),
                NOW,
                dir.path(),
                || Ok(Zeroizing::new(KEY.to_vec())),
                |_| Ok(()),
                |_| Ok(Delivery::Uncertain(why)),
            );
            assert_eq!(plain, Code::SendUncertain);
        }
    }

    #[test]
    fn open_failure_through_process_prints_reason_then_code_with_unchanged_exit() {
        let dir = tmp();
        let (code, why) = process_why(
            &signed(&request(NOW)),
            NOW,
            dir.path(),
            || Ok(Zeroizing::new(KEY.to_vec())),
            |_| Ok(()),
            |r| Err(anyhow::anyhow!("'{}': failed to select chat row", r.room)),
        );
        assert_eq!(code, Code::ChatOpenFailed);
        assert_eq!(code.exit_code(), 51);
        let out = render_result(code, why);
        assert_eq!(out, "WHY_ROW_SELECT_FAILED\nCHAT_OPEN_FAILED\n");
        assert!(!out.contains("canary"));
    }

    #[test]
    fn reason_line_appears_only_before_its_own_result_code() {
        let whys: Vec<Why> = OpenWhy::ALL
            .iter()
            .map(|w| Why::Open(*w))
            .chain(UncertainWhy::ALL.iter().map(|w| Why::Uncertain(*w)))
            .collect();
        for code in ALL_CODES.iter().copied() {
            // No reason: the code line alone, exactly as before this change.
            assert_eq!(render_result(code, None), format!("{}\n", code.as_str()));
            for why in &whys {
                let out = render_result(code, Some(*why));
                if why.code() == code {
                    assert!(code == Code::ChatOpenFailed || code == Code::SendUncertain);
                    assert_eq!(out.lines().count(), 2);
                    assert_eq!(out.lines().next(), Some(why.token()));
                } else {
                    assert_eq!(out, format!("{}\n", code.as_str()), "{code:?} {why:?}");
                }
                assert_eq!(out.lines().last(), Some(code.as_str()));
            }
        }
        // Only these two codes can carry a reason.
        for why in &whys {
            assert!(matches!(
                why.code(),
                Code::ChatOpenFailed | Code::SendUncertain
            ));
        }
    }

    #[test]
    fn pre_rejections_and_sent_print_the_code_line_alone() {
        let r = request(NOW);
        let cases: Vec<(Vec<u8>, i64, Code)> = vec![
            (wire(&r, None), NOW, Code::SigMissing),
            (signed(&r), NOW + TTL_SECS + 1, Code::SigExpired),
            (signed(&r), NOW - FUTURE_SKEW_SECS - 1, Code::SigNotYetValid),
            (
                wire(&r, Some(&sign(&r, &[9u8; 32]))),
                NOW,
                Code::SigMismatch,
            ),
        ];
        for (raw, now, expect) in cases {
            let dir = tmp();
            let c = Counters::default();
            let (code, why) = process_why(
                &raw,
                now,
                dir.path(),
                || Ok(Zeroizing::new(KEY.to_vec())),
                |_| {
                    c.gate.set(c.gate.get() + 1);
                    Ok(())
                },
                |_| {
                    c.send.set(c.send.get() + 1);
                    Ok(Delivery::Verified)
                },
            );
            assert_eq!(code, expect);
            assert_eq!(why, None);
            assert_eq!(render_result(code, why), format!("{}\n", expect.as_str()));
            assert_eq!((c.gate.get(), c.send.get()), (0, 0));
        }
        let dir = tmp();
        let (code, why) = process_why(
            &signed(&request(NOW)),
            NOW,
            dir.path(),
            || Ok(Zeroizing::new(KEY.to_vec())),
            |_| Ok(()),
            |_| Ok(Delivery::Verified),
        );
        assert_eq!((code, why), (Code::Sent, None));
        assert_eq!(render_result(code, why), "SENT\n");
    }
}
