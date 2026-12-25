//! GlassConnect protocol v1 — see PROTOCOL.md at the repo root. This crate is
//! the shared wire spec implementation: framing, crypto handshake/session,
//! pairing code, message types, trusted-device store, path-traversal guard
//! and file chunking/reassembly. Android must match `docs/test-vectors.json`.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::{Component, Path, PathBuf};
use x25519_dalek::{PublicKey, StaticSecret};

pub const DEFAULT_PORT: u16 = 1717;
pub const MULTICAST_ADDR: &str = "239.255.42.99";
pub const MAX_FRAME: usize = 64 * 1024 * 1024;
pub const FILE_CHUNK: usize = 256 * 1024;
pub const HKDF_INFO: &[u8] = b"glassconnect-v1";

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Json(serde_json::Error),
    FrameTooLarge(usize),
    BadBase64,
    BadKey,
    Crypto,
    Protocol(String),
    PathTraversal,
    HashMismatch,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "io: {e}"),
            Error::Json(e) => write!(f, "json: {e}"),
            Error::FrameTooLarge(n) => write!(f, "frame too large: {n} bytes"),
            Error::BadBase64 => write!(f, "invalid base64"),
            Error::BadKey => write!(f, "invalid key material"),
            Error::Crypto => write!(f, "decryption/authentication failed"),
            Error::Protocol(m) => write!(f, "protocol: {m}"),
            Error::PathTraversal => write!(f, "path escapes shared folder"),
            Error::HashMismatch => write!(f, "sha256 mismatch"),
        }
    }
}
impl std::error::Error for Error {}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self { Error::Io(e) }
}
impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self { Error::Json(e) }
}
pub type Result<T> = std::result::Result<T, Error>;

pub fn b64(data: &[u8]) -> String { B64.encode(data) }
pub fn unb64(s: &str) -> Result<Vec<u8>> { B64.decode(s).map_err(|_| Error::BadBase64) }
pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------- identity
#[derive(Clone)]
pub struct Identity {
    secret: StaticSecret,
}
impl Identity {
    pub fn generate() -> Self {
        Self { secret: StaticSecret::random_from_rng(rand::rngs::OsRng) }
    }
    pub fn from_secret_bytes(bytes: [u8; 32]) -> Self {
        Self { secret: StaticSecret::from(bytes) }
    }
    pub fn secret_bytes(&self) -> [u8; 32] { self.secret.to_bytes() }
    pub fn public_bytes(&self) -> [u8; 32] { PublicKey::from(&self.secret).to_bytes() }
    pub fn public_b64(&self) -> String { b64(&self.public_bytes()) }
    fn shared(&self, peer_pub: &[u8; 32]) -> [u8; 32] {
        *self.secret.diffie_hellman(&PublicKey::from(*peer_pub)).as_bytes()
    }
}

/// HKDF-SHA256(shared, salt = nonce_init || nonce_resp, info) -> 32-byte key.
pub fn derive_session_key(shared: &[u8; 32], nonce_init: &[u8], nonce_resp: &[u8]) -> [u8; 32] {
    let mut salt = Vec::with_capacity(nonce_init.len() + nonce_resp.len());
    salt.extend_from_slice(nonce_init);
    salt.extend_from_slice(nonce_resp);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared);
    let mut key = [0u8; 32];
    hk.expand(HKDF_INFO, &mut key).expect("32-byte HKDF output");
    key
}

/// 6-digit pairing code shown on both devices.
pub fn pairing_code(session_key: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(session_key);
    h.update(b"pair-code");
    let d = h.finalize();
    let v = u32::from_be_bytes([d[0], d[1], d[2], d[3]]) % 1_000_000;
    format!("{v:06}")
}

// ---------------------------------------------------------------- framing
pub fn write_frame(w: &mut impl Write, payload: &[u8]) -> Result<()> {
    if payload.len() > MAX_FRAME {
        return Err(Error::FrameTooLarge(payload.len()));
    }
    w.write_all(&(payload.len() as u32).to_be_bytes())?;
    w.write_all(payload)?;
    w.flush()?;
    Ok(())
}
pub fn read_frame(r: &mut impl Read) -> Result<Vec<u8>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let n = u32::from_be_bytes(len) as usize;
    if n > MAX_FRAME {
        return Err(Error::FrameTooLarge(n));
    }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

// ---------------------------------------------------------------- session
/// One direction of the encrypted session. Nonce = direction tag (4-byte BE,
/// 0 = initiator->responder, 1 = reverse) || 8-byte BE counter from 0.
/// How far ahead of the smallest unseen counter a frame may be and still be
/// accepted. Senders encrypt and write from several threads (Android
/// `Conn.sendMsg` encrypts and writes as two steps), so frames can arrive
/// reordered by a few positions; the nonce on the wire carries the counter,
/// so a receiver can decrypt them out of order instead of dying. The window
/// bounds the replay bookkeeping.
pub const REORDER_WINDOW: u64 = 1024;

#[derive(Clone)]
pub struct CryptoHalf {
    key: [u8; 32],
    direction: u32,
    /// Send side: next counter to encrypt with. Receive side: unused mirror
    /// kept in step with `floor` for diagnostics.
    counter: u64,
    /// Receive side: smallest counter not yet seen. Anything below it is a
    /// replay (or hopelessly late) and is rejected.
    floor: u64,
    /// Receive side: counters above `floor` already seen (arrived early).
    seen_ahead: std::collections::BTreeSet<u64>,
}
impl CryptoHalf {
    pub fn new(key: [u8; 32], direction: u32) -> Self {
        Self { key, direction, counter: 0, floor: 0, seen_ahead: Default::default() }
    }
    /// Next send counter (send half) / smallest unseen counter (recv half).
    pub fn counter(&self) -> u64 { self.counter }
    fn nonce_for(&self, counter: u64) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[..4].copy_from_slice(&self.direction.to_be_bytes());
        n[4..].copy_from_slice(&counter.to_be_bytes());
        n
    }
    fn nonce(&self) -> [u8; 12] { self.nonce_for(self.counter) }
    /// Returns wire payload: nonce(12) || ciphertext.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let cipher = ChaCha20Poly1305::new((&self.key).into());
        let nonce = self.nonce();
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext)
            .map_err(|_| Error::Crypto)?;
        self.counter += 1;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ct);
        Ok(out)
    }
    /// Decrypt one wire frame. Tolerates reordering and gaps within
    /// REORDER_WINDOW (a dropped or reordered frame must not kill the
    /// session — that was the v0.2.1 pairing-loop bug: one out-of-order
    /// frame disconnected the peer, which reconnected and repeated).
    /// Replays, wrong-direction frames, frames beyond the window and
    /// authentication failures are still rejected, and a failed frame does
    /// NOT consume its counter, so the genuine frame can still arrive.
    pub fn decrypt(&mut self, wire: &[u8]) -> Result<Vec<u8>> {
        if wire.len() < 12 {
            return Err(Error::Crypto);
        }
        let (nonce, ct) = wire.split_at(12);
        if nonce[..4] != self.direction.to_be_bytes() {
            return Err(Error::Crypto);
        }
        let counter = u64::from_be_bytes(nonce[4..].try_into().unwrap());
        if counter < self.floor
            || counter > self.floor.saturating_add(REORDER_WINDOW)
            || self.seen_ahead.contains(&counter)
        {
            return Err(Error::Crypto);
        }
        let cipher = ChaCha20Poly1305::new((&self.key).into());
        let pt = cipher
            .decrypt(Nonce::from_slice(nonce), ct)
            .map_err(|_| Error::Crypto)?;
        // Authenticated: mark seen and advance the floor over any
        // contiguous run that arrived early.
        if counter == self.floor {
            self.floor += 1;
            while self.seen_ahead.remove(&self.floor) {
                self.floor += 1;
            }
        } else {
            self.seen_ahead.insert(counter);
        }
        self.counter = self.floor;
        Ok(pt)
    }
}

#[derive(Clone)]
pub struct Session {
    pub send: CryptoHalf,
    pub recv: CryptoHalf,
    pub session_key: [u8; 32],
    pub pairing_code: String,
    pub peer: Hello,
    pub is_initiator: bool,
}
impl Session {
    pub fn send_msg(&mut self, stream: &mut TcpStream, msg: &Message) -> Result<()> {
        let plain = serde_json::to_vec(msg)?;
        let wire = self.send.encrypt(&plain)?;
        write_frame(stream, &wire)
    }
    pub fn recv_msg(&mut self, stream: &mut TcpStream) -> Result<Message> {
        let wire = read_frame(stream)?;
        let plain = self.recv.decrypt(&wire)?;
        Ok(serde_json::from_slice(&plain)?)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Hello {
    #[serde(rename = "type")]
    pub kind: String, // "hello" | "hello_ack"
    pub id: String,
    pub name: String,
    pub device_type: String, // "phone" | "desktop"
    pub pubkey: String,
    pub nonce: String,
    #[serde(default)]
    pub pairing: bool,
}

fn make_hello(kind: &str, id: &str, name: &str, device_type: &str, ident: &Identity, nonce: &[u8; 16], pairing: bool) -> Hello {
    Hello {
        kind: kind.into(),
        id: id.into(),
        name: name.into(),
        device_type: device_type.into(),
        pubkey: ident.public_b64(),
        nonce: b64(nonce),
        pairing,
    }
}

fn finish(ident: &Identity, peer: Hello, my_nonce: &[u8; 16], is_initiator: bool) -> Result<Session> {
    let peer_pub_vec = unb64(&peer.pubkey)?;
    let peer_pub: [u8; 32] = peer_pub_vec.try_into().map_err(|_| Error::BadKey)?;
    let peer_nonce = unb64(&peer.nonce)?;
    if peer_nonce.len() != 16 {
        return Err(Error::Protocol("peer nonce must be 16 bytes".into()));
    }
    let shared = ident.shared(&peer_pub);
    let (n_init, n_resp): (&[u8], &[u8]) = if is_initiator {
        (my_nonce, &peer_nonce)
    } else {
        (&peer_nonce, my_nonce)
    };
    let key = derive_session_key(&shared, n_init, n_resp);
    let (send_dir, recv_dir) = if is_initiator { (0, 1) } else { (1, 0) };
    Ok(Session {
        send: CryptoHalf::new(key, send_dir),
        recv: CryptoHalf::new(key, recv_dir),
        session_key: key,
        pairing_code: pairing_code(&key),
        peer,
        is_initiator,
    })
}

pub fn handshake_initiator(
    stream: &mut TcpStream,
    ident: &Identity,
    id: &str,
    name: &str,
    device_type: &str,
    pairing: bool,
) -> Result<Session> {
    let nonce: [u8; 16] = rand::random();
    let hello = make_hello("hello", id, name, device_type, ident, &nonce, pairing);
    write_frame(stream, &serde_json::to_vec(&hello)?)?;
    let ack: Hello = serde_json::from_slice(&read_frame(stream)?)?;
    if ack.kind != "hello_ack" {
        return Err(Error::Protocol(format!("expected hello_ack, got {}", ack.kind)));
    }
    finish(ident, ack, &nonce, true)
}

pub fn handshake_responder(
    stream: &mut TcpStream,
    ident: &Identity,
    id: &str,
    name: &str,
    device_type: &str,
) -> Result<Session> {
    let hello: Hello = serde_json::from_slice(&read_frame(stream)?)?;
    if hello.kind != "hello" {
        return Err(Error::Protocol(format!("expected hello, got {}", hello.kind)));
    }
    let nonce: [u8; 16] = rand::random();
    let ack = make_hello("hello_ack", id, name, device_type, ident, &nonce, hello.pairing);
    write_frame(stream, &serde_json::to_vec(&ack)?)?;
    finish(ident, hello, &nonce, false)
}

/// Unpaired peers may only run the pairing flow; everything else is rejected
/// until paired (PROTOCOL.md §6).
pub fn allowed_unpaired(msg: &Message) -> bool {
    matches!(
        msg,
        Message::PairRequest { .. } | Message::PairAccept {} | Message::PairReject {}
    )
}

/// State-only announce messages that are safe to hold while pairing is
/// pending and replay on accept (latest of each type wins). Everything else
/// from an unpaired peer (clipboard, notifications, file chunks, screen
/// frames, commands…) is dropped, never queued: it would be stale by the
/// time pairing completes, and the peer re-announces after `pair_accept`.
pub fn is_announce_state(msg: &Message) -> bool {
    matches!(
        msg,
        Message::Capabilities { .. }
            | Message::CommandList { .. }
            | Message::Battery { .. }
            | Message::Connectivity { .. }
            | Message::Media { .. }
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateAction {
    /// Hand the message to the feature handlers.
    Deliver,
    /// Feature message from an unpaired peer, held (announce state only).
    QueuedPrePair,
    /// Feature message from an unpaired peer, dropped.
    DroppedPrePair,
    /// A pair_request arrived: show the accept/reject UI with the code.
    ShowPairing,
    /// pair_accept arrived: now paired; drain `take_queued` and re-announce.
    PairedNow,
    /// pair_reject arrived.
    Rejected,
}

/// Pairing state machine for one connection (PROTOCOL.md "Pairing flow").
///
/// The v0.2.1 deadlock this fixes: trust can be asymmetric — e.g. the phone
/// saved trust and sent `pair_accept`, but the desktop disconnected (crypto
/// reorder) before processing it, so the desktop never saved trust. On every
/// reconnect the phone believed it was paired, sent its announce burst
/// (capabilities/command_list/battery/connectivity/media) and no
/// pair_request; the desktop rejected each message, showed no accept UI
/// (that only appeared on pair_request) and the pair looped forever.
///
/// Rules encoded here:
/// - Either side may send pair_request when unpaired (not only the
///   initiator), exactly once per connection — this heals asymmetry by
///   putting an accept prompt on the peer that thinks it is already paired.
/// - Feature messages before pairing never disconnect and never reach the
///   handlers; announce state is queued latest-per-type for replay on
///   accept, the rest is counted and dropped.
/// - The first pre-pair feature message is itself evidence the peer wants
///   to pair: `pre_pair_feature_seen` tells the UI to surface the pairing
///   panel with the code even though no pair_request arrived.
/// - Accept is idempotent: pair_accept while already paired is PairedNow
///   again (re-announce), never an error.
#[derive(Debug, Clone)]
pub struct PairingGate {
    paired: bool,
    pair_request_sent: bool,
    pub pre_pair_count: u64,
    queued: Vec<Message>,
}
impl PairingGate {
    pub fn new(paired: bool) -> Self {
        Self { paired, pair_request_sent: false, pre_pair_count: 0, queued: Vec::new() }
    }
    pub fn is_paired(&self) -> bool { self.paired }
    /// True once per connection when unpaired: caller sends pair_request
    /// (initiator or responder — see above) and shows the code.
    pub fn should_send_pair_request(&mut self) -> bool {
        if self.paired || self.pair_request_sent {
            return false;
        }
        self.pair_request_sent = true;
        true
    }
    /// Peer sent feature traffic while we consider it unpaired — surface
    /// the pairing panel (it probably thinks it is already paired).
    pub fn pre_pair_feature_seen(&self) -> bool { self.pre_pair_count > 0 }
    pub fn on_incoming(&mut self, msg: &Message) -> GateAction {
        match msg {
            Message::PairRequest { .. } => {
                if self.paired { GateAction::Deliver } else { GateAction::ShowPairing }
            }
            Message::PairAccept {} => {
                self.paired = true;
                GateAction::PairedNow
            }
            Message::PairReject {} => GateAction::Rejected,
            _ if self.paired => GateAction::Deliver,
            _ => {
                self.pre_pair_count += 1;
                if is_announce_state(msg) {
                    self.queued.retain(|m| m.type_name() != msg.type_name());
                    self.queued.push(msg.clone());
                    GateAction::QueuedPrePair
                } else {
                    GateAction::DroppedPrePair
                }
            }
        }
    }
    /// Local user accepted: mark paired, return queued announce state to
    /// replay through the handlers.
    pub fn accept_local(&mut self) -> Vec<Message> {
        self.paired = true;
        std::mem::take(&mut self.queued)
    }
    pub fn take_queued(&mut self) -> Vec<Message> { std::mem::take(&mut self.queued) }
}

/// Glare tie-break for duplicate connections: when both devices connect to
/// each other at once there are two TCP connections for one peer. Both
/// sides must keep the same one or each closes the other's keeper and both
/// die. Rule: the connection initiated by the lexicographically smaller
/// device id wins. Returns true if the NEW connection should replace the
/// existing one. Same-direction duplicates (a reconnect) keep the newest.
pub fn keep_new_connection(
    my_id: &str,
    peer_id: &str,
    existing_i_am_initiator: bool,
    new_i_am_initiator: bool,
) -> bool {
    if existing_i_am_initiator == new_i_am_initiator {
        return true; // reconnect in the same direction: newest wins
    }
    let winner_initiator_is_me = my_id < peer_id;
    new_i_am_initiator == winner_initiator_is_me
}

// ---------------------------------------------------------------- messages
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SmsThread {
    pub id: String,
    pub address: String,
    pub body: String,
    pub date: i64,
    #[serde(default)]
    pub read: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FileEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
}

macro_rules! msg {
    ($($variant:ident => $name:literal { $($field:ident : $ty:ty),* $(,)? }),* $(,)?) => {
        #[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
        #[serde(tag = "type")]
        pub enum Message {
            $(
                #[serde(rename = $name)]
                $variant { $(#[serde(default)] $field: $ty),* },
            )*
        }
        impl Message {
            pub fn type_name(&self) -> &'static str {
                match self { $(Message::$variant { .. } => $name,)* }
            }
        }
    };
}

msg! {
    PairRequest => "pair_request" { name: String },
    PairAccept => "pair_accept" {},
    PairReject => "pair_reject" {},
    Ping => "ping" { msg: String },
    Pong => "pong" {},
    Battery => "battery" { level: i32, charging: bool },
    BatteryAlert => "battery_alert" { level: i32 },
    Notification => "notification" { id: String, app: String, title: String, text: String, actions: Vec<String> },
    NotificationAction => "notification_action" { id: String, action_index: i32, text: String },
    NotificationDismiss => "notification_dismiss" { id: String },
    Clipboard => "clipboard" { text: String },
    ShareText => "share_text" { text: String },
    ShareUrl => "share_url" { url: String },
    FileOffer => "file_offer" { transfer_id: String, name: String, size: u64, mime: String },
    FileAccept => "file_accept" { transfer_id: String },
    FileReject => "file_reject" { transfer_id: String },
    FileChunk => "file_chunk" { transfer_id: String, seq: u64, data_b64: String },
    FileDone => "file_done" { transfer_id: String, sha256: String },
    FileProgress => "file_progress" { transfer_id: String, received: u64 },
    SmsListRequest => "sms_list_request" {},
    SmsList => "sms_list" { threads: Vec<SmsThread> },
    SmsSend => "sms_send" { address: String, body: String },
    SmsReceived => "sms_received" { address: String, body: String, date: i64 },
    Telephony => "telephony" { event: String, number: String, name: String },
    Media => "media" { title: String, artist: String, playing: bool, volume: i32 },
    MediaControl => "media_control" { action: String, value: i32 },
    RemoteInput => "remote_input" { kind: String, x: f64, y: f64, dx: f64, dy: f64, button: String, key: String, text: String },
    Presentation => "presentation" { action: String },
    FindPhone => "find_phone" { ring: bool },
    RunCommand => "run_command" { name: String },
    CommandList => "command_list" { names: Vec<String> },
    Lock => "lock" {},
    Connectivity => "connectivity" { signal: i32, network: String },
    FilesListRequest => "files_list_request" { path: String },
    FilesList => "files_list" { path: String, entries: Vec<FileEntry> },
    FilesDownload => "files_download" { path: String },
    ScreenStart => "screen_start" { width: u32, height: u32, quality: u32 },
    ScreenStop => "screen_stop" {},
    ScreenFrame => "screen_frame" { seq: u64, width: u32, height: u32, jpeg_b64: String },
    ScreenInput => "screen_input" { kind: String, x: f64, y: f64, x2: f64, y2: f64, text: String, key: String },
    SettingsSync => "settings_sync" { settings: serde_json::Value },
    Capabilities => "capabilities" { features: Vec<String> },
    // Acknowledgement for a control action (lock, clipboard, share_text,
    // share_url, media_control, remote_input, presentation, find_phone,
    // run_command, ping, …). `ok=false` carries a plain-language reason in
    // `message` so the sender can show why nothing happened instead of
    // failing silently. Remote-input acks are throttled/coalesced by the
    // sender (at most ~1/sec, errors first).
    ActionResult => "action_result" { action: String, ok: bool, message: String },
}

// ---------------------------------------------------------------- discovery
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Announce {
    pub glass: u32,
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub device_type: String,
    pub port: u16,
    pub pubkey: String,
}

// ---------------------------------------------------------------- trusted
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TrustedDevice {
    pub id: String,
    pub name: String,
    pub device_type: String,
    pub pubkey: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrustedStore {
    pub devices: BTreeMap<String, TrustedDevice>,
}
#[derive(Debug, PartialEq)]
pub enum TrustCheck {
    Trusted,
    Unknown,
    /// Known id but a different pubkey — warn and require re-pair.
    PubkeyChanged,
}
impl TrustedStore {
    pub fn check(&self, id: &str, pubkey_b64: &str) -> TrustCheck {
        match self.devices.get(id) {
            None => TrustCheck::Unknown,
            Some(d) if d.pubkey == pubkey_b64 => TrustCheck::Trusted,
            Some(_) => TrustCheck::PubkeyChanged,
        }
    }
    pub fn trust(&mut self, d: TrustedDevice) {
        self.devices.insert(d.id.clone(), d);
    }
    pub fn untrust(&mut self, id: &str) {
        self.devices.remove(id);
    }
    pub fn load(path: &Path) -> Self {
        std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }
}

// ---------------------------------------------------------------- paths
/// Resolve `requested` inside `base`, rejecting `..`, absolute paths and
/// symlinks that escape the shared folder.
pub fn safe_join(base: &Path, requested: &str) -> Result<PathBuf> {
    let base_canon = base.canonicalize().map_err(Error::Io)?;
    let mut out = base_canon.clone();
    for comp in Path::new(requested).components() {
        match comp {
            Component::Normal(c) => out.push(c),
            Component::CurDir => {}
            _ => return Err(Error::PathTraversal),
        }
    }
    // If it exists, canonicalize to catch symlink escapes; if not, the
    // component check above already guarantees it is under base.
    if let Ok(canon) = out.canonicalize() {
        if !canon.starts_with(&base_canon) {
            return Err(Error::PathTraversal);
        }
        return Ok(canon);
    }
    Ok(out)
}

/// Bare file name only (for incoming transfers — no directories at all).
pub fn safe_file_name(name: &str) -> Result<String> {
    let p = Path::new(name);
    let file = p
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or(Error::PathTraversal)?;
    if file.is_empty() || file == "." || file == ".." {
        return Err(Error::PathTraversal);
    }
    Ok(file.to_string())
}

// ---------------------------------------------------------------- files
pub fn chunk_file(transfer_id: &str, data: &[u8]) -> Vec<Message> {
    data.chunks(FILE_CHUNK)
        .enumerate()
        .map(|(i, c)| Message::FileChunk {
            transfer_id: transfer_id.into(),
            seq: i as u64,
            data_b64: b64(c),
        })
        .collect()
}

#[derive(Default)]
pub struct Reassembler {
    chunks: BTreeMap<u64, Vec<u8>>,
    pub received: u64,
}
impl Reassembler {
    pub fn new() -> Self { Self::default() }
    pub fn add(&mut self, seq: u64, data_b64: &str) -> Result<u64> {
        let data = unb64(data_b64)?;
        if !self.chunks.contains_key(&seq) {
            self.received += data.len() as u64;
        }
        self.chunks.insert(seq, data);
        Ok(self.received)
    }
    /// Assemble in seq order and verify sha256 (hex, from file_done).
    pub fn finish(self, expected_sha256: &str) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(self.received as usize);
        for (i, (seq, data)) in self.chunks.iter().enumerate() {
            if *seq != i as u64 {
                return Err(Error::Protocol(format!("missing file chunk {i}")));
            }
            out.extend_from_slice(data);
        }
        if !expected_sha256.is_empty() && sha256_hex(&out) != expected_sha256.to_lowercase() {
            return Err(Error::HashMismatch);
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------- vectors
/// Deterministic vectors for the Android cross-check (docs/test-vectors.json).
pub fn test_vectors() -> serde_json::Value {
    let init_secret = [7u8; 32];
    let resp_secret = [9u8; 32];
    let init = Identity::from_secret_bytes(init_secret);
    let resp = Identity::from_secret_bytes(resp_secret);
    let nonce_init = [1u8; 16];
    let nonce_resp = [2u8; 16];
    let shared = init.shared(&resp.public_bytes());
    let key = derive_session_key(&shared, &nonce_init, &nonce_resp);
    let plaintext = br#"{"type":"ping","msg":"hello"}"#;
    let mut send = CryptoHalf::new(key, 0);
    let wire = send.encrypt(plaintext).expect("encrypt");
    let mut send_rev = CryptoHalf::new(key, 1);
    let wire_rev = send_rev.encrypt(plaintext).expect("encrypt");
    serde_json::json!({
        "comment": "GlassConnect protocol v1 vectors. X25519 static secrets -> shared; HKDF-SHA256(shared, salt=nonce_init||nonce_resp, info='glassconnect-v1'); pairing code from session key; ChaCha20-Poly1305 nonce=direction(4B BE)||counter(8B BE), wire=nonce||ciphertext.",
        "initiator_secret_b64": b64(&init_secret),
        "responder_secret_b64": b64(&resp_secret),
        "initiator_pubkey_b64": init.public_b64(),
        "responder_pubkey_b64": resp.public_b64(),
        "nonce_init_b64": b64(&nonce_init),
        "nonce_resp_b64": b64(&nonce_resp),
        "shared_b64": b64(&shared),
        "session_key_b64": b64(&key),
        "pairing_code": pairing_code(&key),
        "plaintext_utf8": String::from_utf8_lossy(plaintext),
        "ciphertext_initiator_counter0_b64": b64(&wire),
        "ciphertext_responder_counter0_b64": b64(&wire_rev),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_roundtrip_and_limit() {
        let mut buf = Vec::new();
        write_frame(&mut buf, b"hello").unwrap();
        assert_eq!(&buf[..4], &[0, 0, 0, 5]);
        assert_eq!(read_frame(&mut &buf[..]).unwrap(), b"hello");
        let big = vec![0u8; MAX_FRAME + 1];
        assert!(matches!(write_frame(&mut Vec::new(), &big), Err(Error::FrameTooLarge(_))));
        let hdr = ((MAX_FRAME + 1) as u32).to_be_bytes();
        assert!(matches!(read_frame(&mut &hdr[..]), Err(Error::FrameTooLarge(_))));
    }

    #[test]
    fn crypto_roundtrip_replay_and_tamper() {
        let key = [3u8; 32];
        let mut a = CryptoHalf::new(key, 0);
        let mut b = CryptoHalf::new(key, 0);
        let w0 = a.encrypt(b"one").unwrap();
        let w1 = a.encrypt(b"two").unwrap();
        assert_eq!(b.decrypt(&w0).unwrap(), b"one");
        assert!(b.decrypt(&w0).is_err(), "replay must fail");
        let mut tampered = w1.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(b.decrypt(&tampered).is_err());
        assert_eq!(b.decrypt(&w1).unwrap(), b"two");
    }

    #[test]
    fn crypto_tolerates_reorder_gap_and_still_rejects_replay() {
        // Regression (v0.2.1 pairing loop): Android encrypts and writes as
        // two steps from several threads, so frames arrive reordered. The
        // old strict "nonce must be exactly next" check disconnected the
        // peer on the first reordered frame; it reconnected and repeated.
        let key = [4u8; 32];
        let mut a = CryptoHalf::new(key, 0);
        let mut b = CryptoHalf::new(key, 0);
        let w: Vec<Vec<u8>> = (0..6).map(|i| a.encrypt(format!("m{i}").as_bytes()).unwrap()).collect();
        // Reordered delivery, including a gap that fills in late.
        assert_eq!(b.decrypt(&w[1]).unwrap(), b"m1");
        assert_eq!(b.decrypt(&w[0]).unwrap(), b"m0");
        assert_eq!(b.decrypt(&w[4]).unwrap(), b"m4");
        assert_eq!(b.decrypt(&w[2]).unwrap(), b"m2");
        assert!(b.decrypt(&w[4]).is_err(), "replay of early frame must fail");
        assert_eq!(b.decrypt(&w[3]).unwrap(), b"m3");
        assert!(b.decrypt(&w[3]).is_err(), "replay below floor must fail");
        assert_eq!(b.decrypt(&w[5]).unwrap(), b"m5");
        // Wrong direction and far-future counters are rejected, and a
        // tampered frame does not consume its counter.
        let mut rev = CryptoHalf::new(key, 1);
        assert!(b.decrypt(&rev.encrypt(b"nope").unwrap()).is_err());
        let w6 = a.encrypt(b"m6").unwrap();
        let mut bad = w6.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(b.decrypt(&bad).is_err());
        assert_eq!(b.decrypt(&w6).unwrap(), b"m6");
    }

    #[test]
    fn pairing_gate_heals_asymmetric_trust() {
        // Phone thinks it is paired: announce burst, no pair_request.
        let mut gate = PairingGate::new(false);
        assert!(gate.should_send_pair_request(), "responder must also ask");
        assert!(!gate.should_send_pair_request(), "only once per connection");
        for m in [
            Message::Capabilities { features: vec!["media".into()] },
            Message::CommandList { names: vec![] },
            Message::Battery { level: 80, charging: false },
            Message::Connectivity { signal: -1, network: "Wi-Fi".into() },
            Message::Media { title: "t".into(), artist: "a".into(), playing: true, volume: 50 },
        ] {
            assert_eq!(gate.on_incoming(&m), GateAction::QueuedPrePair);
        }
        assert!(gate.pre_pair_feature_seen());
        assert_eq!(gate.pre_pair_count, 5);
        // Non-announce feature traffic is dropped, not queued.
        assert_eq!(
            gate.on_incoming(&Message::Clipboard { text: "secret".into() }),
            GateAction::DroppedPrePair
        );
        // Latest announce state wins.
        assert_eq!(
            gate.on_incoming(&Message::Battery { level: 79, charging: true }),
            GateAction::QueuedPrePair
        );
        let replay = gate.accept_local();
        assert!(gate.is_paired());
        assert_eq!(replay.len(), 5);
        assert!(replay.contains(&Message::Battery { level: 79, charging: true }));
        assert_eq!(gate.on_incoming(&Message::Ping { msg: "x".into() }), GateAction::Deliver);
        // Idempotent accept from the peer side too.
        let mut g2 = PairingGate::new(true);
        assert!(!g2.should_send_pair_request());
        assert_eq!(g2.on_incoming(&Message::PairAccept {}), GateAction::PairedNow);
        let mut g3 = PairingGate::new(false);
        assert_eq!(
            g3.on_incoming(&Message::PairRequest { name: "Phone".into() }),
            GateAction::ShowPairing
        );
    }

    #[test]
    fn glare_tie_break_agrees_on_both_sides() {
        // "aaa" < "bbb", so the aaa-initiated connection must win on both
        // seats and in both arrival orders (otherwise each side closes the
        // other's keeper and both connections die).
        // aaa's seat: existing aaa-initiated, new bbb-initiated -> keep old.
        assert!(!keep_new_connection("aaa", "bbb", true, false));
        // aaa's seat: existing bbb-initiated, new aaa-initiated -> keep new.
        assert!(keep_new_connection("aaa", "bbb", false, true));
        // bbb's seat: existing aaa-initiated (bbb responder), new
        // bbb-initiated -> keep old (the aaa-initiated one).
        assert!(!keep_new_connection("bbb", "aaa", false, true));
        // bbb's seat: existing bbb-initiated, new aaa-initiated -> keep new.
        assert!(keep_new_connection("bbb", "aaa", true, false));
        // Same-direction reconnect: newest wins on the receiving side.
        assert!(keep_new_connection("aaa", "bbb", false, false));
        assert!(keep_new_connection("bbb", "aaa", true, true));
    }

    #[test]
    fn pairing_code_is_six_digits_and_deterministic() {
        let c = pairing_code(&[5u8; 32]);
        assert_eq!(c.len(), 6);
        assert!(c.chars().all(|ch| ch.is_ascii_digit()));
        assert_eq!(c, pairing_code(&[5u8; 32]));
    }

    #[test]
    fn message_serde_names() {
        let m = Message::ScreenFrame { seq: 1, width: 2, height: 3, jpeg_b64: "AA==".into() };
        let j = serde_json::to_string(&m).unwrap();
        assert!(j.contains(r#""type":"screen_frame""#), "{j}");
        let back: Message = serde_json::from_str(&j).unwrap();
        assert_eq!(back, m);
        // Tolerant: missing optional fields default.
        let p: Message = serde_json::from_str(r#"{"type":"ping"}"#).unwrap();
        assert_eq!(p, Message::Ping { msg: String::new() });
        // action_result wire shape (Android must match exactly).
        let ack = Message::ActionResult {
            action: "lock".into(),
            ok: false,
            message: "lock is turned off in Settings".into(),
        };
        let j = serde_json::to_string(&ack).unwrap();
        assert_eq!(
            j,
            r#"{"type":"action_result","action":"lock","ok":false,"message":"lock is turned off in Settings"}"#
        );
        assert_eq!(serde_json::from_str::<Message>(&j).unwrap(), ack);
        assert_eq!(ack.type_name(), "action_result");
        let bare: Message = serde_json::from_str(r#"{"type":"action_result"}"#).unwrap();
        assert_eq!(
            bare,
            Message::ActionResult { action: String::new(), ok: false, message: String::new() }
        );
        assert!(!allowed_unpaired(&ack));
        assert!(!is_announce_state(&ack));
        assert!(!allowed_unpaired(&p));
        assert!(allowed_unpaired(&Message::PairRequest { name: "x".into() }));
    }

    #[test]
    fn trusted_store_pubkey_change() {
        let mut s = TrustedStore::default();
        assert_eq!(s.check("a", "k1"), TrustCheck::Unknown);
        s.trust(TrustedDevice { id: "a".into(), name: "Phone".into(), device_type: "phone".into(), pubkey: "k1".into() });
        assert_eq!(s.check("a", "k1"), TrustCheck::Trusted);
        assert_eq!(s.check("a", "k2"), TrustCheck::PubkeyChanged);
    }

    #[test]
    fn path_guard() {
        let dir = std::env::temp_dir().join(format!("glass-test-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/f.txt"), b"x").unwrap();
        assert!(safe_join(&dir, "sub/f.txt").is_ok());
        assert!(safe_join(&dir, "../etc/passwd").is_err());
        assert!(safe_join(&dir, "/etc/passwd").is_err());
        assert!(safe_join(&dir, "sub/../../etc").is_err());
        assert_eq!(safe_file_name("../../evil.sh").unwrap(), "evil.sh");
        assert!(safe_file_name("..").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chunk_reassemble_sha() {
        let data: Vec<u8> = (0..(FILE_CHUNK * 2 + 123)).map(|i| (i % 251) as u8).collect();
        let chunks = chunk_file("t1", &data);
        assert_eq!(chunks.len(), 3);
        let mut r = Reassembler::new();
        // Out of order delivery still reassembles.
        for c in chunks.iter().rev() {
            if let Message::FileChunk { seq, data_b64, .. } = c {
                r.add(*seq, data_b64).unwrap();
            }
        }
        assert_eq!(r.finish(&sha256_hex(&data)).unwrap(), data);
        let mut r2 = Reassembler::new();
        r2.add(0, &b64(b"abc")).unwrap();
        assert!(matches!(r2.finish(&sha256_hex(b"xyz")), Err(Error::HashMismatch)));
    }

    #[test]
    fn vectors_self_consistent() {
        let v = test_vectors();
        let key: [u8; 32] = unb64(v["session_key_b64"].as_str().unwrap()).unwrap().try_into().unwrap();
        let wire = unb64(v["ciphertext_initiator_counter0_b64"].as_str().unwrap()).unwrap();
        let mut recv = CryptoHalf::new(key, 0);
        assert_eq!(recv.decrypt(&wire).unwrap(), br#"{"type":"ping","msg":"hello"}"#);
        assert_eq!(v["pairing_code"].as_str().unwrap(), pairing_code(&key));
    }
}
