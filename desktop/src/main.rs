//! GlassConnect desktop (egui/eframe, glow, flat opaque UI for old Intel ILK).
//! Real implementation of PROTOCOL.md v1. No demo/fake data: every panel is
//! driven by a live peer connection or local OS state, and unavailable
//! features say so in the UI.
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use eframe::egui;
use glass_protocol::*;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::Cursor;
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// CI-only test hook (off by default): GLASSCONNECT_AUTO_ACCEPT=1 makes the
/// desktop auto-accept pairing, echo its log to stderr and, once paired,
/// send a ping/clipboard/file probe. Used by the emulator smoke test so the
/// phone pairs against the REAL desktop binary. Never set this in normal
/// use — it skips the 6-digit code confirmation.
fn auto_accept() -> bool {
    std::env::var("GLASSCONNECT_AUTO_ACCEPT").map(|v| v == "1").unwrap_or(false)
}
static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

// ------------------------------------------------------------------ config
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
struct Settings {
    clipboard: bool,
    notifications: bool,
    files: bool,
    sms: bool,
    media: bool,
    remote_input: bool,
    presentation: bool,
    run_commands: bool,
    screen_view: bool,
    screen_share: bool,
    share: bool,
    find: bool,
    lock_remote: bool,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            clipboard: true, notifications: true, files: true, sms: true,
            media: true, remote_input: true, presentation: true,
            run_commands: true, screen_view: true, screen_share: true,
            share: true, find: true, lock_remote: true,
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct CommandCfg { name: String, command: String }

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
struct Config {
    id: String,
    name: String,
    secret_b64: String,
    port: u16,
    settings: Settings,
    commands: Vec<CommandCfg>,
    shared_folder: String,
    download_dir: String,
}
impl Default for Config {
    fn default() -> Self {
        let ident = Identity::generate();
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            name: hostname(),
            secret_b64: b64(&ident.secret_bytes()),
            port: DEFAULT_PORT,
            settings: Settings::default(),
            commands: Vec::new(),
            shared_folder: String::new(),
            download_dir: String::new(),
        }
    }
}
fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Desktop".into())
}
fn config_dir() -> PathBuf {
    directories::ProjectDirs::from("org", "GlassConnect", "GlassConnect")
        .map(|d| d.config_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from(".glassconnect"))
}
fn load_config() -> (Config, PathBuf) {
    let dir = config_dir();
    let path = dir.join("config.json");
    let cfg = std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Config>(&b).ok())
        .unwrap_or_default();
    (cfg, path)
}
impl Config {
    fn identity(&self) -> Identity {
        let bytes = unb64(&self.secret_b64).unwrap_or_default();
        let arr: [u8; 32] = bytes.try_into().unwrap_or([0u8; 32]);
        Identity::from_secret_bytes(arr)
    }
    fn save(&self, path: &PathBuf) {
        if let Some(p) = path.parent() { let _ = std::fs::create_dir_all(p); }
        if let Ok(j) = serde_json::to_vec_pretty(self) { let _ = std::fs::write(path, j); }
    }
    fn downloads(&self) -> PathBuf {
        if !self.download_dir.is_empty() { return PathBuf::from(&self.download_dir); }
        directories::UserDirs::new()
            .and_then(|u| u.download_dir().map(|p| p.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."))
            .join("GlassConnect")
    }
}

// ------------------------------------------------------------------ conn
#[derive(Clone)]
struct ConnHandle {
    conn_id: u64,
    is_initiator: bool,
    peer_id: String,
    name: String,
    device_type: String,
    pubkey: String,
    pairing_code: String,
    trust: String, // trusted | unknown | pubkey_changed
    paired: Arc<AtomicBool>,
    sender: Arc<Mutex<(TcpStream, CryptoHalf)>>,
    addr: String,
}
impl ConnHandle {
    fn send(&self, msg: &Message) -> std::result::Result<(), String> {
        let plain = serde_json::to_vec(msg).map_err(|e| e.to_string())?;
        let mut g = self.sender.lock().unwrap();
        let wire = g.1.encrypt(&plain).map_err(|e| e.to_string())?;
        write_frame(&mut g.0, &wire).map_err(|e| e.to_string())
    }
    fn shutdown(&self) {
        if let Ok(g) = self.sender.lock() { let _ = g.0.shutdown(std::net::Shutdown::Both); }
    }
}

enum Event {
    Discovered(Announce, SocketAddr),
    Connected(Box<ConnHandle>, bool), // handle, is_initiator
    Msg(String, u64, Message), // peer, conn_id, msg
    Disconnected(String, u64, String), // peer, conn_id, why
    ConnectFailed(String, String), // addr, why
    Log(String),
    ScreenError(String),
}

struct NetCtx {
    ident: Identity,
    id: String,
    name: String,
    trusted: Arc<Mutex<TrustedStore>>,
    tx: mpsc::Sender<Event>,
}

fn handle_conn(mut stream: TcpStream, initiator: bool, ctx: NetCtx) {
    let addr = stream.peer_addr().map(|a| a.to_string()).unwrap_or_default();
    let _ = stream.set_nodelay(true);
    // A peer that never finishes the handshake must not pin a thread.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let session = if initiator {
        handshake_initiator(&mut stream, &ctx.ident, &ctx.id, &ctx.name, "desktop", true)
    } else {
        handshake_responder(&mut stream, &ctx.ident, &ctx.id, &ctx.name, "desktop")
    };
    let mut session = match session {
        Ok(s) => s,
        Err(e) => {
            if initiator {
                let _ = ctx.tx.send(Event::ConnectFailed(addr.clone(), format!("handshake failed: {e}")));
            } else {
                let _ = ctx.tx.send(Event::Log(format!("handshake with {addr} failed: {e}")));
            }
            return;
        }
    };
    let _ = stream.set_read_timeout(None);
    let trust = ctx.trusted.lock().unwrap().check(&session.peer.id, &session.peer.pubkey);
    let (trust_s, paired) = match trust {
        TrustCheck::Trusted => ("trusted", true),
        TrustCheck::Unknown => ("unknown", false),
        TrustCheck::PubkeyChanged => ("pubkey_changed", false),
    };
    let paired_flag = Arc::new(AtomicBool::new(paired));
    let write_half = match stream.try_clone() { Ok(s) => s, Err(_) => return };
    let conn_id = NEXT_CONN_ID.fetch_add(1, Ordering::SeqCst);
    let handle = ConnHandle {
        conn_id,
        is_initiator: initiator,
        peer_id: session.peer.id.clone(),
        name: session.peer.name.clone(),
        device_type: session.peer.device_type.clone(),
        pubkey: session.peer.pubkey.clone(),
        pairing_code: session.pairing_code.clone(),
        trust: trust_s.into(),
        paired: paired_flag.clone(),
        sender: Arc::new(Mutex::new((write_half, session.send.clone()))),
        addr,
    };
    let peer_id = handle.peer_id.clone();
    let _ = ctx.tx.send(Event::Connected(Box::new(handle), initiator));
    loop {
        let wire = match read_frame(&mut stream) {
            Ok(w) => w,
            Err(e) => { let _ = ctx.tx.send(Event::Disconnected(peer_id, conn_id, e.to_string())); return; }
        };
        // Decrypt tolerates reordered/gapped counters within the protocol
        // window; only a replay, wrong direction or auth failure lands here.
        let plain = match session.recv.decrypt(&wire) {
            Ok(p) => p,
            Err(e) => {
                let _ = ctx.tx.send(Event::Disconnected(peer_id, conn_id,
                    format!("decrypt: {e} (expected counter {})", session.recv.counter())));
                return;
            }
        };
        let msg: Message = match serde_json::from_slice(&plain) {
            Ok(m) => m,
            Err(e) => { let _ = ctx.tx.send(Event::Log(format!("bad message from {peer_id}: {e}"))); continue; }
        };
        if matches!(msg, Message::PairAccept {}) {
            paired_flag.store(true, Ordering::SeqCst);
        }
        // Pairing gate lives in the App: pre-pair feature messages are
        // queued/suppressed there and surface the pairing panel instead of
        // being rejected one by one in the log.
        if ctx.tx.send(Event::Msg(peer_id.clone(), conn_id, msg)).is_err() { return; }
    }
}

fn start_network(cfg: &Config, trusted: Arc<Mutex<TrustedStore>>, tx: mpsc::Sender<Event>) {
    let ident = cfg.identity();
    // TCP server
    {
        let ctx = NetCtx { ident: ident.clone(), id: cfg.id.clone(), name: cfg.name.clone(), trusted: trusted.clone(), tx: tx.clone() };
        let port = cfg.port;
        std::thread::spawn(move || {
            match TcpListener::bind(("0.0.0.0", port)) {
                Ok(listener) => {
                    let _ = ctx.tx.send(Event::Log(format!("listening on TCP {port}")));
                    for stream in listener.incoming() {
                        if let Ok(s) = stream {
                            let c = NetCtx { ident: ident_clone(&ctx), id: ctx.id.clone(), name: ctx.name.clone(), trusted: ctx.trusted.clone(), tx: ctx.tx.clone() };
                            std::thread::spawn(move || handle_conn(s, false, c));
                        }
                    }
                }
                Err(e) => { let _ = ctx.tx.send(Event::Log(format!("TCP bind {port} failed: {e}"))); }
            }
        });
    }
    // Discovery: announce + listen
    {
        let announce = Announce {
            glass: 1, id: cfg.id.clone(), name: cfg.name.clone(),
            device_type: "desktop".into(), port: cfg.port, pubkey: ident.public_b64(),
        };
        let tx2 = tx.clone();
        let port = cfg.port;
        std::thread::spawn(move || {
            let sock = match UdpSocket::bind(("0.0.0.0", port)) {
                Ok(s) => s,
                Err(e) => { let _ = tx2.send(Event::Log(format!("UDP bind {port} failed: {e}"))); return; }
            };
            let _ = sock.set_broadcast(true);
            if let Ok(mc) = MULTICAST_ADDR.parse::<std::net::Ipv4Addr>() {
                let _ = sock.join_multicast_v4(&mc, &std::net::Ipv4Addr::UNSPECIFIED);
            }
            let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
            let payload = serde_json::to_vec(&announce).unwrap_or_default();
            let mut last = Instant::now() - Duration::from_secs(10);
            let mut buf = [0u8; 4096];
            loop {
                if last.elapsed() >= Duration::from_secs(5) {
                    last = Instant::now();
                    let _ = sock.send_to(&payload, (MULTICAST_ADDR, port));
                    let _ = sock.send_to(&payload, ("255.255.255.255", port));
                }
                match sock.recv_from(&mut buf) {
                    Ok((n, addr)) => {
                        if let Ok(a) = serde_json::from_slice::<Announce>(&buf[..n]) {
                            if a.glass == 1 && a.id != announce.id {
                                let _ = tx2.send(Event::Discovered(a, addr));
                            }
                        }
                    }
                    Err(_) => {}
                }
            }
        });
    }
}
fn ident_clone(ctx: &NetCtx) -> Identity { ctx.ident.clone() }

fn connect_to(addr: SocketAddr, cfg: &Config, trusted: Arc<Mutex<TrustedStore>>, tx: mpsc::Sender<Event>) {
    let ctx = NetCtx { ident: cfg.identity(), id: cfg.id.clone(), name: cfg.name.clone(), trusted, tx: tx.clone() };
    std::thread::spawn(move || {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(8)) {
            Ok(s) => handle_conn(s, true, ctx),
            Err(e) => { let _ = tx.send(Event::ConnectFailed(addr.to_string(), e.to_string())); }
        }
    });
}

// ------------------------------------------------------------------ OS helpers
fn battery_status() -> Option<(i32, bool)> {
    #[cfg(target_os = "linux")]
    {
        let base = std::path::Path::new("/sys/class/power_supply");
        if let Ok(entries) = std::fs::read_dir(base) {
            for e in entries.flatten() {
                let p = e.path();
                if let Ok(cap) = std::fs::read_to_string(p.join("capacity")) {
                    if let Ok(level) = cap.trim().parse::<i32>() {
                        let status = std::fs::read_to_string(p.join("status")).unwrap_or_default();
                        return Some((level, status.trim() == "Charging" || status.trim() == "Full"));
                    }
                }
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    { None } // unknown on Windows/macOS (shown honestly in UI)
}

fn lock_desktop() -> std::result::Result<(), String> {
    #[cfg(target_os = "linux")]
    let mut cmd = { let mut c = std::process::Command::new("loginctl"); c.arg("lock-session"); c };
    #[cfg(target_os = "windows")]
    let mut cmd = { let mut c = std::process::Command::new("rundll32"); c.arg("user32.dll,LockWorkStation"); c };
    #[cfg(target_os = "macos")]
    let mut cmd = { let mut c = std::process::Command::new("pmset"); c.arg("displaysleepnow"); c };
    cmd.spawn().map(|_| ()).map_err(|e| e.to_string())
}

fn which(prog: &str) -> bool {
    std::env::var_os("PATH").map(|paths| {
        std::env::split_paths(&paths).any(|p| p.join(prog).exists())
    }).unwrap_or(false)
}

fn media_control(action: &str, value: i32) -> std::result::Result<(), String> {
    // Linux: playerctl (MPRIS) if present; else enigo media keys (all OSes).
    if cfg!(target_os = "linux") && which("playerctl") {
        let args: Vec<String> = match action {
            "play_pause" => vec!["play-pause".into()],
            "next" => vec!["next".into()],
            "prev" => vec!["previous".into()],
            "volume_up" => vec!["volume".into(), "0.05+".into()],
            "volume_down" => vec!["volume".into(), "0.05-".into()],
            "set_volume" => vec!["volume".into(), format!("{:.2}", value.clamp(0, 100) as f32 / 100.0)],
            _ => return Err(format!("unknown media action {action}")),
        };
        return std::process::Command::new("playerctl").args(&args).spawn()
            .map(|_| ()).map_err(|e| e.to_string());
    }
    use enigo::{Direction, Enigo, Key, Keyboard, Settings};
    let mut en = Enigo::new(&Settings::default()).map_err(|e| format!("{e:?}"))?;
    let key = match action {
        "play_pause" => Key::MediaPlayPause,
        "next" => Key::MediaNextTrack,
        "prev" => Key::MediaPrevTrack,
        "volume_up" => Key::VolumeUp,
        "volume_down" => Key::VolumeDown,
        "set_volume" => return Err("set_volume needs playerctl on Linux; use volume_up/down".into()),
        _ => return Err(format!("unknown media action {action}")),
    };
    en.key(key, Direction::Click).map_err(|e| format!("{e:?}"))
}

fn media_status() -> Option<(String, String, bool)> {
    if cfg!(target_os = "linux") && which("playerctl") {
        let out = std::process::Command::new("playerctl")
            .args(["metadata", "--format", "{{title}}\t{{artist}}\t{{status}}"])
            .output().ok()?;
        let s = String::from_utf8_lossy(&out.stdout);
        let mut parts = s.trim().split('\t');
        let title = parts.next().unwrap_or("").to_string();
        if title.is_empty() { return None; }
        let artist = parts.next().unwrap_or("").to_string();
        let playing = parts.next().unwrap_or("") == "Playing";
        return Some((title, artist, playing));
    }
    None
}

fn enigo_key(name: &str) -> Option<enigo::Key> {
    use enigo::Key;
    Some(match name.to_lowercase().as_str() {
        "enter" | "return" => Key::Return,
        "esc" | "escape" => Key::Escape,
        "tab" => Key::Tab,
        "backspace" => Key::Backspace,
        "delete" | "del" => Key::Delete,
        "space" => Key::Space,
        "left" => Key::LeftArrow,
        "right" => Key::RightArrow,
        "up" => Key::UpArrow,
        "down" => Key::DownArrow,
        "home" => Key::Home,
        "end" => Key::End,
        "pageup" | "page_up" => Key::PageUp,
        "pagedown" | "page_down" => Key::PageDown,
        s if s.chars().count() == 1 => Key::Unicode(s.chars().next().unwrap()),
        _ => return None,
    })
}

fn apply_remote_input(kind: &str, x: f64, y: f64, dx: f64, dy: f64, button: &str, key: &str, text: &str) -> std::result::Result<(), String> {
    use enigo::{Axis, Button, Coordinate, Direction, Enigo, Keyboard, Mouse, Settings};
    let mut en = Enigo::new(&Settings::default()).map_err(|e| format!("{e:?}"))?;
    match kind {
        "mouse_move" => {
            if dx != 0.0 || dy != 0.0 {
                en.move_mouse(dx as i32, dy as i32, Coordinate::Rel).map_err(|e| format!("{e:?}"))
            } else {
                en.move_mouse(x as i32, y as i32, Coordinate::Abs).map_err(|e| format!("{e:?}"))
            }
        }
        "mouse_click" => {
            if x != 0.0 || y != 0.0 { let _ = en.move_mouse(x as i32, y as i32, Coordinate::Abs); }
            let b = match button { "right" => Button::Right, "middle" => Button::Middle, _ => Button::Left };
            en.button(b, Direction::Click).map_err(|e| format!("{e:?}"))
        }
        "scroll" => en.scroll(dy as i32, Axis::Vertical).map_err(|e| format!("{e:?}")),
        "key" => {
            let k = enigo_key(key).ok_or_else(|| format!("unknown key {key}"))?;
            en.key(k, Direction::Click).map_err(|e| format!("{e:?}"))
        }
        "text" => en.text(text).map_err(|e| format!("{e:?}")),
        _ => Err(format!("unknown remote_input kind {kind}")),
    }
}

fn apply_presentation(action: &str) -> std::result::Result<(), String> {
    use enigo::{Direction, Enigo, Key, Keyboard, Settings};
    let mut en = Enigo::new(&Settings::default()).map_err(|e| format!("{e:?}"))?;
    let key = match action {
        "next" => Key::RightArrow,
        "prev" => Key::LeftArrow,
        "start" => Key::F5,
        "stop" => Key::Escape,
        "blank" => Key::Unicode('b'),
        _ => return Err(format!("unknown presentation action {action}")),
    };
    en.key(key, Direction::Click).map_err(|e| format!("{e:?}"))
}

fn notify_native(summary: &str, body: &str) {
    let _ = notify_rust::Notification::new().summary(summary).body(body).appname("GlassConnect").show();
}
fn clipboard_get() -> Option<String> {
    arboard::Clipboard::new().ok()?.get_text().ok()
}
fn clipboard_set(text: &str) -> std::result::Result<(), String> {
    arboard::Clipboard::new().map_err(|e| e.to_string())?
        .set_text(text.to_string()).map_err(|e| e.to_string())
}

// ------------------------------------------------------------------ screen capture
/// Capture one frame as RGB8 (width, height, pixels).
fn capture_screen() -> std::result::Result<(u32, u32, Vec<u8>), String> {
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("DISPLAY").is_none() {
            if std::env::var_os("WAYLAND_DISPLAY").is_some() {
                return Err("Wayland screen capture needs the xdg-desktop-portal ScreenCast flow, not implemented yet — log into an X11 session to share this desktop".into());
            }
            return Err("no DISPLAY set — cannot capture screen".into());
        }
        capture_x11()
    }
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        let screens = screenshots::Screen::all().map_err(|e| format!("{e:?}"))?;
        let screen = screens.first().ok_or("no screen found (check screen-recording permission)")?;
        let img = screen.capture().map_err(|e| format!("{e:?}"))?;
        let (w, h) = (img.width(), img.height());
        let rgb: Vec<u8> = img.pixels().flat_map(|p| [p[0], p[1], p[2]]).collect();
        Ok((w, h, rgb))
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    Err("screen capture not supported on this OS".into())
}

#[cfg(target_os = "linux")]
fn capture_x11() -> std::result::Result<(u32, u32, Vec<u8>), String> {
    use x11rb::connection::Connection;
    use x11rb::protocol::xproto::{ConnectionExt, ImageFormat};
    let (conn, screen_num) = x11rb::connect(None).map_err(|e| format!("X11 connect: {e}"))?;
    let screen = &conn.setup().roots[screen_num];
    let (w, h, root) = (screen.width_in_pixels as u32, screen.height_in_pixels as u32, screen.root);
    let reply = conn
        .get_image(ImageFormat::Z_PIXMAP, root, 0, 0, w as u16, h as u16, !0)
        .map_err(|e| format!("X11 get_image: {e}"))?
        .reply()
        .map_err(|e| format!("X11 get_image reply: {e}"))?;
    let data = reply.data;
    let bpp = if w * h > 0 { data.len() / (w as usize * h as usize) } else { 0 };
    if bpp < 3 {
        return Err(format!("unexpected X11 image format ({bpp} bytes/pixel, depth {})", reply.depth));
    }
    let mut rgb = Vec::with_capacity((w * h * 3) as usize);
    for px in data.chunks_exact(bpp) {
        // ZPixmap depth-24 on little-endian X11 is BGRx.
        rgb.extend_from_slice(&[px[2], px[1], px[0]]);
    }
    Ok((w, h, rgb))
}

fn encode_jpeg(w: u32, h: u32, rgb: &[u8], max_w: u32, quality: u8) -> std::result::Result<(u32, u32, Vec<u8>), String> {
    let img = image::RgbImage::from_raw(w, h, rgb.to_vec()).ok_or("bad frame buffer")?;
    let img = if w > max_w && max_w > 0 {
        let nh = (h as f32 * max_w as f32 / w as f32) as u32;
        image::imageops::resize(&img, max_w, nh.max(1), image::imageops::FilterType::Triangle)
    } else { img };
    let (ow, oh) = (img.width(), img.height());
    let mut out = Cursor::new(Vec::new());
    let enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, quality);
    img.write_with_encoder(enc).map_err(|e| e.to_string())?;
    Ok((ow, oh, out.into_inner()))
}

fn start_screen_share(conn: ConnHandle, max_w: u32, quality: u32, stop: Arc<AtomicBool>, tx: mpsc::Sender<Event>) {
    std::thread::spawn(move || {
        let mut seq: u64 = 0;
        let mut quality = quality.clamp(20, 95) as u8;
        let mut max_w = if max_w == 0 { 1280 } else { max_w };
        while !stop.load(Ordering::SeqCst) {
            let t0 = Instant::now();
            match capture_screen().and_then(|(w, h, rgb)| encode_jpeg(w, h, &rgb, max_w, quality)) {
                Ok((w, h, jpeg)) => {
                    // Adaptive: shrink if frames get heavy.
                    if jpeg.len() > 400_000 && quality > 35 { quality -= 10; }
                    if jpeg.len() > 700_000 && max_w > 640 { max_w = (max_w * 3) / 4; }
                    seq += 1;
                    let msg = Message::ScreenFrame { seq, width: w, height: h, jpeg_b64: B64.encode(&jpeg) };
                    if conn.send(&msg).is_err() { break; }
                }
                Err(e) => {
                    let _ = tx.send(Event::ScreenError(e));
                    break;
                }
            }
            // ~10 fps target, slower if capture/encode is slow.
            let elapsed = t0.elapsed();
            if elapsed < Duration::from_millis(100) {
                std::thread::sleep(Duration::from_millis(100) - elapsed);
            }
        }
    });
}

// ------------------------------------------------------------------ app
#[derive(Default, Clone)]
struct DeviceInfo {
    name: String,
    device_type: String,
    addr: Option<SocketAddr>,
    last_seen: Option<Instant>,
    battery: Option<(i32, bool)>,
    connectivity: String,
    capabilities: Vec<String>,
    command_names: Vec<String>,
}
struct Notif { peer: String, id: String, app: String, title: String, text: String, actions: Vec<String> }
struct Incoming { name: String, size: u64, re: Reassembler }

struct App {
    cfg: Config,
    cfg_path: PathBuf,
    trusted: Arc<Mutex<TrustedStore>>,
    trusted_path: PathBuf,
    tx: mpsc::Sender<Event>,
    rx: mpsc::Receiver<Event>,
    devices: HashMap<String, DeviceInfo>,
    conns: HashMap<String, ConnHandle>,
    gates: HashMap<String, PairingGate>,
    connecting: HashSet<String>, // addrs with a connect in flight
    last_connect: HashMap<String, Instant>,
    selected: Option<String>,
    log: Vec<String>,
    notifications: Vec<Notif>,
    sms_threads: Vec<SmsThread>,
    media: Option<(String, String, bool, i32)>,
    remote_path: String,
    remote_entries: Vec<FileEntry>,
    pending_pair: Option<String>, // peer_id awaiting our accept/reject
    ci_probed: HashSet<String>, // peers already sent the CI probe
    screenshot_done: bool,
    incoming: HashMap<String, Incoming>,
    outgoing: HashMap<String, (String, PathBuf)>, // transfer_id -> (peer_id, path)
    screen_tex: Option<egui::TextureHandle>,
    screen_dims: (u32, u32),
    screen_seq: u64,
    viewing: bool,
    share_stop: Option<Arc<AtomicBool>>,
    share_dims: (u32, u32),
    screen_error: String,
    screen_drag_start: Option<egui::Pos2>,
    last_clip: String,
    last_clip_poll: Instant,
    last_battery_send: Instant,
    last_cfg_json: String,
    frames: u64,
    // inputs
    direct_ip: String,
    share_text: String,
    share_url: String,
    sms_address: String,
    notif_reply: String,
    sms_body: String,
    notif_title: String,
    notif_text: String,
    screen_text: String,
    mousepad_text: String,
    new_cmd_name: String,
    new_cmd_command: String,
}

impl App {
    fn new() -> Self {
        let (cfg, cfg_path) = load_config();
        cfg.save(&cfg_path);
        let trusted_path = config_dir().join("trusted.json");
        let trusted = Arc::new(Mutex::new(TrustedStore::load(&trusted_path)));
        let (tx, rx) = mpsc::channel();
        start_network(&cfg, trusted.clone(), tx.clone());
        // Diagnostics/testing hooks: GLASSCONNECT_CONNECT=host:port auto-connects
        // on startup (used for two-instance loopback checks / screenshots).
        if let Ok(addr) = std::env::var("GLASSCONNECT_CONNECT") {
            if let Ok(addr) = addr.parse::<SocketAddr>() {
                connect_to(addr, &cfg, trusted.clone(), tx.clone());
            }
        }
        let mut devices = HashMap::new();
        for d in trusted.lock().unwrap().devices.values() {
            devices.insert(d.id.clone(), DeviceInfo {
                name: d.name.clone(), device_type: d.device_type.clone(), ..Default::default()
            });
        }
        Self {
            last_cfg_json: serde_json::to_string(&cfg).unwrap_or_default(),
            cfg, cfg_path, trusted, trusted_path, tx, rx,
            devices, conns: HashMap::new(), gates: HashMap::new(),
            connecting: HashSet::new(), last_connect: HashMap::new(), selected: None,
            log: vec!["GlassConnect started".into()],
            notifications: Vec::new(), sms_threads: Vec::new(), media: None,
            remote_path: String::new(), remote_entries: Vec::new(),
            pending_pair: None, ci_probed: HashSet::new(), screenshot_done: false, incoming: HashMap::new(), outgoing: HashMap::new(),
            screen_tex: None, screen_dims: (0, 0), screen_seq: 0, viewing: false,
            share_stop: None, share_dims: (1920, 1080), screen_error: String::new(), screen_drag_start: None,
            last_clip: clipboard_get().unwrap_or_default(),
            last_clip_poll: Instant::now(), last_battery_send: Instant::now() - Duration::from_secs(3600),
            frames: 0,
            direct_ip: String::new(), share_text: String::new(), share_url: String::new(),
            sms_address: String::new(), sms_body: String::new(), notif_reply: String::new(),
            notif_title: String::new(), notif_text: String::new(),
            screen_text: String::new(), mousepad_text: String::new(),
            new_cmd_name: String::new(), new_cmd_command: String::new(),
        }
    }

    fn log(&mut self, s: impl Into<String>) {
        let s = s.into();
        if auto_accept() { eprintln!("GLASSCONNECT-CI {s}"); }
        self.log.push(s);
        if self.log.len() > 300 { self.log.drain(..100); }
    }

    fn selected_conn(&self) -> Option<ConnHandle> {
        self.selected.as_ref().and_then(|id| self.conns.get(id).cloned())
    }
    fn send_selected(&mut self, msg: &Message) {
        match self.selected_conn() {
            Some(c) => if let Err(e) = c.send(msg) { self.log(format!("send {} failed: {e}", msg.type_name())); },
            None => self.log("no device connected/selected"),
        }
    }
    fn send_to(&mut self, peer: &str, msg: &Message) {
        if let Some(c) = self.conns.get(peer).cloned() {
            // Never send feature traffic to an unpaired peer (the old
            // periodic battery did, and the phone rejected every one).
            if !c.paired.load(Ordering::SeqCst) && !allowed_unpaired(msg) {
                return;
            }
            if let Err(e) = c.send(msg) { self.log(format!("send {} failed: {e}", msg.type_name())); }
        }
    }

    /// Manual connect with dedupe + backoff: ignore repeat clicks while a
    /// connect is in flight, already connected, or within 2s of the last
    /// attempt to the same address (no connection spam / glare storms).
    fn connect(&mut self, addr: SocketAddr) {
        let key = addr.to_string();
        if self.conns.values().any(|c| c.addr == key) {
            self.log(format!("already connected to {key}"));
            return;
        }
        if self.connecting.contains(&key) {
            self.log(format!("already connecting to {key}…"));
            return;
        }
        if let Some(t) = self.last_connect.get(&key) {
            if t.elapsed() < Duration::from_secs(2) {
                self.log(format!("connect to {key} throttled — wait a moment"));
                return;
            }
        }
        self.last_connect.insert(key.clone(), Instant::now());
        self.connecting.insert(key);
        connect_to(addr, &self.cfg, self.trusted.clone(), self.tx.clone());
    }

    fn accept_pair(&mut self, ctx: &egui::Context, peer: &str) {
        let Some(c) = self.conns.get(peer).cloned() else { return };
        c.paired.store(true, Ordering::SeqCst);
        self.trust_peer(&c);
        let replay = self.gates.entry(peer.to_string())
            .or_insert_with(|| PairingGate::new(false)).accept_local();
        self.send_to(peer, &Message::PairAccept {});
        self.announce_self(peer);
        self.pending_pair = None;
        self.log(format!("paired with {}", c.name));
        for m in replay { self.handle_msg(ctx, peer.to_string(), m); }
        self.ci_probe(peer, false);
    }

    /// CI probe (GLASSCONNECT_AUTO_ACCEPT=1 only): once paired, prove the
    /// real desktop->phone path with a ping, clipboard and a small file.
    fn ci_probe(&mut self, peer: &str, force: bool) {
        // force: peer accepted after us — our first probe may have been
        // dropped pre-pair on their side, so re-probe (like re-announce).
        if !auto_accept() || (!force && !self.ci_probed.insert(peer.to_string())) { return; }
        self.ci_probed.insert(peer.to_string());
        self.log("CI probe: sending ping/clipboard/file to paired peer");
        self.send_to(peer, &Message::Ping { msg: "ci hello from desktop".into() });
        self.send_to(peer, &Message::Clipboard { text: "ci-clipboard-from-desktop".into() });
        let path = std::env::temp_dir().join("glassconnect-ci-hello.txt");
        if std::fs::write(&path, b"glassconnect-ci-file\n".repeat(100)).is_ok() {
            self.start_file_send(peer, path);
        }
    }

    fn reject_pair(&mut self, peer: &str) {
        if let Some(c) = self.conns.get(peer).cloned() {
            self.send_to(peer, &Message::PairReject {});
            c.shutdown();
            self.log(format!("pairing with {} rejected", c.name));
        }
        self.pending_pair = None;
    }

    fn announce_self(&mut self, peer: &str) {
        let features: Vec<String> = [
            ("clipboard", self.cfg.settings.clipboard),
            ("notifications", self.cfg.settings.notifications),
            ("files", self.cfg.settings.files),
            ("sms", self.cfg.settings.sms),
            ("media", self.cfg.settings.media),
            ("remote_input", self.cfg.settings.remote_input),
            ("presentation", self.cfg.settings.presentation),
            ("run_commands", self.cfg.settings.run_commands),
            ("screen_view", self.cfg.settings.screen_view),
            ("screen_share", self.cfg.settings.screen_share),
        ].iter().filter(|(_, on)| *on).map(|(n, _)| n.to_string()).collect();
        self.send_to(peer, &Message::Capabilities { features });
        let names: Vec<String> = if self.cfg.settings.run_commands {
            self.cfg.commands.iter().map(|c| c.name.clone()).collect()
        } else { Vec::new() };
        self.send_to(peer, &Message::CommandList { names });
        if let Some((level, charging)) = battery_status() {
            self.send_to(peer, &Message::Battery { level, charging });
        }
        self.send_to(peer, &Message::Connectivity { signal: -1, network: "desktop".into() });
        if let Some((title, artist, playing)) = media_status() {
            self.send_to(peer, &Message::Media { title, artist, playing, volume: -1 });
        }
    }

    fn start_file_send(&mut self, peer: &str, path: PathBuf) {
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let name = path.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or("file".into());
        let tid = uuid::Uuid::new_v4().to_string();
        self.outgoing.insert(tid.clone(), (peer.to_string(), path));
        self.send_to(peer, &Message::FileOffer {
            transfer_id: tid, name, size, mime: "application/octet-stream".into(),
        });
    }

    fn poll_events(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                Event::Log(s) => self.log(s),
                Event::ScreenError(e) => {
                    self.screen_error = e.clone();
                    self.share_stop = None;
                    self.log(format!("screen share stopped: {e}"));
                }
                Event::Discovered(a, addr) => {
                    let d = self.devices.entry(a.id.clone()).or_default();
                    d.name = a.name;
                    d.device_type = a.device_type;
                    d.addr = Some(SocketAddr::new(addr.ip(), a.port));
                    d.last_seen = Some(Instant::now());
                }
                Event::ConnectFailed(addr, why) => {
                    self.connecting.remove(&addr);
                    self.log(format!("connect {addr} failed: {why}"));
                }
                Event::Connected(handle, initiator) => {
                    let peer = handle.peer_id.clone();
                    self.connecting.remove(&handle.addr);
                    // Duplicate connection for the same peer (both sides
                    // connected at once, or a reconnect): keep exactly one,
                    // chosen by the protocol glare tie-break so both devices
                    // keep the same connection.
                    let duplicate_loser = match self.conns.get(&peer) {
                        Some(existing) => !keep_new_connection(
                            &self.cfg.id, &peer, existing.is_initiator, handle.is_initiator),
                        None => false,
                    };
                    if duplicate_loser {
                        self.log(format!("closing duplicate connection to {} (keeping the existing one)", handle.name));
                        handle.shutdown();
                    } else {
                        if let Some(existing) = self.conns.get(&peer).cloned() {
                            self.log(format!("replacing duplicate connection to {}", handle.name));
                            existing.shutdown();
                        }
                        let paired = handle.paired.load(Ordering::SeqCst);
                        self.log(format!("connected to {} ({}) via {} — {}",
                            handle.name, handle.device_type, handle.addr,
                            if paired { "paired (trusted)" } else { "not paired yet" }));
                        if handle.trust == "pubkey_changed" {
                            self.log(format!("WARNING: {} presented a DIFFERENT key than the trusted one — re-pair only if you expect this", handle.name));
                        }
                        let d = self.devices.entry(peer.clone()).or_default();
                        d.name = handle.name.clone();
                        d.device_type = handle.device_type.clone();
                        d.last_seen = Some(Instant::now());
                        let code = handle.pairing_code.clone();
                        let name = handle.name.clone();
                        self.conns.insert(peer.clone(), (*handle).clone());
                        self.gates.insert(peer.clone(), PairingGate::new(paired));
                        if self.selected.is_none() { self.selected = Some(peer.clone()); }
                        if paired {
                            self.announce_self(&peer);
                        } else {
                            // Ask to pair whichever side initiated. If the
                            // phone already trusts us it will never send a
                            // pair_request of its own (asymmetric trust) —
                            // ours puts an accept prompt on the phone, and
                            // its announce burst surfaces the panel here.
                            let ask = self.gates.get_mut(&peer)
                                .map(|g| g.should_send_pair_request()).unwrap_or(false);
                            if ask {
                                let my_name = self.cfg.name.clone();
                                self.send_to(&peer, &Message::PairRequest { name: my_name });
                            }
                            self.log(format!("pairing code {code} — accept on {name} or here if the codes match"));
                            let _ = initiator;
                        }
                    }
                }
                Event::Disconnected(peer, conn_id, why) => {
                    // Only the live connection may clear state; a stale
                    // duplicate closing must not disconnect its replacement.
                    if self.conns.get(&peer).map(|c| c.conn_id) == Some(conn_id) {
                        self.conns.remove(&peer);
                        self.gates.remove(&peer);
                        if self.pending_pair.as_deref() == Some(&peer) { self.pending_pair = None; }
                        self.log(format!("disconnected {peer}: {why}"));
                    }
                }
                Event::Msg(peer, conn_id, msg) => {
                    if self.conns.get(&peer).map(|c| c.conn_id) != Some(conn_id) {
                        // Stale duplicate connection: ignore its traffic.
                    } else if matches!(msg, Message::PairRequest { .. })
                        && self.conns.get(&peer).map(|c| c.paired.load(Ordering::SeqCst)).unwrap_or(false)
                    {
                        // We trust them but they don't trust us (asymmetric):
                        // re-confirm pairing instead of showing a prompt.
                        self.log("peer asked to pair again — re-confirming (already trusted here)");
                        self.send_to(&peer, &Message::PairAccept {});
                        self.announce_self(&peer);
                    } else {
                        let paired_now = self.conns.get(&peer)
                            .map(|c| c.paired.load(Ordering::SeqCst)).unwrap_or(false);
                        let gate = self.gates.entry(peer.clone())
                            .or_insert_with(|| PairingGate::new(paired_now));
                        let action = gate.on_incoming(&msg);
                        let pre_count = gate.pre_pair_count;
                        match action {
                            GateAction::Deliver | GateAction::Rejected => {
                                if action == GateAction::Rejected {
                                    if let Some(c) = self.conns.get(&peer).cloned() { c.shutdown(); }
                                }
                                self.handle_msg(ctx, peer, msg);
                            }
                            GateAction::ShowPairing => {
                                self.pending_pair = Some(peer.clone());
                                self.selected = Some(peer.clone());
                                self.handle_msg(ctx, peer, msg);
                            }
                            GateAction::QueuedPrePair | GateAction::DroppedPrePair => {
                                // Suppress (announce state is queued for
                                // replay on accept); log once, not per
                                // message, and surface the pairing panel.
                                if pre_count == 1 {
                                    let (name, code) = self.conns.get(&peer)
                                        .map(|c| (c.name.clone(), c.pairing_code.clone()))
                                        .unwrap_or_default();
                                    self.pending_pair = Some(peer.clone());
                                    self.selected = Some(peer.clone());
                                    self.log(format!(
                                        "{name} sent {} before pairing — it may already trust this desktop. Check code {code} matches and press Accept to pair.",
                                        msg.type_name()));
                                    notify_native("GlassConnect pairing",
                                        &format!("{name} wants to pair. Code {code} — accept only if it matches."));
                                }
                            }
                            GateAction::PairedNow => {
                                self.handle_msg(ctx, peer.clone(), msg);
                                let replay = self.gates.get_mut(&peer)
                                    .map(|g| g.take_queued()).unwrap_or_default();
                                for m in replay { self.handle_msg(ctx, peer.clone(), m); }
                            }
                        }
                    }
                }
            }
        }
        // CI only: auto-accept a pending pairing (see auto_accept()).
        if auto_accept() {
            if let Some(peer) = self.pending_pair.clone() {
                self.log(format!("CI auto-accepting pairing with {peer}"));
                self.accept_pair(ctx, &peer);
            }
        }
    }

    fn handle_msg(&mut self, ctx: &egui::Context, peer: String, msg: Message) {
        let s = self.cfg.settings.clone();
        match msg {
            Message::PairRequest { name } => {
                if let Some(c) = self.conns.get(&peer) {
                    self.log(format!("pair request from {name} — code {}", c.pairing_code));
                }
                self.pending_pair = Some(peer);
            }
            Message::PairAccept {} => {
                if let Some(c) = self.conns.get(&peer).cloned() {
                    c.paired.store(true, Ordering::SeqCst);
                    self.trust_peer(&c);
                    self.log(format!("paired with {}", c.name));
                    self.announce_self(&peer);
                    self.ci_probe(&peer.clone(), true);
                }
            }
            Message::PairReject {} => self.log("pairing rejected by peer"),
            Message::Ping { msg } => {
                self.log(format!("ping: {msg}"));
                self.send_to(&peer, &Message::Pong {});
                notify_native("GlassConnect ping", &msg);
            }
            Message::Pong {} => self.log("pong received"),
            Message::Battery { level, charging } => {
                let d = self.devices.entry(peer).or_default();
                d.battery = Some((level, charging));
            }
            Message::BatteryAlert { level } => {
                notify_native("Phone battery low", &format!("{level}%"));
                self.log(format!("battery alert: {level}%"));
            }
            Message::Notification { id, app, title, text, actions } => {
                if !s.notifications { return; }
                notify_native(&format!("{app}: {title}"), &text);
                self.notifications.retain(|n| !(n.peer == peer && n.id == id));
                self.notifications.insert(0, Notif { peer, id, app, title, text, actions });
                self.notifications.truncate(50);
            }
            Message::NotificationAction { id, action_index, text: _ } => {
                self.log(format!("notification action {action_index} on {id} (desktop notifications have no actions to run)"));
            }
            Message::NotificationDismiss { id } => {
                self.notifications.retain(|n| n.id != id);
            }
            Message::Clipboard { text } => {
                if !s.clipboard { return; }
                match clipboard_set(&text) {
                    Ok(()) => { self.last_clip = text; self.log("clipboard received from peer"); }
                    Err(e) => self.log(format!("clipboard set failed: {e}")),
                }
            }
            Message::ShareText { text } => {
                if !s.share { return; }
                let _ = clipboard_set(&text);
                self.last_clip = text.clone();
                notify_native("Shared text (copied)", &text);
                self.log(format!("shared text: {text}"));
            }
            Message::ShareUrl { url } => {
                if !s.share { return; }
                self.log(format!("opening shared URL {url}"));
                if let Err(e) = open::that(&url) { self.log(format!("open url failed: {e}")); }
            }
            Message::FileOffer { transfer_id, name, size, .. } => {
                if !s.files {
                    self.send_to(&peer, &Message::FileReject { transfer_id });
                    return;
                }
                self.log(format!("receiving file {name} ({size} bytes)"));
                self.incoming.insert(transfer_id.clone(), Incoming { name, size, re: Reassembler::new() });
                self.send_to(&peer, &Message::FileAccept { transfer_id });
            }
            Message::FileAccept { transfer_id } => {
                if let Some((p, path)) = self.outgoing.remove(&transfer_id) {
                    if let Some(conn) = self.conns.get(&p).cloned() {
                        let tx = self.tx.clone();
                        std::thread::spawn(move || {
                            match std::fs::read(&path) {
                                Ok(data) => {
                                    for chunk in chunk_file(&transfer_id, &data) {
                                        if conn.send(&chunk).is_err() { return; }
                                    }
                                    let _ = conn.send(&Message::FileDone {
                                        transfer_id: transfer_id.clone(), sha256: sha256_hex(&data) });
                                    let _ = tx.send(Event::Log(format!("sent {} ({} bytes)", path.display(), data.len())));
                                }
                                Err(e) => { let _ = tx.send(Event::Log(format!("read {} failed: {e}", path.display()))); }
                            }
                        });
                    }
                }
            }
            Message::FileReject { transfer_id } => {
                self.outgoing.remove(&transfer_id);
                self.log("peer rejected file offer");
            }
            Message::FileChunk { transfer_id, seq, data_b64 } => {
                if let Some(inc) = self.incoming.get_mut(&transfer_id) {
                    match inc.re.add(seq, &data_b64) {
                        Ok(received) => {
                            let total = inc.size;
                            if received == total || received % (1024 * 1024) < FILE_CHUNK as u64 {
                                self.send_to(&peer, &Message::FileProgress { transfer_id: transfer_id.clone(), received });
                            }
                        }
                        Err(e) => self.log(format!("file chunk error: {e}")),
                    }
                }
            }
            Message::FileDone { transfer_id, sha256 } => {
                if let Some(inc) = self.incoming.remove(&transfer_id) {
                    match inc.re.finish(&sha256) {
                        Ok(data) => {
                            let dir = self.cfg.downloads();
                            let _ = std::fs::create_dir_all(&dir);
                            let name = safe_file_name(&inc.name).unwrap_or_else(|_| "received-file".into());
                            let mut dest = dir.join(&name);
                            let mut n = 1;
                            while dest.exists() {
                                dest = dir.join(format!("{name}.{n}"));
                                n += 1;
                            }
                            match std::fs::write(&dest, &data) {
                                Ok(()) => {
                                    self.log(format!("file saved to {}", dest.display()));
                                    notify_native("File received", &dest.display().to_string());
                                }
                                Err(e) => self.log(format!("save file failed: {e}")),
                            }
                        }
                        Err(e) => self.log(format!("file transfer failed verification: {e}")),
                    }
                }
            }
            Message::FileProgress { received, .. } => self.log(format!("peer received {received} bytes")),
            Message::SmsListRequest {} => self.log("peer asked for SMS list — desktops have no SMS, ignoring"),
            Message::SmsList { threads } => {
                self.log(format!("received {} SMS threads", threads.len()));
                self.sms_threads = threads;
            }
            Message::SmsSend { .. } => self.log("peer asked desktop to send SMS — not possible, ignoring"),
            Message::SmsReceived { address, body, .. } => {
                if !s.sms { return; }
                notify_native(&format!("SMS from {address}"), &body);
                self.sms_threads.insert(0, SmsThread { id: String::new(), address, body, date: 0, read: false });
            }
            Message::Telephony { event, number, name } => {
                notify_native(&format!("Call {event}"), &format!("{name} {number}"));
                self.log(format!("telephony {event}: {name} {number}"));
            }
            Message::Media { title, artist, playing, volume } => {
                self.media = Some((title, artist, playing, volume));
            }
            Message::MediaControl { action, value } => {
                if !s.media { return; }
                if let Err(e) = media_control(&action, value) { self.log(format!("media control failed: {e}")); }
            }
            Message::RemoteInput { kind, x, y, dx, dy, button, key, text } => {
                if !s.remote_input { return; }
                if let Err(e) = apply_remote_input(&kind, x, y, dx, dy, &button, &key, &text) {
                    self.log(format!("remote input failed: {e}"));
                }
            }
            Message::Presentation { action } => {
                if !s.presentation { return; }
                if let Err(e) = apply_presentation(&action) { self.log(format!("presentation failed: {e}")); }
            }
            Message::FindPhone { ring } => {
                if !s.find { return; }
                if ring {
                    notify_native("Find my desktop", "Your phone is looking for this computer");
                    self.log("find-my-desktop ring received");
                }
            }
            Message::RunCommand { name } => {
                if !s.run_commands { self.log(format!("run_command '{name}' blocked (feature off)")); return; }
                match self.cfg.commands.iter().find(|c| c.name == name).cloned() {
                    Some(c) => {
                        self.log(format!("running allowlisted command '{}': {}", c.name, c.command));
                        #[cfg(windows)]
                        let spawned = std::process::Command::new("cmd").args(["/C", &c.command]).spawn();
                        #[cfg(not(windows))]
                        let spawned = std::process::Command::new("sh").args(["-c", &c.command]).spawn();
                        if let Err(e) = spawned { self.log(format!("command failed to start: {e}")); }
                    }
                    None => self.log(format!("run_command '{name}' rejected — not in your allowlist")),
                }
            }
            Message::CommandList { names } => {
                self.devices.entry(peer).or_default().command_names = names;
            }
            Message::Lock {} => {
                if !s.lock_remote { return; }
                match lock_desktop() {
                    Ok(()) => self.log("desktop locked by peer"),
                    Err(e) => self.log(format!("lock failed: {e}")),
                }
            }
            Message::Connectivity { signal, network } => {
                self.devices.entry(peer).or_default().connectivity =
                    if signal >= 0 { format!("{network} ({signal})") } else { network };
            }
            Message::FilesListRequest { path } => {
                if !s.files { return; }
                self.serve_files_list(&peer, &path);
            }
            Message::FilesList { path, entries } => {
                self.remote_path = path;
                self.remote_entries = entries;
            }
            Message::FilesDownload { path } => {
                if !s.files { return; }
                if self.cfg.shared_folder.is_empty() {
                    self.log("files_download rejected: no shared folder configured");
                    return;
                }
                match safe_join(std::path::Path::new(&self.cfg.shared_folder), &path) {
                    Ok(full) if full.is_file() => self.start_file_send(&peer, full),
                    Ok(_) => self.log(format!("files_download '{path}' is not a file")),
                    Err(e) => self.log(format!("files_download '{path}' rejected: {e}")),
                }
            }
            Message::ScreenStart { width, height, quality } => {
                if !s.screen_share {
                    self.log("screen_start rejected (screen sharing off in Settings)");
                    return;
                }
                self.start_sharing(&peer, width, height, quality);
            }
            Message::ScreenStop {} => {
                self.stop_sharing();
                self.viewing = false;
                self.log("screen stopped by peer");
            }
            Message::ScreenFrame { seq, width, height, jpeg_b64 } => {
                if !s.screen_view { return; }
                match B64.decode(&jpeg_b64).ok()
                    .and_then(|j| image::load_from_memory(&j).ok()) {
                    Some(img) => {
                        let rgba = img.to_rgba8();
                        let (w, h) = (rgba.width() as usize, rgba.height() as usize);
                        let color = egui::ColorImage::from_rgba_unmultiplied([w, h], rgba.as_raw());
                        self.screen_tex = Some(ctx.load_texture("phone-screen", color, egui::TextureOptions::LINEAR));
                        self.screen_dims = (width, height);
                        self.screen_seq = seq;
                    }
                    None => self.log("bad screen frame (JPEG decode failed)"),
                }
            }
            Message::ScreenInput { kind, x, y, x2: _, y2: _, text, key } => {
                if !s.screen_share { return; }
                // Coordinates may be normalized 0..1 or pixels of the shared frame.
                let (sw, sh) = (self.share_dims.0 as f64, self.share_dims.1 as f64);
                let px = if x <= 1.0 { x * sw } else { x };
                let py = if y <= 1.0 { y * sh } else { y };
                let r = match kind.as_str() {
                    "tap" => apply_remote_input("mouse_click", px, py, 0.0, 0.0, "left", "", ""),
                    "swipe" => apply_remote_input("mouse_move", px, py, 0.0, 0.0, "", "", ""),
                    "key" => apply_remote_input("key", 0.0, 0.0, 0.0, 0.0, "", &key, ""),
                    "text" => apply_remote_input("text", 0.0, 0.0, 0.0, 0.0, "", "", &text),
                    "back" => apply_remote_input("key", 0.0, 0.0, 0.0, 0.0, "", "escape", ""),
                    "home" | "recents" => Err(format!("'{kind}' has no desktop equivalent")),
                    other => Err(format!("unknown screen_input kind {other}")),
                };
                if let Err(e) = r { self.log(format!("screen input: {e}")); }
            }
            Message::SettingsSync { settings } => {
                self.log(format!("peer settings_sync received (not auto-applied): {settings}"));
            }
            Message::Capabilities { features } => {
                self.devices.entry(peer).or_default().capabilities = features;
            }
        }
    }

    fn trust_peer(&mut self, c: &ConnHandle) {
        let mut t = self.trusted.lock().unwrap();
        t.trust(TrustedDevice {
            id: c.peer_id.clone(), name: c.name.clone(),
            device_type: c.device_type.clone(), pubkey: c.pubkey.clone(),
        });
        let _ = t.save(&self.trusted_path);
    }

    fn serve_files_list(&mut self, peer: &str, path: &str) {
        if self.cfg.shared_folder.is_empty() {
            self.send_to(peer, &Message::FilesList { path: path.into(), entries: Vec::new() });
            self.log("files_list_request: no shared folder configured (sent empty list)");
            return;
        }
        let base = std::path::Path::new(&self.cfg.shared_folder).to_path_buf();
        match safe_join(&base, path) {
            Ok(dir) => {
                let mut entries = Vec::new();
                if let Ok(rd) = std::fs::read_dir(&dir) {
                    for e in rd.flatten() {
                        let md = e.metadata().ok();
                        entries.push(FileEntry {
                            name: e.file_name().to_string_lossy().to_string(),
                            is_dir: md.as_ref().map(|m| m.is_dir()).unwrap_or(false),
                            size: md.map(|m| m.len()).unwrap_or(0),
                        });
                    }
                }
                entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then(a.name.cmp(&b.name)));
                self.send_to(peer, &Message::FilesList { path: path.into(), entries });
            }
            Err(e) => {
                self.log(format!("files_list_request '{path}' rejected: {e}"));
                self.send_to(peer, &Message::FilesList { path: path.into(), entries: Vec::new() });
            }
        }
    }

    fn start_sharing(&mut self, peer: &str, width: u32, _height: u32, quality: u32) {
        self.stop_sharing();
        if let Some(conn) = self.conns.get(peer).cloned() {
            // Probe capture first so errors surface immediately in the UI.
            match capture_screen() {
                Ok((w, h, _)) => {
                    self.share_dims = (w, h);
                    self.screen_error.clear();
                    let stop = Arc::new(AtomicBool::new(false));
                    self.share_stop = Some(stop.clone());
                    start_screen_share(conn, width, quality, stop, self.tx.clone());
                    self.log(format!("sharing desktop screen ({w}x{h})"));
                }
                Err(e) => {
                    self.screen_error = e.clone();
                    self.log(format!("cannot share screen: {e}"));
                }
            }
        }
    }
    fn stop_sharing(&mut self) {
        if let Some(stop) = self.share_stop.take() {
            stop.store(true, Ordering::SeqCst);
        }
    }

    fn periodic(&mut self) {
        // Clipboard watch -> sync to paired peers.
        if self.cfg.settings.clipboard && self.last_clip_poll.elapsed() > Duration::from_millis(900) {
            self.last_clip_poll = Instant::now();
            if let Some(text) = clipboard_get() {
                if !text.is_empty() && text != self.last_clip {
                    self.last_clip = text.clone();
                    let peers: Vec<String> = self.conns.values()
                        .filter(|c| c.paired.load(Ordering::SeqCst))
                        .map(|c| c.peer_id.clone()).collect();
                    for p in peers {
                        self.send_to(&p, &Message::Clipboard { text: text.clone() });
                    }
                }
            }
        }
        if self.last_battery_send.elapsed() > Duration::from_secs(60) {
            self.last_battery_send = Instant::now();
            if let Some((level, charging)) = battery_status() {
                let peers: Vec<String> = self.conns.values()
                    .filter(|c| c.paired.load(Ordering::SeqCst))
                    .map(|c| c.peer_id.clone()).collect();
                for p in peers { self.send_to(&p, &Message::Battery { level, charging }); }
            }
        }
        // Persist config if anything changed (settings, commands, folders).
        let json = serde_json::to_string(&self.cfg).unwrap_or_default();
        if json != self.last_cfg_json {
            self.last_cfg_json = json;
            self.cfg.save(&self.cfg_path);
        }
    }
}

// ------------------------------------------------------------------ UI
impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.frames += 1;
        self.poll_events(ctx);
        self.periodic();
        ctx.request_repaint_after(Duration::from_millis(250));

        // Screenshot hook for docs/CI: GLASSCONNECT_SCREENSHOT=/path.png
        if let Ok(path) = std::env::var("GLASSCONNECT_SCREENSHOT") {
            // In CI auto-accept mode wait until paired+probed so the shot
            // shows the live paired UI; standalone docs shot at frame 90.
            let ready = self.frames >= 90 && (!auto_accept() || !self.ci_probed.is_empty());
            if ready && !self.screenshot_done {
                self.screenshot_done = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot);
            }
            let shot = ctx.input(|i| i.events.iter().find_map(|e| match e {
                egui::Event::Screenshot { image, .. } => Some(image.clone()),
                _ => None,
            }));
            if let Some(img) = shot {
                let (w, h) = (img.width() as u32, img.height() as u32);
                let raw: Vec<u8> = img.pixels.iter().flat_map(|p| p.to_array()).collect();
                if let Some(buf) = image::RgbaImage::from_raw(w, h, raw) {
                    let _ = buf.save(&path);
                    self.log(format!("screenshot saved to {path}"));
                }
                self.screenshot_done = true;
                if !auto_accept() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }

        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("GlassConnect");
                egui::Frame::none()
                    .fill(egui::Color32::from_rgb(38, 84, 124))
                    .rounding(egui::Rounding::same(4.0))
                    .inner_margin(egui::Margin::symmetric(6.0, 2.0))
                    .show(ui, |ui| {
                        ui.label(egui::RichText::new(format!("v{VERSION}"))
                            .color(egui::Color32::WHITE).strong());
                    });
                ui.label(format!("{} · port {}", self.cfg.name, self.cfg.port));
                if let Some((level, charging)) = battery_status() {
                    ui.label(format!("battery {level}%{}", if charging { " charging" } else { "" }));
                }
                let paired_n = self.conns.values()
                    .filter(|c| c.paired.load(Ordering::SeqCst)).count();
                if paired_n > 0 {
                    ui.colored_label(egui::Color32::from_rgb(80, 200, 120),
                        format!("● {paired_n} paired & connected"));
                } else if !self.conns.is_empty() {
                    ui.colored_label(egui::Color32::from_rgb(230, 180, 80),
                        "◐ pairing…");
                } else {
                    ui.label("○ no device connected");
                }
            });
        });

        // Pairing panel — prominent, above everything, until accepted/rejected.
        if let Some(peer) = self.pending_pair.clone() {
            if let Some(c) = self.conns.get(&peer).cloned() {
                egui::TopBottomPanel::top("pair").show(ctx, |ui| {
                    ui.add_space(6.0);
                    ui.heading(format!("Pair with {}?", c.name));
                    ui.horizontal(|ui| {
                        ui.label("Pairing code:");
                        ui.label(egui::RichText::new(&c.pairing_code)
                            .size(36.0).monospace().strong());
                    });
                    ui.label("Only accept if this exact code is shown on the other device.                               If the phone already says it is paired, accepting here completes pairing on this desktop.");
                    if c.trust == "pubkey_changed" {
                        ui.colored_label(egui::Color32::RED,
                            "WARNING: this device's key changed since you trusted it! Only accept if you expect this (e.g. app reinstalled).");
                    }
                    ui.horizontal(|ui| {
                        if ui.add_sized([150.0, 38.0],
                            egui::Button::new(egui::RichText::new("Accept").size(17.0).strong())).clicked() {
                            self.accept_pair(ctx, &peer);
                        }
                        if ui.add_sized([150.0, 38.0],
                            egui::Button::new(egui::RichText::new("Reject").size(17.0))).clicked() {
                            self.reject_pair(&peer);
                        }
                    });
                    ui.add_space(6.0);
                });
            } else {
                self.pending_pair = None;
            }
        } else if let Some(c) = self.selected_conn() {
            // Connected but not paired and the peer has not asked (yet):
            // still show the code and let the user accept here — this is
            // the asymmetric-trust case where the phone thinks it is paired.
            if !c.paired.load(Ordering::SeqCst) {
                let peer = c.peer_id.clone();
                egui::TopBottomPanel::top("pairing-wait").show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(format!("Pairing with {} — code", c.name));
                        ui.label(egui::RichText::new(&c.pairing_code)
                            .size(22.0).monospace().strong());
                        ui.label("Accept on the phone, or here if the codes match:");
                        if ui.button("Accept here").clicked() {
                            self.accept_pair(ctx, &peer);
                        }
                        if ui.button("Reject").clicked() {
                            self.reject_pair(&peer);
                        }
                    });
                });
            }
        }

        egui::SidePanel::left("devices").resizable(true).default_width(240.0).show(ctx, |ui| {
            ui.heading("Devices");
            let mut ids: Vec<String> = self.devices.keys().cloned().collect();
            ids.sort();
            if ids.is_empty() {
                ui.label("No devices discovered yet. Open GlassConnect on your phone on the same Wi-Fi, or connect by IP below.");
            }
            for id in ids {
                let d = self.devices.get(&id).cloned().unwrap_or_default();
                let connected = self.conns.contains_key(&id);
                let paired = self.conns.get(&id).map(|c| c.paired.load(Ordering::SeqCst)).unwrap_or(false);
                let online = d.last_seen.map(|t| t.elapsed() < Duration::from_secs(20)).unwrap_or(false);
                ui.group(|ui| {
                    let selected = self.selected.as_deref() == Some(&id);
                    if ui.selectable_label(selected, format!("{} ({})", d.name, d.device_type)).clicked() {
                        self.selected = Some(id.clone());
                    }
                    let is_trusted_dev = self.trusted.lock().unwrap().devices.contains_key(&id);
                    if connected && paired {
                        ui.colored_label(egui::Color32::from_rgb(80, 200, 120), "● paired & connected");
                    } else if connected {
                        ui.colored_label(egui::Color32::from_rgb(230, 180, 80), "◐ connected — pairing…");
                    } else if online && is_trusted_dev {
                        ui.label("○ online · paired before");
                    } else if online {
                        ui.label("○ online · not paired");
                    } else if is_trusted_dev {
                        ui.label("○ offline · paired before");
                    } else {
                        ui.label("○ offline");
                    }
                    if let Some((level, charging)) = d.battery {
                        ui.label(format!("battery {level}%{}", if charging { " charging" } else { "" }));
                    }
                    if !d.connectivity.is_empty() { ui.label(&d.connectivity); }
                    ui.horizontal(|ui| {
                        if !connected {
                            if let Some(addr) = d.addr {
                                if ui.button("Connect").clicked() {
                                    self.selected = Some(id.clone());
                                    self.connect(addr);
                                }
                            }
                        } else if ui.button("Disconnect").clicked() {
                            if let Some(c) = self.conns.get(&id) { c.shutdown(); }
                        }
                        let is_trusted = self.trusted.lock().unwrap().devices.contains_key(&id);
                        if is_trusted && ui.button("Unpair").clicked() {
                            let mut t = self.trusted.lock().unwrap();
                            t.untrust(&id);
                            let _ = t.save(&self.trusted_path);
                            drop(t);
                            if let Some(c) = self.conns.get(&id) {
                                c.paired.store(false, Ordering::SeqCst);
                                c.shutdown();
                            }
                            self.log(format!("unpaired {}", d.name));
                        }
                    });
                });
            }
            ui.separator();
            ui.label("Direct IP (host or host:port):");
            ui.text_edit_singleline(&mut self.direct_ip);
            if ui.button("Connect by IP").clicked() {
                let raw = self.direct_ip.trim().to_string();
                let with_port = if raw.contains(':') { raw } else { format!("{raw}:{}", self.cfg.port) };
                match with_port.parse::<SocketAddr>() {
                    Ok(addr) => self.connect(addr),
                    Err(_) => {
                        // Hostname: resolve.
                        use std::net::ToSocketAddrs;
                        match with_port.to_socket_addrs().ok().and_then(|mut i| i.next()) {
                            Some(addr) => self.connect(addr),
                            None => self.log(format!("cannot resolve '{with_port}'")),
                        }
                    }
                }
            }
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                self.main_panels(ui);
                self.settings_panel(ui);
                egui::CollapsingHeader::new("Diagnostics log").default_open(false).show(ui, |ui| {
                    for line in self.log.iter().rev().take(60) {
                        ui.label(line);
                    }
                });
            });
        });
    }
}

impl App {
    fn main_panels(&mut self, ui: &mut egui::Ui) {
        let Some(conn) = self.selected_conn() else {
            ui.heading("Not connected");
            ui.label("Pick a discovered device on the left and press Connect, or wait for your phone to connect to this desktop. Pairing shows a 6-digit code on both devices — accept only if they match.");
            return;
        };
        if !conn.paired.load(Ordering::SeqCst) {
            ui.heading(format!("Pairing with {}…", conn.name));
            ui.horizontal(|ui| {
                ui.label("Pairing code:");
                ui.label(egui::RichText::new(&conn.pairing_code)
                    .size(36.0).monospace().strong());
            });
            ui.label("Check this code matches the one on the phone, then accept on the phone —                       or accept here. If the phone already says it is paired, accepting here                       is what completes pairing on this desktop.");
            if conn.trust == "pubkey_changed" {
                ui.colored_label(egui::Color32::RED,
                    "WARNING: this device's key changed since you trusted it!");
            }
            let peer = conn.peer_id.clone();
            ui.horizontal(|ui| {
                if ui.add_sized([150.0, 38.0],
                    egui::Button::new(egui::RichText::new("Accept").size(17.0).strong())).clicked() {
                    let ctx = ui.ctx().clone();
                    self.accept_pair(&ctx, &peer);
                }
                if ui.add_sized([150.0, 38.0],
                    egui::Button::new(egui::RichText::new("Reject").size(17.0))).clicked() {
                    self.reject_pair(&peer);
                }
            });
            return;
        }
        let peer = conn.peer_id.clone();
        ui.heading(&conn.name);
        if let Some(d) = self.devices.get(&peer) {
            if !d.capabilities.is_empty() {
                ui.label(format!("features: {}", d.capabilities.join(", ")));
            }
        }

        egui::CollapsingHeader::new("Actions").default_open(true).show(ui, |ui| {
            ui.horizontal(|ui| {
                if ui.button("Ping").clicked() { self.send_selected(&Message::Ping { msg: "hello from desktop".into() }); }
                if ui.button("Find phone").clicked() { self.send_selected(&Message::FindPhone { ring: true }); }
                if ui.button("Stop ringing").clicked() { self.send_selected(&Message::FindPhone { ring: false }); }
                if ui.button("Lock phone").clicked() { self.send_selected(&Message::Lock {}); }
                if ui.button("Send clipboard").clicked() {
                    match clipboard_get() {
                        Some(t) => { self.last_clip = t.clone(); self.send_selected(&Message::Clipboard { text: t }); }
                        None => self.log("clipboard is empty or unavailable"),
                    }
                }
                if ui.button("Send file…").clicked() {
                    if let Some(path) = rfd::FileDialog::new().pick_file() {
                        self.start_file_send(&peer, path);
                    }
                }
            });
            ui.horizontal(|ui| {
                ui.label("Share text:");
                ui.text_edit_singleline(&mut self.share_text);
                if ui.button("Send").clicked() {
                    let t = self.share_text.clone();
                    self.send_selected(&Message::ShareText { text: t });
                }
            });
            ui.horizontal(|ui| {
                ui.label("Share URL:");
                ui.text_edit_singleline(&mut self.share_url);
                if ui.button("Send").clicked() {
                    let u = self.share_url.clone();
                    self.send_selected(&Message::ShareUrl { url: u });
                }
            });
        });

        egui::CollapsingHeader::new("Screen").default_open(true).show(ui, |ui| {
            ui.horizontal(|ui| {
                if !self.viewing {
                    if ui.button("View phone screen").clicked() {
                        self.viewing = true;
                        self.send_selected(&Message::ScreenStart { width: 1280, height: 720, quality: 70 });
                    }
                } else if ui.button("Stop viewing").clicked() {
                    self.viewing = false;
                    self.send_selected(&Message::ScreenStop {});
                }
                if self.share_stop.is_none() {
                    if ui.button("Share this desktop").clicked() {
                        self.start_sharing(&peer, 1280, 720, 65);
                    }
                } else if ui.button("Stop sharing desktop").clicked() {
                    self.stop_sharing();
                    self.send_selected(&Message::ScreenStop {});
                }
            });
            if !self.screen_error.is_empty() {
                ui.colored_label(egui::Color32::RED, &self.screen_error);
            }
            if self.share_stop.is_some() {
                ui.label("Sharing this desktop screen to the peer (they can tap/type to control it).");
            }
            if let Some(tex) = self.screen_tex.clone() {
                ui.label(format!("phone frame #{} ({}x{}) — click/drag to control", self.screen_seq, self.screen_dims.0, self.screen_dims.1));
                let avail = ui.available_width().min(720.0);
                let (fw, fh) = (self.screen_dims.0.max(1) as f32, self.screen_dims.1.max(1) as f32);
                let size = egui::vec2(avail, avail * fh / fw);
                let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::click_and_drag());
                ui.painter().image(tex.id(), rect, egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)), egui::Color32::WHITE);
                let norm = |p: egui::Pos2| (
                    ((p.x - rect.min.x) / rect.width()).clamp(0.0, 1.0) as f64,
                    ((p.y - rect.min.y) / rect.height()).clamp(0.0, 1.0) as f64,
                );
                if resp.clicked() {
                    if let Some(p) = resp.interact_pointer_pos() {
                        let (x, y) = norm(p);
                        self.send_selected(&Message::ScreenInput { kind: "tap".into(), x, y, x2: 0.0, y2: 0.0, text: String::new(), key: String::new() });
                    }
                }
                if resp.drag_started() {
                    self.screen_drag_start = resp.interact_pointer_pos();
                }
                if resp.drag_stopped() {
                    if let (Some(start), Some(end)) = (self.screen_drag_start.take(), resp.interact_pointer_pos()) {
                        let (x, y) = norm(start);
                        let (x2, y2) = norm(end);
                        if (x - x2).abs() > 0.02 || (y - y2).abs() > 0.02 {
                            self.send_selected(&Message::ScreenInput { kind: "swipe".into(), x, y, x2, y2, text: String::new(), key: String::new() });
                        }
                    }
                }
                ui.horizontal(|ui| {
                    for (label, kind) in [("Back", "back"), ("Home", "home"), ("Recents", "recents")] {
                        if ui.button(label).clicked() {
                            self.send_selected(&Message::ScreenInput { kind: kind.into(), x: 0.0, y: 0.0, x2: 0.0, y2: 0.0, text: String::new(), key: String::new() });
                        }
                    }
                    ui.text_edit_singleline(&mut self.screen_text);
                    if ui.button("Type on phone").clicked() {
                        let t = self.screen_text.clone();
                        self.send_selected(&Message::ScreenInput { kind: "text".into(), x: 0.0, y: 0.0, x2: 0.0, y2: 0.0, text: t, key: String::new() });
                    }
                    if ui.button("Enter").clicked() {
                        self.send_selected(&Message::ScreenInput { kind: "key".into(), x: 0.0, y: 0.0, x2: 0.0, y2: 0.0, text: String::new(), key: "enter".into() });
                    }
                });
            } else if self.viewing {
                ui.label("Waiting for phone screen frames… (the phone must grant screen-capture permission)");
            }
        });

        egui::CollapsingHeader::new("Notifications").default_open(true).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label("Send to phone:");
                ui.text_edit_singleline(&mut self.notif_title);
                ui.text_edit_singleline(&mut self.notif_text);
                if ui.button("Send").clicked() {
                    self.send_selected(&Message::Notification {
                        id: uuid::Uuid::new_v4().to_string(), app: "GlassConnect".into(),
                        title: self.notif_title.clone(), text: self.notif_text.clone(), actions: Vec::new(),
                    });
                }
            });
            ui.label("Desktop-notification forwarding: capturing other apps' notifications over D-Bus is not implemented yet — use Send above, or the test ping. Phone notifications appear here and as native desktop notifications.");
            ui.horizontal(|ui| { ui.label("Reply text (for Reply actions):"); ui.text_edit_singleline(&mut self.notif_reply); });
            let notifs: Vec<Notif> = self.notifications.iter()
                .map(|n| Notif { peer: n.peer.clone(), id: n.id.clone(), app: n.app.clone(), title: n.title.clone(), text: n.text.clone(), actions: n.actions.clone() })
                .collect();
            if notifs.is_empty() { ui.label("No phone notifications yet."); }
            for n in notifs {
                ui.group(|ui| {
                    ui.strong(format!("{} — {}", n.app, n.title));
                    ui.label(&n.text);
                    ui.horizontal(|ui| {
                        for (i, action) in n.actions.iter().enumerate() {
                            if ui.button(action).clicked() {
                                self.send_to(&n.peer, &Message::NotificationAction { id: n.id.clone(), action_index: i as i32, text: self.notif_reply.clone() });
                            }
                        }
                        if ui.button("Dismiss on phone").clicked() {
                            self.send_to(&n.peer, &Message::NotificationDismiss { id: n.id.clone() });
                            self.notifications.retain(|x| x.id != n.id);
                        }
                    });
                });
            }
        });

        egui::CollapsingHeader::new("SMS").default_open(false).show(ui, |ui| {
            if ui.button("Refresh SMS list").clicked() { self.send_selected(&Message::SmsListRequest {}); }
            ui.horizontal(|ui| {
                ui.label("To:");
                ui.text_edit_singleline(&mut self.sms_address);
                ui.label("Message:");
                ui.text_edit_singleline(&mut self.sms_body);
                if ui.button("Send SMS").clicked() {
                    self.send_selected(&Message::SmsSend { address: self.sms_address.clone(), body: self.sms_body.clone() });
                }
            });
            for t in &self.sms_threads {
                ui.label(format!("{} — {}", t.address, t.body));
            }
            if self.sms_threads.is_empty() { ui.label("No SMS loaded (phone needs SMS permission)."); }
        });

        egui::CollapsingHeader::new("Media").default_open(false).show(ui, |ui| {
            if let Some((title, artist, playing, volume)) = &self.media {
                ui.label(format!("{} — {} ({}{})", title, artist,
                    if *playing { "playing" } else { "paused" },
                    if *volume >= 0 { format!(", volume {volume}") } else { String::new() }));
            } else {
                ui.label("No media info from peer yet.");
            }
            ui.horizontal(|ui| {
                for (label, action) in [("⏮", "prev"), ("⏯", "play_pause"), ("⏭", "next"), ("Vol −", "volume_down"), ("Vol +", "volume_up")] {
                    if ui.button(label).clicked() {
                        self.send_selected(&Message::MediaControl { action: action.into(), value: 0 });
                    }
                }
            });
            ui.label("This desktop also accepts media control from the phone (playerctl/MPRIS on Linux if installed, else media keys).");
        });

        egui::CollapsingHeader::new("Remote input & presentation").default_open(false).show(ui, |ui| {
            ui.label("Mousepad: drag in the box to move the phone pointer, click to tap.");
            let (rect, resp) = ui.allocate_exact_size(egui::vec2(320.0, 180.0), egui::Sense::click_and_drag());
            ui.painter().rect_filled(rect, 4.0, egui::Color32::from_gray(45));
            if resp.dragged() {
                let d = resp.drag_delta();
                if d.x != 0.0 || d.y != 0.0 {
                    self.send_selected(&Message::RemoteInput { kind: "mouse_move".into(), x: 0.0, y: 0.0, dx: d.x as f64 * 2.0, dy: d.y as f64 * 2.0, button: String::new(), key: String::new(), text: String::new() });
                }
            }
            if resp.clicked() {
                self.send_selected(&Message::RemoteInput { kind: "mouse_click".into(), x: 0.0, y: 0.0, dx: 0.0, dy: 0.0, button: "left".into(), key: String::new(), text: String::new() });
            }
            ui.horizontal(|ui| {
                ui.text_edit_singleline(&mut self.mousepad_text);
                if ui.button("Type on phone").clicked() {
                    let t = self.mousepad_text.clone();
                    self.send_selected(&Message::RemoteInput { kind: "text".into(), x: 0.0, y: 0.0, dx: 0.0, dy: 0.0, button: String::new(), key: String::new(), text: t });
                }
                if ui.button("Enter").clicked() {
                    self.send_selected(&Message::RemoteInput { kind: "key".into(), x: 0.0, y: 0.0, dx: 0.0, dy: 0.0, button: String::new(), key: "enter".into(), text: String::new() });
                }
                if ui.button("Backspace").clicked() {
                    self.send_selected(&Message::RemoteInput { kind: "key".into(), x: 0.0, y: 0.0, dx: 0.0, dy: 0.0, button: String::new(), key: "backspace".into(), text: String::new() });
                }
            });
            ui.horizontal(|ui| {
                ui.label("Presentation remote:");
                for (label, action) in [("Start", "start"), ("◀ Prev", "prev"), ("Next ▶", "next"), ("Blank", "blank"), ("Stop", "stop")] {
                    if ui.button(label).clicked() {
                        self.send_selected(&Message::Presentation { action: action.into() });
                    }
                }
            });
            ui.label("The phone can likewise drive this desktop's mouse/keyboard and presentation (arrow keys) when those toggles are on.");
        });

        egui::CollapsingHeader::new("Phone files").default_open(false).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label("Path:");
                ui.text_edit_singleline(&mut self.remote_path);
                if ui.button("List").clicked() {
                    let p = self.remote_path.clone();
                    self.send_selected(&Message::FilesListRequest { path: p });
                }
            });
            let entries = self.remote_entries.clone();
            for e in entries {
                ui.horizontal(|ui| {
                    ui.label(if e.is_dir { "📁" } else { "📄" });
                    ui.label(&e.name);
                    if !e.is_dir { ui.label(format!("{} bytes", e.size)); }
                    let full = if self.remote_path.is_empty() || self.remote_path.ends_with('/') {
                        format!("{}{}", self.remote_path, e.name)
                    } else {
                        format!("{}/{}", self.remote_path, e.name)
                    };
                    if e.is_dir {
                        if ui.button("Open").clicked() {
                            self.remote_path = full.clone();
                            self.send_selected(&Message::FilesListRequest { path: full });
                        }
                    } else if ui.button("Download").clicked() {
                        self.send_selected(&Message::FilesDownload { path: full });
                    }
                });
            }
            if self.remote_entries.is_empty() { ui.label("No listing yet — press List."); }
        });

        egui::CollapsingHeader::new("Run commands on phone").default_open(false).show(ui, |ui| {
            let names = self.devices.get(&peer).map(|d| d.command_names.clone()).unwrap_or_default();
            if names.is_empty() {
                ui.label("Phone has not advertised any allowlisted commands.");
            }
            for name in names {
                if ui.button(&name).clicked() {
                    self.send_selected(&Message::RunCommand { name: name.clone() });
                }
            }
        });
    }

    fn settings_panel(&mut self, ui: &mut egui::Ui) {
        egui::CollapsingHeader::new("Settings").default_open(false).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label("Device name:");
                ui.text_edit_singleline(&mut self.cfg.name);
                ui.label("(restart to re-announce)");
            });
            let s = &mut self.cfg.settings;
            ui.checkbox(&mut s.clipboard, "Clipboard sync");
            ui.checkbox(&mut s.notifications, "Phone notifications");
            ui.checkbox(&mut s.files, "File transfer & browsing");
            ui.checkbox(&mut s.sms, "SMS");
            ui.checkbox(&mut s.media, "Media control");
            ui.checkbox(&mut s.remote_input, "Remote mouse/keyboard (incoming)");
            ui.checkbox(&mut s.presentation, "Presentation remote (incoming)");
            ui.checkbox(&mut s.run_commands, "Run allowlisted commands (incoming)");
            ui.checkbox(&mut s.screen_view, "View phone screen");
            ui.checkbox(&mut s.screen_share, "Share this desktop's screen");
            ui.checkbox(&mut s.share, "Share text/URL (incoming)");
            ui.checkbox(&mut s.find, "Find my desktop (incoming ring)");
            ui.checkbox(&mut s.lock_remote, "Allow peer to lock this desktop");

            ui.separator();
            ui.label("Shared folder (phone can browse/download from here):");
            ui.horizontal(|ui| {
                ui.text_edit_singleline(&mut self.cfg.shared_folder);
                if ui.button("Choose…").clicked() {
                    if let Some(p) = rfd::FileDialog::new().pick_folder() {
                        self.cfg.shared_folder = p.display().to_string();
                    }
                }
            });
            ui.label("Download folder (blank = ~/Downloads/GlassConnect):");
            ui.horizontal(|ui| {
                ui.text_edit_singleline(&mut self.cfg.download_dir);
                if ui.button("Choose…").clicked() {
                    if let Some(p) = rfd::FileDialog::new().pick_folder() {
                        self.cfg.download_dir = p.display().to_string();
                    }
                }
            });

            ui.separator();
            ui.strong("Allowlisted commands (the ONLY commands a peer can run here)");
            let mut remove: Option<usize> = None;
            for (i, c) in self.cfg.commands.iter_mut().enumerate() {
                ui.horizontal(|ui| {
                    ui.text_edit_singleline(&mut c.name);
                    ui.text_edit_singleline(&mut c.command);
                    if ui.button("Remove").clicked() { remove = Some(i); }
                });
            }
            if let Some(i) = remove { self.cfg.commands.remove(i); }
            ui.horizontal(|ui| {
                ui.text_edit_singleline(&mut self.new_cmd_name);
                ui.text_edit_singleline(&mut self.new_cmd_command);
                if ui.button("Add command").clicked() && !self.new_cmd_name.trim().is_empty() {
                    self.cfg.commands.push(CommandCfg {
                        name: self.new_cmd_name.trim().to_string(),
                        command: self.new_cmd_command.clone(),
                    });
                    self.new_cmd_name.clear();
                    self.new_cmd_command.clear();
                }
            });
            if ui.button("Send updated command list to peer").clicked() {
                if let Some(c) = self.selected_conn() {
                    let names: Vec<String> = self.cfg.commands.iter().map(|c| c.name.clone()).collect();
                    let peer = c.peer_id.clone();
                    self.send_to(&peer, &Message::CommandList { names });
                }
            }

            ui.separator();
            // Autostart
            let exe = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default();
            if let Ok(auto) = auto_launch::AutoLaunchBuilder::new()
                .set_app_name("GlassConnect").set_app_path(&exe).build() {
                let mut enabled = auto.is_enabled().unwrap_or(false);
                if ui.checkbox(&mut enabled, "Start GlassConnect on login").changed() {
                    let r = if enabled { auto.enable() } else { auto.disable() };
                    if let Err(e) = r { self.log(format!("autostart change failed: {e}")); }
                }
            }
            #[cfg(target_os = "linux")]
            ui.label("Tray icon: unavailable on Linux (needs GTK3/appindicator libraries); enabled on Windows/macOS builds.");
            #[cfg(any(target_os = "windows", target_os = "macos"))]
            ui.label("Tray icon: shown in the system tray/menu bar.");

            ui.separator();
            if ui.button("Copy diagnostics").clicked() {
                let diag = format!(
                    "GlassConnect {VERSION}\nname={} id={} port={}\nconfig={}\ntrusted={:?}\nconnected={:?}\ndiscovered={:?}\nbattery={:?}\nplayerctl={}\nDISPLAY={:?} WAYLAND_DISPLAY={:?}\nlog tail:\n{}",
                    self.cfg.name, self.cfg.id, self.cfg.port,
                    self.cfg_path.display(),
                    self.trusted.lock().unwrap().devices.keys().collect::<Vec<_>>(),
                    self.conns.keys().collect::<Vec<_>>(),
                    self.devices.keys().collect::<Vec<_>>(),
                    battery_status(), which("playerctl"),
                    std::env::var("DISPLAY").ok(), std::env::var("WAYLAND_DISPLAY").ok(),
                    self.log.iter().rev().take(20).cloned().collect::<Vec<_>>().join("\n"),
                );
                ui.ctx().copy_text(diag);
                self.log("diagnostics copied to clipboard");
            }
        });
    }
}

// ------------------------------------------------------------------ self-test
/// Headless loopback test for CI: pair, ping, clipboard, file, screen frame
/// between two in-process peers over real TCP + crypto. Prints PASS lines.
fn self_test() -> i32 {
    use std::net::TcpListener;
    let mut failures = 0;
    let mut check = |name: &str, ok: bool| {
        if ok { println!("PASS {name}"); } else { println!("FAIL {name}"); failures += 1; }
    };
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();
    let desktop = Identity::generate();
    let phone = Identity::generate();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut s = handshake_responder(&mut stream, &desktop, "selftest-desktop", "Desktop", "desktop").unwrap();
        let code = s.pairing_code.clone();
        let req = s.recv_msg(&mut stream).unwrap();
        assert!(matches!(req, Message::PairRequest { .. }));
        s.send_msg(&mut stream, &Message::PairAccept {}).unwrap();
        assert_eq!(s.recv_msg(&mut stream).unwrap(), Message::Ping { msg: "self-test".into() });
        s.send_msg(&mut stream, &Message::Pong {}).unwrap();
        assert_eq!(s.recv_msg(&mut stream).unwrap(), Message::Clipboard { text: "clip".into() });
        // file
        let tid = match s.recv_msg(&mut stream).unwrap() {
            Message::FileOffer { transfer_id, .. } => transfer_id,
            other => panic!("expected file_offer got {other:?}"),
        };
        s.send_msg(&mut stream, &Message::FileAccept { transfer_id: tid }).unwrap();
        let mut re = Reassembler::new();
        let data = loop {
            match s.recv_msg(&mut stream).unwrap() {
                Message::FileChunk { seq, data_b64, .. } => { re.add(seq, &data_b64).unwrap(); }
                Message::FileDone { sha256, .. } => break re.finish(&sha256).unwrap(),
                other => panic!("unexpected {other:?}"),
            }
        };
        // screen frame: decode the JPEG for real
        let frame_ok = match s.recv_msg(&mut stream).unwrap() {
            Message::ScreenFrame { width, height, jpeg_b64, .. } => {
                B64.decode(&jpeg_b64).ok()
                    .and_then(|j| image::load_from_memory(&j).ok())
                    .map(|img| img.width() == width && img.height() == height)
                    .unwrap_or(false)
            }
            _ => false,
        };
        (code, data, frame_ok)
    });

    let mut stream = TcpStream::connect(addr).expect("connect loopback");
    let mut s = handshake_initiator(&mut stream, &phone, "selftest-phone", "Phone", "phone", true).unwrap();
    s.send_msg(&mut stream, &Message::PairRequest { name: "Phone".into() }).unwrap();
    let accepted = s.recv_msg(&mut stream).unwrap() == Message::PairAccept {};
    check("pair", accepted);
    s.send_msg(&mut stream, &Message::Ping { msg: "self-test".into() }).unwrap();
    check("ping", s.recv_msg(&mut stream).unwrap() == Message::Pong {});
    s.send_msg(&mut stream, &Message::Clipboard { text: "clip".into() }).unwrap();
    check("clipboard", true);

    let data: Vec<u8> = (0..400_000u32).map(|i| (i % 251) as u8).collect();
    s.send_msg(&mut stream, &Message::FileOffer {
        transfer_id: "st1".into(), name: "selftest.bin".into(),
        size: data.len() as u64, mime: "application/octet-stream".into(),
    }).unwrap();
    let _ = s.recv_msg(&mut stream).unwrap(); // file_accept
    for chunk in chunk_file("st1", &data) { s.send_msg(&mut stream, &chunk).unwrap(); }
    s.send_msg(&mut stream, &Message::FileDone { transfer_id: "st1".into(), sha256: sha256_hex(&data) }).unwrap();

    // Real JPEG screen frame (gradient), encoded exactly like screen share.
    let (w, h) = (320u32, 240u32);
    let rgb: Vec<u8> = (0..w * h).flat_map(|i| [(i % w) as u8, (i / w) as u8, 128]).collect();
    let (ow, oh, jpeg) = encode_jpeg(w, h, &rgb, 1280, 70).unwrap();
    s.send_msg(&mut stream, &Message::ScreenFrame {
        seq: 1, width: ow, height: oh, jpeg_b64: B64.encode(&jpeg),
    }).unwrap();

    let (server_code, received, frame_ok) = server.join().unwrap();
    check("pairing-code-match", server_code == s.pairing_code);
    check("file-transfer-sha256", received == data);
    check("screen-frame-jpeg", frame_ok);
    check("path-traversal-guard", safe_join(std::path::Path::new("/tmp"), "../etc/passwd").is_err());
    check("unpaired-rejection", !allowed_unpaired(&Message::RunCommand { name: "x".into() }));
    // v0.2.2 pairing-loop regressions: reordered frames decrypt, and the
    // gate queues a pre-pair announce burst instead of rejecting it.
    let reorder_ok = {
        let key = [9u8; 32];
        let mut a = CryptoHalf::new(key, 0);
        let mut b = CryptoHalf::new(key, 0);
        let w0 = a.encrypt(b"zero").unwrap();
        let w1 = a.encrypt(b"one").unwrap();
        b.decrypt(&w1).map(|p| p == b"one").unwrap_or(false)
            && b.decrypt(&w0).map(|p| p == b"zero").unwrap_or(false)
            && b.decrypt(&w0).is_err()
    };
    check("crypto-reorder-tolerated", reorder_ok);
    let gate_ok = {
        let mut g = PairingGate::new(false);
        g.should_send_pair_request()
            && g.on_incoming(&Message::Battery { level: 50, charging: false }) == GateAction::QueuedPrePair
            && g.pre_pair_feature_seen()
            && g.accept_local().len() == 1
            && g.is_paired()
    };
    check("pairing-gate-asymmetric-trust", gate_ok);
    if failures == 0 {
        println!("SELF-TEST OK");
        0
    } else {
        println!("SELF-TEST FAILED ({failures})");
        1
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--self-test") {
        std::process::exit(self_test());
    }
    if let Some(pos) = args.iter().position(|a| a == "--capture-test") {
        // Diagnostics: capture one desktop frame, JPEG-encode, save it.
        let out = args.get(pos + 1).cloned().unwrap_or_else(|| "capture-test.jpg".into());
        match capture_screen().and_then(|(w, h, rgb)| encode_jpeg(w, h, &rgb, 1280, 70)) {
            Ok((w, h, jpeg)) => {
                std::fs::write(&out, &jpeg).expect("write capture");
                println!("PASS capture {w}x{h} jpeg {} bytes -> {out}", jpeg.len());
                return;
            }
            Err(e) => { eprintln!("FAIL capture: {e}"); std::process::exit(1); }
        }
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("glassconnect {VERSION}");
        return;
    }
    // Tray icon on Windows/macOS (Linux needs GTK3/appindicator — see Settings).
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    let _tray = {
        let rgba: Vec<u8> = (0..32 * 32).flat_map(|_| [70u8, 140, 220, 255]).collect();
        tray_icon::TrayIconBuilder::new()
            .with_tooltip("GlassConnect")
            .with_icon(tray_icon::Icon::from_rgba(rgba, 32, 32).expect("tray icon"))
            .build()
            .ok()
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(format!("GlassConnect v{VERSION}"))
            .with_inner_size([1100.0, 760.0]),
        ..Default::default()
    };
    let result = eframe::run_native(
        "GlassConnect",
        options,
        Box::new(|cc| {
            // Flat opaque UI (old Intel ILK / OpenGL 2.1 friendly): no blur,
            // no gradients, minimal rounding/shadows.
            let mut visuals = egui::Visuals::dark();
            visuals.window_shadow = egui::Shadow::NONE;
            visuals.popup_shadow = egui::Shadow::NONE;
            visuals.window_rounding = egui::Rounding::same(4.0);
            cc.egui_ctx.set_visuals(visuals);
            Ok(Box::new(App::new()))
        }),
    );
    if let Err(e) = result {
        eprintln!("glassconnect failed to start: {e}");
        std::process::exit(1);
    }
}
