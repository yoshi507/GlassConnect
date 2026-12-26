//! GlassConnect desktop (egui/eframe, glow, flat opaque UI for old Intel ILK).
//! Real implementation of PROTOCOL.md v1. No demo/fake data: every panel is
//! driven by a live peer connection or local OS state, and unavailable
//! features say so in the UI.
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use eframe::egui;
use glass_protocol::*;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Cursor;
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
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
    // Cached: this was an env lookup on every frame and every log line.
    static CACHED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *CACHED.get_or_init(|| {
        std::env::var("GLASSCONNECT_AUTO_ACCEPT").map(|v| v == "1").unwrap_or(false)
    })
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
    setup_dismissed: bool,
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
            setup_dismissed: false,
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
    /// Control worker set the local clipboard; update the sync baseline so
    /// the clipboard poll does not echo it straight back to the peer.
    ClipboardSet(String),
}

/// Event sender that wakes egui on every event, so the UI is event-driven
/// instead of repainting on a 250ms timer whether anything happened or not.
#[derive(Clone)]
struct EventTx {
    tx: mpsc::Sender<Event>,
    ctx: egui::Context,
}
impl EventTx {
    fn send(&self, ev: Event) -> std::result::Result<(), mpsc::SendError<Event>> {
        let r = self.tx.send(ev);
        if r.is_ok() {
            self.ctx.request_repaint();
        }
        r
    }
}

struct NetCtx {
    ident: Identity,
    id: String,
    name: String,
    trusted: Arc<Mutex<TrustedStore>>,
    tx: EventTx,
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

fn start_network(cfg: &Config, trusted: Arc<Mutex<TrustedStore>>, tx: EventTx) {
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
            // Dedupe discovery wakeups: peers announce every 5s, but the UI
            // only needs to hear about a peer when something changed (or
            // every 10s to keep its online/last-seen state fresh).
            let mut last_sent: HashMap<String, (SocketAddr, String, Instant)> = HashMap::new();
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
                                let changed = match last_sent.get(&a.id) {
                                    Some((prev_addr, prev_name, at)) => {
                                        *prev_addr != addr
                                            || *prev_name != a.name
                                            || at.elapsed() >= Duration::from_secs(10)
                                    }
                                    None => true,
                                };
                                if changed {
                                    last_sent.insert(
                                        a.id.clone(),
                                        (addr, a.name.clone(), Instant::now()),
                                    );
                                    let _ = tx2.send(Event::Discovered(a, addr));
                                }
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

fn connect_to(addr: SocketAddr, cfg: &Config, trusted: Arc<Mutex<TrustedStore>>, tx: EventTx) {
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

/// One external command: program + args. Command *builders* below are pure
/// functions returning these so dispatch logic is unit-testable without
/// touching the real desktop.
type CmdSpec = Vec<String>;
fn spec(parts: &[&str]) -> CmdSpec {
    parts.iter().map(|s| s.to_string()).collect()
}
fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(max).collect::<String>())
    }
}
fn stderr_suffix(stderr: &str) -> String {
    let t = stderr.trim();
    if t.is_empty() { String::new() } else { format!(": {}", truncate(t, 300)) }
}
fn spawn_reader<R: std::io::Read + Send + 'static>(
    r: Option<R>,
) -> Option<mpsc::Receiver<String>> {
    r.map(|mut r| {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut s = String::new();
            let _ = r.read_to_string(&mut s);
            let _ = tx.send(s);
        });
        rx
    })
}
fn join_reader(h: Option<mpsc::Receiver<String>>) -> String {
    h.and_then(|rx| rx.recv().ok()).unwrap_or_default()
}
/// Timed join: a grandchild process can inherit the pipe and hold it open
/// long after the child we spawned exits or is killed (e.g. `sh -c sleep`),
/// so an unbounded join here would hang the caller.
fn join_reader_timeout(h: Option<mpsc::Receiver<String>>, timeout: Duration) -> String {
    h.and_then(|rx| rx.recv_timeout(timeout).ok()).unwrap_or_default()
}
fn spawn_piped(spec: &[String]) -> std::result::Result<std::process::Child, String> {
    if spec.is_empty() {
        return Err("empty command".into());
    }
    std::process::Command::new(&spec[0])
        .args(&spec[1..])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                format!("{} not found (not installed?)", spec[0])
            } else {
                format!("could not start {}: {e}", spec[0])
            }
        })
}

/// Spawn, wait up to `timeout`, check the exit status. The old code spawned
/// and hoped: a missing/failing helper (loginctl, playerctl, xdg-open…)
/// looked exactly like success, so the phone showed nothing and nothing
/// happened. Errors carry the program's stderr.
fn run_checked(spec: &[String], timeout: Duration) -> std::result::Result<String, String> {
    let mut child = spawn_piped(spec)?;
    let out_reader = spawn_reader(child.stdout.take());
    let err_reader = spawn_reader(child.stderr.take());
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = join_reader_timeout(out_reader, Duration::from_millis(200));
                let stderr = join_reader_timeout(err_reader, Duration::from_millis(200));
                if status.success() {
                    return Ok(stdout);
                }
                return Err(format!(
                    "{} exited with {}{}",
                    spec.join(" "),
                    status,
                    stderr_suffix(&stderr)
                ));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = join_reader_timeout(out_reader, Duration::from_millis(50));
                    let stderr = join_reader_timeout(err_reader, Duration::from_millis(50));
                    return Err(format!(
                        "{} timed out after {:.1}s{}",
                        spec.join(" "),
                        timeout.as_secs_f32(),
                        stderr_suffix(&stderr)
                    ));
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => return Err(format!("waiting for {} failed: {e}", spec[0])),
        }
    }
}

/// Spawn and watch briefly: an immediate non-zero exit is an error (with
/// stderr), but a process still running after `grace` counts as started and
/// is left alone — lockers (swaylock), xdg-open and user commands are
/// supposed to keep running, and killing them on a timeout would undo the
/// action. A waiter thread logs a later failure exit.
fn spawn_brief(
    spec: &[String],
    grace: Duration,
    log: Option<(EventTx, String)>,
) -> std::result::Result<String, String> {
    let mut child = spawn_piped(spec)?;
    let out_reader = spawn_reader(child.stdout.take());
    let err_reader = spawn_reader(child.stderr.take());
    let deadline = Instant::now() + grace;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let _ = join_reader_timeout(out_reader, Duration::from_millis(200));
                let stderr = join_reader_timeout(err_reader, Duration::from_millis(200));
                if status.success() {
                    return Ok(format!("{} finished", spec[0]));
                }
                return Err(format!(
                    "{} exited with {}{}",
                    spec.join(" "),
                    status,
                    stderr_suffix(&stderr)
                ));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let label = log
                        .as_ref()
                        .map(|(_, l)| l.clone())
                        .unwrap_or_else(|| spec.join(" "));
                    std::thread::spawn(move || {
                        let status = child.wait();
                        let _ = join_reader(out_reader);
                        let stderr = join_reader(err_reader);
                        if let Ok(status) = status {
                            if !status.success() {
                                if let Some((tx, _)) = log {
                                    let _ = tx.send(Event::Log(format!(
                                        "{label} exited with {}{}",
                                        status,
                                        stderr_suffix(&stderr)
                                    )));
                                }
                            }
                        }
                    });
                    return Ok(format!("{} started", spec[0]));
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => return Err(format!("waiting for {} failed: {e}", spec[0])),
        }
    }
}

fn is_executable(p: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p)
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        p.is_file()
    }
}
fn find_in_path(prog: &str, paths: impl Iterator<Item = PathBuf>) -> bool {
    if prog.contains('/') {
        return is_executable(Path::new(prog));
    }
    paths.into_iter().any(|p| is_executable(&p.join(prog)))
}

/// Tool detection, cached: a found tool is remembered, a missing one is
/// rechecked after 30s so installing it (as our error messages suggest)
/// starts working without restarting GlassConnect.
fn which(prog: &str) -> bool {
    static CACHE: Mutex<Option<HashMap<String, (bool, Instant)>>> = Mutex::new(None);
    let mut guard = CACHE.lock().unwrap();
    let map = guard.get_or_insert_with(HashMap::new);
    if let Some((found, at)) = map.get(prog) {
        if *found || at.elapsed() < Duration::from_secs(30) {
            return *found;
        }
    }
    let paths: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    let found = find_in_path(prog, paths.into_iter());
    map.insert(prog.to_string(), (found, Instant::now()));
    found
}

fn is_wayland() -> bool {
    std::env::var_os("WAYLAND_DISPLAY").is_some()
}
/// The .deb declares these as dependencies and its postinst enables the
/// ydotool daemon + input group, so deb users never see this. It is the
/// fallback for tarball installs.
const LINUX_TOOLS_APT_CMD: &str =
    "sudo apt install ydotool wtype wl-clipboard playerctl xdg-utils grim swaylock";
const INPUT_SETUP_HINT: &str = "setup (tarball installs only; the .deb does this for you): \
    sudo apt install ydotool wtype wl-clipboard playerctl xdg-utils grim swaylock; \
    sudo systemctl enable --now ydotool (or glassconnect-ydotoold; add your user to the \
    input group: sudo usermod -aG input $USER, then log out and back in)";

/// Helper tools the Linux desktop shells out to: (program, what it powers,
/// Wayland-only?). First-run check + Settings show these so a tarball
/// install missing tools says so up front instead of dead buttons.
const LINUX_HELPER_TOOLS: &[(&str, &str, bool)] = &[
    ("ydotool", "mousepad/keyboard control from phone", false),
    ("wtype", "typing text from phone (Wayland)", true),
    ("wl-copy", "clipboard sync (Wayland)", true),
    ("wl-paste", "clipboard sync (Wayland)", true),
    ("playerctl", "media control", false),
    ("xdg-open", "opening shared URLs", false),
    ("grim", "sharing this desktop's screen (Wayland)", true),
    ("swaylock", "locking this desktop from the phone (Wayland)", true),
];

fn missing_linux_tools(wayland: bool, present: impl Fn(&str) -> bool) -> Vec<&'static str> {
    LINUX_HELPER_TOOLS.iter()
        .filter(|(_, _, wayland_only)| wayland || !wayland_only)
        .filter(|(prog, _, _)| !present(prog))
        .map(|(prog, _, _)| *prog)
        .collect()
}

/// Is a ydotoold socket reachable? ydotool client default path, or
/// $YDOTOOL_SOCKET. Presence of the binary alone does not mean the
/// daemon runs — that was the silent-failure mode on the Pi.
fn ydotool_socket_present() -> bool {
    if let Ok(p) = std::env::var("YDOTOOL_SOCKET") {
        if Path::new(&p).exists() { return true; }
    }
    Path::new("/tmp/.ydotool_socket").exists()
        || std::env::var_os("HOME")
            .map(|h| Path::new(&h).join(".ydotool_socket").exists())
            .unwrap_or(false)
}

// ------------------------------------------------------------------ lock
/// How a lock attempt is judged. `loginctl lock-session` and
/// `dbus-send` (without --print-reply) exit 0 even when nothing is
/// listening — on Pi OS labwc that was a false "locked" ack while the
/// desktop stayed open. So: a real locker process is spawn-checked
/// (still running after a grace period = it holds the session lock),
/// loginctl is only believed once the session actually reports locked
/// (LockedHint, set by the DE/locker) or a locker process appears
/// (swayidle-style listeners), and the ScreenSaver D-Bus call must get
/// a reply from a real service.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LockKind {
    /// Standalone locker: stays running until unlock.
    Locker,
    /// Command whose exit 0 is meaningful (desktop screensaver, xdg).
    Command,
    /// loginctl: exit 0 proves nothing; verify afterwards.
    Loginctl,
    /// ScreenSaver D-Bus method call: a reply proves a service exists.
    ScreenSaverDbus,
}

const WAYLAND_LOCKERS: &[&str] = &["swaylock", "gtklock", "waylock", "hyprlock"];

/// Linux lock attempts in order. Wayland (labwc/Pi OS): actual lockers
/// first, then verified loginctl, then ScreenSaver D-Bus (GNOME/KDE).
/// xdg-screensaver / X11 screensaver commands are deliberately absent
/// on Wayland: they can exit 0 without locking anything there.
/// X11 (Mint/Cinnamon etc.): the desktop's own screensaver command
/// first, then xdg-screensaver, D-Bus, verified loginctl, i3lock.
fn lock_candidates(session_id: Option<&str>, wayland: bool) -> Vec<(CmdSpec, LockKind)> {
    let mut v: Vec<(CmdSpec, LockKind)> = Vec::new();
    let mut loginctl = spec(&["loginctl", "lock-session"]);
    if let Some(id) = session_id.filter(|s| !s.is_empty()) {
        loginctl.push(id.to_string());
    }
    let gdbus = spec(&[
        "gdbus", "call", "--session", "--dest", "org.freedesktop.ScreenSaver",
        "--object-path", "/org/freedesktop/ScreenSaver", "--method",
        "org.freedesktop.ScreenSaver.Lock",
    ]);
    // --print-reply: without it dbus-send exits 0 without waiting for
    // (or even having) a recipient — another false success.
    let dbus_send = spec(&[
        "dbus-send", "--session", "--print-reply", "--reply-timeout=2000",
        "--type=method_call", "--dest=org.freedesktop.ScreenSaver",
        "/org/freedesktop/ScreenSaver", "org.freedesktop.ScreenSaver.Lock",
    ]);
    if wayland {
        for prog in WAYLAND_LOCKERS {
            v.push((spec(&[prog]), LockKind::Locker));
        }
        v.push((loginctl, LockKind::Loginctl));
        v.push((gdbus, LockKind::ScreenSaverDbus));
        v.push((dbus_send, LockKind::ScreenSaverDbus));
    } else {
        for prog in [
            "cinnamon-screensaver-command",
            "mate-screensaver-command",
            "xfce4-screensaver-command",
            "gnome-screensaver-command",
        ] {
            v.push((vec![prog.to_string(), "--lock".to_string()], LockKind::Command));
        }
        v.push((spec(&["xdg-screensaver", "lock"]), LockKind::Command));
        v.push((gdbus, LockKind::ScreenSaverDbus));
        v.push((dbus_send, LockKind::ScreenSaverDbus));
        v.push((loginctl, LockKind::Loginctl));
        v.push((spec(&["i3lock"]), LockKind::Locker));
    }
    v
}

/// Parse `loginctl show-session <id> -p LockedHint` output.
fn parse_locked_hint(out: &str) -> Option<bool> {
    out.lines().find_map(|l| {
        let v = l.trim().strip_prefix("LockedHint=")?;
        match v.trim() {
            "yes" | "true" => Some(true),
            "no" | "false" => Some(false),
            _ => None,
        }
    })
}

fn session_locked_hint(session_id: Option<&str>) -> Option<bool> {
    let mut cmd = spec(&["loginctl", "show-session"]);
    if let Some(id) = session_id.filter(|s| !s.is_empty()) {
        cmd.push(id.to_string());
    }
    cmd.push("-p".into());
    cmd.push("LockedHint".into());
    run_checked(&cmd, Duration::from_secs(2))
        .ok()
        .and_then(|out| parse_locked_hint(&out))
}

/// Is a known locker process already running (ours, swayidle's, the
/// user's)? Covers listeners that lock without setting LockedHint.
fn locker_process_running() -> Option<&'static str> {
    if !which("pgrep") {
        return None;
    }
    let user = std::env::var("USER").ok().filter(|u| !u.is_empty());
    WAYLAND_LOCKERS.iter().chain(["i3lock"].iter()).copied().find(|prog| {
        // Scope to our user: another user's locker is not our lock.
        let mut cmd = spec(&["pgrep", "-x"]);
        if let Some(u) = &user {
            cmd.push("-u".into());
            cmd.push(u.clone());
        }
        cmd.push(prog.to_string());
        run_checked(&cmd, Duration::from_secs(2)).is_ok()
    })
}

/// After a loginctl lock request, wait briefly for proof: LockedHint
/// flips (GNOME/KDE/Cinnamon) or a locker process appears (swayidle
/// listener on labwc/sway). No proof = not locked, however loginctl
/// exited.
fn verify_loginctl_lock(session_id: Option<&str>) -> std::result::Result<String, String> {
    let deadline = Instant::now() + Duration::from_millis(1500);
    loop {
        if session_locked_hint(session_id) == Some(true) {
            return Ok("locked via loginctl (session reports LockedHint=yes)".into());
        }
        if let Some(prog) = locker_process_running() {
            return Ok(format!("locked via loginctl ({prog} is running)"));
        }
        if Instant::now() >= deadline {
            return Err(
                "loginctl lock-session exited ok but nothing locked the session \
                 (no locker listening — install swaylock: sudo apt install swaylock)"
                    .into(),
            );
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

fn lock_desktop() -> std::result::Result<String, String> {
    #[cfg(target_os = "linux")]
    {
        // Already locked by a running locker: say so instead of
        // spawning a second one (which fails with "already locked").
        if let Some(prog) = locker_process_running() {
            return Ok(format!("already locked ({prog} is running)"));
        }
        let session = std::env::var("XDG_SESSION_ID").ok();
        let wayland = is_wayland();
        let mut attempts: Vec<String> = Vec::new();
        for (cmd, kind) in lock_candidates(session.as_deref(), wayland) {
            if !which(&cmd[0]) {
                attempts.push(format!("{} not installed", cmd[0]));
                continue;
            }
            let r = match kind {
                LockKind::Locker => {
                    spawn_brief(&cmd, Duration::from_millis(1000), None)
                        .map(|_| format!("locked via {}", cmd.join(" ")))
                }
                LockKind::Command | LockKind::ScreenSaverDbus => {
                    run_checked(&cmd, Duration::from_secs(3))
                        .map(|_| format!("locked via {}", cmd.join(" ")))
                }
                LockKind::Loginctl => run_checked(&cmd, Duration::from_secs(3))
                    .and_then(|_| verify_loginctl_lock(session.as_deref())),
            };
            match r {
                Ok(m) => return Ok(m),
                Err(e) => attempts.push(e),
            }
        }
        Err(format!(
            "could not lock this desktop ({}). Try: sudo apt install swaylock",
            attempts.join("; ")
        ))
    }
    #[cfg(target_os = "windows")]
    {
        spawn_brief(
            &spec(&["rundll32", "user32.dll,LockWorkStation"]),
            Duration::from_millis(400),
            None,
        )
        .map(|_| "locked via rundll32 LockWorkStation".to_string())
    }
    #[cfg(target_os = "macos")]
    {
        run_checked(&spec(&["pmset", "displaysleepnow"]), Duration::from_secs(3))
            .map(|_| "locked via pmset displaysleepnow".to_string())
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        Err("locking is not supported on this OS".into())
    }
}

// ------------------------------------------------------------------ media
/// Media dispatch candidates in preference order, given which tools exist.
/// playerctl (MPRIS) first; wpctl/pactl for system volume; ydotool/wtype
/// media keys (Linux input codes / XF86 keysyms) after that. The caller
/// adds enigo media keys as the final fallback.
fn media_candidates(
    action: &str,
    value: i32,
    playerctl: bool,
    wpctl: bool,
    pactl: bool,
    ydotool: bool,
    wtype: bool,
) -> std::result::Result<Vec<CmdSpec>, String> {
    // (playerctl args, wpctl spec, pactl spec, ydotool key code, wtype keysym)
    let pct = value.clamp(0, 100);
    let (pc, wp, pa, code, keysym): (
        Option<Vec<String>>,
        Option<CmdSpec>,
        Option<CmdSpec>,
        Option<u16>,
        Option<&str>,
    ) = match action {
        "play_pause" | "toggle" => (
            Some(spec(&["play-pause"])), None, None, Some(164), Some("XF86AudioPlay"),
        ),
        "play" => (Some(spec(&["play"])), None, None, Some(207), Some("XF86AudioPlay")),
        "pause" => (Some(spec(&["pause"])), None, None, Some(119), Some("XF86AudioPause")),
        "stop" => (Some(spec(&["stop"])), None, None, Some(166), Some("XF86AudioStop")),
        "next" => (Some(spec(&["next"])), None, None, Some(163), Some("XF86AudioNext")),
        "prev" | "previous" => (
            Some(spec(&["previous"])), None, None, Some(165), Some("XF86AudioPrev"),
        ),
        "volume_up" => (
            Some(spec(&["volume", "0.05+"])),
            Some(spec(&["wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", "5%+"])),
            Some(spec(&["pactl", "set-sink-volume", "@DEFAULT_SINK@", "+5%"])),
            Some(115),
            Some("XF86AudioRaiseVolume"),
        ),
        "volume_down" => (
            Some(spec(&["volume", "0.05-"])),
            Some(spec(&["wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", "5%-"])),
            Some(spec(&["pactl", "set-sink-volume", "@DEFAULT_SINK@", "-5%"])),
            Some(114),
            Some("XF86AudioLowerVolume"),
        ),
        "set_volume" => (
            Some(vec!["volume".into(), format!("{:.2}", pct as f32 / 100.0)]),
            Some(vec![
                "wpctl".into(), "set-volume".into(), "@DEFAULT_AUDIO_SINK@".into(),
                format!("{pct}%"),
            ]),
            Some(vec![
                "pactl".into(), "set-sink-volume".into(), "@DEFAULT_SINK@".into(),
                format!("{pct}%"),
            ]),
            None,
            None,
        ),
        "mute" => (
            None,
            Some(spec(&["wpctl", "set-mute", "@DEFAULT_AUDIO_SINK@", "toggle"])),
            Some(spec(&["pactl", "set-sink-mute", "@DEFAULT_SINK@", "toggle"])),
            Some(113),
            Some("XF86AudioMute"),
        ),
        _ => return Err(format!("unknown media action {action}")),
    };
    let mut v: Vec<CmdSpec> = Vec::new();
    if playerctl {
        if let Some(args) = pc {
            let mut s = vec!["playerctl".to_string()];
            s.extend(args);
            v.push(s);
        }
    }
    if wpctl {
        if let Some(s) = wp {
            v.push(s);
        }
    }
    if pactl {
        if let Some(s) = pa {
            v.push(s);
        }
    }
    if ydotool {
        if let Some(c) = code {
            v.push(ydotool_key_spec(c));
        }
    }
    if wtype {
        if let Some(k) = keysym {
            v.push(spec(&["wtype", "-k", k]));
        }
    }
    Ok(v)
}

fn enigo_media(action: &str) -> std::result::Result<String, String> {
    use enigo::{Direction, Enigo, Key, Keyboard, Settings};
    let key = match action {
        "play_pause" | "toggle" | "play" | "pause" => Key::MediaPlayPause,
        "next" => Key::MediaNextTrack,
        "prev" | "previous" => Key::MediaPrevTrack,
        "volume_up" => Key::VolumeUp,
        "volume_down" => Key::VolumeDown,
        "set_volume" => {
            return Err("set_volume needs playerctl or wpctl/pactl on Linux".into())
        }
        _ => return Err(format!("no media key for {action}")),
    };
    let mut en = Enigo::new(&Settings::default()).map_err(|e| format!("enigo: {e:?}"))?;
    en.key(key, Direction::Click)
        .map(|_| "enigo media key".to_string())
        .map_err(|e| format!("enigo: {e:?}"))
}

fn media_control(action: &str, value: i32) -> std::result::Result<String, String> {
    let linux = cfg!(target_os = "linux");
    let candidates = media_candidates(
        action,
        value,
        linux && which("playerctl"),
        linux && which("wpctl"),
        linux && which("pactl"),
        linux && which("ydotool"),
        linux && is_wayland() && which("wtype"),
    )?;
    let mut attempts: Vec<String> = Vec::new();
    for cmd in &candidates {
        match run_checked(cmd, Duration::from_secs(2)) {
            Ok(_) => return Ok(format!("media {action} via {}", cmd.join(" "))),
            Err(e) => attempts.push(e),
        }
    }
    match enigo_media(action) {
        Ok(method) => return Ok(format!("media {action} via {method}")),
        Err(e) => attempts.push(e),
    }
    Err(format!(
        "media {action} failed ({}). Install playerctl: sudo apt install playerctl",
        attempts.join("; ")
    ))
}

fn media_status() -> Option<(String, String, bool)> {
    if cfg!(target_os = "linux") && which("playerctl") {
        let out = run_checked(
            &spec(&["playerctl", "metadata", "--format", "{{title}}\t{{artist}}\t{{status}}"]),
            Duration::from_millis(300),
        )
        .ok()?;
        let mut parts = out.trim().split('\t');
        let title = parts.next().unwrap_or("").to_string();
        if title.is_empty() {
            return None;
        }
        let artist = parts.next().unwrap_or("").to_string();
        let playing = parts.next().unwrap_or("") == "Playing";
        return Some((title, artist, playing));
    }
    None
}

// ------------------------------------------------------------------ input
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
        "f1" => Key::F1,
        "f2" => Key::F2,
        "f3" => Key::F3,
        "f4" => Key::F4,
        "f5" => Key::F5,
        "f6" => Key::F6,
        "f7" => Key::F7,
        "f8" => Key::F8,
        "f9" => Key::F9,
        "f10" => Key::F10,
        "f11" => Key::F11,
        "f12" => Key::F12,
        s if s.chars().count() == 1 => Key::Unicode(s.chars().next().unwrap()),
        _ => return None,
    })
}

/// Linux input-event key codes for `ydotool key <code>:1 <code>:0`
/// (uinput; the only reliable synthetic input on Wayland compositors
/// without a virtual-keyboard protocol, e.g. Pi OS labwc).
fn ydotool_key_code(name: &str) -> Option<u16> {
    Some(match name.to_lowercase().as_str() {
        "esc" | "escape" => 1,
        "backspace" => 14,
        "tab" => 15,
        "enter" | "return" => 28,
        "ctrl" | "control" => 29,
        "shift" => 42,
        "alt" => 56,
        "space" => 57,
        "capslock" | "caps_lock" => 58,
        "f1" => 59,
        "f2" => 60,
        "f3" => 61,
        "f4" => 62,
        "f5" => 63,
        "f6" => 64,
        "f7" => 65,
        "f8" => 66,
        "f9" => 67,
        "f10" => 68,
        "home" => 102,
        "up" => 103,
        "pageup" | "page_up" => 104,
        "left" => 105,
        "right" => 106,
        "end" => 107,
        "down" => 108,
        "pagedown" | "page_down" => 109,
        "delete" | "del" => 111,
        "super" | "meta" | "win" => 125,
        "f11" => 87,
        "f12" => 88,
        "1" => 2, "2" => 3, "3" => 4, "4" => 5, "5" => 6,
        "6" => 7, "7" => 8, "8" => 9, "9" => 10, "0" => 11,
        "-" => 12, "=" => 13, "[" => 26, "]" => 27,
        ";" => 39, "'" => 40, "`" => 41, "\\" => 43,
        "," => 51, "." => 52, "/" => 53,
        "q" => 16, "w" => 17, "e" => 18, "r" => 19, "t" => 20,
        "y" => 21, "u" => 22, "i" => 23, "o" => 24, "p" => 25,
        "a" => 30, "s" => 31, "d" => 32, "f" => 33, "g" => 34,
        "h" => 35, "j" => 36, "k" => 37, "l" => 38,
        "z" => 44, "x" => 45, "c" => 46, "v" => 47, "b" => 48,
        "n" => 49, "m" => 50,
        _ => return None,
    })
}

fn wtype_key_name(name: &str) -> Option<String> {
    let lower = name.to_lowercase();
    Some(match lower.as_str() {
        "enter" | "return" => "Return".into(),
        "esc" | "escape" => "Escape".into(),
        "tab" => "Tab".into(),
        "backspace" => "BackSpace".into(),
        "delete" | "del" => "Delete".into(),
        "space" => "space".into(),
        "left" => "Left".into(),
        "right" => "Right".into(),
        "up" => "Up".into(),
        "down" => "Down".into(),
        "home" => "Home".into(),
        "end" => "End".into(),
        "pageup" | "page_up" => "Prior".into(),
        "pagedown" | "page_down" => "Next".into(),
        "shift" => "Shift_L".into(),
        "ctrl" | "control" => "Control_L".into(),
        "alt" => "Alt_L".into(),
        "super" | "meta" | "win" => "Super_L".into(),
        s if s.len() >= 2 && s.starts_with('f') && s[1..].chars().all(|c| c.is_ascii_digit()) => {
            s.to_uppercase()
        }
        s if s.chars().count() == 1 => s.to_string(),
        _ => return None,
    })
}

fn ydotool_move_spec(dx: i32, dy: i32, absolute: bool) -> CmdSpec {
    let mut s = spec(&["ydotool", "mousemove"]);
    if absolute {
        s.push("--absolute".into());
    }
    s.push("--".into());
    s.push(dx.to_string());
    s.push(dy.to_string());
    s
}
fn ydotool_wheel_spec(dy: i32) -> CmdSpec {
    vec![
        "ydotool".into(), "mousemove".into(), "--wheel".into(), "--".into(),
        "0".into(), dy.to_string(),
    ]
}
fn ydotool_click_spec(button: &str) -> CmdSpec {
    // ydotool click codes: 0xC0 left, 0xC1 right, 0xC2 middle.
    let code = match button {
        "right" => "0xC1",
        "middle" => "0xC2",
        _ => "0xC0",
    };
    spec(&["ydotool", "click", code])
}
/// ydotool click codes are bit flags: 0x40 = press, 0x80 = release,
/// low bits select the button (0 left, 1 right, 2 middle); 0xC0 is
/// press+release. Drag needs press and release as separate commands.
fn ydotool_press_spec(button: &str) -> CmdSpec {
    spec(&["ydotool", "click", match button {
        "right" => "0x41",
        "middle" => "0x42",
        _ => "0x40",
    }])
}
fn ydotool_release_spec(button: &str) -> CmdSpec {
    spec(&["ydotool", "click", match button {
        "right" => "0x81",
        "middle" => "0x82",
        _ => "0x80",
    }])
}
fn ydotool_key_spec(code: u16) -> CmdSpec {
    vec![
        "ydotool".into(),
        "key".into(),
        format!("{code}:1"),
        format!("{code}:0"),
    ]
}
fn ydotool_type_spec(text: &str) -> CmdSpec {
    vec!["ydotool".into(), "type".into(), "--".into(), text.to_string()]
}
/// ydotool 0.1.x (Ubuntu/Mint noble) has no daemon and older CLI syntax:
/// click by name, mousemove/type without `--`. Tried after the v1 specs;
/// whichever ydotool is installed, one of them works. (Debian/Pi OS ship
/// ydotool 1.x with ydotoold; Ubuntu noble ships 0.1.8, so the .deb
/// cannot pin ydotool >= 1.0 without breaking apt there.)
fn ydotool_legacy_move_spec(dx: i32, dy: i32, absolute: bool) -> CmdSpec {
    let mut v = spec(&["ydotool", "mousemove"]);
    if absolute { v.push("--absolute".into()); }
    v.push(dx.to_string()); v.push(dy.to_string()); v
}
fn ydotool_legacy_click_spec(button: &str) -> CmdSpec {
    spec(&["ydotool", "click", match button {
        "right" => "right", "middle" => "middle", _ => "left",
    }])
}
fn ydotool_legacy_type_spec(text: &str) -> CmdSpec {
    vec!["ydotool".into(), "type".into(), text.to_string()]
}

fn wtype_text_spec(text: &str) -> CmdSpec {
    vec!["wtype".into(), "--".into(), text.to_string()]
}
fn wtype_key_spec(name: &str) -> Option<CmdSpec> {
    wtype_key_name(name).map(|k| spec(&["wtype", "-k", &k]))
}

fn presentation_key(action: &str) -> Option<&'static str> {
    Some(match action {
        "next" => "right",
        "prev" | "previous" => "left",
        "start" => "f5",
        "stop" => "escape",
        "blank" => "b",
        _ => return None,
    })
}

/// Mousepad deltas are phone-screen pixels; scale them up for the desktop
/// pointer and carry the fractional remainder so slow drags still move
/// instead of rounding to zero every event.
const MOUSEPAD_SCALE: f64 = 1.5;
fn scale_delta(dx: f64, dy: f64, remainder: (f64, f64)) -> ((i32, i32), (f64, f64)) {
    let x = dx * MOUSEPAD_SCALE + remainder.0;
    let y = dy * MOUSEPAD_SCALE + remainder.1;
    let xi = x.trunc() as i32;
    let yi = y.trunc() as i32;
    ((xi, yi), (x - xi as f64, y - yi as f64))
}

enum InputAttempt {
    Cmds(String, Vec<CmdSpec>),
    Enigo,
}

/// Ordered input attempts. Wayland: ydotool/wtype first (enigo's Wayland
/// backend cannot inject into other apps on most compositors — that is why
/// mousepad/type silently did nothing on the Pi). X11/other: enigo first.
#[allow(clippy::too_many_arguments)]
fn remote_input_attempts(
    kind: &str,
    x: f64,
    y: f64,
    dx: i32,
    dy: i32,
    button: &str,
    key: &str,
    text: &str,
    wayland: bool,
    ydotool: bool,
    wtype: bool,
) -> std::result::Result<Vec<InputAttempt>, String> {
    let mut ydotool_attempts: Vec<InputAttempt> = Vec::new();
    let mut wtype_attempt: Option<InputAttempt> = None;
    match kind {
        "mouse_move" => {
            if ydotool {
                let cmd = if dx != 0 || dy != 0 {
                    ydotool_move_spec(dx, dy, false)
                } else {
                    ydotool_move_spec(x.round() as i32, y.round() as i32, true)
                };
                let legacy = if dx != 0 || dy != 0 {
                    ydotool_legacy_move_spec(dx, dy, false)
                } else {
                    ydotool_legacy_move_spec(x.round() as i32, y.round() as i32, true)
                };
                ydotool_attempts.push(InputAttempt::Cmds("ydotool mousemove".into(), vec![cmd]));
                ydotool_attempts.push(InputAttempt::Cmds("ydotool mousemove (legacy)".into(), vec![legacy]));
            }
        }
        // mouse_click: (0,0) means "click where the pointer is"
        // (mousepad). mouse_click_at: screen-view tap — always move
        // first, including to the top-left corner (0,0).
        "mouse_click" | "mouse_click_at" => {
            if ydotool {
                let at = kind == "mouse_click_at" || x != 0.0 || y != 0.0;
                let mut cmds = Vec::new();
                if at {
                    cmds.push(ydotool_move_spec(x.round() as i32, y.round() as i32, true));
                }
                cmds.push(ydotool_click_spec(button));
                let mut legacy = Vec::new();
                if at {
                    legacy.push(ydotool_legacy_move_spec(x.round() as i32, y.round() as i32, true));
                }
                legacy.push(ydotool_legacy_click_spec(button));
                ydotool_attempts.push(InputAttempt::Cmds("ydotool click".into(), cmds));
                ydotool_attempts.push(InputAttempt::Cmds("ydotool click (legacy)".into(), legacy));
            }
        }
        // Screen-view swipe: drag from (x,y) to (dx,dy) — dx/dy carry
        // the absolute end point here, not a delta. (This used to be
        // mapped to a bare mouse_move, so swipes never dragged.)
        "mouse_drag" => {
            if ydotool {
                ydotool_attempts.push(InputAttempt::Cmds(
                    "ydotool drag".into(),
                    vec![
                        ydotool_move_spec(x.round() as i32, y.round() as i32, true),
                        ydotool_press_spec(button),
                        ydotool_move_spec(dx, dy, true),
                        ydotool_release_spec(button),
                    ],
                ));
            }
        }
        "scroll" => {
            if ydotool {
                ydotool_attempts.push(InputAttempt::Cmds(
                    "ydotool wheel".into(),
                    vec![ydotool_wheel_spec(dy)],
                ));
            }
        }
        "key" => {
            if ydotool {
                if let Some(code) = ydotool_key_code(key) {
                    ydotool_attempts.push(InputAttempt::Cmds(
                        "ydotool key".into(),
                        vec![ydotool_key_spec(code)],
                    ));
                }
            }
            if wtype {
                if let Some(cmd) = wtype_key_spec(key) {
                    wtype_attempt = Some(InputAttempt::Cmds("wtype key".into(), vec![cmd]));
                }
            }
            if ydotool_attempts.is_empty() && wtype_attempt.is_none() && enigo_key(key).is_none() {
                return Err(format!("unknown key {key}"));
            }
        }
        "text" => {
            if wtype {
                wtype_attempt = Some(InputAttempt::Cmds(
                    "wtype".into(),
                    vec![wtype_text_spec(text)],
                ));
            }
            if ydotool {
                ydotool_attempts.push(InputAttempt::Cmds(
                    "ydotool type".into(),
                    vec![ydotool_type_spec(text)],
                ));
                ydotool_attempts.push(InputAttempt::Cmds(
                    "ydotool type (legacy)".into(),
                    vec![ydotool_legacy_type_spec(text)],
                ));
            }
        }
        _ => return Err(format!("unknown remote_input kind {kind}")),
    }
    // Text: wtype first (layout/unicode correct). Everything else ydotool.
    let mut cmds: Vec<InputAttempt> = Vec::new();
    if kind == "text" {
        if let Some(a) = wtype_attempt { cmds.push(a); }
        cmds.extend(ydotool_attempts);
    } else {
        cmds.extend(ydotool_attempts);
        if let Some(a) = wtype_attempt { cmds.push(a); }
    }
    if wayland {
        cmds.push(InputAttempt::Enigo);
        Ok(cmds)
    } else {
        let mut v = vec![InputAttempt::Enigo];
        v.extend(cmds);
        Ok(v)
    }
}

#[allow(clippy::too_many_arguments)]
fn enigo_remote_input(
    kind: &str,
    x: f64,
    y: f64,
    dx: i32,
    dy: i32,
    button: &str,
    key: &str,
    text: &str,
) -> std::result::Result<String, String> {
    use enigo::{Axis, Button, Coordinate, Direction, Enigo, Keyboard, Mouse, Settings};
    let mut en = Enigo::new(&Settings::default()).map_err(|e| format!("enigo: {e:?}"))?;
    let r = match kind {
        "mouse_move" => {
            if dx != 0 || dy != 0 {
                en.move_mouse(dx, dy, Coordinate::Rel)
            } else {
                en.move_mouse(x.round() as i32, y.round() as i32, Coordinate::Abs)
            }
        }
        "mouse_click" | "mouse_click_at" => {
            if kind == "mouse_click_at" || x != 0.0 || y != 0.0 {
                let _ = en.move_mouse(x.round() as i32, y.round() as i32, Coordinate::Abs);
            }
            let b = match button {
                "right" => Button::Right,
                "middle" => Button::Middle,
                _ => Button::Left,
            };
            en.button(b, Direction::Click)
        }
        "mouse_drag" => {
            let b = match button {
                "right" => Button::Right,
                "middle" => Button::Middle,
                _ => Button::Left,
            };
            let _ = en.move_mouse(x.round() as i32, y.round() as i32, Coordinate::Abs);
            let pressed = en.button(b, Direction::Press);
            let moved = en.move_mouse(dx, dy, Coordinate::Abs);
            // Always release, even if press/move reported an error.
            let released = en.button(b, Direction::Release);
            pressed.and(moved).and(released)
        }
        "scroll" => en.scroll(dy, Axis::Vertical),
        "key" => {
            let k = enigo_key(key).ok_or_else(|| format!("unknown key {key}"))?;
            en.key(k, Direction::Click)
        }
        "text" => en.text(text),
        _ => return Err(format!("unknown remote_input kind {kind}")),
    };
    r.map(|_| "enigo".to_string()).map_err(|e| format!("enigo: {e:?}"))
}

#[allow(clippy::too_many_arguments)]
fn apply_remote_input(
    kind: &str,
    x: f64,
    y: f64,
    dx: f64,
    dy: f64,
    button: &str,
    key: &str,
    text: &str,
) -> std::result::Result<String, String> {
    // Scale + accumulate mousepad deltas (see scale_delta).
    let (mut dx_i, mut dy_i) = (dx.round() as i32, dy.round() as i32);
    if kind == "mouse_move" && (dx != 0.0 || dy != 0.0) {
        static REMAINDER: Mutex<(f64, f64)> = Mutex::new((0.0, 0.0));
        let mut rem = REMAINDER.lock().unwrap();
        let ((sx, sy), new_rem) = scale_delta(dx, dy, *rem);
        *rem = new_rem;
        dx_i = sx;
        dy_i = sy;
        if dx_i == 0 && dy_i == 0 {
            return Ok("mouse_move accumulated (below 1px so far)".into());
        }
    }
    if kind == "scroll" && dy_i == 0 && dy != 0.0 {
        dy_i = if dy > 0.0 { 1 } else { -1 };
    }
    let linux = cfg!(target_os = "linux");
    let attempts = remote_input_attempts(
        kind,
        x,
        y,
        dx_i,
        dy_i,
        button,
        key,
        text,
        linux && is_wayland(),
        linux && which("ydotool"),
        linux && is_wayland() && which("wtype"),
    )?;
    let timeout = if kind == "text" {
        Duration::from_millis((700 + 30 * text.chars().count() as u64).min(5000))
    } else {
        Duration::from_millis(700)
    };
    let mut errors: Vec<String> = Vec::new();
    for attempt in attempts {
        match attempt {
            InputAttempt::Cmds(method, cmds) => {
                let mut ok = true;
                for cmd in &cmds {
                    if let Err(e) = run_checked(cmd, timeout) {
                        errors.push(e);
                        ok = false;
                        break;
                    }
                }
                if ok {
                    return Ok(format!("{kind} via {method}"));
                }
                if kind == "mouse_drag" && method.starts_with("ydotool") {
                    // The press may have landed before the failure;
                    // never leave the button held down on the desktop.
                    let _ = run_checked(&ydotool_release_spec(button),
                                        Duration::from_millis(700));
                }
            }
            InputAttempt::Enigo => {
                match enigo_remote_input(kind, x, y, dx_i, dy_i, button, key, text) {
                    Ok(method) => return Ok(format!("{kind} via {method}")),
                    Err(e) => errors.push(e),
                }
            }
        }
    }
    Err(format!(
        "remote {kind} failed ({}). {}",
        errors.join("; "),
        if linux { INPUT_SETUP_HINT } else { "" }
    ))
}

fn apply_presentation(action: &str) -> std::result::Result<String, String> {
    let key = presentation_key(action)
        .ok_or_else(|| format!("unknown presentation action {action}"))?;
    apply_remote_input("key", 0.0, 0.0, 0.0, 0.0, "", key, "")
        .map(|m| format!("presentation {action} via {m}"))
}

// ------------------------------------------------------------------ clipboard
fn clipboard_copy_spec(tool: &str) -> Option<CmdSpec> {
    Some(match tool {
        // --foreground: wl-copy stays alive serving the selection; we keep
        // the child handle and replace it on the next set. Without it
        // wl-copy forks, which also works but leaves an unmanaged process.
        "wl-copy" => spec(&["wl-copy", "--foreground"]),
        "xclip" => spec(&["xclip", "-selection", "clipboard", "-i"]),
        "xsel" => spec(&["xsel", "--clipboard", "--input"]),
        _ => return None,
    })
}
fn clipboard_paste_spec(tool: &str) -> Option<CmdSpec> {
    Some(match tool {
        "wl-paste" => spec(&["wl-paste", "--no-newline"]),
        "xclip" => spec(&["xclip", "-selection", "clipboard", "-o"]),
        "xsel" => spec(&["xsel", "--clipboard", "--output"]),
        _ => return None,
    })
}

/// The process currently serving our clipboard selection (wl-copy
/// --foreground, or a still-running xclip/xsel). Replaced — and the old one
/// killed — on each successful set.
static CLIPBOARD_CHILD: Mutex<Option<std::process::Child>> = Mutex::new(None);

fn set_via_clipboard_tool(tool: &str, text: &str) -> std::result::Result<String, String> {
    let cmd = clipboard_copy_spec(tool).ok_or_else(|| format!("unknown clipboard tool {tool}"))?;
    let mut child = std::process::Command::new(&cmd[0])
        .args(&cmd[1..])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                format!("{tool} not found (not installed?)")
            } else {
                format!("could not start {tool}: {e}")
            }
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        let _ = stdin.write_all(text.as_bytes());
    } // stdin closed here: the tool now owns the selection
    let deadline = Instant::now() + Duration::from_millis(200);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                // Exited: success means it forked to serve the selection
                // (xclip/xsel) or handed it to the compositor.
                let mut stderr = String::new();
                if let Some(mut e) = child.stderr.take() {
                    use std::io::Read;
                    let _ = e.read_to_string(&mut stderr);
                }
                if status.success() {
                    if let Some(mut old) = CLIPBOARD_CHILD.lock().unwrap().take() {
                        let _ = old.kill();
                        let _ = old.wait();
                    }
                    return Ok(tool.to_string());
                }
                return Err(format!(
                    "{tool} exited with {}{}",
                    status,
                    stderr_suffix(&stderr)
                ));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    // Still running = serving the selection in the
                    // foreground (wl-copy --foreground). Keep the handle.
                    let mut slot = CLIPBOARD_CHILD.lock().unwrap();
                    if let Some(mut old) = slot.replace(child) {
                        let _ = old.kill();
                        let _ = old.wait();
                    }
                    return Ok(tool.to_string());
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => return Err(format!("waiting for {tool} failed: {e}")),
        }
    }
}

fn clipboard_set(text: &str) -> std::result::Result<String, String> {
    let mut attempts: Vec<String> = Vec::new();
    #[cfg(target_os = "linux")]
    {
        // Wayland: wl-copy is the reliable route (arboard needs the
        // data-control protocol, which labwc/Pi OS may not expose to it).
        // X11: xclip/xsel, then arboard.
        let tools: &[&str] = if is_wayland() {
            &["wl-copy", "xclip", "xsel"]
        } else {
            &["xclip", "xsel"]
        };
        for tool in tools {
            if !which(tool) {
                attempts.push(format!("{tool} not installed"));
                continue;
            }
            match set_via_clipboard_tool(tool, text) {
                Ok(method) => return Ok(method),
                Err(e) => attempts.push(e),
            }
        }
    }
    match arboard::Clipboard::new()
        .map_err(|e| e.to_string())
        .and_then(|mut c| c.set_text(text.to_string()).map_err(|e| e.to_string()))
    {
        Ok(()) => Ok("arboard".to_string()),
        Err(e) => {
            attempts.push(format!("arboard: {e}"));
            Err(format!(
                "could not set clipboard ({}). {}",
                attempts.join("; "),
                if cfg!(target_os = "linux") && is_wayland() {
                    "Install wl-clipboard: sudo apt install wl-clipboard"
                } else {
                    ""
                }
            ))
        }
    }
}

fn clipboard_get_result(timeout: Duration) -> std::result::Result<String, String> {
    let mut attempts: Vec<String> = Vec::new();
    #[cfg(target_os = "linux")]
    {
        let tools: &[&str] = if is_wayland() {
            &["wl-paste", "xclip", "xsel"]
        } else {
            &["xclip", "xsel"]
        };
        for tool in tools {
            if !which(tool) {
                attempts.push(format!("{tool} not installed"));
                continue;
            }
            let cmd = clipboard_paste_spec(tool).unwrap();
            match run_checked(&cmd, timeout) {
                Ok(text) => return Ok(text),
                Err(e) => attempts.push(e),
            }
        }
    }
    match arboard::Clipboard::new()
        .map_err(|e| e.to_string())
        .and_then(|mut c| c.get_text().map_err(|e| e.to_string()))
    {
        Ok(text) => Ok(text),
        Err(e) => {
            attempts.push(format!("arboard: {e}"));
            Err(format!("could not read clipboard ({})", attempts.join("; ")))
        }
    }
}
fn clipboard_get() -> Option<String> {
    clipboard_get_result(Duration::from_millis(800))
        .ok()
        .filter(|t| !t.is_empty())
}

// ------------------------------------------------------------------ share
fn validate_share_url(raw: &str) -> std::result::Result<String, String> {
    let url = raw.trim();
    if url.is_empty() {
        return Err("shared URL is empty".into());
    }
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("shared URL contains spaces/control characters: {url}"));
    }
    let lower = url.to_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("https://") {
        &url[url.len() - r.len()..]
    } else if let Some(r) = lower.strip_prefix("http://") {
        &url[url.len() - r.len()..]
    } else {
        return Err(format!("only http:// and https:// URLs can be opened, got: {url}"));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority
        .rsplit('@')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim_matches(|c| c == '[' || c == ']');
    if host.is_empty() {
        return Err(format!("shared URL has no host: {url}"));
    }
    Ok(url.to_string())
}

fn share_url_spec(url: &str, os: &str) -> CmdSpec {
    match os {
        "macos" => vec!["open".into(), url.to_string()],
        "windows" => vec![
            "cmd".into(), "/C".into(), "start".into(), String::new(), url.to_string(),
        ],
        _ => vec!["xdg-open".into(), url.to_string()],
    }
}

fn open_share_url(raw: &str) -> std::result::Result<String, String> {
    let url = validate_share_url(raw)?;
    let cmd = share_url_spec(&url, std::env::consts::OS);
    // Checked: an immediate xdg-open failure (no browser, bad handler) is
    // reported; still running after the grace period = browser launching.
    spawn_brief(&cmd, Duration::from_millis(1000), None)
        .map(|_| format!("opened {url} via {}", cmd[0]))
}

fn run_command_spec(command: &str, windows: bool) -> CmdSpec {
    if windows {
        vec!["cmd".into(), "/C".into(), command.to_string()]
    } else {
        vec!["sh".into(), "-c".into(), command.to_string()]
    }
}

fn notify_native(summary: &str, body: &str) -> bool {
    notify_rust::Notification::new()
        .summary(summary)
        .body(body)
        .appname("GlassConnect")
        .show()
        .is_ok()
}

/// Remote-input ack throttling: at most one ack per second, except that an
/// error right after a success (or the first ack) goes out immediately so
/// the phone can show why input stopped working.
fn should_ack_remote(
    last_ack: Option<Instant>,
    now: Instant,
    ok: bool,
    last_ok: Option<bool>,
) -> bool {
    match last_ack {
        None => true,
        Some(t) => {
            now.duration_since(t) >= Duration::from_secs(1)
                || (!ok && last_ok == Some(true))
        }
    }
}

// ------------------------------------------------------------------ control worker
/// Incoming control actions run on one worker thread, in order, so a slow
/// helper (lock attempts, xdg-open, wl-copy) never freezes the UI and
/// mousepad moves cannot overtake each other. Every job ends in an
/// action_result ack to the peer — success with the method used, or failure
/// with the plain reason.
enum ControlKind {
    Lock,
    Clipboard(String),
    ShareText(String),
    ShareUrl(String),
    Media { action: String, value: i32 },
    RemoteInput {
        kind: String,
        x: f64,
        y: f64,
        dx: f64,
        dy: f64,
        button: String,
        key: String,
        text: String,
    },
    Presentation(String),
    FindPhone(bool),
    RunCommand { name: String, command: Option<String> },
}
struct ControlJob {
    conn: ConnHandle,
    action: String,
    kind: ControlKind,
}

fn ack_via(conn: &ConnHandle, action: &str, result: &std::result::Result<String, String>) {
    let (ok, message) = match result {
        Ok(m) => (true, m.clone()),
        Err(e) => (false, e.clone()),
    };
    let _ = conn.send(&Message::ActionResult {
        action: action.to_string(),
        ok,
        message,
    });
}

/// Merge a queued mousepad move into the one about to run (same peer and
/// action): the worker may be slower than the phone's drag events, and a
/// backlog of stale moves is pure pointer lag.
fn merge_control_move(job: &mut ControlJob, next: &ControlJob) -> bool {
    if job.action != next.action || job.conn.peer_id != next.conn.peer_id {
        return false;
    }
    let (
        ControlKind::RemoteInput { kind: k1, x: x1, y: y1, dx: dx1, dy: dy1, .. },
        ControlKind::RemoteInput { kind: k2, x: x2, y: y2, dx: dx2, dy: dy2, .. },
    ) = (&mut job.kind, &next.kind)
    else {
        return false;
    };
    if k1 != "mouse_move" || k2 != "mouse_move" {
        return false;
    }
    if *dx2 != 0.0 || *dy2 != 0.0 || *dx1 != 0.0 || *dy1 != 0.0 {
        *dx1 += *dx2;
        *dy1 += *dy2;
    } else {
        *x1 = *x2;
        *y1 = *y2;
    }
    true
}

fn control_worker(rx: mpsc::Receiver<ControlJob>, tx: EventTx) {
    let mut last_remote_ack: Option<Instant> = None;
    let mut last_remote_ok: Option<bool> = None;
    let mut held_job: Option<ControlJob> = None;
    loop {
        let mut job = match held_job.take() {
            Some(j) => j,
            None => match rx.recv() {
                Ok(j) => j,
                Err(_) => break,
            },
        };
        // Coalesce any mousepad moves already queued behind this one.
        while let Ok(next) = rx.try_recv() {
            if !merge_control_move(&mut job, &next) {
                held_job = Some(next);
                break;
            }
        }
        let is_remote = job.action == "remote_input" || job.action == "screen_input";
        let result: std::result::Result<String, String> = match &job.kind {
            ControlKind::Lock => lock_desktop(),
            ControlKind::Clipboard(text) => {
                let r = clipboard_set(text);
                if r.is_ok() {
                    let _ = tx.send(Event::ClipboardSet(text.clone()));
                }
                r.map(|m| format!("clipboard set via {m}"))
            }
            ControlKind::ShareText(text) => {
                let _ = tx.send(Event::Log(format!("shared text: {}", truncate(text, 200))));
                let r = clipboard_set(text);
                if r.is_ok() {
                    let _ = tx.send(Event::ClipboardSet(text.clone()));
                    notify_native("Shared text (copied)", text);
                } else {
                    notify_native("Shared text (copy failed)", text);
                }
                r.map(|m| format!("shared text copied via {m}"))
            }
            ControlKind::ShareUrl(url) => open_share_url(url),
            ControlKind::Media { action, value } => media_control(action, *value),
            ControlKind::RemoteInput { kind, x, y, dx, dy, button, key, text } => {
                apply_remote_input(kind, *x, *y, *dx, *dy, button, key, text)
            }
            ControlKind::Presentation(action) => apply_presentation(action),
            ControlKind::FindPhone(ring) => {
                if *ring {
                    if notify_native(
                        "Find my desktop",
                        "Your phone is looking for this computer",
                    ) {
                        Ok("ringing this desktop (notification shown)".into())
                    } else {
                        Err("could not show the find-my-desktop notification".into())
                    }
                } else {
                    Ok("ring stopped".into())
                }
            }
            ControlKind::RunCommand { name, command } => match command {
                Some(cmd) => spawn_brief(
                    &run_command_spec(cmd, cfg!(windows)),
                    Duration::from_millis(400),
                    Some((tx.clone(), format!("command '{name}'"))),
                )
                .map(|_| format!("command '{name}' started")),
                None => Err(format!(
                    "command '{name}' is not in the allowlist on this desktop"
                )),
            },
        };
        if is_remote {
            let now = Instant::now();
            if should_ack_remote(last_remote_ack, now, result.is_ok(), last_remote_ok) {
                ack_via(&job.conn, &job.action, &result);
                last_remote_ack = Some(now);
                last_remote_ok = Some(result.is_ok());
                if let Err(e) = &result {
                    let _ = tx.send(Event::Log(format!("{} failed: {e}", job.action)));
                }
            }
        } else {
            ack_via(&job.conn, &job.action, &result);
            match &result {
                Ok(m) => {
                    let _ = tx.send(Event::Log(format!("{}: {m}", job.action)));
                }
                Err(e) => {
                    let _ = tx.send(Event::Log(format!("{} failed: {e}", job.action)));
                }
            }
        }
    }
}

// ------------------------------------------------------------------ screen capture
/// grim command for one Wayland frame: wlr-screencopy (labwc, sway,
/// Hyprland, …), cursor included so the phone user can see the pointer
/// they are moving, PPM to stdout — no PNG/JPEG decode step and no
/// temp file, just a header + raw RGB we resize/JPEG ourselves.
fn grim_spec() -> CmdSpec {
    spec(&["grim", "-c", "-t", "ppm", "-"])
}

/// Parse a binary PPM (P6, maxval 255) as grim writes it.
/// Returns (width, height, RGB8). Header tokens may be separated by
/// any whitespace and `#` comments; exactly one whitespace byte
/// separates the header from the raster.
fn parse_ppm(data: &[u8]) -> std::result::Result<(u32, u32, Vec<u8>), String> {
    let mut pos = 0usize;
    let mut tokens: Vec<String> = Vec::new();
    while tokens.len() < 4 {
        // Skip whitespace and comments.
        loop {
            while pos < data.len() && data[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos < data.len() && data[pos] == b'#' {
                while pos < data.len() && data[pos] != b'\n' {
                    pos += 1;
                }
            } else {
                break;
            }
        }
        let start = pos;
        while pos < data.len() && !data[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if start == pos {
            return Err("truncated PPM header from grim".into());
        }
        tokens.push(String::from_utf8_lossy(&data[start..pos]).into_owned());
    }
    if tokens[0] != "P6" {
        return Err(format!("unexpected grim output format {:?} (expected PPM P6)", tokens[0]));
    }
    let w: u32 = tokens[1].parse().map_err(|_| "bad PPM width from grim".to_string())?;
    let h: u32 = tokens[2].parse().map_err(|_| "bad PPM height from grim".to_string())?;
    let maxval: u32 = tokens[3].parse().map_err(|_| "bad PPM maxval from grim".to_string())?;
    if maxval != 255 {
        return Err(format!("unsupported PPM maxval {maxval} from grim"));
    }
    if w == 0 || h == 0 || w > 16384 || h > 16384 {
        return Err(format!("implausible grim frame size {w}x{h}"));
    }
    // One whitespace byte after maxval, then the raster.
    if pos < data.len() && data[pos].is_ascii_whitespace() {
        pos += 1;
    }
    let need = (w as usize).checked_mul(h as usize).and_then(|n| n.checked_mul(3))
        .ok_or("grim frame too large")?;
    let raster = data.get(pos..).ok_or("truncated PPM raster from grim")?;
    if raster.len() < need {
        return Err(format!(
            "truncated PPM raster from grim ({} of {need} bytes)", raster.len()));
    }
    Ok((w, h, raster[..need].to_vec()))
}

/// Run a command capturing binary stdout, with a timeout and a size
/// cap (grim PPM frames are megabytes; a runaway helper must not OOM
/// the Pi). Errors carry stderr like run_checked.
fn run_checked_bytes(
    spec: &[String],
    timeout: Duration,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, String> {
    use std::io::Read;
    let mut child = spawn_piped(spec)?;
    let out_reader = child.stdout.take().map(|mut r| {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = r.by_ref().take(max_bytes as u64 + 1).read_to_end(&mut buf);
            let _ = tx.send(buf);
        });
        rx
    });
    let err_reader = spawn_reader(child.stderr.take());
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = out_reader
                    .and_then(|rx| rx.recv_timeout(Duration::from_millis(500)).ok())
                    .unwrap_or_default();
                let stderr = join_reader_timeout(err_reader, Duration::from_millis(200));
                if !status.success() {
                    return Err(format!(
                        "{} exited with {}{}",
                        spec.join(" "), status, stderr_suffix(&stderr)));
                }
                if stdout.len() > max_bytes {
                    return Err(format!("{} output exceeded {max_bytes} bytes", spec[0]));
                }
                return Ok(stdout);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let stderr = join_reader_timeout(err_reader, Duration::from_millis(50));
                    return Err(format!(
                        "{} timed out after {:.1}s{}",
                        spec.join(" "), timeout.as_secs_f32(), stderr_suffix(&stderr)));
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => return Err(format!("waiting for {} failed: {e}", spec[0])),
        }
    }
}

#[cfg(target_os = "linux")]
fn capture_wayland_grim() -> std::result::Result<(u32, u32, Vec<u8>), String> {
    if !which("grim") {
        return Err("grim is not installed, so this Wayland desktop cannot be \
                    shared — install it: sudo apt install grim".into());
    }
    // 96 MiB cap: a dual-4K PPM is ~50 MiB; anything beyond is bogus.
    let data = run_checked_bytes(&grim_spec(), Duration::from_secs(5), 96 * 1024 * 1024)
        .map_err(|e| format!(
            "Wayland screen capture failed ({e}). grim needs a compositor with \
             wlr-screencopy (labwc/sway/Hyprland); GNOME/KDE Wayland do not \
             offer it to grim"))?;
    parse_ppm(&data)
}

/// Capture one frame as RGB8 (width, height, pixels).
fn capture_screen() -> std::result::Result<(u32, u32, Vec<u8>), String> {
    #[cfg(target_os = "linux")]
    {
        // Wayland first: labwc etc. also set DISPLAY for XWayland, and
        // capturing that X11 root gives a blank/black frame, not the
        // desktop the user sees.
        if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            return capture_wayland_grim();
        }
        if std::env::var_os("DISPLAY").is_none() {
            return Err("no WAYLAND_DISPLAY or DISPLAY set — cannot capture screen".into());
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
        let nh = ((h as f32 * max_w as f32 / w as f32) as u32).max(1);
        // thumbnail (box filter) is far cheaper than Triangle resize on
        // a full frame — this runs per frame on a Pi / old laptop.
        image::imageops::thumbnail(&img, max_w, nh)
    } else { img };
    let (ow, oh) = (img.width(), img.height());
    let mut out = Cursor::new(Vec::new());
    let enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, quality);
    img.write_with_encoder(enc).map_err(|e| e.to_string())?;
    Ok((ow, oh, out.into_inner()))
}

fn start_screen_share(conn: ConnHandle, max_w: u32, quality: u32, stop: Arc<AtomicBool>, tx: EventTx) {
    // grim is a fresh process + full-size PPM per frame on Wayland;
    // ~6-7 fps there keeps a Pi 5 responsive, X11/Windows/macOS ~10.
    let frame_interval = if cfg!(target_os = "linux") && is_wayland() {
        Duration::from_millis(150)
    } else {
        Duration::from_millis(100)
    };
    std::thread::spawn(move || {
        let mut seq: u64 = 0;
        let mut quality = quality.clamp(20, 95) as u8;
        let mut max_w = if max_w == 0 { 1280 } else { max_w };
        let mut consecutive_errors = 0u32;
        while !stop.load(Ordering::SeqCst) {
            let t0 = Instant::now();
            match capture_screen().and_then(|(w, h, rgb)| encode_jpeg(w, h, &rgb, max_w, quality)) {
                Ok((w, h, jpeg)) => {
                    consecutive_errors = 0;
                    // Adaptive: shrink if frames get heavy.
                    if jpeg.len() > 400_000 && quality > 35 { quality -= 10; }
                    if jpeg.len() > 700_000 && max_w > 640 { max_w = (max_w * 3) / 4; }
                    seq += 1;
                    let msg = Message::ScreenFrame { seq, width: w, height: h, jpeg_b64: B64.encode(&jpeg) };
                    if conn.send(&msg).is_err() { break; }
                }
                Err(e) => {
                    // One transient grim/compositor hiccup must not kill
                    // the share; a persistent failure (grim removed,
                    // compositor gone) surfaces as a plain error.
                    consecutive_errors += 1;
                    if consecutive_errors >= 5 {
                        let _ = tx.send(Event::ScreenError(e));
                        break;
                    }
                }
            }
            let elapsed = t0.elapsed();
            if elapsed < frame_interval {
                std::thread::sleep(frame_interval - elapsed);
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

/// Coalesce consecutive mousepad moves from the same peer: sum relative
/// deltas (or keep the latest absolute position) so a drag flood becomes
/// one ydotool/enigo call per frame instead of a growing backlog.
/// Queue an event, dropping stale phone screen frames: frames arrive
/// at ~8 fps as large JPEGs and decoding+uploading one can take
/// longer than that on a Pi, so an unbounded FIFO of frames made the
/// view lag further and further behind (and buried taps/acks behind
/// it). Only the newest frame per peer is worth showing.
fn push_pending_event(pending: &mut VecDeque<Event>, ev: Event) {
    if let Event::Msg(peer, _, Message::ScreenFrame { .. }) = &ev {
        let peer = peer.clone();
        pending.retain(|e| !matches!(
            e, Event::Msg(p, _, Message::ScreenFrame { .. }) if *p == peer));
    }
    pending.push_back(ev);
}

/// Fit a frame of (fw, fh) into (avail_w, max_h) preserving aspect,
/// so a tall portrait phone screen is wholly visible (with its
/// controls) instead of running far below the window.
fn fit_screen_size(avail_w: f32, max_h: f32, fw: f32, fh: f32) -> egui::Vec2 {
    let scale = (avail_w / fw.max(1.0)).min(max_h / fh.max(1.0)).max(0.01);
    egui::vec2((fw * scale).max(1.0), (fh * scale).max(1.0))
}

/// Map one screen_input coordinate to a native desktop pixel:
/// 0..=1 is normalized against the shared (native) size, >1 is
/// already pixels. Always clamped inside the desktop.
fn screen_input_coord(v: f64, dim: u32) -> f64 {
    let dim = dim.max(1) as f64;
    let px = if v <= 1.0 { v * dim } else { v };
    px.clamp(0.0, dim - 1.0)
}

fn try_merge_remote_move(back: &mut Event, ev: &Event) -> bool {
    let (
        Event::Msg(p1, c1, Message::RemoteInput { kind: k1, x: x1, y: y1, dx: dx1, dy: dy1, .. }),
        Event::Msg(p2, c2, Message::RemoteInput { kind: k2, x: x2, y: y2, dx: dx2, dy: dy2, .. }),
    ) = (back, ev)
    else {
        return false;
    };
    if p1 != p2 || c1 != c2 || k1 != "mouse_move" || k2 != "mouse_move" {
        return false;
    }
    if *dx2 != 0.0 || *dy2 != 0.0 || *dx1 != 0.0 || *dy1 != 0.0 {
        *dx1 += *dx2;
        *dy1 += *dy2;
    } else {
        *x1 = *x2;
        *y1 = *y2;
    }
    true
}

struct App {
    cfg: Config,
    cfg_path: PathBuf,
    trusted: Arc<Mutex<TrustedStore>>,
    trusted_path: PathBuf,
    tx: EventTx,
    rx: mpsc::Receiver<Event>,
    pending_events: VecDeque<Event>,
    control_tx: mpsc::Sender<ControlJob>,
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
    ci_probe_due: Option<(String, Instant, u8)>, // delayed repeat (phone may drop first probe pre-pair)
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
    battery_cache: Option<(i32, bool)>,
    battery_checked: Option<Instant>,
    last_cfg_json: String,
    last_cfg_check: Instant,
    was_paired: bool,
    last_action_result: String,
    screenshot_path: Option<String>,
    last_slow_frame_log: Option<Instant>,
    last_feature_off_ack: Option<Instant>,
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
    fn new(ctx: egui::Context) -> Self {
        let (cfg, cfg_path) = load_config();
        cfg.save(&cfg_path);
        let trusted_path = config_dir().join("trusted.json");
        let trusted = Arc::new(Mutex::new(TrustedStore::load(&trusted_path)));
        let (raw_tx, rx) = mpsc::channel();
        let tx = EventTx { tx: raw_tx, ctx };
        start_network(&cfg, trusted.clone(), tx.clone());
        let (control_tx, control_rx) = mpsc::channel::<ControlJob>();
        {
            let tx = tx.clone();
            std::thread::spawn(move || control_worker(control_rx, tx));
        }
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
            pending_events: VecDeque::new(), control_tx,
            devices, conns: HashMap::new(), gates: HashMap::new(),
            connecting: HashSet::new(), last_connect: HashMap::new(), selected: None,
            log: vec!["GlassConnect started".into()],
            notifications: Vec::new(), sms_threads: Vec::new(), media: None,
            remote_path: String::new(), remote_entries: Vec::new(),
            pending_pair: None, ci_probed: HashSet::new(), ci_probe_due: None, screenshot_done: false, incoming: HashMap::new(), outgoing: HashMap::new(),
            screen_tex: None, screen_dims: (0, 0), screen_seq: 0, viewing: false,
            share_stop: None, share_dims: (1920, 1080), screen_error: String::new(), screen_drag_start: None,
            last_clip: clipboard_get_result(Duration::from_millis(300)).unwrap_or_default(),
            last_clip_poll: Instant::now(), last_battery_send: Instant::now(),
            battery_cache: None, battery_checked: None,
            last_cfg_check: Instant::now(), was_paired: false,
            last_action_result: String::new(),
            screenshot_path: std::env::var("GLASSCONNECT_SCREENSHOT").ok(),
            last_slow_frame_log: None, last_feature_off_ack: None,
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
        if self.log.last().map(|l| l == &s).unwrap_or(false) {
            return; // dedupe consecutive repeats (error floods)
        }
        self.log.push(s);
        if self.log.len() > 200 { self.log.drain(..50); }
    }

    fn paired_any(&self) -> bool {
        self.conns.values().any(|c| c.paired.load(Ordering::SeqCst))
    }

    /// Battery, cached for 60s: the old code re-read /sys on every frame.
    fn cached_battery(&mut self) -> Option<(i32, bool)> {
        if self.battery_checked.map(|t| t.elapsed() >= Duration::from_secs(60)).unwrap_or(true) {
            self.battery_cache = battery_status();
            self.battery_checked = Some(Instant::now());
        }
        self.battery_cache
    }

    fn send_ack(&mut self, peer: &str, action: &str, ok: bool, message: String) {
        if let Some(c) = self.conns.get(peer).cloned() {
            let _ = c.send(&Message::ActionResult {
                action: action.to_string(),
                ok,
                message,
            });
        }
    }

    /// Feature-off is a failed ack with the reason, never a silent return:
    /// the phone can then say "turned off on the desktop" instead of the
    /// button appearing to do nothing.
    fn ack_feature_off(&mut self, peer: &str, action: &str, feature: &str) {
        // Mousepad floods must not become ack floods when input is off.
        if action == "remote_input" || action == "screen_input" {
            if self.last_feature_off_ack
                .map(|t| t.elapsed() < Duration::from_secs(1))
                .unwrap_or(false)
            {
                return;
            }
            self.last_feature_off_ack = Some(Instant::now());
        }
        let msg = format!("{feature} is turned off in GlassConnect Settings on this desktop");
        self.log(format!("{action} rejected: {msg}"));
        self.send_ack(peer, action, false, msg);
    }

    fn queue_control(&mut self, peer: &str, action: &str, kind: ControlKind) {
        if let Some(conn) = self.conns.get(peer).cloned() {
            let job = ControlJob { conn: conn.clone(), action: action.to_string(), kind };
            if self.control_tx.send(job).is_err() {
                ack_via(&conn, action, &Err("control worker stopped".to_string()));
            }
        }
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
        // Phone may not have processed pair_accept yet and drops feature
        // messages pre-pair; repeat the probe a few times (CI only).
        self.ci_probe_due = Some((peer.to_string(), Instant::now() + Duration::from_secs(4), 1));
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
        if let Some((level, charging)) = self.cached_battery() {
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

    /// Returns true if anything was processed or is still queued.
    /// Events are coalesced (mousepad moves) and processed under a frame
    /// budget so a flood (screen frames, input) cannot freeze the UI;
    /// leftovers stay queued and update() repaints immediately for them.
    fn poll_events(&mut self, ctx: &egui::Context) -> bool {
        while let Ok(ev) = self.rx.try_recv() {
            if let Some(back) = self.pending_events.back_mut() {
                if try_merge_remote_move(back, &ev) {
                    continue;
                }
            }
            push_pending_event(&mut self.pending_events, ev);
        }
        let start = Instant::now();
        let mut processed = 0usize;
        while let Some(ev) = self.pending_events.pop_front() {
            processed += 1;
            match ev {
                Event::Log(s) => self.log(s),
                Event::ScreenError(e) => {
                    self.screen_error = e.clone();
                    self.share_stop = None;
                    self.log(format!("screen share stopped: {e}"));
                }
                Event::ClipboardSet(text) => {
                    self.last_clip = text;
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
                        self.screen_tex = None;
                        self.viewing = false;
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
            if processed >= 128 || start.elapsed() >= Duration::from_millis(12) {
                break;
            }
        }
        // CI only: auto-accept a pending pairing (see auto_accept()).
        if auto_accept() {
            if let Some(peer) = self.pending_pair.clone() {
                self.log(format!("CI auto-accepting pairing with {peer}"));
                self.accept_pair(ctx, &peer);
            }
        }
        processed > 0 || !self.pending_events.is_empty()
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
                self.send_ack(&peer, "ping", true, "pong".into());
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
                self.send_ack(&peer, "notification_action", false,
                    "desktop notifications have no actions to run".into());
            }
            Message::NotificationDismiss { id } => {
                self.notifications.retain(|n| n.id != id);
            }
            Message::Clipboard { text } => {
                if !s.clipboard {
                    self.ack_feature_off(&peer, "clipboard", "Clipboard sync");
                    return;
                }
                self.queue_control(&peer, "clipboard", ControlKind::Clipboard(text));
            }
            Message::ShareText { text } => {
                if !s.share {
                    self.ack_feature_off(&peer, "share_text", "Share text/URL");
                    return;
                }
                self.queue_control(&peer, "share_text", ControlKind::ShareText(text));
            }
            Message::ShareUrl { url } => {
                if !s.share {
                    self.ack_feature_off(&peer, "share_url", "Share text/URL");
                    return;
                }
                self.queue_control(&peer, "share_url", ControlKind::ShareUrl(url));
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
            Message::SmsListRequest {} => {
                self.log("peer asked for SMS list — desktops have no SMS");
                self.send_ack(&peer, "sms_list_request", false,
                    "this desktop has no SMS".into());
            }
            Message::SmsList { threads } => {
                self.log(format!("received {} SMS threads", threads.len()));
                self.sms_threads = threads;
            }
            Message::SmsSend { .. } => {
                self.log("peer asked desktop to send SMS — not possible");
                self.send_ack(&peer, "sms_send", false,
                    "this desktop cannot send SMS".into());
            }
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
                if !s.media {
                    self.ack_feature_off(&peer, "media_control", "Media control");
                    return;
                }
                self.queue_control(&peer, "media_control",
                    ControlKind::Media { action, value });
            }
            Message::RemoteInput { kind, x, y, dx, dy, button, key, text } => {
                if !s.remote_input {
                    self.ack_feature_off(&peer, "remote_input", "Remote mouse/keyboard");
                    return;
                }
                self.queue_control(&peer, "remote_input", ControlKind::RemoteInput {
                    kind, x, y, dx, dy, button, key, text,
                });
            }
            Message::Presentation { action } => {
                if !s.presentation {
                    self.ack_feature_off(&peer, "presentation", "Presentation remote");
                    return;
                }
                self.queue_control(&peer, "presentation",
                    ControlKind::Presentation(action));
            }
            Message::FindPhone { ring } => {
                if !s.find {
                    self.ack_feature_off(&peer, "find_phone", "Find my desktop");
                    return;
                }
                self.queue_control(&peer, "find_phone", ControlKind::FindPhone(ring));
            }
            Message::RunCommand { name } => {
                if !s.run_commands {
                    self.ack_feature_off(&peer, "run_command", "Run commands");
                    return;
                }
                let command = self.cfg.commands.iter()
                    .find(|c| c.name == name).map(|c| c.command.clone());
                if command.is_some() {
                    self.log(format!("running allowlisted command '{name}'"));
                }
                self.queue_control(&peer, "run_command",
                    ControlKind::RunCommand { name, command });
            }
            Message::CommandList { names } => {
                self.devices.entry(peer).or_default().command_names = names;
            }
            Message::Lock {} => {
                if !s.lock_remote {
                    self.ack_feature_off(&peer, "lock", "Lock this desktop");
                    return;
                }
                self.queue_control(&peer, "lock", ControlKind::Lock);
            }
            Message::Connectivity { signal, network } => {
                self.devices.entry(peer).or_default().connectivity =
                    if signal >= 0 { format!("{network} ({signal})") } else { network };
            }
            Message::FilesListRequest { path } => {
                if !s.files {
                    self.ack_feature_off(&peer, "files_list", "File transfer & browsing");
                    self.send_to(&peer, &Message::FilesList { path, entries: Vec::new() });
                    return;
                }
                self.serve_files_list(&peer, &path);
            }
            Message::FilesList { path, entries } => {
                self.remote_path = path;
                self.remote_entries = entries;
            }
            Message::FilesDownload { path } => {
                if !s.files {
                    self.ack_feature_off(&peer, "files_download", "File transfer & browsing");
                    return;
                }
                if self.cfg.shared_folder.is_empty() {
                    self.log("files_download rejected: no shared folder configured");
                    self.send_ack(&peer, "files_download", false,
                        "no shared folder is configured on this desktop".into());
                    return;
                }
                match safe_join(std::path::Path::new(&self.cfg.shared_folder), &path) {
                    Ok(full) if full.is_file() => {
                        self.start_file_send(&peer, full);
                        self.send_ack(&peer, "files_download", true, "sending file".into());
                    }
                    Ok(_) => {
                        self.log(format!("files_download '{path}' is not a file"));
                        self.send_ack(&peer, "files_download", false,
                            format!("'{path}' is not a file"));
                    }
                    Err(e) => {
                        self.log(format!("files_download '{path}' rejected: {e}"));
                        self.send_ack(&peer, "files_download", false,
                            format!("'{path}' rejected: {e}"));
                    }
                }
            }
            Message::ScreenStart { width, height, quality } => {
                if !s.screen_share {
                    self.ack_feature_off(&peer, "screen_start", "Share this desktop's screen");
                    return;
                }
                match self.start_sharing(&peer, width, height, quality) {
                    Ok(m) => self.send_ack(&peer, "screen_start", true, m),
                    Err(e) => self.send_ack(&peer, "screen_start", false, e),
                }
            }
            Message::ScreenStop {} => {
                self.stop_sharing();
                self.viewing = false;
                self.screen_tex = None;
                self.log("screen stopped by peer");
            }
            Message::ScreenFrame { seq, width: _, height: _, jpeg_b64 } => {
                if !s.screen_view { return; }
                match B64.decode(&jpeg_b64).ok()
                    .and_then(|j| image::load_from_memory(&j).ok()) {
                    Some(img) => {
                        let rgba = img.to_rgba8();
                        let (w, h) = (rgba.width(), rgba.height());
                        if w == 0 || h == 0 || w > 8192 || h > 8192 {
                            self.log(format!("bad screen frame size {w}x{h}"));
                            return;
                        }
                        let color = egui::ColorImage::from_rgba_unmultiplied(
                            [w as usize, h as usize], rgba.as_raw());
                        // Reuse the texture: load_texture per frame
                        // allocated a fresh GPU texture at ~8 fps and
                        // churned the Pi's GPU/driver. set() re-uploads
                        // into the same handle (resizing as needed).
                        match &mut self.screen_tex {
                            Some(tex) => tex.set(color, egui::TextureOptions::LINEAR),
                            None => {
                                self.screen_tex = Some(ctx.load_texture(
                                    "phone-screen", color, egui::TextureOptions::LINEAR));
                            }
                        }
                        // Decoded size is authoritative for aspect/tap
                        // mapping, not the sender's claimed size.
                        self.screen_dims = (w, h);
                        self.screen_seq = seq;
                        self.viewing = true;
                    }
                    None => self.log("bad screen frame (JPEG decode failed)"),
                }
            }
            Message::ScreenInput { kind, x, y, x2, y2, text, key } => {
                if !s.screen_share {
                    self.ack_feature_off(&peer, "screen_input", "Share this desktop's screen");
                    return;
                }
                // Coordinates may be normalized 0..1 (the phone) or
                // pixels; share_dims is the native desktop size from
                // the capture probe, so taps land correctly even
                // though frames are sent resized.
                let px = screen_input_coord(x, self.share_dims.0);
                let py = screen_input_coord(y, self.share_dims.1);
                let px2 = screen_input_coord(x2, self.share_dims.0);
                let py2 = screen_input_coord(y2, self.share_dims.1);
                let remote = |kind: &str, x: f64, y: f64, button: &str, key: String, text: String| {
                    ControlKind::RemoteInput {
                        kind: kind.to_string(), x, y, dx: 0.0, dy: 0.0,
                        button: button.to_string(), key, text,
                    }
                };
                let job = match kind.as_str() {
                    "tap" => Some(remote("mouse_click_at", px, py, "left", String::new(), String::new())),
                    // The phone streams swipe positions with x2=y2=0
                    // (pointer follows the finger); a sender that
                    // supplies an end point means a real drag.
                    "swipe" if x2 == 0.0 && y2 == 0.0 =>
                        Some(remote("mouse_move", px, py, "", String::new(), String::new())),
                    "swipe" => Some(ControlKind::RemoteInput {
                        kind: "mouse_drag".into(), x: px, y: py, dx: px2, dy: py2,
                        button: "left".into(), key: String::new(), text: String::new(),
                    }),
                    "key" => Some(remote("key", 0.0, 0.0, "", key, String::new())),
                    "text" => Some(remote("text", 0.0, 0.0, "", String::new(), text)),
                    "back" => Some(remote("key", 0.0, 0.0, "", "escape".into(), String::new())),
                    "home" | "recents" => {
                        self.send_ack(&peer, "screen_input", false,
                            format!("'{kind}' has no desktop equivalent"));
                        None
                    }
                    other => {
                        self.send_ack(&peer, "screen_input", false,
                            format!("unknown screen_input kind {other}"));
                        None
                    }
                };
                if let Some(job) = job {
                    self.queue_control(&peer, "screen_input", job);
                }
            }
            Message::SettingsSync { settings } => {
                self.log(format!("peer settings_sync received (not auto-applied): {settings}"));
            }
            Message::Capabilities { features } => {
                self.devices.entry(peer).or_default().capabilities = features;
            }
            Message::ActionResult { action, ok, message } => {
                self.last_action_result = format!(
                    "{action}: {} — {message}",
                    if ok { "ok" } else { "FAILED" }
                );
                self.log(format!(
                    "peer action_result {action} {}: {message}",
                    if ok { "ok" } else { "FAILED" }
                ));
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
            self.send_ack(peer, "files_list", false,
                "no shared folder is configured on this desktop".into());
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
                self.send_ack(peer, "files_list", false, format!("'{path}' rejected: {e}"));
            }
        }
    }

    fn start_sharing(
        &mut self,
        peer: &str,
        width: u32,
        _height: u32,
        quality: u32,
    ) -> std::result::Result<String, String> {
        self.stop_sharing();
        let Some(conn) = self.conns.get(peer).cloned() else {
            return Err("not connected".into());
        };
        // Probe capture first so errors surface immediately in the UI.
        match capture_screen() {
            Ok((w, h, _)) => {
                self.share_dims = (w, h);
                self.screen_error.clear();
                let stop = Arc::new(AtomicBool::new(false));
                self.share_stop = Some(stop.clone());
                start_screen_share(conn, width, quality, stop, self.tx.clone());
                self.log(format!("sharing desktop screen ({w}x{h})"));
                Ok(format!("sharing desktop screen ({w}x{h})"))
            }
            Err(e) => {
                self.screen_error = e.clone();
                self.log(format!("cannot share screen: {e}"));
                Err(e)
            }
        }
    }
    fn stop_sharing(&mut self) {
        if let Some(stop) = self.share_stop.take() {
            stop.store(true, Ordering::SeqCst);
        }
    }

    /// Returns true if it did anything (clipboard/battery/config).
    /// Timers only run while paired: clipboard poll every 2s (wl-paste /
    /// xclip with a timeout, on the UI thread but bounded), battery send
    /// every 60s from the cache, config serialize-check throttled to 2s.
    fn periodic(&mut self) -> bool {
        let mut activity = false;
        if let Some((peer, due, left)) = self.ci_probe_due.clone() {
            if Instant::now() >= due {
                self.ci_probe_due = if left > 1 {
                    Some((peer.clone(), Instant::now() + Duration::from_secs(4), left - 1))
                } else { None };
                self.log("CI probe: repeating ping/clipboard/file");
                self.send_to(&peer, &Message::Ping { msg: "ci hello from desktop".into() });
                self.send_to(&peer, &Message::Clipboard { text: "ci-clipboard-from-desktop".into() });
                let path = std::env::temp_dir().join("glassconnect-ci-hello.txt");
                if std::fs::write(&path, b"glassconnect-ci-file\n".repeat(100)).is_ok() {
                    self.start_file_send(&peer, path);
                }
                activity = true;
            }
        }
        let paired = self.paired_any();
        if paired && !self.was_paired {
            // Baseline on pairing so pre-existing clipboard content is not
            // synced as if it had just been copied.
            self.last_clip = clipboard_get_result(Duration::from_millis(300)).unwrap_or_default();
            self.last_clip_poll = Instant::now();
        }
        self.was_paired = paired;
        if paired
            && self.cfg.settings.clipboard
            && self.last_clip_poll.elapsed() >= Duration::from_secs(2)
        {
            self.last_clip_poll = Instant::now();
            if let Ok(text) = clipboard_get_result(Duration::from_millis(400)) {
                if !text.is_empty() && text != self.last_clip {
                    self.last_clip = text.clone();
                    let peers: Vec<String> = self.conns.values()
                        .filter(|c| c.paired.load(Ordering::SeqCst))
                        .map(|c| c.peer_id.clone()).collect();
                    for p in peers {
                        self.send_to(&p, &Message::Clipboard { text: text.clone() });
                    }
                    activity = true;
                }
            }
        }
        if paired && self.last_battery_send.elapsed() >= Duration::from_secs(60) {
            self.last_battery_send = Instant::now();
            if let Some((level, charging)) = self.cached_battery() {
                let peers: Vec<String> = self.conns.values()
                    .filter(|c| c.paired.load(Ordering::SeqCst))
                    .map(|c| c.peer_id.clone()).collect();
                for p in peers { self.send_to(&p, &Message::Battery { level, charging }); }
                activity = true;
            }
        }
        // Persist config if anything changed (settings, commands, folders),
        // checked at most every 2s instead of serializing every frame.
        // on_exit saves unconditionally, so nothing is lost on close.
        if self.last_cfg_check.elapsed() >= Duration::from_secs(2) {
            self.last_cfg_check = Instant::now();
            let json = serde_json::to_string(&self.cfg).unwrap_or_default();
            if json != self.last_cfg_json {
                self.last_cfg_json = json;
                self.cfg.save(&self.cfg_path);
                activity = true;
            }
        }
        activity
    }
}

// ------------------------------------------------------------------ UI
impl eframe::App for App {
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.cfg.save(&self.cfg_path);
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let frame_start = Instant::now();
        self.frames += 1;
        let _activity = self.poll_events(ctx);
        let _periodic_activity = self.periodic();
        // Event-driven repaint: network/control threads wake egui via
        // EventTx, input wakes it natively. Timers are only for periodic
        // work — 1s while paired (clipboard/battery/config), 5s idle
        // (device online/offline labels, config-save fallback) — instead
        // of the old unconditional 250ms repaint that kept the Pi busy.
        if self.screenshot_path.is_some() && !self.screenshot_done {
            ctx.request_repaint_after(Duration::from_millis(16));
        } else if !self.pending_events.is_empty() {
            // Frame budget left events queued: continue next frame.
            ctx.request_repaint_after(Duration::from_millis(16));
        } else if self.paired_any() || self.pending_pair.is_some() {
            ctx.request_repaint_after(Duration::from_secs(1));
        } else {
            ctx.request_repaint_after(Duration::from_secs(5));
        }

        // Screenshot hook for docs/CI: GLASSCONNECT_SCREENSHOT=/path.png
        if let Some(path) = self.screenshot_path.clone() {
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
                if let Some((level, charging)) = self.cached_battery() {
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

        // First-run helper-tool check (Linux tarball installs; the .deb
        // installs these as dependencies and enables ydotoold in postinst).
        #[cfg(target_os = "linux")]
        if !self.cfg.setup_dismissed {
            let missing = missing_linux_tools(is_wayland(), which);
            let daemon_down = which("ydotoold") && !ydotool_socket_present();
            if !missing.is_empty() || daemon_down {
                egui::TopBottomPanel::top("setup").show(ctx, |ui| {
                    ui.add_space(4.0);
                    ui.strong("⚠ Setup needed for remote control / clipboard / media");
                    if !missing.is_empty() {
                        ui.label(format!("Missing tools: {}", missing.join(", ")));
                    }
                    if daemon_down {
                        ui.label("ydotool is installed but its daemon (ydotoold) is not running, so mousepad/keyboard control will fail.");
                    }
                    ui.label("The .deb package installs and enables all of this automatically. For tarball installs run:");
                    ui.monospace(LINUX_TOOLS_APT_CMD);
                    ui.horizontal(|ui| {
                        if ui.button("Copy install command").clicked() {
                            ui.ctx().copy_text(format!(
                                "{LINUX_TOOLS_APT_CMD} && sudo systemctl enable --now ydotool 2>/dev/null || sudo systemctl enable --now glassconnect-ydotoold"));
                        }
                        if ui.button("Dismiss").clicked() {
                            self.cfg.setup_dismissed = true;
                            self.cfg.save(&self.cfg_path);
                        }
                    });
                    ui.add_space(4.0);
                });
            }
        }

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
            let trusted_ids: HashSet<String> =
                self.trusted.lock().unwrap().devices.keys().cloned().collect();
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
                    let is_trusted_dev = trusted_ids.contains(&id);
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
                        let is_trusted = trusted_ids.contains(&id);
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

        let frame_ms = frame_start.elapsed().as_millis();
        if frame_ms > 100
            && self.last_slow_frame_log
                .map(|t| t.elapsed() >= Duration::from_secs(10))
                .unwrap_or(true)
        {
            self.last_slow_frame_log = Some(Instant::now());
            self.log(format!("slow frame: {frame_ms}ms on the UI thread"));
            ctx.request_repaint();
        }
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
        if !self.last_action_result.is_empty() {
            ui.label(format!("last action result: {}", self.last_action_result));
        }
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
                        // Portrait phone: 720 wide is plenty on the
                        // desktop and far cheaper to JPEG-decode and
                        // upload per frame on a Pi than 1280.
                        self.send_selected(&Message::ScreenStart { width: 720, height: 1280, quality: 70 });
                    }
                } else if ui.button("Stop viewing").clicked() {
                    self.viewing = false;
                    self.screen_tex = None;
                    self.send_selected(&Message::ScreenStop {});
                }
                if self.share_stop.is_none() {
                    if ui.button("Share this desktop").clicked() {
                        let _ = self.start_sharing(&peer, 1280, 720, 65);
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
                let size = fit_screen_size(avail, 640.0, fw, fh);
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

            #[cfg(target_os = "linux")]
            {
                ui.separator();
                ui.strong("Linux helper tools (installed automatically by the .deb)");
                for (prog, what, wayland_only) in LINUX_HELPER_TOOLS {
                    if *wayland_only && !is_wayland() { continue; }
                    let ok = which(prog);
                    ui.label(format!("{} {prog} — {what}", if ok { "✓" } else { "✗ missing:" }));
                }
                ui.label(format!("{} ydotoold daemon socket", if ydotool_socket_present() { "✓" } else { "✗ not running:" }));
                ui.horizontal(|ui| {
                    if ui.button("Copy install command").clicked() {
                        ui.ctx().copy_text(LINUX_TOOLS_APT_CMD.to_string());
                    }
                    if self.cfg.setup_dismissed && ui.button("Show setup banner again").clicked() {
                        self.cfg.setup_dismissed = false;
                    }
                });
            }

            ui.separator();
            if ui.button("Copy diagnostics").clicked() {
                let diag = format!(
                    "GlassConnect {VERSION}\nname={} id={} port={}\nconfig={}\ntrusted={:?}\nconnected={:?}\ndiscovered={:?}\nbattery={:?}\ntools: playerctl={} ydotool={} wtype={} wl-copy={} wl-paste={} wpctl={} loginctl={} grim={} swaylock={}\nDISPLAY={:?} WAYLAND_DISPLAY={:?}\nlog tail:\n{}",
                    self.cfg.name, self.cfg.id, self.cfg.port,
                    self.cfg_path.display(),
                    self.trusted.lock().unwrap().devices.keys().collect::<Vec<_>>(),
                    self.conns.keys().collect::<Vec<_>>(),
                    self.devices.keys().collect::<Vec<_>>(),
                    battery_status(), which("playerctl"), which("ydotool"), which("wtype"), which("wl-copy"), which("wl-paste"), which("wpctl"), which("loginctl"), which("grim"), which("swaylock"),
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
    let ack_ok = {
        let ack = Message::ActionResult {
            action: "lock".into(), ok: false, message: "no locker".into(),
        };
        serde_json::to_string(&ack)
            .map(|j| j.contains(r#""type":"action_result""#)
                && serde_json::from_str::<Message>(&j).map(|m| m == ack).unwrap_or(false))
            .unwrap_or(false)
    };
    check("action-result-ack", ack_ok);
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
            Ok(Box::new(App::new(cc.egui_ctx.clone())))
        }),
    );
    if let Err(e) = result {
        eprintln!("glassconnect failed to start: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn programs(cmds: &[CmdSpec]) -> Vec<&str> {
        cmds.iter().map(|c| c[0].as_str()).collect()
    }
    fn attempt_methods(attempts: &[InputAttempt]) -> Vec<String> {
        attempts
            .iter()
            .map(|a| match a {
                InputAttempt::Cmds(method, _) => method.clone(),
                InputAttempt::Enigo => "enigo".to_string(),
            })
            .collect()
    }

    #[test]
    fn lock_candidates_order_and_session() {
        // Wayland/labwc: real lockers first (spawn-checked), loginctl
        // only as a verified fallback, no xdg/X11 screensaver commands
        // that can exit 0 without locking.
        let c = lock_candidates(Some("3"), true);
        assert_eq!(programs(&c.iter().map(|(cmd, _)| cmd.clone()).collect::<Vec<_>>()),
                   ["swaylock", "gtklock", "waylock", "hyprlock",
                    "loginctl", "gdbus", "dbus-send"]);
        assert!(c[..4].iter().all(|(_, k)| *k == LockKind::Locker),
            "lockers stay running until unlock: spawn-check only");
        assert_eq!(c[4].0, spec(&["loginctl", "lock-session", "3"]));
        assert_eq!(c[4].1, LockKind::Loginctl,
            "loginctl exit 0 alone must never count as locked");
        assert!(!c.iter().any(|(cmd, _)| cmd[0] == "xdg-screensaver"));
        // dbus-send must wait for a reply or it false-succeeds too.
        let ds = c.iter().find(|(cmd, _)| cmd[0] == "dbus-send").unwrap();
        assert!(ds.0.iter().any(|a| a == "--print-reply"));
        // X11/Mint: desktop screensaver first, verified loginctl late.
        let c = lock_candidates(Some("3"), false);
        assert_eq!(c[0].0, spec(&["cinnamon-screensaver-command", "--lock"]));
        assert_eq!(c[0].1, LockKind::Command);
        assert!(c.iter().any(|(cmd, _)| cmd == &spec(&["xdg-screensaver", "lock"])));
        let li = c.iter().position(|(cmd, _)| cmd[0] == "loginctl").unwrap();
        assert_eq!(c[li].1, LockKind::Loginctl);
        assert!(li > 4, "loginctl is not the first resort on X11 either");
        assert_eq!(c.last().unwrap().0, spec(&["i3lock"]));
        assert_eq!(c.last().unwrap().1, LockKind::Locker);
        // No session id: plain lock-session, no empty arg.
        let c = lock_candidates(None, true);
        assert!(c.iter().any(|(cmd, _)| cmd == &spec(&["loginctl", "lock-session"])));
        let c = lock_candidates(Some(""), true);
        assert!(c.iter().any(|(cmd, _)| cmd == &spec(&["loginctl", "lock-session"])));
        // LockedHint parsing.
        assert_eq!(parse_locked_hint("LockedHint=yes\n"), Some(true));
        assert_eq!(parse_locked_hint("LockedHint=no\n"), Some(false));
        assert_eq!(parse_locked_hint(""), None);
        assert_eq!(parse_locked_hint("LockedHint=maybe\n"), None);
    }

    #[test]
    fn grim_spec_and_ppm_parse() {
        assert_eq!(grim_spec(), spec(&["grim", "-c", "-t", "ppm", "-"]));
        // Plain header.
        let mut data = b"P6\n2 1\n255\n".to_vec();
        data.extend_from_slice(&[255, 0, 0, 0, 255, 0]);
        let (w, h, rgb) = parse_ppm(&data).unwrap();
        assert_eq!((w, h), (2, 1));
        assert_eq!(rgb, [255, 0, 0, 0, 255, 0]);
        // Comments / odd whitespace, trailing junk ignored.
        let mut data = b"P6 # grim\n 1\t1 255 ".to_vec();
        data.extend_from_slice(&[1, 2, 3, 99]);
        assert_eq!(parse_ppm(&data).unwrap().2, [1, 2, 3]);
        // Bad inputs are plain errors, never panics.
        assert!(parse_ppm(b"P3\n1 1\n255\nabc").is_err());
        assert!(parse_ppm(b"P6\n2 2\n255\nabc").is_err(), "truncated raster");
        assert!(parse_ppm(b"P6\n0 1\n255\n").is_err());
        assert!(parse_ppm(b"P6\n1 1\n65535\nabcdef").is_err());
        assert!(parse_ppm(b"").is_err());
        assert!(parse_ppm(b"P6\n99999 1\n255\n").is_err());
    }

    #[test]
    fn screen_frame_coalescing_and_fit() {
        let frame = |peer: &str, seq: u64| {
            Event::Msg(peer.into(), 1, Message::ScreenFrame {
                seq, width: 720, height: 1280, jpeg_b64: String::new(),
            })
        };
        let mut q: VecDeque<Event> = VecDeque::new();
        push_pending_event(&mut q, frame("phone", 1));
        push_pending_event(&mut q, Event::Log("hi".into()));
        push_pending_event(&mut q, frame("phone", 2));
        push_pending_event(&mut q, frame("other", 1));
        assert_eq!(q.len(), 3, "stale frame for same peer dropped");
        match &q[1] {
            Event::Msg(_, _, Message::ScreenFrame { seq, .. }) => assert_eq!(*seq, 2),
            _ => panic!("expected newest frame"),
        }
        // Portrait phone fits height; landscape fits width.
        let v = fit_screen_size(720.0, 640.0, 720.0, 1560.0);
        assert!((v.y - 640.0).abs() < 0.1 && v.x < 720.0);
        let v = fit_screen_size(720.0, 640.0, 1920.0, 1080.0);
        assert!((v.x - 720.0).abs() < 0.1 && (v.y - 405.0).abs() < 0.1);
        // Tap coordinate mapping: normalized, pixels, clamping.
        assert_eq!(screen_input_coord(0.5, 1920), 960.0);
        assert_eq!(screen_input_coord(0.0, 1920), 0.0);
        assert_eq!(screen_input_coord(1.0, 1920), 1919.0);
        assert_eq!(screen_input_coord(500.0, 1920), 500.0);
        assert_eq!(screen_input_coord(99999.0, 1920), 1919.0);
        assert_eq!(screen_input_coord(-0.5, 1920), 0.0);
    }

    #[test]
    fn ydotool_legacy_specs() {
        assert_eq!(ydotool_legacy_move_spec(-5, 7, false),
                   spec(&["ydotool", "mousemove", "-5", "7"]));
        assert_eq!(ydotool_legacy_click_spec("right"),
                   spec(&["ydotool", "click", "right"]));
        assert_eq!(ydotool_legacy_type_spec("hi"),
                   spec(&["ydotool", "type", "hi"]));
    }

    #[test]
    fn missing_tools_first_run_check() {
        // Wayland, nothing installed: every helper reported.
        assert_eq!(missing_linux_tools(true, |_| false),
                   ["ydotool", "wtype", "wl-copy", "wl-paste", "playerctl", "xdg-open",
                    "grim", "swaylock"]);
        // X11: Wayland-only tools not required.
        assert_eq!(missing_linux_tools(false, |_| false),
                   ["ydotool", "playerctl", "xdg-open"]);
        // Deb install (all present): no banner.
        assert!(missing_linux_tools(true, |_| true).is_empty());
        assert!(LINUX_TOOLS_APT_CMD.contains(
            "ydotool wtype wl-clipboard playerctl xdg-utils grim swaylock"));
    }

    #[test]
    fn media_candidates_dispatch() {
        // Everything installed: playerctl first, then volume tools, then keys.
        let v = media_candidates("volume_up", 0, true, true, true, true, true).unwrap();
        assert_eq!(programs(&v), ["playerctl", "wpctl", "pactl", "ydotool", "wtype"]);
        assert_eq!(v[1], spec(&["wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", "5%+"]));
        // No playerctl: prev falls to ydotool/wtype media keys.
        let v = media_candidates("prev", 0, false, true, true, true, true).unwrap();
        assert_eq!(programs(&v), ["ydotool", "wtype"]);
        assert_eq!(v[0], ydotool_key_spec(165));
        assert_eq!(v[1], spec(&["wtype", "-k", "XF86AudioPrev"]));
        // play_pause via playerctl.
        let v = media_candidates("play_pause", 0, true, false, false, false, false).unwrap();
        assert_eq!(v, vec![spec(&["playerctl", "play-pause"])]);
        // set_volume clamps and has no key fallback.
        let v = media_candidates("set_volume", 150, true, true, false, true, true).unwrap();
        assert_eq!(programs(&v), ["playerctl", "wpctl"]);
        assert_eq!(v[0][2], "1.00");
        assert_eq!(v[1][3], "100%");
        // Nothing installed: empty (caller adds enigo + install hint).
        assert!(media_candidates("next", 0, false, false, false, false, false)
            .unwrap()
            .is_empty());
        assert!(media_candidates("bogus", 0, true, true, true, true, true).is_err());
    }

    #[test]
    fn input_command_builders() {
        assert_eq!(ydotool_move_spec(-5, 7, false),
            spec(&["ydotool", "mousemove", "--", "-5", "7"]));
        assert_eq!(ydotool_move_spec(100, 200, true),
            spec(&["ydotool", "mousemove", "--absolute", "--", "100", "200"]));
        assert_eq!(ydotool_click_spec("left"), spec(&["ydotool", "click", "0xC0"]));
        assert_eq!(ydotool_click_spec("right"), spec(&["ydotool", "click", "0xC1"]));
        assert_eq!(ydotool_click_spec("middle"), spec(&["ydotool", "click", "0xC2"]));
        assert_eq!(ydotool_press_spec("left"), spec(&["ydotool", "click", "0x40"]));
        assert_eq!(ydotool_release_spec("left"), spec(&["ydotool", "click", "0x80"]));
        assert_eq!(ydotool_press_spec("right"), spec(&["ydotool", "click", "0x41"]));
        assert_eq!(ydotool_release_spec("right"), spec(&["ydotool", "click", "0x81"]));
        assert_eq!(ydotool_key_code("enter"), Some(28));
        assert_eq!(ydotool_key_code("Escape"), Some(1));
        assert_eq!(ydotool_key_code("f5"), Some(63));
        assert_eq!(ydotool_key_code("nope"), None);
        assert_eq!(ydotool_key_spec(28), spec(&["ydotool", "key", "28:1", "28:0"]));
        assert_eq!(ydotool_type_spec("-hi"), spec(&["ydotool", "type", "--", "-hi"]));
        assert_eq!(wtype_text_spec("hi"), spec(&["wtype", "--", "hi"]));
        assert_eq!(wtype_key_spec("enter"), Some(spec(&["wtype", "-k", "Return"])));
        assert_eq!(wtype_key_spec("page_down"), Some(spec(&["wtype", "-k", "Next"])));
        assert_eq!(presentation_key("next"), Some("right"));
        assert_eq!(presentation_key("start"), Some("f5"));
        assert_eq!(presentation_key("bogus"), None);
    }

    #[test]
    fn remote_input_attempt_ordering() {
        // Wayland mousepad: ydotool first, enigo last.
        let a = remote_input_attempts("mouse_move", 0.0, 0.0, 5, -3, "", "", "",
            true, true, true).unwrap();
        assert_eq!(attempt_methods(&a), ["ydotool mousemove", "ydotool mousemove (legacy)", "enigo"]);
        // Wayland text: wtype before ydotool type.
        let a = remote_input_attempts("text", 0.0, 0.0, 0, 0, "", "", "hi",
            true, true, true).unwrap();
        assert_eq!(attempt_methods(&a), ["wtype", "ydotool type", "ydotool type (legacy)", "enigo"]);
        // X11: enigo first.
        let a = remote_input_attempts("key", 0.0, 0.0, 0, 0, "", "enter", "",
            false, true, false).unwrap();
        assert_eq!(attempt_methods(&a), ["enigo", "ydotool key"]);
        // No tools on Wayland: enigo only (error will carry the setup hint).
        let a = remote_input_attempts("mouse_click", 0.0, 0.0, 0, 0, "left", "", "",
            true, false, false).unwrap();
        assert_eq!(attempt_methods(&a), ["enigo"]);
        assert!(remote_input_attempts("key", 0.0, 0.0, 0, 0, "", "nope", "",
            true, true, true).is_err());
        assert!(remote_input_attempts("bogus", 0.0, 0.0, 0, 0, "", "", "",
            true, true, true).is_err());
        // Screen-view tap at (0,0) still moves first; mousepad click
        // at (0,0) clicks in place.
        let a = remote_input_attempts("mouse_click_at", 0.0, 0.0, 0, 0, "left", "", "",
            true, true, true).unwrap();
        match &a[0] {
            InputAttempt::Cmds(_, cmds) => assert_eq!(cmds.len(), 2),
            _ => panic!("expected ydotool first on Wayland"),
        }
        let a = remote_input_attempts("mouse_click", 0.0, 0.0, 0, 0, "left", "", "",
            true, true, true).unwrap();
        match &a[0] {
            InputAttempt::Cmds(_, cmds) => assert_eq!(cmds.len(), 1),
            _ => panic!("expected ydotool first on Wayland"),
        }
        // Drag: move, press, move to end (dx/dy = absolute end), release.
        let a = remote_input_attempts("mouse_drag", 10.0, 20.0, 300, 400, "left", "", "",
            true, true, true).unwrap();
        assert_eq!(attempt_methods(&a), ["ydotool drag", "enigo"]);
        match &a[0] {
            InputAttempt::Cmds(_, cmds) => assert_eq!(cmds, &vec![
                ydotool_move_spec(10, 20, true),
                ydotool_press_spec("left"),
                ydotool_move_spec(300, 400, true),
                ydotool_release_spec("left"),
            ]),
            _ => panic!("expected ydotool first on Wayland"),
        }
    }

    #[test]
    fn mousepad_scaling_accumulates() {
        // Slow drags: sub-pixel deltas accumulate instead of rounding away.
        let ((x, y), rem) = scale_delta(0.4, 0.0, (0.0, 0.0));
        assert_eq!((x, y), (0, 0));
        let ((x, _), rem) = scale_delta(0.4, 0.0, rem);
        assert_eq!(x, 1); // 0.4*1.5 + 0.6 = 1.2
        assert!(rem.0 > 0.0 && rem.0 < 1.0);
        let ((x, y), _) = scale_delta(10.0, -10.0, (0.0, 0.0));
        assert_eq!((x, y), (15, -15));
    }

    #[test]
    fn share_url_validation() {
        assert_eq!(validate_share_url(" https://example.com/x?y=1 ").unwrap(),
            "https://example.com/x?y=1");
        assert!(validate_share_url("http://192.168.1.5:8080/").is_ok());
        assert!(validate_share_url("HTTPS://Example.COM").is_ok());
        assert!(validate_share_url("file:///etc/passwd").is_err());
        assert!(validate_share_url("javascript:alert(1)").is_err());
        assert!(validate_share_url("https://").is_err());
        assert!(validate_share_url("https://exa mple.com").is_err());
        assert!(validate_share_url("").is_err());
        assert_eq!(share_url_spec("https://e.com", "linux"),
            spec(&["xdg-open", "https://e.com"]));
        assert_eq!(share_url_spec("https://e.com", "macos"),
            spec(&["open", "https://e.com"]));
    }

    #[test]
    fn clipboard_and_command_specs() {
        assert_eq!(clipboard_copy_spec("wl-copy"),
            Some(spec(&["wl-copy", "--foreground"])));
        assert_eq!(clipboard_paste_spec("wl-paste"),
            Some(spec(&["wl-paste", "--no-newline"])));
        assert_eq!(clipboard_copy_spec("xclip"),
            Some(spec(&["xclip", "-selection", "clipboard", "-i"])));
        assert_eq!(clipboard_paste_spec("xsel"),
            Some(spec(&["xsel", "--clipboard", "--output"])));
        assert_eq!(clipboard_copy_spec("bogus"), None);
        assert_eq!(run_command_spec("echo hi", false), spec(&["sh", "-c", "echo hi"]));
        assert_eq!(run_command_spec("echo hi", true), spec(&["cmd", "/C", "echo hi"]));
    }

    #[test]
    fn remote_ack_throttle() {
        let t0 = Instant::now();
        assert!(should_ack_remote(None, t0, true, None));
        // Success acks at most 1/sec.
        assert!(!should_ack_remote(Some(t0), t0 + Duration::from_millis(500), true, Some(true)));
        assert!(should_ack_remote(Some(t0), t0 + Duration::from_secs(1), true, Some(true)));
        // Error right after success goes immediately; repeated errors throttle.
        assert!(should_ack_remote(Some(t0), t0 + Duration::from_millis(100), false, Some(true)));
        assert!(!should_ack_remote(Some(t0), t0 + Duration::from_millis(100), false, Some(false)));
    }

    #[test]
    fn coalesce_remote_moves() {
        let mv = |dx: f64, dy: f64| {
            Event::Msg("peer".into(), 1, Message::RemoteInput {
                kind: "mouse_move".into(), x: 0.0, y: 0.0, dx, dy,
                button: String::new(), key: String::new(), text: String::new(),
            })
        };
        let mut back = mv(3.0, 4.0);
        assert!(try_merge_remote_move(&mut back, &mv(1.0, -2.0)));
        match &back {
            Event::Msg(_, _, Message::RemoteInput { dx, dy, .. }) => {
                assert_eq!((*dx, *dy), (4.0, 2.0));
            }
            _ => panic!("unexpected event"),
        }
        // Different peer / non-move events never merge.
        let other = Event::Msg("other".into(), 1, Message::RemoteInput {
            kind: "mouse_move".into(), x: 0.0, y: 0.0, dx: 1.0, dy: 1.0,
            button: String::new(), key: String::new(), text: String::new(),
        });
        assert!(!try_merge_remote_move(&mut back, &other));
        assert!(!try_merge_remote_move(&mut back, &Event::Log("x".into())));
    }

    fn test_conn(peer: &str) -> (ConnHandle, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        accepted.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        (
            ConnHandle {
                conn_id: 1,
                is_initiator: true,
                peer_id: peer.to_string(),
                name: "Phone".into(),
                device_type: "phone".into(),
                pubkey: String::new(),
                pairing_code: String::new(),
                trust: "trusted".into(),
                paired: Arc::new(AtomicBool::new(true)),
                sender: Arc::new(Mutex::new((stream, CryptoHalf::new([0u8; 32], 0)))),
                addr: String::new(),
            },
            accepted,
        )
    }

    #[test]
    fn ack_via_sends_action_result() {
        let (conn, mut accepted) = test_conn("peer");
        ack_via(&conn, "lock", &Err("no locker installed".to_string()));
        let wire = read_frame(&mut accepted).unwrap();
        let plain = CryptoHalf::new([0u8; 32], 0).decrypt(&wire).unwrap();
        let msg: Message = serde_json::from_slice(&plain).unwrap();
        assert_eq!(
            msg,
            Message::ActionResult {
                action: "lock".into(),
                ok: false,
                message: "no locker installed".into(),
            }
        );
    }

    #[test]
    fn merge_control_moves() {
        let (conn, _accepted) = test_conn("peer");
        let job = |dx: f64, dy: f64| ControlJob {
            conn: conn.clone(),
            action: "remote_input".into(),
            kind: ControlKind::RemoteInput {
                kind: "mouse_move".into(), x: 0.0, y: 0.0, dx, dy,
                button: String::new(), key: String::new(), text: String::new(),
            },
        };
        let mut first = job(2.0, 3.0);
        assert!(merge_control_move(&mut first, &job(1.0, -1.0)));
        match &first.kind {
            ControlKind::RemoteInput { dx, dy, .. } => assert_eq!((*dx, *dy), (3.0, 2.0)),
            _ => panic!("unexpected kind"),
        }
        let click = ControlJob {
            conn: conn.clone(),
            action: "remote_input".into(),
            kind: ControlKind::RemoteInput {
                kind: "mouse_click".into(), x: 0.0, y: 0.0, dx: 0.0, dy: 0.0,
                button: "left".into(), key: String::new(), text: String::new(),
            },
        };
        assert!(!merge_control_move(&mut first, &click));
    }

    #[cfg(unix)]
    #[test]
    fn run_checked_and_spawn_brief() {
        let ok = run_checked(&spec(&["sh", "-c", "echo hello"]), Duration::from_secs(2))
            .unwrap();
        assert_eq!(ok.trim(), "hello");
        let err = run_checked(
            &spec(&["sh", "-c", "echo boom >&2; exit 3"]),
            Duration::from_secs(2),
        )
        .unwrap_err();
        assert!(err.contains("boom"), "{err}");
        assert!(err.contains("exit"), "{err}");
        let err = run_checked(&spec(&["sh", "-c", "sleep 5"]), Duration::from_millis(150))
            .unwrap_err();
        assert!(err.contains("timed out"), "{err}");
        let err = run_checked(
            &spec(&["glassconnect-no-such-program-xyz"]),
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(err.contains("not found"), "{err}");
        // Still running after grace = started (lockers, user commands).
        assert!(spawn_brief(&spec(&["sh", "-c", "sleep 0.3"]),
            Duration::from_millis(50), None).is_ok());
        // Immediate failure is an error with stderr.
        let err = spawn_brief(&spec(&["sh", "-c", "echo nope >&2; exit 1"]),
            Duration::from_secs(2), None).unwrap_err();
        assert!(err.contains("nope"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn find_in_path_checks_executable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir()
            .join(format!("glassconnect-which-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let prog = dir.join("mytool");
        std::fs::write(&prog, "#!/bin/sh\n").unwrap();
        assert!(!find_in_path("mytool", [dir.clone()].into_iter()),
            "non-executable file must not count");
        std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(find_in_path("mytool", [dir.clone()].into_iter()));
        assert!(!find_in_path("absent-tool", [dir.clone()].into_iter()));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
