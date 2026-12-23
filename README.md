# GlassConnect

Your own KDE Connect — plus screen view/control both ways. LAN only, no cloud, no account.
Encrypted pairing (X25519 + HKDF-SHA256 + ChaCha20-Poly1305), 6-digit verification code on both devices, trusted-device store, unpaired peers rejected.

![GlassConnect pairing](assets/screenshot.png)

## Desktop (Linux / Windows / macOS)
Rust + egui native app. Discovery (UDP multicast/broadcast + direct IP), pairing, ping, battery, clipboard sync, file send/receive, phone notifications with actions, SMS view/send, media control, mousepad/keyboard remote input, presentation remote, find phone, run-command allowlist (only commands you configure), lock, phone file browsing, shared folder, autostart, per-feature toggles, diagnostics.

Screen both ways:
- View/control phone screen on desktop (JPEG frames, tap/swipe/back/home/recents/type).
- Share desktop screen to phone (X11 capture on Linux; Windows/macOS capture; incoming touch/keyboard injected). Wayland capture needs the xdg-desktop-portal ScreenCast API and shows an honest error until implemented.

## Honest gaps
- Desktop notification capture (forwarding other apps' notifications) not implemented; manual send-to-phone works.
- Tray icon Windows/macOS only.
- Battery reporting Linux only.
- Windows/macOS builds unsigned.

## Build
```bash
cargo build --release
./target/release/glassconnect --self-test
```

Protocol: see PROTOCOL.md. Test vectors: docs/test-vectors.json.

MIT © yoshi507
