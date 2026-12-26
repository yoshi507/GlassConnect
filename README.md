# GlassConnect

Your own KDE Connect — plus screen view/control both ways. LAN only, no cloud, no account.
Encrypted pairing (X25519 + HKDF-SHA256 + ChaCha20-Poly1305), 6-digit verification code on both devices, trusted-device store, unpaired peers rejected. Every feature is per-feature toggleable, and sensitive Android access (notifications, accessibility remote control, SMS, screen capture) is only ever granted by you in Android's own settings/dialogs.

![GlassConnect pairing](assets/screenshot.png)

## Android (phone)
Kotlin + Jetpack Compose companion app (`android/`), minSdk 28.
Discovery (UDP multicast/broadcast + direct IP), pairing with matching 6-digit code, ping, find-my-phone ring + find/lock desktop, battery + low-battery alert, clipboard sync, file send/receive (Downloads/GlassConnect), notification sync with action/dismiss/reply, SMS list/send/received, media status/control, mousepad/keyboard remote input, presentation remote, run-allowlisted-actions (built-ins only, no shell), shared-folder browsing (only the folder you pick), share text/URL/file into GlassConnect.

Screen both ways:
- Desktop views/controls the phone: desktop requests, you approve in GlassConnect and in Android's system screen-capture dialog; a notification shows while sharing and you can stop any time. Tap/swipe/back/home/recents/type from desktop needs the optional remote-control accessibility service.
- Phone views/controls the desktop: tap/drag/type on the desktop picture in the Screen tab.

Install: download `GlassConnect-v0.2.4.apk` from Releases, install it (allow install from your browser/files if Samsung prompts), open it, then connect to your computer from the Devices tab (same Wi-Fi) and accept pairing only if the 6-digit code matches on both. Grant optional permissions in the Setup tab, one feature at a time.

## Desktop (Linux / Windows / macOS)
Rust + egui native app. Discovery (UDP multicast/broadcast + direct IP), pairing, ping, battery, clipboard sync, file send/receive, phone notifications with actions/reply, SMS view/send, media control, mousepad/keyboard remote input, presentation remote, find phone, run-command allowlist (only commands you configure), lock, phone file browsing, shared folder, autostart, per-feature toggles, diagnostics.

Screen both ways:
- View/control phone screen on desktop (JPEG frames, tap/swipe/back/home/recents/type).
- Share desktop screen to phone (X11 capture on Linux; Windows/macOS capture; incoming touch/keyboard injected). Wayland capture needs the xdg-desktop-portal ScreenCast API and shows an honest error until implemented.

## Honest gaps
- Desktop notification capture (forwarding other apps' notifications) not implemented; manual send-to-phone works.
- Tray icon Windows/macOS only. Desktop battery reporting Linux only.
- Wayland desktop screen capture not implemented (X11 works).
- Android clipboard auto-sync is limited by Android background-clipboard rules; the explicit "Send clipboard" button is the reliable path.
- Phone media title/artist need notification access granted; volume/play state work without.
- Windows/macOS builds unsigned. Android APK is signed with the project's stable key.

Linux desktop downloads: x86_64 (`glassconnect_0.2.4-1_amd64.deb` /
`GlassConnect-v0.2.4-linux-x86_64.tar.gz`) and arm64 for Raspberry Pi 3/4/5
on 64-bit Raspberry Pi OS (`glassconnect_0.2.4-1_arm64.deb` /
`GlassConnect-v0.2.4-linux-aarch64.tar.gz`, glibc ≤ 2.35).

**Install is one step** — the .deb declares its helper tools
(`ydotool`, `wtype`, `wl-clipboard`, `playerctl`, `xdg-utils`) as
dependencies, so apt pulls them in, and the package enables the ydotool
daemon + input-group access for Wayland remote input:

```bash
curl -LO https://github.com/yoshi507/GlassConnect/releases/download/v0.2.4/glassconnect_0.2.4-1_arm64.deb
sudo apt install ./glassconnect_0.2.4-1_arm64.deb
glassconnect
```

(Log out and back in once if the installer says it added you to the
`input` group.) Tarball installs instead get a first-run banner in the
app naming any missing tools with a copyable install command.

Note: desktop screen sharing on Linux captures X11; Raspberry Pi OS
defaults to Wayland, where capture shows an honest error (pairing, files,
clipboard, notifications, SMS, media and remote input still work).

## Build
Desktop:
```bash
cargo build --release
./target/release/glassconnect --self-test
```
Android:
```bash
cd android && ./gradlew testDebugUnitTest assembleRelease
```
Release signing uses `GLASS_KEYSTORE`, `GLASS_STORE_PASSWORD`, `GLASS_KEY_ALIAS`, `GLASS_KEY_PASSWORD` environment variables (CI secrets); without them the release APK is unsigned.

CI note: the emulator smoke test pairs the phone against the real desktop
binary using the test-only `GLASSCONNECT_AUTO_ACCEPT=1` hook (off by
default; it skips the code confirmation, so never set it in normal use).

Protocol: see PROTOCOL.md. Test vectors: docs/test-vectors.json (Android unit test must match).

MIT © yoshi507
