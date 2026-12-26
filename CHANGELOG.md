# Changelog

## v0.2.5 — 2026-12-26
- Lock desktop on Pi OS (labwc/Wayland) actually locks: a real locker
  (swaylock/gtklock/waylock) is tried first and `loginctl` success is
  verified (LockedHint / locker process) instead of believed — no more
  false "locked" ack when nothing locked. `swaylock` and `grim` are
  now .deb `Depends`.
- View desktop screen on phone works on Wayland (Pi OS labwc):
  capture via grim/wlr-screencopy to JPEG frames; X11 unchanged.
  Plain error ack if capture is unavailable.
- View phone screen on desktop: Android MediaProjection foreground
  service/consent fixes, frame coalescing and portrait-fit rendering
  on desktop, tap/drag mapping fixes.
- Android versionCode 7 / 0.2.5, same signing, installs over v0.2.4.

## v0.2.4 — 2026-12-26
- Linux .deb is now a one-step public install: `ydotool`,
  `wtype`, `wl-clipboard`, `playerctl` and `xdg-utils` are package
  `Depends` (xclip/volume tools are `Recommends`), so
  `sudo apt install ./glassconnect_0.2.4-1_*.deb` pulls everything in —
  no manual package installs. Maintainer scripts enable the ydotool
  daemon (distro unit if present, else shipped
  `glassconnect-ydotoold.service`), install a uinput udev rule, and add
  the installing user to the `input` group.
- Desktop first-run helper-tool check: tarball installs missing tools
  (or with ydotoold not running) get a banner naming what's missing
  with a copyable install command; Settings shows per-tool status.
  Windows/macOS need no helper tools.
- CI: packaging extracted to `scripts/package-linux.sh` with a
  Depends guard, and the release workflow apt-resolves the built .deb
  in a clean ubuntu:24.04 container on both amd64 and arm64.
- Android versionCode 6 / 0.2.4, same signing, installs over v0.2.3.

## v0.2.3 — 2026-12-25
- Controls actually report back: every phone↔desktop action (lock,
  clipboard, share text/URL, media, mousepad/type, find/stop ringing,
  presentation, run-command, ping) now returns an `action_result` ack
  shown as a toast on the phone / last-result on desktop. Failures name
  the reason instead of silently doing nothing; feature-off is a fail
  ack, not a silent drop.
- Pi OS Wayland handlers: lock via loginctl/ScreenSaver/screensaver
  fallbacks (checked exit codes), clipboard via wl-copy/wl-paste,
  share URL via checked xdg-open, media via playerctl/wpctl/pactl,
  mousepad/keyboard via ydotool/wtype with enigo X11 fallback. Setup:
  `sudo apt install ydotool wtype wl-clipboard playerctl` and
  `sudo systemctl enable --now ydotool` (input group if needed).
- Desktop perf: event-driven repaint (no 250ms loop), cached battery,
  throttled config/clipboard polling, capped deduped log, coalesced
  mousepad moves, control actions on a worker thread. Idle near zero.
- Android versionCode 5 / 0.2.3, same signing, installs over v0.2.2.

## v0.2.2 — 2026-12-25
- Pairing-loop fix (Pi 5 + phone): asymmetric trust no longer deadlocks.
  Either side sends `pair_request` once per connection; pre-pair feature
  traffic is queued/suppressed and surfaces the pairing panel with the
  6-digit code instead of being rejected message-by-message; accept is
  idempotent and a trusted peer re-confirms automatically. Duplicate
  connections (glare) keep exactly one via a deterministic tie-break, and
  stale duplicates cannot clear the live connection.
- Crypto/transport: receivers tolerate reordered/gapped frame counters
  within a window (replays/wrong-direction/auth failures still rejected);
  Android encrypt+write is atomic per connection, with a proper pairing
  state machine (local trust alone is never shown as "paired").
- Android: socket writes moved off the main thread — phone-UI actions
  (Ping, pair-accept, …) threw NetworkOnMainThreadException and silently
  failed; found by the real-desktop emulator smoke test.
- Desktop + Android UI redesign: prominent pairing panel/dialog with the
  code, honest paired/waiting states, status-bar-safe phone header.
- CI: emulator smoke now pairs against the REAL desktop binary (Xvfb +
  test-only `GLASSCONNECT_AUTO_ACCEPT=1`, off by default) and asserts
  ping/clipboard/file both ways; release APK install-over verified in an
  emulator, signing-cert fingerprint pinned.
- Android versionCode 4 / 0.2.2, same stable signing key — installs over
  v0.2.1. Linux amd64 + arm64 (Pi) deb/tarball, Windows zip, macOS
  universal as before.

## v0.2.1 — 2026-12-25
- Linux arm64 desktop builds (Raspberry Pi 3/4/5, 64-bit Raspberry Pi OS):
  `glassconnect_0.2.1-1_arm64.deb` and
  `GlassConnect-v0.2.1-linux-aarch64.tar.gz`, built natively on
  `ubuntu-22.04-arm`, glibc ≤ 2.35, `--self-test` run on arm64 in CI.
  The .deb now declares its runtime dependencies.
- Android APK unchanged in features (already arm64-capable), versionCode 3,
  same stable signing key — installs over v0.2.0.

## v0.2.0 — 2026-12-23
- Android companion app (Kotlin/Compose): encrypted pairing/discovery, ping, find/lock, battery, clipboard, files, notification sync with action/dismiss/reply, SMS, media, remote input, presentation, allowlisted actions, shared-folder browsing, screen view/control both ways (MediaProjection consent + accessibility gestures, both user-enabled).
- Desktop: notification reply text, version bump.
- Protocol: `notification_action` gains optional `text` (reply), backward compatible.

## v0.1.0 — 2026-12-23
- Desktop/protocol: encrypted pairing, discovery, ping, clipboard, files, notifications, SMS, media, remote input, presentation, run-command allowlist, phone file browsing, screen both ways (desktop side).
