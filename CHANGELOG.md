# Changelog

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
