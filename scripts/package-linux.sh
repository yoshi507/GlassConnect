#!/bin/bash
# Package the Linux desktop binary as .deb + tar.gz.
# Usage: scripts/package-linux.sh <version> <deb_arch> <tar_arch> <binary>
# The .deb declares the helper tools GlassConnect shells out to as real
# dependencies, so `sudo apt install ./glassconnect_*.deb` is the ONLY
# install step for public users (Pi OS / Debian / Ubuntu / Mint):
#   ydotool (mousepad/keyboard injection on Wayland; Debian/Pi OS ship
#     1.x+ydotoold, Ubuntu/Mint noble ship 0.1.8 — the app speaks both
#     CLI dialects, so no version pin)
#   wtype (Wayland text typing), wl-clipboard (Wayland clipboard),
#   playerctl (media control), xdg-utils (xdg-open for shared URLs),
#   grim (Wayland screen capture via wlr-screencopy, e.g. Pi OS labwc),
#   swaylock (actual Wayland locker; loginctl alone locks nothing
#   when no locker is listening)
# Recommends cover the X11/volume fallbacks without forcing them.
set -euo pipefail
VERSION="${1:?version}"; DEB_ARCH="${2:?deb arch}"; TAR_ARCH="${3:?tar arch}"; BIN="${4:?binary}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PKG="$(mktemp -d)"
trap 'rm -rf "$PKG"' EXIT

mkdir -p "$PKG/DEBIAN" "$PKG/usr/bin" "$PKG/usr/share/applications" \
         "$PKG/lib/systemd/system" "$PKG/lib/udev/rules.d"
install -m 0755 "$BIN" "$PKG/usr/bin/glassconnect"
install -m 0644 "$ROOT/packaging/systemd/glassconnect-ydotoold.service" \
        "$PKG/lib/systemd/system/"
install -m 0644 "$ROOT/packaging/udev/60-glassconnect-uinput.rules" \
        "$PKG/lib/udev/rules.d/"
install -m 0755 "$ROOT/packaging/debian/postinst" "$PKG/DEBIAN/postinst"
install -m 0755 "$ROOT/packaging/debian/prerm" "$PKG/DEBIAN/prerm"

cat > "$PKG/DEBIAN/control" <<CTL
Package: glassconnect
Version: ${VERSION}-1
Section: utils
Priority: optional
Architecture: ${DEB_ARCH}
Maintainer: yoshi507
Depends: libc6, libgl1, libx11-6, libxcb1, libxkbcommon0, libxkbcommon-x11-0, libwayland-client0, libasound2t64 | libasound2, libssl3t64 | libssl3, ydotool, wtype, wl-clipboard, playerctl, xdg-utils, grim, swaylock
Recommends: xclip, wireplumber | pulseaudio-utils, libglib2.0-bin
Description: GlassConnect desktop - phone/desktop bridge with screen both ways
 Your own KDE Connect plus screen view/control both ways. LAN only,
 encrypted pairing. Helper tools for Wayland remote input (ydotool,
 wtype), clipboard (wl-clipboard), media control (playerctl) and
 opening shared URLs (xdg-utils) are package dependencies; the
 maintainer scripts enable the ydotool daemon and input-group access.
CTL

cat > "$PKG/usr/share/applications/glassconnect.desktop" <<DESK
[Desktop Entry]
Name=GlassConnect
Exec=glassconnect
Type=Application
Categories=Utility;Network;
DESK
chmod 0644 "$PKG/usr/share/applications/glassconnect.desktop"

chmod 0755 "$PKG" "$PKG/DEBIAN"
find "$PKG" -type d -exec chmod 0755 {} +
DEB="glassconnect_${VERSION}-1_${DEB_ARCH}.deb"
dpkg-deb --build --root-owner-group "$PKG" "$DEB"
echo "== $DEB metadata =="
dpkg-deb -f "$DEB" Package Version Architecture Depends Recommends
# Guard: the advertised helper tools must stay declared dependencies.
DEPENDS="$(dpkg-deb -f "$DEB" Depends)"
for tool in ydotool wtype wl-clipboard playerctl xdg-utils grim swaylock; do
  case ", $DEPENDS" in
    *", $tool"*) ;;
    *) echo "ERROR: $tool missing from Depends: $DEPENDS" >&2; exit 1 ;;
  esac
done
dpkg-deb -c "$DEB" | grep -E 'postinst|glassconnect-ydotoold|uinput' || true

tar -czf "GlassConnect-v${VERSION}-linux-${TAR_ARCH}.tar.gz" \
    -C "$(dirname "$BIN")" "$(basename "$BIN")"
ls -l "$DEB" "GlassConnect-v${VERSION}-linux-${TAR_ARCH}.tar.gz"
