#!/usr/bin/env python3
"""Emulator smoke against the REAL desktop binary (CI).

The desktop runs on the CI host under Xvfb with
GLASSCONNECT_AUTO_ACCEPT=1 (test-only hook, off by default) listening on
1717. This script installs the APK, connects by direct IP to 10.0.2.2:1717
(the host), accepts pairing on the phone if the dialog shows, then asserts:
paired state, desktop->phone ping/clipboard/file (CI probe), and
phone->desktop ping via the Controls tab. Screenshots the paired phone UI.
Usage: emulator-smoke.py <apk> <screenshot.png>
"""
import re, subprocess, sys, time, xml.etree.ElementTree as ET

APK, SHOT = sys.argv[1], sys.argv[2]
PKG = "com.yoshi507.glassconnect"

def adb(*args, check=True):
    r = subprocess.run(["adb", *args], capture_output=True, text=True)
    if check and r.returncode != 0:
        print("adb", args, "failed:", r.stdout, r.stderr); sys.exit(1)
    return r.stdout

def dump():
    adb("shell", "uiautomator", "dump", "/sdcard/ui.xml", check=False)
    return adb("exec-out", "cat", "/sdcard/ui.xml", check=False)

def texts(xml):
    try:
        return [(n.get("text") or "") for n in ET.fromstring(xml).iter("node")]
    except Exception:
        return []

def find(xml, text, exact=False):
    try:
        root = ET.fromstring(xml)
    except Exception:
        return None
    for node in root.iter("node"):
        t = node.get("text") or ""
        d = node.get("content-desc") or ""
        if (t == text or d == text) if exact else (text in t or text in d):
            m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.get("bounds") or "")
            if m:
                x1, y1, x2, y2 = map(int, m.groups())
                return (x1 + x2) // 2, (y1 + y2) // 2
    return None

def tap(pos):
    adb("shell", "input", "tap", str(pos[0]), str(pos[1]))

def tap_text(text, timeout=30, exact=False):
    end = time.time() + timeout
    while time.time() < end:
        pos = find(dump(), text, exact)
        if pos:
            tap(pos); print("tapped", text, pos, flush=True); return True
        time.sleep(1)
    print("not found:", text); return False

def wait_text(text, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        if any(text in t for t in texts(dump())):
            print("saw:", text, flush=True); return True
        time.sleep(1)
    print("never saw:", text); return False

def dismiss_dialogs():
    """Emulator keyboard may pop a contacts-permission dialog over the UI."""
    for label in ("DON\u2019T ALLOW", "DON'T ALLOW", "Deny", "No thanks"):
        pos = find(dump(), label)
        if pos:
            tap(pos); print("dismissed dialog:", label, flush=True); time.sleep(1); return True
    return False

def screenshot(path):
    with open(path, "wb") as f:
        f.write(subprocess.run(["adb", "exec-out", "screencap", "-p"],
                               capture_output=True).stdout)
    print("screenshot saved", path)

print(adb("install", "-r", APK))
adb("shell", "pm", "grant", PKG, "android.permission.POST_NOTIFICATIONS", check=False)
adb("shell", "am", "start", "-n", f"{PKG}/.MainActivity")
time.sleep(6)
assert "GlassConnect" in dump(), "app title not on screen"
print("PASS launch")
# Direct-IP connect to the real desktop on the host.
for _ in range(5):
    if find(dump(), "192.168.1.10"):
        break
    adb("shell", "input", "swipe", "500", "1600", "500", "700", "300"); time.sleep(1)
assert tap_text("192.168.1.10"), "direct IP field not found"
time.sleep(1)
adb("shell", "input", "text", "10.0.2.2:1717"); time.sleep(1)
dismiss_dialogs()
adb("shell", "input", "keyevent", "111"); time.sleep(1)  # ESC closes keyboard
dismiss_dialogs()
# Last visible exact "Connect" is the direct-IP button.
positions = []
for node in ET.fromstring(dump()).iter("node"):
    if (node.get("text") or "") == "Connect":
        m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.get("bounds") or "")
        if m:
            x1, y1, x2, y2 = map(int, m.groups())
            positions.append(((x1 + x2) // 2, (y1 + y2) // 2))
assert positions, "Connect button not found"
tap(positions[-1]); print("tapped Connect", positions[-1], flush=True)

# Pairing: desktop auto-accepts (CI hook); phone may still show its dialog
# first — accept it if it appears, until the device shows Paired.
paired = False
end = time.time() + 120
last_connect_tap = 0
while time.time() < end:
    xml = dump()
    ts = texts(xml)
    if any(t.strip() == "Paired" for t in ts):
        paired = True; break
    dismiss_dialogs()
    pos = find(dump(), "Codes match")
    if pos:
        tap(pos); print("tapped Codes match — pair", flush=True)
    elif time.time() - last_connect_tap > 12:
        # If the first Connect tap missed (keyboard/layout shift), retry it.
        cpos = find(dump(), "Connect", exact=True)
        if cpos:
            tap(cpos); last_connect_tap = time.time()
            print("tapped Connect (retry)", cpos, flush=True)
    time.sleep(2)
screenshot(SHOT)
assert paired, "phone never reached Paired state"
print("PASS paired with real desktop")

# Desktop CI probe: ping + clipboard + file. File lands in Downloads.
deadline = time.time() + 60
found = ""
while time.time() < deadline:
    found = adb("shell", "ls", "/sdcard/Download/GlassConnect/", check=False)
    if "glassconnect-ci-hello.txt" in found:
        break
    time.sleep(2)
print("Downloads/GlassConnect:", found.strip())
assert "glassconnect-ci-hello.txt" in found, "CI probe file not received on phone"
print("PASS file desktop->phone")

# Phone -> desktop ping via Controls tab. Heads-up notification +
# clipboard toast cover the tabs briefly — wait them out, then retry.
time.sleep(8)
dismiss_dialogs()
# Swipe away the system clipboard preview toast covering the tabs.
adb("shell", "input", "swipe", "350", "2150", "40", "2150", "200", check=False)
time.sleep(1)
size = adb("shell", "wm", "size", check=False)
m = re.search(r"(\d+)x(\d+)", size)
W, H = (int(m.group(1)), int(m.group(2))) if m else (1080, 2400)
print("screen", W, H)
pinged = False
for attempt in range(6):
    print("controls attempt", attempt, "ui texts:", [t for t in texts(dump()) if t][:25], flush=True)
    pos = find(dump(), "Controls", exact=True)
    tap(pos if pos else (int(W * 0.3), H - 170))
    time.sleep(2)
    print("after Controls ui texts:", [t for t in texts(dump()) if t][:25], flush=True)
    if find(dump(), "Ping", exact=True):
        # Text-node tap + coordinate taps on the Ping button (top-left action).
        tap_text("Ping", timeout=5, exact=True); time.sleep(1)
        tap((int(W * 0.28), int(H * 0.22))); time.sleep(1)
        tap((int(W * 0.28), int(H * 0.22))); time.sleep(2)
        pinged = True; break
    time.sleep(3)
screenshot(SHOT)
assert pinged, "Controls/Ping not reachable"
time.sleep(3)
# Back to Devices and scroll to the log to assert probe receipts.
assert tap_text("Devices", timeout=15), "Devices tab not found"
time.sleep(1)
log_text = ""
for _ in range(8):
    log_text += "\n".join(texts(dump())) + "\n"
    adb("shell", "input", "swipe", "500", "1700", "500", "600", "300"); time.sleep(1)
log_text += "\n".join(texts(dump()))
print("---- phone log excerpt ----")
for line in log_text.splitlines():
    if any(k in line for k in ("paired", "ping", "pong", "clipboard", "file saved", "CI")):
        print(line)
for needle, label in [
    ("clipboard received", "clipboard desktop->phone"),
    ("pong received", "ping phone->desktop (pong back)"),
    ("✓ ping", "desktop acked phone ping (action_result toast/log)"),
    ("ping: ci hello from desktop", "ping desktop->phone"),
    ("file saved to Downloads/GlassConnect/glassconnect-ci-hello.txt", "file saved log"),
]:
    assert needle in log_text, f"missing in phone log: {needle}"
    print("PASS", label)
screenshot(SHOT)
pid = adb("shell", "pidof", PKG, check=False).strip()
assert pid, "app process not running after smoke"
print("PASS process alive pid", pid)
print("EMULATOR SMOKE OK (real desktop peer)")
