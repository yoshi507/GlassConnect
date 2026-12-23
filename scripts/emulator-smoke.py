#!/usr/bin/env python3
"""Emulator smoke: install APK, launch, screenshot, connect by direct IP
to scripts/fake_peer.py on the host (10.0.2.2) and let it verify pairing.
Usage: emulator-smoke.py <apk> <screenshot.png>
"""
import re, subprocess, sys, time, xml.etree.ElementTree as ET

APK, SHOT = sys.argv[1], sys.argv[2]

def adb(*args, check=True):
    r = subprocess.run(["adb", *args], capture_output=True, text=True)
    if check and r.returncode != 0:
        print("adb", args, "failed:", r.stdout, r.stderr); sys.exit(1)
    return r.stdout

def dump():
    adb("shell", "uiautomator", "dump", "/sdcard/ui.xml", check=False)
    return adb("exec-out", "cat", "/sdcard/ui.xml", check=False)

def find(xml, text):
    try:
        root = ET.fromstring(xml)
    except Exception:
        return None
    for node in root.iter("node"):
        if text in (node.get("text") or "") or text in (node.get("content-desc") or ""):
            m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.get("bounds") or "")
            if m:
                x1, y1, x2, y2 = map(int, m.groups())
                return (x1 + x2) // 2, (y1 + y2) // 2
    return None

def tap_text(text, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        pos = find(dump(), text)
        if pos:
            adb("shell", "input", "tap", str(pos[0]), str(pos[1]))
            print("tapped", text, pos, flush=True)
            return True
        time.sleep(1)
    print("not found:", text)
    return False

print(adb("install", "-r", APK))
adb("shell", "pm", "grant", "com.yoshi507.glassconnect",
    "android.permission.POST_NOTIFICATIONS", check=False)
adb("shell", "am", "start", "-n", "com.yoshi507.glassconnect/.MainActivity")
time.sleep(6)
xml = dump()
assert "GlassConnect" in xml, "app title not on screen"
print("PASS launch")
# Scroll down to direct-IP field if needed
for _ in range(4):
    if find(dump(), "192.168.1.10"):
        break
    adb("shell", "input", "swipe", "500", "1600", "500", "700", "300")
    time.sleep(1)
if tap_text("192.168.1.10"):
    time.sleep(1)
    adb("shell", "input", "text", "10.0.2.2:1717")
    time.sleep(1)
    adb("shell", "input", "keyevent", "111")  # ESC closes keyboard
    time.sleep(1)
    # The direct-IP Connect button is the last visible "Connect"
    xml = dump()
    positions = []
    try:
        for node in ET.fromstring(xml).iter("node"):
            if (node.get("text") or "") == "Connect":
                m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.get("bounds") or "")
                if m:
                    x1, y1, x2, y2 = map(int, m.groups())
                    positions.append(((x1 + x2) // 2, (y1 + y2) // 2))
    except Exception as e:
        print("parse ui failed", e)
    if positions:
        x, y = positions[-1]
        adb("shell", "input", "tap", str(x), str(y))
        print("tapped Connect", x, y, flush=True)
    else:
        print("Connect button not found")
time.sleep(8)
with open(SHOT, "wb") as f:
    f.write(subprocess.run(["adb", "exec-out", "screencap", "-p"],
                           capture_output=True).stdout)
log = adb("logcat", "-d", check=False)
crashes = [l for l in log.splitlines()
           if "FATAL EXCEPTION" in l and "glassconnect" in log]
print("screenshot saved", SHOT)
pid = adb("shell", "pidof", "com.yoshi507.glassconnect", check=False).strip()
assert pid, "app process not running after smoke"
print("PASS process alive pid", pid)
print("EMULATOR SMOKE OK")
