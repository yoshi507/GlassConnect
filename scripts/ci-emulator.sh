#!/bin/bash
# CI: pair emulator phone against the REAL desktop binary (Xvfb +
# GLASSCONNECT_AUTO_ACCEPT=1 test hook), assert ping/clipboard/file.
set +e
Xvfb :99 -screen 0 1280x900x24 > xvfb.log 2>&1 &
sleep 2
mkdir -p "$RUNNER_TEMP/gc-home"
HOME="$RUNNER_TEMP/gc-home" DISPLAY=:99 GLASSCONNECT_AUTO_ACCEPT=1 \
  GLASSCONNECT_SCREENSHOT="$PWD/desktop-screenshot.png" \
  ./target/release/glassconnect > desktop.log 2>&1 &
DESKTOP_PID=$!
for i in $(seq 1 30); do
  python3 -c "import socket;socket.create_connection(('127.0.0.1',1717),2).close()" 2>/dev/null && break
  sleep 1
done
python3 -u scripts/emulator-smoke.py \
  android/app/build/outputs/apk/debug/app-debug.apk android-screenshot.png > smoke.log 2>&1
RC=$?
cat smoke.log
ls -l android-screenshot.png desktop-screenshot.png || echo "screenshot missing"
cat desktop.log
grep -q "paired with" desktop.log || RC=1
grep -q "ping: hello from phone" desktop.log || RC=1
grep -q "pong received" desktop.log || RC=1
grep -q "glassconnect-ci-hello.txt" desktop.log || RC=1
kill $DESKTOP_PID 2>/dev/null
if [ "$RC" = 0 ]; then echo "REAL-DESKTOP PAIRING OK"; fi
exit $RC
