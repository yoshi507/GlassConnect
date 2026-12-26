#!/bin/bash
# CI: release APK installs, then installs over itself (same signer),
# and reports versionCode 7 / versionName 0.2.5.
set -e
APK=$(ls GlassConnect-v*.apk | head -1)
echo "APK: $APK"
adb install "$APK"
adb install -r "$APK"
adb shell dumpsys package com.yoshi507.glassconnect | grep -E "versionCode|versionName" | head -4
adb shell dumpsys package com.yoshi507.glassconnect | grep -q "versionCode=7"
adb shell dumpsys package com.yoshi507.glassconnect | grep -q "versionName=0.2.5"
echo "INSTALL-OVER OK"
