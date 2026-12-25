#!/bin/bash
# CI: release APK installs, then installs over itself (same signer),
# and reports versionCode 4 / versionName 0.2.2.
set -e
APK=$(ls GlassConnect-v*.apk | head -1)
echo "APK: $APK"
adb install "$APK"
adb install -r "$APK"
adb shell dumpsys package com.yoshi507.glassconnect | grep -E "versionCode|versionName" | head -4
adb shell dumpsys package com.yoshi507.glassconnect | grep -q "versionCode=4"
adb shell dumpsys package com.yoshi507.glassconnect | grep -q "versionName=0.2.2"
echo "INSTALL-OVER OK"
