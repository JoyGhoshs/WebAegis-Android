#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/env.sh"

GRADLE_VERSION=8.9
CMDLINE_ZIP=commandlinetools-linux-13114758_latest.zip
WIN_LICENSES="${WIN_LICENSES:-}"

mkdir -p "$WA_TOOLS/downloads" "$ANDROID_HOME/cmdline-tools"
cd "$WA_TOOLS/downloads"

if [ ! -x "$JAVA_HOME/bin/javac" ]; then
  curl -fsSL -o jdk.tar.gz "https://api.adoptium.net/v3/binary/latest/17/ga/linux/x64/jdk/hotspot/normal/eclipse"
  rm -rf "$JAVA_HOME"
  mkdir -p "$JAVA_HOME"
  tar -xzf jdk.tar.gz -C "$JAVA_HOME" --strip-components=1
fi

if [ ! -x "$WA_TOOLS/gradle/bin/gradle" ]; then
  curl -fsSL -o gradle.zip "https://services.gradle.org/distributions/gradle-$GRADLE_VERSION-bin.zip"
  echo "$(curl -fsSL "https://services.gradle.org/distributions/gradle-$GRADLE_VERSION-bin.zip.sha256")  gradle.zip" | sha256sum -c -
  unzip -q -o gradle.zip
  rm -rf "$WA_TOOLS/gradle"
  mv "gradle-$GRADLE_VERSION" "$WA_TOOLS/gradle"
fi

if [ ! -x "$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" ]; then
  curl -fsSL -o cmdline.zip "https://dl.google.com/android/repository/$CMDLINE_ZIP"
  rm -rf cmdline-tools "$ANDROID_HOME/cmdline-tools/latest"
  unzip -q -o cmdline.zip
  mv cmdline-tools "$ANDROID_HOME/cmdline-tools/latest"
fi

if [ -n "$WIN_LICENSES" ] && [ -d "$WIN_LICENSES" ]; then
  mkdir -p "$ANDROID_HOME/licenses"
  cp "$WIN_LICENSES"/* "$ANDROID_HOME/licenses/"
fi

sdkmanager "platform-tools" "platforms;android-35" "build-tools;35.0.0" "ndk;$WA_NDK_VERSION" < /dev/null

java -version
gradle --version | head -5
ls "$ANDROID_HOME/ndk"
