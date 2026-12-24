# Nebula Go Mobile Core (`mobile`)

This Go module packages Nebula's multi-network Android VPN core (`MultiNode`), per-app exit routing, gVisor userspace NAT, and exit load testing for consumption via `gomobile bind`.

## Companion Android App

- Repository: **[nikgrebnev/dabula-android](https://github.com/nikgrebnev/dabula-android)**
- APK downloads: **[Latest Releases](https://github.com/nikgrebnev/dabula-android/releases/latest)**

## Building `dabula.aar`

Use [`build-aar.sh`](build-aar.sh) (passes `-trimpath` and `-ldflags="-s -w"` to strip local filesystem paths and debug symbols):

```sh
ANDROID_HOME="$HOME/Library/Android/sdk" \
JAVA_HOME="/path/to/jdk-21" \
  ./build-aar.sh --out /tmp/dabula.aar
```

Optional flags: `--target android/arm64` (default), `--api 26`, `--javapkg org.dabula.vpn.core`, `--out <path>`.
