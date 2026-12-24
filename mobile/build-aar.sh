#!/usr/bin/env bash
set -euo pipefail

# Build Android AAR bindings for github.com/slackhq/nebula/mobile using gomobile.
#
# Required environment:
#   ANDROID_HOME      Android SDK root (e.g. $HOME/Library/Android/sdk)
#   ANDROID_NDK_HOME  Android NDK directory (defaults to latest under $ANDROID_HOME/ndk if unset)
#   JAVA_HOME         JDK installation directory (JDK 17+ / 21)
#
# Optional arguments / environment overrides:
#   --target <targets>   gomobile -target (default: android/arm64)
#   --api <level>        gomobile -androidapi (default: 26)
#   --javapkg <pkg>      gomobile -javapkg (default: org.dabula.vpn.core)
#   --out <path>         output .aar path (default: /tmp/dabula.aar)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

TARGET="${TARGET:-android/arm64}"
ANDROID_API="${ANDROID_API:-26}"
JAVA_PKG="${JAVA_PKG:-org.dabula.vpn.core}"
OUT_AAR="${OUT_AAR:-/tmp/dabula.aar}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)
      TARGET="$2"
      shift 2
      ;;
    --api)
      ANDROID_API="$2"
      shift 2
      ;;
    --javapkg)
      JAVA_PKG="$2"
      shift 2
      ;;
    --out|-o)
      OUT_AAR="$2"
      shift 2
      ;;
    -h|--help)
      sed -n '3,16p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [[ -z "${ANDROID_HOME:-}" ]]; then
  echo "ANDROID_HOME is not set" >&2
  exit 1
fi
if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
  if [[ -d "${ANDROID_HOME}/ndk" ]]; then
    ANDROID_NDK_HOME="$(ls -1d "${ANDROID_HOME}"/ndk/* 2>/dev/null | sort -V | tail -n 1 || true)"
  fi
fi
if [[ -z "${ANDROID_NDK_HOME:-}" || ! -d "${ANDROID_NDK_HOME}" ]]; then
  echo "ANDROID_NDK_HOME is not set or does not exist (${ANDROID_NDK_HOME:-unset})" >&2
  exit 1
fi
if [[ -z "${JAVA_HOME:-}" || ! -x "${JAVA_HOME}/bin/javac" ]]; then
  echo "JAVA_HOME is not set or missing bin/javac (${JAVA_HOME:-unset})" >&2
  exit 1
fi

export ANDROID_HOME
export ANDROID_NDK_HOME
export JAVA_HOME
export PATH="${JAVA_HOME}/bin:${PATH}"

if ! command -v gomobile >/dev/null 2>&1; then
  echo "gomobile not found in PATH" >&2
  exit 1
fi

mkdir -p "$(dirname "${OUT_AAR}")"
OUT_AAR="$(cd "$(dirname "${OUT_AAR}")" && pwd)/$(basename "${OUT_AAR}")"

# Stage source outside $HOME without .git so gomobile's generated go.mod replace
# directives do not embed the developer's local workspace path into BuildInfo.
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
STAGE_DIR="$(mktemp -d /tmp/nebula-aar-src.XXXXXX)"
trap 'rm -rf "${STAGE_DIR}"' EXIT
tar -C "${REPO_ROOT}" --exclude='.git' -cf - . | tar -C "${STAGE_DIR}" -xf -

cd "${STAGE_DIR}/mobile"
gomobile bind \
  -v \
  -trimpath \
  -ldflags="-s -w" \
  -target="${TARGET}" \
  -androidapi="${ANDROID_API}" \
  -javapkg="${JAVA_PKG}" \
  -o "${OUT_AAR}" \
  .
