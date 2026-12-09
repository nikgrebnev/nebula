#!/bin/sh
# Пересборка nebula.pb.go из nebula.proto в docker (make nebula.pb.go).
# В образе golang нет protoc — ставим protobuf-compiler через apt; кэш apt лежит
# в томе nebula-apt, чтобы не качать пакеты при каждом запуске.
# Проверено: Debian protoc 3.21.12 + gogofaster v1.3.2 дают нулевой дифф на lm8.
# На неизменённом nebula.proto дифф *.pb.go должен быть нулевым.
set -eu
cd "$(dirname "$0")/.."
. lm/_docker.sh
docker run --rm \
  -v "$PWD":/src -w /src \
  -v nebula-gocache:/root/.cache/go-build \
  -v nebula-gomod:/go/pkg/mod \
  -v nebula-apt:/var/cache/apt \
  -v nebula-apt-lists:/var/lib/apt/lists \
  golang:1.26 sh -c '
    rm -f /etc/apt/apt.conf.d/docker-clean
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq && apt-get install -y -qq protobuf-compiler >/dev/null
    protoc --version
    make nebula.pb.go'
git diff --stat -- '*.pb.go'
