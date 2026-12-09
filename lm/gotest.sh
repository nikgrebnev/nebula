#!/bin/sh
# go test в docker. Без аргументов — все пакеты. Пример: lm/gotest.sh -run X .
# Go на ноутбуке сломан, поэтому только через образ golang:1.26.
set -eu
cd "$(dirname "$0")/.."
. lm/_docker.sh
[ $# -gt 0 ] || set -- ./...
in_go go test "$@"
