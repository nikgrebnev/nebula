#!/bin/sh
# go test -race в docker. Аргументы — пакеты, по умолчанию «.».
# -race требует cgo, поэтому CGO_ENABLED=1 передаётся в контейнер явно.
set -eu
cd "$(dirname "$0")/.."
. lm/_docker.sh
[ $# -gt 0 ] || set -- .
IN_GO_OPTS="-e CGO_ENABLED=1" in_go go test -race -count=1 "$@"
