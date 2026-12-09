#!/bin/sh
# Сквозные тесты e2e/ в docker. Аргументы идут в go test, например -run TestGoodHandshake.
# Тесты спрятаны за тегом e2e_testing (как в Makefile), без него go test ничего не находит.
# Go на ноутбуке сломан, поэтому только через образ golang:1.26.
set -eu
cd "$(dirname "$0")/.."
. lm/_docker.sh
in_go go test -tags=e2e_testing -count=1 ./e2e/... "$@"
