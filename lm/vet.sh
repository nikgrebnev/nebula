#!/bin/sh
# Проверка стиля: gofmt (вывод должен быть пуст) и go vet, всё в docker.
set -eu
cd "$(dirname "$0")/.."
. lm/_docker.sh
out=$(in_go gofmt -l .)
if [ -n "$out" ]; then
  echo "gofmt: не отформатированы файлы:"
  echo "$out"
  exit 1
fi
in_go go vet ./...
