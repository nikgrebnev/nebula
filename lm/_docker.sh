# Общая часть скриптов lm/: запуск команды в образе golang:1.26.
#
# Go на ноутбуке сломан, поэтому всё идёт через docker. Тома кэшей те же, что у
# build.sh, чтобы сборка и тесты делили кэш. Подключать так: . "$(dirname "$0")/_docker.sh"
# Дополнительные опции docker (например -e VAR=1) задаются переменной IN_GO_OPTS.
in_go() {
  # shellcheck disable=SC2086
  docker run --rm ${IN_GO_OPTS:-} \
    -v "$PWD":/src -w /src \
    -v nebula-gocache:/root/.cache/go-build \
    -v nebula-gomod:/go/pkg/mod \
    golang:1.26 "$@"
}
