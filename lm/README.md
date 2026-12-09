# lm/ — скрипты проверки форка в docker

Локальный `go` на ноутбуке сломан, поэтому всё идёт в образе `golang:1.26`.
Тома кэшей (`nebula-gocache`, `nebula-gomod`) общие с `build.sh`; для protoc
добавлены `nebula-apt` и `nebula-apt-lists`. Контейнеры запускаются с `--rm`,
портов не публикуют. Общая часть — `_docker.sh` (функция `in_go`).

| Скрипт | Зачем | Пример |
|---|---|---|
| `gotest.sh [арг]` | `go test`; без аргументов `./...` | `lm/gotest.sh -run TestX .` |
| `race.sh [пакеты]` | `go test -race -count=1`, по умолчанию `.` (CGO_ENABLED=1) | `lm/race.sh . ./udp` |
| `e2e.sh [арг]` | сквозные тесты `./e2e/...` с тегом `e2e_testing` | `lm/e2e.sh -run TestGoodHandshake` |
| `proto.sh` | пересборка `nebula.pb.go` (protoc из apt + gogofaster из go.mod), печатает `git diff --stat` | `lm/proto.sh` |
| `vet.sh` | `gofmt -l .` (должен быть пуст) и `go vet ./...` | `lm/vet.sh` |

Базовая линия lm8: `vet.sh` падает на gofmt для `e2e/relay_to_lighthouse_test.go`
(файл был не отформатирован до фазы 001); `go vet` чист.
