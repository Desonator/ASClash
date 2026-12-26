# Самостоятельный прототип помощника ASClash на Rust

Эксперимент 26.12.2026, база Go c32f03f. Для сравнений используется полный Go CLI с тегом listparser. Rust реализует часть контракта, работает без Go и не вызывает штатный помощник при неподдерживаемой команде. Сборка пакета, LuCI и список платформ не изменены.

## Границы

В диспетчерах cidr-prepare.go и list-parser.go найдено 69 имён команд по прямым сравнениям args[0]. В main.rs прототипа присутствуют 16 из них и режим без аргументов. Этот подсчёт показывает охват команд, не долю завершённой работы.

- Списки и проверка содержимого — режим без аргументов, `parse-list`, `prepare-classical`, `prepare-classical-and`, `prepare-verified-provider`, `prepare-verified-classical-and`, `prepare-grouped-mrs`, `extract-ipcidr`, `extract-classical`.
- Обработка строк и интервалов — `filter-cidr`, `filter-cidr-unique`, `select-provider-rows`, `subtract-sorted-rows`, `intersect-cidr`.
- Подготовка артефактов — `normalize-grouped-sets`, `finalize-grouped`, `render-grouped`. Итоговые файлы групп формируются в отдельном пустом каталоге. Применение nftables отсутствует.
- Поддержаны плоские AND с пересечением IP-CIDR, NETWORK и списками DST-PORT. Для MRS используется статически собранная библиотека zstd на C. Rust проверяет формат и границы диапазонов, разворачивает IPv4 в префиксы. Кэш заменяется через rename только после успешной проверки и записи.
- Требуют дальнейшего сравнения сообщения об ошибках zstd, обработка невалидного UTF-8, крайние случаи YAML, экранирования и DIRECT. У простого блочного YAML в parse-list лимит 16 МиБ, у структурированного и автодетектируемого ввода 2 МиБ. Семантика всех вариантов yaml.v3 не доказана. Верифицированная подготовка отсортированных строк временно хранит также готовый вывод до проверки суммы.
- Для замены штатной сборки остаются конфигурация ядра и снапшоты firewall, загрузки HTTP/TLS, DNS и прокси, DIRECT-кэши, netlink, проверка живой политики, обновление и откат nftables, диагностика и другие команды. Не устанавливать этот прототип вместо штатного бинарника.

## Воспроизведение

Linux с tmpfs в /tmp, Rust и Cargo 1.93.1, Go, C-компилятор, binutils, Python 3, libzstd.so.1 для создания тестового MRS, BusyBox с ash для интеграционных тестов. Нужны модули Go и источники Cargo.lock. Для ARM64 нужны rust-std цели aarch64-unknown-linux-musl, OpenWrt SDK и qemu-aarch64.

```bash
set -euo pipefail
d=$(mktemp -d /tmp/asclash-rs-test.XXXXXXXX)
trap 'rm -rf "$d"' EXIT
export TMPDIR=$d GOCACHE=$d/go-cache CARGO_HOME=$d/cargo
p=tools/prototypes/rust-helper
g=luci-app-asclash/src/cidr-intersect
(cd "$g"; CGO_ENABLED=0 go test -mod=readonly -tags listparser ./...)
for arch in amd64 arm64; do
    (cd "$g"; GOARCH=$arch CGO_ENABLED=0 go build -tags listparser -mod=readonly -trimpath -ldflags="-s -w" -o "$d/go-$arch" .)
done
bash "$p/build.sh" "$d/rs" native
bash "$p/verify.sh" "$d/go-amd64" "$d/rs"
taskset -c 2 bash "$p/bench.sh" "$d/go-amd64" "$d/rs"

export STAGING_DIR=$(echo ~/sdk/openwrt-sdk-24.10.8-mediatek-mt7622_*/staging_dir)
CC=$(echo "$STAGING_DIR"/toolchain-*/bin/aarch64-openwrt-linux-musl-gcc) bash "$p/build.sh" "$d/rs-arm64" arm64
RUNNER=qemu-aarch64 bash "$p/verify.sh" "$d/go-arm64" "$d/rs-arm64"
```

verify.sh сверяет коды завершения, stdout, файлы и stderr. Для повреждённого заголовка MRS проверяет наличие диагностики, текст декодеров отличается. В нативном режиме с BusyBox две штатные shell-фикстуры получают Rust через временный GO_BIN. Все вспомогательные файлы находятся в tmpfs.

## Замеры

WSL Linux x86-64, один CPU, GOMAXPROCS=1. 11 запусков в перемешанном порядке, медиана времени от fork до wait4 в мс и медиана пиков ru_maxrss в КиБ. Сверены байты stdout и кэша MRS. Это измерение отдельных команд. Время выполнения на ARM64, размер полного порта и разница потребления ресурсов за весь запуск ASClash пока неизвестны.

| Сценарий | Go, мс / КиБ | Rust, мс / КиБ |
|---|---:|---:|
| Пересечение двух одинаковых списков по 100 тыс. сетей /31 | 19,34 / 11 220 | 10,34 / 4 000 |
| 100 тыс. AND TCP 443 | 221,06 / 12 348 | 20,81 / 2 444 |
| 100 тыс. AND, 1% со списком портов | 215,11 / 12 244 | 19,10 / 2 508 |
| Формирование nftables для 100 тыс. сетей | 13,63 / 9 428 | 6,97 / 3 404 |
| Подготовка MRS из 100 тыс. диапазонов | 52,84 / 10 836 | 19,13 / 4 980 |

Тесты сравнивают конкретные алгоритмы и сборки. Контрольный ускоренный Go из соседнего опыта rust-compute обрабатывал те же AND примерно за 39–40 мс. Для выбора языка нужно сравнить все команды с оптимизированной версией Go.

Повторная серия через bench.sh дала для Rust 10,92 / 25,63 / 19,37 / 6,71 / 17,48 мс в порядке строк таблицы. В ранней сборке с opt-level = "s" до оптимизации преобразований IPv4 пересечение и рендер занимали 26,21 и 21,62 мс. Финальная сборка с opt-level = 3 быстрее, но занимает больше места. Изменились и алгоритм, и настройки компилятора.

Вариант ARM64 с OpenWrt musl статически слинкован. ELF прототипа 856 128 байт, gzip -9n 436 731 байт. Это размер подмножества CLI, не оценка размера полноценного пакета. Решение о MIPS и MIPSLE отложено до сравнения функционально равных сборок на целевых устройствах.
