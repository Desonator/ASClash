# Эксперимент с вычислениями на Rust

Временная сборка полного CLI cidr-intersect с Go и статической библиотекой Rust. Штатная сборка пакета не использует этот каталог. Rust обрабатывает пакеты строк ipcidr и classical, сортирует и объединяет диапазоны в readRanges, пересекает нормализованные интервалы. Go управляет памятью, вводом и выводом, форматирует CIDR, обрабатывает не-ASCII блоки classical, YAML, MRS, контрольные суммы, nftables и остальные команды. Это сравнение двух способов реализации части одного CLI. Стоимость отдельного полностью переписанного на Rust приложения неизвестна.

## Сборка

Запускать из корня проекта в WSL с tmpfs в /tmp, Go 1.26.8, rustc 1.93.1, gcc, binutils и доступными модулями Go. Для ARM64 также требуется стандартная библиотека цели aarch64-unknown-linux-musl, SDK и qemu-aarch64 для проверки. Cargo и сторонние Rust crates не требуются.

```bash
set -euo pipefail
dir=$(mktemp -d /tmp/asclash-check.XXXXXXXX)
trap 'rm -rf "$dir"' EXIT
export TMPDIR="$dir" GOCACHE="$dir/go-cache"
p=tools/prototypes/rust-compute
g=luci-app-asclash/src/cidr-intersect
(cd "$g"; CGO_ENABLED=0 go build -trimpath -mod=readonly -tags listparser -ldflags="-s -w" -o "$dir/go" .)
bash "$p/build.sh" "$dir/hybrid"
bash "$p/verify.sh" "$dir/go" "$dir/hybrid"

# Указать staging_dir подготовленного SDK.
export STAGING_DIR=$(echo ~/sdk/openwrt-sdk-24.10.8-mediatek-mt7622_*/staging_dir)
cross=$(echo "$STAGING_DIR"/toolchain-*/bin/aarch64-openwrt-linux-musl-gcc)
(cd "$g"; GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -mod=readonly -tags listparser -ldflags="-s -w" -o "$dir/go-arm" .)
CC="$cross" GOARCH=arm64 bash "$p/build.sh" "$dir/hybrid-arm"
RUNNER=qemu-aarch64 bash "$p/verify.sh" "$dir/go-arm" "$dir/hybrid-arm"
```

build.sh меняет имена функций только в копии модуля в tmpfs. Тесты сравнивают ветки Go и Rust. Перед выдачей файла readelf проверяет отсутствие INTERP и NEEDED. В Rust заимствованные срезы действуют только во время вызова, без сохранения указателей. При изменении ipv4Range сверить представление двух uint32 с Range в compute.rs. При панике Rust завершается весь процесс. Не подключать к штатному firewall без проверки поведения при сбоях на устройстве.

## Замеры 26.12.2026

База 91ca0fb, оптимизированный Go da6b0de, гибрид из того же Go. WSL x86-64, CPU 2, GOMAXPROCS=1, файлы в tmpfs. Время от fork до wait4, RSS процесса по ru_maxrss. В каждой ячейке медиана времени в мс и медиана пиков RSS в КиБ. Перед замерами проверено совпадение stdout. Перемешанный порядок запусков. В серии наблюдался разброс, для 2 × 400 тыс. p95 составил 246,44 / 230,38 / 143,88 мс соответственно.

| Операция | База | Go | Go + Rust |
|---|---:|---:|---:|
| extract-classical, пусто, 35 запусков | 2,24 / 6932 | 2,18 / 6808 | 2,57 / 8144 |
| 1 тыс., 25 | 2,82 / 7060 | 2,63 / 6936 | 3,03 / 8144 |
| 100 тыс., 13 | 26,51 / 11284 | 17,55 / 10836 | 11,03 / 9424 |
| intersect-cidr, 2 × 10 тыс., 11 | 6,21 / 7828 | 5,53 / 7508 | 4,67 / 8784 |
| 2 × 100 тыс., 11 | 40,77 / 12692 | 33,99 / 11092 | 21,99 / 12368 |
| 2 × 400 тыс., 11 | 173,98 / 24676 | 140,36 / 20692 | 86,19 / 22992 |
| 2 × 100 тыс., разные маски, 11 | 35,80 / 12868 | 33,94 / 11092 | 21,37 / 12368 |

Размер ELF x86-64 в байтах 8 110 242 / 8 110 242 / 9 107 608. Гибрид включает статическую libc, поэтому сравнение отражает также стоимость линковки. ARM64 OpenWrt musl для Go и гибрида 7 471 266 и 7 517 200 байт, gzip -9n 3 057 866 и 3 104 541 байт. Проверены коды завершения, stdout и stderr шести сценариев под QEMU 10.2.1, включая неверную контрольную сумму и ошибку CIDR. Нет замеров производительности ARM64, испытаний на роутере, подтверждения ARMv7 и MIPSLE для Rust. Выбор для релиза остаётся за Go.
