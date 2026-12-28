# Изолированные проверки сети

Запускайте из корня репозитория на Linux с поддержкой пользовательских и сетевых
пространств имён. Нужны nftables, iproute2, util-linux, Python 3 и инструменты
сборки помощника текущей ветки. Рабочий роутер для тестов не нужен.

```sh
sh tests/test-nft-full-rebuild.sh
ASCLASH_TEST_UPNP=1 sh tests/test-nft-full-rebuild.sh
ASCLASH_TEST_VPN=1 sh tests/test-nft-full-rebuild.sh
```

Обычный прогон проверяет в том числе добавление и удаление DNAT.
Второй прогон требует miniupnpd с поддержкой nftables и upnpc в PATH.
Клиент запрашивает перенаправление UDP 8877 через локальный IGD.
Тест проверяет ответ со стороны LAN и удаление правила после отмены
перенаправления. Адрес внешней стороны существует только внутри стенда.
Скрипт helpers/upnp-forward.sh запускается только из основного теста.
Третий прогон требует wg, ping и поддержки WireGuard и 802.1Q в ядре.

## Сверка кэша MRS

Укажите абсолютные пути к исполняемым файлам для Linux. Нужны GNU time,
timeout и sha256sum. Первый вариант создаёт 32 768 раздельных префиксов,
преобразует их в MRS через Mihomo и сверяет вывод помощника с исходником
и обратной конвертацией Mihomo. Второй проверяет готовую пару файлов.

```sh
sh tests/test-grouped-mrs-conversion.sh /path/to/mihomo /path/to/asclash-helper
sh tests/test-grouped-mrs-conversion.sh /path/to/mihomo /path/to/source.mrs /path/to/cache.txt
```
