# AX3CTL: APK для OpenWrt 25.12

Основная цель — `mediatek/filogic`, `aarch64_cortex-a53` (поле `arch_packages` в [profiles.json](https://downloads.openwrt.org/releases/25.12.6/targets/mediatek/filogic/profiles.json)). Для локальной проверки поддерживается `x86_64`. Это пакет `ax3ctl`, не образ прошивки.

## Сборка из корня репозитория

Нужны Linux x86-64 с пользовательскими пространствами имён, `unshare`, GNU coreutils/findutils, `readelf`, `tar`, `zstd`, `curl` и Rust с соответствующей целью musl. Запускать обычным пользователем. Если уже есть host `apk` 3.0.5 с `mkpkg`, достаточно указать его абсолютный путь в `APK`.

```sh
export TMPDIR="${TMPDIR:-$HOME/.cache/ax3ctl}"
mkdir -p "$TMPDIR"
APK=$(./packaging/fetch-apk.sh) && export APK
"$APK" --version
rustup target add aarch64-unknown-linux-musl
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld cargo build --locked --release --bin router --target aarch64-unknown-linux-musl
./packaging/build.sh
pkg=packaging/out/aarch64_cortex-a53/ax3ctl-0.2.0-r1.apk
"$APK" adbdump --format json "$pkg"
./test-package.sh
```

`fetch-apk.sh` скачивает [ImageBuilder 25.12.6](https://downloads.openwrt.org/releases/25.12.6/targets/mediatek/filogic/) по HTTPS, сверяет закреплённый SHA-256 из [sha256sums](https://downloads.openwrt.org/releases/25.12.6/targets/mediatek/filogic/sha256sums) **до распаковки** и извлекает только host `apk`, его обёртку, загрузчик и библиотеки в `$TMPDIR`. Систему не меняет. Для локального архива: `APK=$(IMAGEBUILDER=/путь/к/архиву.tar.zst ./packaging/fetch-apk.sh)`. Сверка хеша не заменяет проверку подписи релиза по независимо удостоверенному ключу.

По умолчанию берётся `target/aarch64-unknown-linux-musl/release/router` → `/usr/bin/ax3ctl`. `ROUTER_BIN` задаёт другой путь, `OUT_DIR` — каталог результата (в нём создаётся подкаталог архитектуры), `AX3CTL_VERSION` — версию с ревизией APK. Не путать `router` с клиентом `ax3ctl` для ПК. Сборка проверяет статическую компоновку и архитектуру ELF. По умолчанию `SOURCE_DATE_EPOCH=1792273538` из `profiles.json`. При тех же входных файлах и host apk неподписанный пакет воспроизводится побайтно.

```sh
cargo build --locked --release --bin router --target x86_64-unknown-linux-musl
AX3CTL_ARCH=x86_64 ROUTER_BIN=target/x86_64-unknown-linux-musl/release/router ./packaging/build.sh
AX3CTL_ARCH=x86_64 ./test-package.sh
```

## Проверки и установка

`test-package.sh` использует Python 3, OpenSSL, `unshare` и [x86-64 rootfs OpenWrt 25.12.6](https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/), проверенный по SHA-256. `OPENWRT_ROOTFS` — путь к уже скачанному `openwrt-25.12.6-x86-64-generic-targz-rootfs.tar.gz`. Тест сравнивает две сборки, разбирает ADB, сверяет каждый файл и права, затем подписывает тестовые пакеты одноразовым ключом и выполняет `apk add`, обновление и `apk del` в отдельном корне без сети. Используются настоящие BusyBox и UCI; зависимости для решателя, procd и сетевые команды заменены тестовыми аналогами. Проверяется отказ без `sing-box-extended`. На x86-64 дополнительно нужны `bwrap` и рабочий x86-64 `router`: тест запускает настоящие `ubusd` и `rpcd` в изоляции и проверяет регистрацию после SIGHUP и запрет анонимного доступа. Это не проверка работы TPROXY на устройстве.

**Релиз не подписывается автоматически.** Укажите `APK_SIGN_KEY` только при наличии собственного ключа сборки вне репозитория. Открытый ключ должен уже быть проверен и разрешён администратором; скрипты не редактируют хранилища доверия. Для установки локального подписанного файла на подходящем устройстве:

```sh
apk --print-arch
apk info -e sing-box-extended && test -x /usr/bin/sing-box
apk verify ./ax3ctl-0.2.0-r1.apk && apk add ./ax3ctl-0.2.0-r1.apk
ubus -v list luci.ax3ctl
```

`sing-box-extended` — отдельная обязательная зависимость. Обычный `sing-box` не замена. Остальные зависимости указаны в `build.sh`; `flock` и `setsid` входят в BusyBox целевой сборки. Пакет не устанавливает ядро прокси вручную, не подменяет DNS и не записывает ключи.

## Файлы и жизненный цикл

- `payload` — явный перечень файлов из `root/` и их прав. Неизвестные файлы и ссылки останавливают сборку. Дополнительно устанавливаются только бинарник и служебные `.list`, `.conffiles`, `.conffiles_static` по [схеме OpenWrt](https://github.com/openwrt/openwrt/blob/v25.12.6/include/package-pack.mk). Владелец `root:root`, `/etc/ax3ctl` — `0700`. В пакете нет рабочего `config.json`, кэша, подписок, резервных копий или ключей.
- На чистой установке `ax3ctl.main.enabled=0`, нет автозапуска. Установка и обновление не вызывают `start`, `restart` или `enable` для AX3CTL. Если служба уже работала, смену её параметров планируйте отдельно. Активный `rpcd` перечитывает плагины и ACL; после изменения прав заново войдите в LuCI.
- Изменённые `/etc/config/ax3ctl` и `/etc/ax3ctl/lan.nft` сохраняются при обычном обновлении APK: сравните появившиеся `.apk-new` вручную. `/etc/ax3ctl/config.json` не принадлежит пакету. Перед **sysupgrade прошивки** отдельно сделайте защищённую резервную копию пользовательских данных: сохранность внепакетных файлов не гарантируется.
- Перед `apk del ax3ctl` убедитесь, что есть независимый DNS, выключите AX3CTL штатно и завершите изменения UCI. Удаление активной службы прерывает соединения и может открыть прямой маршрут. Резервный обработчик отключает автозапуск, снимает флаг включения, останавливает экземпляр и передаёт очистку собственных правил `ax3ctl-net`. Не полагайтесь на отмену удаления при ошибке обработчика: apk может продолжить операцию. Изменённые настройки и профиль автоматически не уничтожаются.
