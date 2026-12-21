# Bundle

Bundle упаковывает приложение для Linux x86_64 в один файл `.bundle`.
Пакет можно запускать без установки и прав root, добавлять в меню рабочего
стола и настраивать доступ к сети, файлам и устройствам для каждой сборки.

**Статус** · Версия [0.3.0](https://github.com/fakelog/Bundle/releases/tag/v0.3.0). Целевая система — CachyOS
x86_64 с KDE Plasma 6 и Wayland. Изоляция пока не проходила независимый аудит.

[Запуск](#запуск-пакета) · [Установка](#установка-bundle) · [Разрешения](#разрешения) · [Подписи](#подписи-издателей) · [Упаковка](#упаковка-приложения)

## Запуск пакета

### Без установки Bundle

Для **доверенного** пакета с новым загрузчиком (после 0.3.0) в KDE Wayland
откройте свойства файла, разрешите выполнение и выберите «Запустить».
Действие по двойному щелчку зависит от настроек файлового менеджера.
Нужны системный KDialog и [зависимости запуска](#установка-bundle).

При прямом запуске без аргументов загрузчик предложит выбрать запрошенные
права. Для окна Telegram отметьте Wayland, для подключения к серверам — сеть.
Отмена оставит права без изменений и остановит запуск. Выбор сохраняется
для этой сборки. Если обязательных прав не хватает, окно появится снова.
Чтобы изменить выбор без запуска приложения, выполните
`./Telegram.bundle --bundle-permissions`.

Старые пакеты нужно пересобрать с новым загрузчиком. Для подписанных
пакетов по-прежнему требуется [заранее подтвердить ключ](#подписи-издателей).

### Через установленный Bundle

Для готового файла `reader.bundle` выполните команды от обычного пользователя.

```sh
bundle inspect reader.bundle
bundle verify reader.bundle
bundle permissions reader.bundle
bundle run reader.bundle
```

> **Для скачанных пакетов используйте доверенный `bundle run`.** При прямом
> запуске через `./reader.bundle` встроенный загрузчик выполняется до показа
> разрешений и создания песочницы. Если `verify` выводит `unsigned`, авторство пакета не подтверждено.
> Для подписанного пакета сначала [проверьте ключ издателя](#подписи-издателей).

Чтобы добавить приложение в меню, выполните `bundle install reader.bundle`.
Ярлык привязан к пути и хешу файла. Перед перемещением или заменой пакета
выполните `bundle uninstall reader.bundle`. Пакет и данные приложения сохранятся.

## Установка Bundle

Скачайте [релиз для Linux x86_64](https://github.com/fakelog/Bundle/releases/tag/v0.3.0).
Архив `bundle` содержит CLI и загрузчик. В архив `bundle-desktop` дополнительно
входит менеджер разрешений для Qt 6.12 (нужны системные Qt Widgets и плагин Wayland).
Проверьте архив командой `sha256sum -c ИМЯ_АРХИВА.sha256` в каталоге
с обоими скачанными файлами. Распакуйте архив и добавьте каталог с `bundle` и
`bundle-runtime` в `PATH`. Оба файла должны быть из одной версии.
Проверьте окружение командой `bundle doctor`.

| Задача | Что потребуется |
| --- | --- |
| Запуск | Bubblewrap с `--argv0` и `--seccomp`, [erofsfuse](docs/erofs.md) с `--offset`, libfuse и доступ к `/dev/fuse` |
| Упаковка | `mkfs.erofs` из erofs-utils |
| Подписанные пакеты | OpenSSL 3 с Ed25519 в `/usr/bin/openssl` |
| Меню приложений | shared-mime-info и desktop-file-utils |

Ядро должно поддерживать непривилегированные пространства имён пользователей,
FUSE, seccomp, `close_range` и `openat2`. Используйте только доверенные
абсолютные каталоги в `PATH`. Если `doctor` нашёл драйвер, но пакет не
запускается, проверьте монтирование и чтение точки входа через
`bundle check reader.bundle`.

<details>
<summary>Установка из исходников и сборка менеджера Qt</summary>

Понадобятся Rust с поддержкой edition 2024, Cargo, rustup и системный линкер.
Из корня репозитория выполните

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --locked --release --target x86_64-unknown-linux-musl
export PATH="$PWD/target/x86_64-unknown-linux-musl/release:$PATH"
bundle doctor
```

Графический менеджер собирается отдельно и не входит в архив CLI.
Для него нужны компилятор C++17, GNU Make, pkg-config и заголовки Qt 6 Widgets.

```sh
make -C gui PROFILE=x86_64-unknown-linux-musl/release
bundle-manager reader.bundle
```

</details>

## Разрешения

Пакет объявляет, какой доступ ему нужен. По умолчанию все запросы отключены.
Откройте `bundle-manager reader.bundle` или воспользуйтесь CLI. Например,
так можно разрешить приложению открыть окно и отозвать доступ после выхода.

```sh
bundle grant reader.bundle wayland
bundle run reader.bundle
bundle revoke reader.bundle wayland
```

| Разрешение | Что получит приложение |
| --- | --- |
| `wayland` | Подключение к текущему сеансу Wayland |
| `network` | Сеть, включая локальные службы |
| `documents` | Чтение выбранных вами файлов через системный диалог |
| `notifications` | Отправка уведомлений через xdg-dbus-proxy |
| `audio` | Воспроизведение, **доступ к микрофону и запись системного звука** через PulseAudio или pipewire-pulse |
| `--device=dri` | Все доступные узлы рендеринга DRM без узлов `card*` |
| `--device=ИМЯ` | Все символьные устройства, соответствующие запросу в манифесте |

Изменения применяются при следующем запуске. Для `documents` каждый
`grant` открывает диалог выбора одного файла. Приложение видит его в
`$BUNDLE_DOCUMENTS/<id>/<имя файла>`. Отзыв блокирует новые открытия всех
выбранных файлов, но уже открытые дескрипторы могут остаться доступны.
Для диалога нужны Python 3 с dbus-python и PyGObject, сеансовая шина D-Bus
и XDG Desktop Portal с Registry, Documents и FileChooser.

Данные, настройки, кэш и разрешения хранятся в `$XDG_STATE_HOME/bundle/<sha256>/`.
По умолчанию это `~/.local/state/bundle/<sha256>/`. Сборка с другим хешем
получает отдельный профиль, даже если ID приложения совпадает.

<details>
<summary>Как защититься от подмены пакета при изменении прав</summary>

Менеджер Qt сверяет хеш показанной сборки перед изменением прав или ярлыка.
В скриптах передайте значение поля `sha256` из `bundle permissions --json reader.bundle`
в `bundle grant --sha256 "$digest" reader.bundle wayland`. Тот же параметр
поддерживают `revoke`, `install` и `uninstall`. Используйте
[хеш Bundle](docs/format.md#управление-разрешениями-m20) — он отличается от вывода `sha256sum`.

</details>

## Подписи издателей

Для подписанного пакета закрепите открытый ключ издателя за ID приложения.
Перед этим сверьте отпечаток ключа с издателем по независимому каналу
и сравните его с `publisher-sha256` в выводе `bundle inspect`.

```sh
openssl pkey -pubin -in publisher.pem -outform DER | openssl dgst -sha256
bundle trust org.example.Reader publisher.pem
bundle verify reader.bundle
```

Пока для ID не назначали ключ, Bundle допускает неподписанные пакеты.
После `bundle untrust org.example.Reader` все сборки этого ID заблокированы
до нового `trust`. Запущенные приложения продолжат работу. Для смены ключа
сначала отзовите доверие к прежнему.

## Упаковка приложения

В каталоге AppDir точкой входа служит исполняемый файл `AppRun`.
В этом примере Bundle берёт ID `org.example.Hello` из имени выходного файла.

```sh
mkdir AppDir
printf '#!/bin/bash\necho "Hello from Bundle"\n' > AppDir/AppRun
chmod +x AppDir/AppRun
bundle pack AppDir -o org.example.Hello.bundle
bundle run org.example.Hello.bundle
```

Для другой структуры каталогов укажите ID и точку входа явно.
В конце команды можно перечислить запрашиваемые разрешения.

```sh
bundle pack payload org.example.Reader bin/reader reader.bundle wayland documents
bundle inspect --manifest reader.bundle
```

Команда `pack` сохраняет дерево файлов как есть. Она не собирает зависимости
автоматически. Проверьте наличие нужного интерпретатора и библиотек на
целевой системе. Библиотеки можно включить в пакет и указать путь через
ELF RUNPATH с `$ORIGIN`.

Чтобы подписать пакет, используйте закрытый ключ Ed25519, который хранится
вне каталога приложения. Команда создаст новый файл формата v2.

```sh
bundle sign reader.bundle publisher.key -o reader-signed.bundle
```

Для аргументов запуска, переменных окружения и запросов устройств используйте
[манифест TOML или JSON](docs/format.md#нативный-манифест-v1).
Если обязательное разрешение не выдано, запуск остановится.
Без опционального разрешения приложение запустится с ограниченным доступом.

> **Выдавайте прямой доступ к устройствам только доверенным приложениям.**
> При передаче устройства вне DRM фильтр разрешает команды `ioctl` для всех
> доступных приложению дескрипторов, кроме `TIOCSTI` и `TIOCLINUX`.
> [Правила доступа к устройствам](docs/format.md#выбор-устройств).

<details>
<summary>Пример манифеста TOML для двух устройств</summary>

### Пример с последовательным портом и USB-сканером

Сохраните манифест как `app.toml`. Приложению нужен хотя бы один порт
`ttyUSB`. Сканер необязателен. Замените `vendor` и `product` значениями
из вывода `lsusb` для вашего устройства.

```toml
[application]
version = 1
id = "org.example.Reader"
entrypoint = "bin/reader"

[permission.required]
device.serial.paths = ["/dev/ttyUSB[0-9]*"]

[permission.optional.device.scanner]
subsystem = "usb"
vendor = "046d"
product = "c534"
```

```sh
bundle pack payload --manifest app.toml -o serial-reader.bundle
bundle permissions serial-reader.bundle
bundle grant serial-reader.bundle --device=serial
bundle run serial-reader.bundle
```

Разрешение охватывает все совпадения при каждом запуске. Для одного порта
укажите точный путь. Сканер можно разрешить отдельно через
`bundle grant serial-reader.bundle --device=scanner`.

</details>

## Совместимость и ограничения

- Bundle использует EROFS и системные каталоги в раскладке Arch Linux.
  Импорт AppImage и автоматические обновления пока не поддерживаются.
- Для пакетов больше 64 МиБ нужен [дисковый снимок](docs/format.md#общий-снимок-при-запуске).
  Оставьте место под размер пакета в `/var/tmp` или домашнем каталоге
  на файловой системе с поддержкой `O_TMPFILE`.
- Стандартный ввод закрыт. Каждый процесс получает до 8 ГиБ виртуального
  адресного пространства и до 4096 дескрипторов. Из-за
  [ограничений песочницы](docs/format.md#профили-seccomp-и-лимиты-процессов-m14)
  приложения с JIT или интерактивным терминалом могут не работать.

[Формат пакета и модель угроз](docs/format.md) · [Драйвер EROFS](docs/erofs.md)
