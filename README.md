# Bundle 0.2.0-dev

Bundle упаковывает дерево приложения в исполняемый файл для Linux x86_64.
Внутри находятся загрузчик ELF, образ EROFS и манифест. Устанавливать
приложение или монтировать образ от root не требуется.

**Экспериментальная версия для VM.** Для скачанного пакета используйте
доверенную утилиту `bundle run`. Она игнорирует встроенный ELF.
Запускайте `./demo.bundle` только для доверенных сборок. В этом случае
ELF начинает выполняться до создания песочницы. SHA-256 не подтверждает
авторство. Независимого аудита изоляции пока не было.

## Быстрый старт

Целевая система — CachyOS x86_64 с Plasma 6. Выполняйте команды
в виртуальной машине от обычного пользователя.

* Для сборки из исходников нужны Rust с Cargo (edition 2024) и системный линкер.
* Для упаковки нужен `mkfs.erofs` из erofs-utils. В каталоге рядом
  с `bundle` должен лежать `bundle-runtime` той же версии.
* Для запуска нужны ядро с непривилегированными user namespaces,
  FUSE, seccomp, `close_range` и `openat2`, доступ к `/dev/fuse`, erofsfuse
  с поддержкой `--offset`, libfuse и Bubblewrap с `--argv0` и `--seccomp`.
  Используйте доверенные абсолютные каталоги в PATH.
  Раскладка системных каталогов соответствует Arch Linux.
  [Поставка, лицензии и обновления драйвера EROFS](docs/erofs.md).
* Интеграция с меню использует shared-mime-info и desktop-file-utils.
  Для уведомлений нужен xdg-dbus-proxy. Для показа окон нужны
  действующий Wayland-сеанс и шрифты. Для аудио нужны сеанс PipeWire
  с настроенной маршрутизацией и `/usr/bin/pw-cat` с поддержкой `--raw`.
  Для выбора файлов нужны Python 3 с dbus-python и PyGObject, сеансовая
  шина D-Bus, xdg-desktop-portal с Registry, Documents и бэкенд FileChooser.

Соберите проект либо распакуйте релизный архив и добавьте каталог с обоими
исполняемыми файлами в PATH. Для сборки из исходников выполните

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --locked --release --target x86_64-unknown-linux-musl
export PATH="$PWD/target/x86_64-unknown-linux-musl/release:$PATH"
```

## Нативный пакет

Для произвольного дерева достаточно указать исполняемый файл и ID.
Пример без AppRun

```sh
mkdir -p payload/tools
cp /usr/bin/true payload/tools/demo
printf '%s\n' '{"version":1,"id":"org.demo","entrypoint":"tools/demo"}' > manifest.json
bundle pack payload --manifest manifest.json -o demo.bundle
bundle inspect --manifest demo.bundle
bundle run demo.bundle
```

В [спецификации](docs/format.md) описаны аргументы, переменные окружения,
метаданные ярлыка, запросы разрешений и миграция пакетов 0.1.0.

## Импорт AppDir

Минимальный пример создаёт AppDir в новом каталоге. Для повторной сборки
выберите другое имя выходного файла.

```sh
bundle doctor
mkdir AppDir
printf '#!/bin/bash\necho "Hello from Bundle"\n' > AppDir/AppRun
chmod +x AppDir/AppRun
bundle pack ./AppDir -o org.example.Hello.bundle
bundle inspect org.example.Hello.bundle
bundle verify org.example.Hello.bundle
bundle check org.example.Hello.bundle
bundle run org.example.Hello.bundle
```

Короткая форма `pack` берёт ID из имени файла и использует `AppRun`.
Полная форма — `bundle pack AppDir org.example.Hello bin/hello demo.bundle`.
Доверенный исходный каталог должен оставаться неизменным при упаковке.
Выходной файл создаётся за пределами AppDir без перезаписи существующих файлов.

`doctor` проверяет доступ к FUSE и наличие инструментов.
`inspect` и `verify` проверяют структуру и контрольную сумму без монтирования.
`check` дополнительно читает первый байт точки входа через FUSE
в изолированной среде. На эту проверку отведено 15 секунд. Для неё
нужен непустой файл без символьных ссылок в пути.

## Подписи издателей

Для подписанных пакетов нужен OpenSSL 3 с Ed25519 в `/usr/bin/openssl`.
Команда `pack` создаёт совместимый пакет v1. У издателя `sign` создаёт
новый файл v2 с подписью. Держите закрытый ключ вне AppDir.
Пример с одноразовым тестовым ключом в VM

```sh
openssl genpkey -algorithm ED25519 -out test.key
openssl pkey -in test.key -pubout -out test.pem
bundle sign org.example.Hello.bundle test.key -o hello-signed.bundle
bundle inspect hello-signed.bundle
```

У получателя сверяйте отпечаток открытого ключа с издателем по независимому
доверенному каналу. `inspect` проверяет подпись и выводит `publisher-sha256`.
Для разрешения запуска закрепите проверенный ключ за ID приложения.

```sh
openssl pkey -pubin -in test.pem -outform DER | openssl dgst -sha256
bundle trust org.example.Hello test.pem
bundle verify hello-signed.bundle
bundle run hello-signed.bundle
bundle untrust org.example.Hello
```

Для ID без закреплённого ключа по-прежнему допускаются неподписанные пакеты.
Команда `verify` явно помечает их как `unsigned`. Подписанный пакет требует
доверенного ключа. После `untrust` все сборки этого ID заблокированы до
нового `trust`, включая неподписанные. Уже запущенные процессы продолжают работу.
Смена ключа требует явного отзыва. Каждая новая сборка с другим SHA-256
получает отдельные данные и пустой набор разрешений. Повторное доверие
тому же ключу возвращает доступ к прежнему профилю того же файла.

## Зависимости приложения

В релизной сборке CLI и встроенный загрузчик статически связаны с musl.
Они запускаются без glibc. Для монтирования образа и запуска приложения
по-прежнему нужны перечисленные выше системные утилиты и их библиотеки.
Сам Bundle выполняет `check` и запуск без Bash, coreutils, grep и setpriv.

`pack` сохраняет содержимое AppDir. Он не меняет интерпретатор ELF и
не собирает зависимости автоматически. Например, динамическому приложению
под glibc нужны совместимые загрузчик и библиотеки, а скрипту с первой
строкой `#!/bin/bash` нужен Bash. Песочница предоставляет системные
`/usr/bin`, `/usr/lib` и `/usr/share` гостевой ОС. Дополнительные библиотеки
можно положить в AppDir и настроить поиск через RUNPATH с `$ORIGIN`.
Проверьте пути интерпретаторов и прямые зависимости каждого ELF с помощью
`readelf -Wl` и `readelf -Wd`. Для проверки плагинов и библиотек, загружаемых
во время работы, запустите приложение в целевой VM.

## Разрешения и рабочий стол

После пути выходного файла можно запросить одно или несколько разрешений.
По умолчанию каждое отключено. Изменения применяются при следующем запуске.

| Разрешение | Что получает приложение |
| --- | --- |
| `wayland` | Выбранный сокет композитора из XDG_RUNTIME_DIR, без `gpu` используется программная отрисовка |
| `gpu` | Один узел `/dev/dri/renderD128` для virtio-gpu PCI и ограниченный набор DRM ioctl |
| `playback` | Отправка PCM в выход PipeWire по умолчанию |
| `record` | Чтение PCM из источника PipeWire по умолчанию, в том числе микрофона |
| `network` | Сеть VM, включая локальные службы, DNS и системные сертификаты |
| `documents` | Чтение файлов, которые пользователь выбрал в системном диалоге |
| `notifications` | Четыре метода org.freedesktop.Notifications через xdg-dbus-proxy |

Для готового GUI-приложения с точкой входа AppRun можно выполнить

```sh
bundle pack ./WindowAppDir -o org.example.Window.bundle wayland
bundle permissions org.example.Window.bundle
bundle grant org.example.Window.bundle wayland
bundle run org.example.Window.bundle
bundle install org.example.Window.bundle
bundle uninstall org.example.Window.bundle
bundle revoke org.example.Window.bundle wayland
```

Чтобы дать приложению доступ к виртуальному GPU, добавьте `gpu` к аргументам
`pack` после `wayland` и отдельно выполните `bundle grant org.example.Window.bundle gpu`.
Команда `bundle revoke org.example.Window.bundle gpu` сохранит доступ к Wayland.
Если разрешение выдано, но подходящего устройства нет, запуск завершится ошибкой.
Ускорение зависит от возможностей виртуального GPU и драйверов гостевой ОС.

Для доступа к файлам запросите `documents` при упаковке. Каждая команда
`grant` открывает диалог выбора одного файла. Отмена сохраняет предыдущие
разрешения. Команда `revoke` отзывает доступ ко всем выбранным файлам
для данной сборки.

```sh
bundle pack ./ReaderAppDir -o org.example.Reader.bundle documents
bundle grant org.example.Reader.bundle documents
bundle run org.example.Reader.bundle
bundle revoke org.example.Reader.bundle documents
```

Приложение читает файлы из `$BUNDLE_DOCUMENTS/<id документа>/<имя файла>`.
Диалог вызывает доверенная CLI. [Как устроена идентификация и отзыв](docs/format.md#выбор-файлов-m18).

Для аудио приложение должно поддерживать [PCM-каналы Bundle](docs/format.md#звук-через-pipewire-m17).
Прямого подключения к PipeWire, PulseAudio или ALSA нет. Можно выдать только
воспроизведение и добавить запись позже, если она нужна.

```sh
bundle pack ./AudioAppDir -o org.example.Audio.bundle playback record
bundle grant org.example.Audio.bundle playback
bundle run org.example.Audio.bundle
bundle grant org.example.Audio.bundle record
bundle run org.example.Audio.bundle
bundle revoke org.example.Audio.bundle record
```

`install` создаёт пользовательский ярлык, иконку и MIME-обработчик.
Ярлык использует доверенный CLI и сверяет SHA-256 пакета перед запуском.
Сохраните пути к CLI и пакету. Перед перемещением или заменой файлов
выполните `uninstall`. Удаление интеграции сохраняет сам пакет и данные.
Отдельные данные, настройки, кэш и локальные разрешения находятся в
`$XDG_STATE_HOME/bundle/<sha256>/` по умолчанию под `~/.local/state/`.
После пересборки с другим хешем создаётся новый профиль даже для того же ID.

## Ограничения

* `pack` и `verify` обрабатывают файл потоком. Для упаковки нужно место
  рядом с результатом под временный образ EROFS и сам пакет.
* Запуски одного пакета в одном профиле используют общий проверенный снимок.
  У каждого экземпляра собственные песочница и монтирование. Для обмена
  нужны локальная ФС профиля с блокировками Linux и доступ к дескрипторам
  своих процессов через `/proc`. Если дескриптор недоступен, создаётся
  новый снимок. У `check` и операций с разрешениями снимки отдельные.
  До 64 МиБ включительно он хранится в памяти. Для больших пакетов
  нужен диск с поддержкой `O_TMPFILE` и свободным местом под пакет.
  Сначала используется `/var/tmp`, при невозможности создать там
  дисковый файл — домашний каталог.
* Код приложения работает во вложенной песочнице с фильтром seccomp.
  Стандартный ввод закрыт, stdout и stderr наследуются. На процесс приложения
  отводится до 8 ГиБ виртуального адресного пространства и 4096 дескрипторов.
  Программы, которым нужны JIT, терминал, другие GPU или специальные ioctl,
  могут не работать. См. [профили и лимиты](docs/format.md#профили-seccomp-и-лимиты-процессов-m14).
* Нет прямого доступа к D-Bus и XDG Desktop Portals. При ошибке
  обязательного прокси запуск завершается. Уведомления не дают доступа
  к другим службам. Системные библиотеки и утилиты берутся из гостевой ОС.
* Доступен EROFS. Импорт AppImage и автоматические обновления
  пока не реализованы.

## Компоненты

| Крейт | Назначение |
| --- | --- |
| bundle-core | Манифест, ID, разрешения и относительный путь |
| bundle-format | Секции, SHA-256, подписи Ed25519 и выбор драйвера |
| bundle-fs | Интерфейс файловой системы |
| bundle-fs-erofs | Упаковка и чтение EROFS |
| bundle-sandbox | Bubblewrap, seccomp, прокси и обработка сигналов |
| bundle-permissions | Локальная политика и хранилище по SHA-256 |
| bundle-runtime | Проверка снимка и встроенный ELF |
| bundle-cli | Командная строка и сборка пакета |
| bundle-xdg | Ярлыки, иконки и MIME |

## Проверка сборки

Для сценариев тестирования и сборки в VM дополнительно нужны Bash, coreutils,
grep, fusermount3, GNU readelf из binutils, Clippy, Python 3 с dbus-python, procps-ng,
компиляторы C и C++, pkg-config, Qt6 Widgets и Wayland, KF6 Service
и CoreAddons с заголовками, KWin, меню Plasma, kstart, wayland-info,
GIO, D-Bus с dbus-test-tool, xdg-desktop-portal и его KDE-бэкенд.
Для управления тестовым диалогом KDE нужны PyGObject, AT-SPI с
типами Atspi 2.0 и английские подписи элементов интерфейса.
Для `tests/audio.sh` нужны PipeWire, WirePlumber, pw-cat, pw-loopback и pw-link.
Тест использует временный сеанс с виртуальными источником и выходом в VM
без звуковых устройств.
Графические тесты создают частный сеанс KWin и временный профиль пользователя.
Для проверки GPU выполните `GPU_TEST=1 bash tests/suite.sh` в VM с
`-device virtio-gpu-pci` и доступным пользователю renderD128. Нужны заголовки
и библиотеки libdrm, EGL, OpenGL, Vulkan и рабочие драйверы, например Mesa
с Lavapipe. В VM без GPU после сборки выполните `GPU_MISSING=1 bash tests/gpu.sh`.
Тест `tests/signatures.sh` создаёт ключи двух издателей в VM, проверяет
подмену, отзыв доверия и раздельные профили.
В составе `suite.sh` тест `tests/hardening.sh` запускает нативную проверку
в профилях приложения и FUSE. `tests/fail-closed.sh` проверяет отказ запуска
при запрете создания пространств имён, установки seccomp и лимитов.
Сценарий `tests/native.sh` проверяет нативный формат и адаптер AppDir.
Для проверки миграции задайте `LEGACY_CLI` с абсолютным путём к CLI версии
0.1.0 рядом с соответствующим старым runtime.
Сценарий `tests/no-shell.sh` запускает проверку и оба способа старта нативного
приложения в отдельном окружении, где в `/usr/bin` есть только bwrap и erofsfuse.
В составе `suite.sh` тест `tests/shared.py` проверяет общий снимок, измеряет
память при одном и трёх запусках и проверяет очистку после SIGKILL.
Для замеров нужна отдельная VM без параллельных нагрузок.

```sh
bash tests/suite.sh
bash tests/release.sh
bash tests/bench.sh
```

Отдельная проверка больших пакетов запускается после сборки командой
`bash tests/large.sh` в VM. Нужны не менее 34 ГиБ свободного места,
если рабочий каталог и снимок находятся на одном диске. Тест создаёт
пакет от 10 ГиБ, проверяет и запускает его, затем вносит повреждения.

`suite.sh` использует обычную отладочную сборку для системы VM.
`release.sh` собирает оба бинарника для x86_64 musl и проверяет ELF
загрузчика, CLI и тестового пакета. Проверка отклоняет динамический
интерпретатор, зависимости `DT_NEEDED` и ссылки на версии `GLIBC_*`.
В пустой корневой ФС без библиотек CLI проверяет пакет, а встроенный
загрузчик доходит до ожидаемой ошибки отсутствия erofsfuse.
В полной VM проверяются оба способа запуска приложения.

Архив и SHA-256 появляются в `dist/`. Сценарий измерений выводит
размер файла, время первого запуска и медиану пяти повторов до первого
вывода CLI или появления окна Qt. Он не сбрасывает системные кэши.

[Формат и модель угроз](docs/format.md) · [Результаты измерений и проверок в Linear](https://linear.app/medusium/project/bundle-f741659a3b65/activity)
