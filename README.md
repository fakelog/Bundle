# Bundle

Прототип контейнера Linux x86_64. Из готового AppDir собирается один файл
с образом EROFS и ELF-загрузчиком. Для проверки в VM используйте
`bundle run файл.bundle`. Внешняя утилита игнорирует ELF пакета.
Прямой запуск допустим только для доверенных сборок. До создания песочницы
выполняется встроенный код. Проект экспериментальный, для запуска
непроверенных приложений на рабочей машине пока не предназначен.

## Архитектура

| Компонент | Ответственность |
| --- | --- |
| bundle-core | Манифест, проверка ID и относительного пути |
| bundle-format | Секции, контрольная сумма и выбор драйвера по ID |
| bundle-fs | Интерфейс FilesystemBackend для упаковки и проверки образа |
| bundle-fs-erofs | mkfs.erofs и проверка сигнатуры EROFS |
| bundle-sandbox | FUSE, вложенная песочница приложения и фильтры seccomp |
| bundle-permissions | Права и каталоги данных по SHA-256 пакета |
| bundle-runtime | Общая проверка пакета и отдельный ELF-загрузчик |
| bundle-cli | Интерфейс командной строки и сборка пакета |

Для упаковки нужны оба бинарных файла из одной сборки в одном каталоге.
Короткая команда `bundle pack ./AppDir -o org.example.Demo.bundle`
использует AppRun и берёт ID из имени файла без расширения.
Для явного указания ID и точки входа используйте полную команду ниже.

## Работа в тестовой VM

Нужны Rust с Cargo (edition 2024) и mkfs.erofs из erofs-utils.
Для интеграционных проверок нужны erofsfuse, fuse3, Bubblewrap, setpriv с --seccomp-filter, Python 3,
wayland-info и доступ к /dev/fuse. Скрипты рассчитаны на CachyOS x86_64.

```sh
cargo build --locked
target/debug/bundle doctor
target/debug/bundle pack ./AppDir org.example.Demo bin/demo ./demo.bundle
target/debug/bundle inspect ./demo.bundle
target/debug/bundle verify ./demo.bundle
target/debug/bundle check ./demo.bundle
target/debug/bundle run ./demo.bundle
```

Для pack нужен доверенный каталог и исполняемый файл внутри него.
Выходной путь должен находиться вне AppDir и не существовать.
doctor проверяет наличие инструментов в PATH и устройства FUSE.
check создаёт запечатанную копию в памяти (до 512 МиБ), проверяет
контейнер и читает первый байт непустого файла точки входа через FUSE.
Ссылки в пути точки входа для check пока запрещены. Для проверки нужны
доверенные системные инструменты, абсолютный путь к каталогу erofsfuse
в PATH и /usr/bin/bwrap. На этап монтирования и чтения отводится 15 секунд.
Проверка возможностей ядра выполняется отдельно.

```sh
bash tests/probe.sh
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
bash tests/pack.sh
bash tests/check.sh
bash tests/run.sh
bash tests/lifecycle.sh
bash tests/gui.sh
```

Все сборки и тесты проводим только внутри VM, без sudo.
Скрипты монтируют исключительно собственные тестовые образы.

[Формат и модель угроз](docs/format.md)


## Разрешения

После имени выходного файла можно указать запросы `network` и `wayland`.
Каждое разрешение нужно выдать отдельно. Для Qt-приложения можно выполнить следующие команды.

```sh
bundle pack ./AppDir -o org.example.Window.bundle wayland
bundle permissions org.example.Window.bundle
bundle grant org.example.Window.bundle wayland
bundle run org.example.Window.bundle
bundle revoke org.example.Window.bundle wayland
```

Изменения применяются при следующем запуске. При выдаче network доступна
сеть гостевой системы, включая локальные службы. Wayland открывает выбранный
сокет композитора. Шины D-Bus, порталы и GPU недоступны.
Данные, настройки, кэш и разрешения хранятся под
`$XDG_STATE_HOME/bundle/<sha256>/` (по умолчанию `~/.local/state/bundle/`).
Для каждого нового содержимого создаётся отдельный профиль.
Стандартный ввод приложения закрыт. Для графического теста нужны KWin,
Qt6 Widgets с заголовками, Qt Wayland, pkg-config, D-Bus и компилятор C++.
