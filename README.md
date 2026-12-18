# Bundle

Прототип контейнера Linux x86_64. Из готового AppDir собирается один файл
с образом EROFS. Доступны упаковка и проверка. Запуск приложений пока не реализован.
Сборка выводит файл без права исполнения, префиксом служит отдельный ELF `bundle-runtime`.
Команда `bundle run` читает пакет как данные. Оба пути запуска проверяют
пакет и завершаются с ошибкой до старта приложения.

## Архитектура

| Компонент | Ответственность |
| --- | --- |
| bundle-core | Манифест, проверка ID и относительного пути |
| bundle-format | Секции, контрольная сумма и выбор драйвера по ID |
| bundle-fs | Интерфейс FilesystemBackend для упаковки и проверки образа |
| bundle-fs-erofs | mkfs.erofs и проверка сигнатуры EROFS |
| bundle-sandbox | Изолированная проверка чтения через FUSE |
| bundle-runtime | Общая проверка пакета и отдельный ELF-загрузчик |
| bundle-cli | Интерфейс командной строки и сборка пакета |

Для упаковки нужны оба бинарных файла из одной сборки в одном каталоге.
Короткая команда `bundle pack ./AppDir -o org.example.Demo.bundle`
использует AppRun и берёт ID из имени файла без расширения.
Для явного указания ID и точки входа используйте полную команду ниже.

## Работа в тестовой VM

Нужны Rust с Cargo (edition 2024) и mkfs.erofs из erofs-utils.
Для интеграционных проверок нужны erofsfuse, fuse3, Bubblewrap, Python 3,
wayland-info и доступ к /dev/fuse. Скрипты рассчитаны на CachyOS x86_64.

```sh
cargo build --locked
target/debug/bundle doctor
target/debug/bundle pack ./AppDir org.example.Demo bin/demo ./demo.bundle
target/debug/bundle inspect ./demo.bundle
target/debug/bundle verify ./demo.bundle
target/debug/bundle check ./demo.bundle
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
```

Все сборки и тесты проводим только внутри VM, без sudo.
Скрипты монтируют исключительно собственные тестовые образы.

[Формат и модель угроз](docs/format.md)
