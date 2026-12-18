# Bundle

Прототип контейнера Linux x86_64. Из готового AppDir собирается один файл
с образом EROFS. Доступны упаковка и проверка. Запуск приложений пока не реализован.
Сборка выводит файл без права исполнения, префиксом служит ELF самой CLI.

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
```

Для pack нужен доверенный каталог и исполняемый файл внутри него.
Выходной путь должен находиться вне AppDir и не существовать.
doctor проверяет наличие инструментов в PATH и устройства FUSE.
Проверка возможностей ядра выполняется отдельно.

```sh
bash tests/probe.sh
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
bash tests/pack.sh
```

Все сборки и тесты проводим только внутри VM, без sudo.
Скрипты монтируют исключительно собственные тестовые образы.

[Формат и модель угроз](docs/format.md)
