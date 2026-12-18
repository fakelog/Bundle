# Bundle 0.1.0

Bundle упаковывает готовый AppDir в один исполняемый файл для Linux x86_64.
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
  FUSE и seccomp, доступ к `/dev/fuse`, erofsfuse с поддержкой
  `--offset`, fuse3, Bubblewrap, util-linux с `setpriv --seccomp-filter`,
  Bash, grep и coreutils. Используйте доверенные абсолютные каталоги в PATH.
  Раскладка системных каталогов соответствует Arch Linux.
* Интеграция с меню использует shared-mime-info и desktop-file-utils.
  Для уведомлений нужен xdg-dbus-proxy. Для показа окон нужны
  действующий Wayland-сеанс и шрифты.

Соберите проект либо распакуйте релизный архив и добавьте каталог с обоими
исполняемыми файлами в PATH. Для сборки из исходников выполните

```sh
cargo build --locked --release
export PATH="$PWD/target/release:$PATH"
```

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

## Разрешения и рабочий стол

После пути выходного файла можно запросить одно или несколько разрешений.
По умолчанию каждое отключено. Изменения применяются при следующем запуске.

| Разрешение | Что получает приложение |
| --- | --- |
| `wayland` | Выбранный сокет композитора из XDG_RUNTIME_DIR, программная отрисовка |
| `network` | Сеть VM, включая локальные службы, DNS и системные сертификаты |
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

`install` создаёт пользовательский ярлык, иконку и MIME-обработчик.
Ярлык использует доверенный CLI и сверяет SHA-256 пакета перед запуском.
Сохраните пути к CLI и пакету. Перед перемещением или заменой файлов
выполните `uninstall`. Удаление интеграции сохраняет сам пакет и данные.
Отдельные данные, настройки, кэш и локальные разрешения находятся в
`$XDG_STATE_HOME/bundle/<sha256>/` по умолчанию под `~/.local/state/`.
После пересборки с другим хешем создаётся новый профиль даже для того же ID.

## Ограничения

* Максимальный размер файла 512 МиБ. При запуске создаётся запечатанный
  снимок в памяти. Два экземпляра используют независимые снимки.
* Код приложения работает во вложенной песочнице с фильтром seccomp.
  Стандартный ввод закрыт, stdout и stderr наследуются. Программы,
  которым нужны терминал, GPU, звук или необычные системные вызовы,
  могут не работать.
* Нет прямого доступа к D-Bus и XDG Desktop Portals. При ошибке
  обязательного прокси запуск завершается. Уведомления не дают доступа
  к другим службам. Системные библиотеки и утилиты берутся из гостевой ОС.
* Поддерживается упаковка AppDir в EROFS. Импорт AppImage, подписи
  и обновления не входят в 0.1.

## Компоненты

| Крейт | Назначение |
| --- | --- |
| bundle-core | Манифест, ID, разрешения и относительный путь |
| bundle-format | Секции, SHA-256 и выбор драйвера |
| bundle-fs | Интерфейс файловой системы |
| bundle-fs-erofs | Упаковка и чтение EROFS |
| bundle-sandbox | Bubblewrap, seccomp, прокси и обработка сигналов |
| bundle-permissions | Локальная политика и хранилище по SHA-256 |
| bundle-runtime | Проверка снимка и встроенный ELF |
| bundle-cli | Командная строка и сборка пакета |
| bundle-xdg | Ярлыки, иконки и MIME |

## Проверка сборки

В VM дополнительно нужны Clippy, Python 3 с dbus-python, procps-ng,
компиляторы C и C++, pkg-config, Qt6 Widgets и Wayland, KF6 Service
и CoreAddons с заголовками, KWin, меню Plasma, kstart, wayland-info,
GIO, D-Bus с dbus-test-tool, xdg-desktop-portal и его KDE-бэкенд.
Графические тесты создают частный сеанс KWin и временный профиль пользователя.

```sh
bash tests/suite.sh
bash tests/release.sh
bash tests/bench.sh
```

Архив и SHA-256 появляются в `dist/`. Сценарий измерений выводит
размер файла, время первого запуска и медиану пяти повторов до первого
вывода CLI или появления окна Qt. Он не сбрасывает системные кэши.

[Формат и модель угроз](docs/format.md) · [Результаты измерений и проверок в Linear](https://linear.app/medusium/project/bundle-f741659a3b65/activity)
