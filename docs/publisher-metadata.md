# Проверка Desktop Entry и AppStream перед упаковкой

```sh
bundle sdk metadata check ./AppDir --manifest ./bundle.toml \
  --metainfo ./AppDir/usr/share/metainfo/org.example.BundleHello.metainfo.xml \
  --desktop ./AppDir/usr/share/applications/org.example.BundleHello.desktop \
  --appstream-root /trusted/metadata-tools --json
```

Команда статическая: проверяет существующую исполняемую точку входа в AppDir
по тем же правилам, что SDK, и сравнивает **два явно выбранных** обычных локальных
файла. Кроме `--manifest FILE`, можно задать `--id ID` и использовать обычный
AppDir-импорт. Сторонние каталоги и существующие установки не сканируются.
Пути могут содержать пробелы или байты Linux вне UTF‑8, но именами самих файлов
по этому профилю должны быть `<id>.metainfo.xml` и `<id>.desktop`.
Выберите обычные файлы, не их символические ссылки, даже если допустимая
ссылка есть отдельно в корне AppDir.

Локально проверяются:

- `<component type="desktop-application">`, один стандартный непереведённый
  `id` и ровно один `launchable type="desktop-id"`, равный имени переданного
  Desktop Entry.
- Для Desktop Entry требуется одна группа `[Desktop Entry]` с
  `Type=Application` и непустым `Name`. Имена по умолчанию везде
  должны совпадать. AppStream требует `Summary`; если есть `Comment`
  в Desktop Entry или в манифесте, проверяется согласованность с тем же
  кратким описанием. Это договорённость профиля издателя Bundle, а не
  требование побайтового равенства полей во всех сторонних проектах.
- Переводы, присутствующие в обоих файлах, сравниваются отдельно; отсутствующие
  с одной стороны перечисляются в `localization_gaps`. Например,
  Desktop `fr_FR` и XML `fr-FR` сопоставляются; повтор нормализованной
  локали отклоняется. Модификаторы POSIX (`@...`) не сопоставляются.
- Ограничения: XML 256 КиБ и 4096 узлов, Desktop Entry 64 КиБ,
  проверяемый текст до 1024 байт. XML обрабатывает
  [roxmltree 0.21.3](https://github.com/RazrFalcon/roxmltree/releases/tag/v0.21.3);
  SHA-256 Cargo crate закреплён в `Cargo.lock`:
  `4a9cd7b33b8883867a277a43930e18c9ba8a6e0c4950fddc95e4bab50609787a`.
  DTD и внешние сущности отключены, обработчики XML не запускаются.
  Сведения `Exec`, `TryExec`, Actions, URL, иконки или параметры
  песочницы не выполняются, не загружаются и не импортируются в Bundle.

В JSON схема 1, `scope: "local_metadata_only"`, коды проблем,
сопоставленные локали и обычные SHA‑256 точных байтов выбранных
`desktop` и `metainfo`. При упаковке из другого каталога проверьте,
что проверены именно распространяемые файлы. Команда не является
подписью пакета, не проверяет запуск, не изменяет формат контейнера,
правила песочницы, trust, desktop launchers или профили.

Код 0 / `PASS` означает, что прошли собственные проверки и обе внешние.
Код 1 / `FAIL` означает ошибку проверки (или аргументов команды).
Код 2 / `PARTIAL` означает, что локальные проверки прошли, но хотя бы
один внешний инструмент не мог быть запущен или не подтвердил выполнение.
Отсутствующий, неприкреплённый к версии или несовместимый инструмент
получает `NOT_RUN`, а не PASS. Публикация никуда не выполняется.

<a id="launch-review"></a>
## Как проверить ожидание терминала

Добавьте `--launch-review` к той же команде. Она читает ключ
[`Terminal` из группы Desktop Entry](https://specifications.freedesktop.org/desktop-entry/latest/recognized-keys.html)
только из уже выбранного файла. Допустимы только
[`true` и `false` в нижнем регистре](https://specifications.freedesktop.org/desktop-entry/latest/value-types.html);
повтор ключа в основной группе или его локализованная форма отклоняются.
Дополнительные группы не влияют на ответ. Никакие параметры запуска
не переносятся в манифест или ярлык.

С флагом JSON дополнен объектом `launch_review`:

| Ключ в исходнике | `terminal` | `status` | Что это означает |
| --- | --- | --- | --- |
| `Terminal=true` | `true` | `NEEDS_AUTHOR_REVIEW` | Ярлык Bundle не открывает терминал. |
| `Terminal=false` | `false` | `NO_TERMINAL_REQUEST` | Автор явно не просит терминал. |
| Ключ отсутствует | `null` | `NO_TERMINAL_REQUEST` | В исходном файле нет такого запроса. |
| Локальная сверка не завершилась | `null` | `NOT_EVALUATED` | См. `problems`; это не равнозначно отсутствию ключа. |

В `reason` возвращается короткий фиксированный код. Предупреждение о
`Terminal=true` не меняет результат валидаторов и код выхода: у
[собственного примера](../examples/metadata-app/assets/org.example.BundleHello.desktop)
поля могут совпадать, а вывод из меню останется невидимым. И переносимый,
и управляемый ярлыки используют `Terminal=false` и свой доверенный CLI,
не исходный `Exec`. Для консольного примера укажите запуск из открытого
терминала: `./org.example.BundleHello.bundle` для проверенного файла; после управляемой установки и создания ярлыка используйте исполняемый путь из `bundle app launcher-path org.example.BundleHello`.
Отсутствие предупреждения не подтверждает запуск или переносимость.

## Официальные валидаторы без системной установки

- Desktop Entry проверяет доверенный системный
  `/usr/bin/desktop-file-validate`. Использованная версия есть в отчёте.
- AppStream проверяет официальный Debian 13 amd64
  `appstreamcli` 1.0.5 из `appstream_1.0.5-1_amd64.deb`, строго
  командой `validate --no-net`. Без `--appstream-root` используется
  только системный бинарник по фиксированному пути, если совпали точные
  байты. С параметром берутся только файлы по известным именам и хешам,
  после чего они копируются в отдельное временное окружение, а остальные
  файлы из указанного каталога игнорируются. Нет использования PATH
  проекта и наследования его значения `LD_LIBRARY_PATH`. Ограничены
  время, объём вывода и память процесса. Флаг `--no-net` не является
  отдельным доказательством изоляции сети ядром.

Чтобы повторить проверку в Debian 13 без привилегий, возьмите пакеты из
официального архива, проверьте подписанный индекс Debian и контрольные
суммы, затем извлеките в отдельный временный каталог через
`dpkg-deb --extract`. Не запускайте установочные скрипты и не выбирайте
произвольную стороннюю версию:

| Пакет amd64 | SHA-256 официального .deb |
| --- | --- |
| [appstream 1.0.5-1](https://packages.debian.org/trixie/appstream) | `133df975822a97d51ffa0d29d228bf55d3100ab44e753a06aef492680449c9d1` |
| [libappstream5 1.0.5-1](https://packages.debian.org/trixie/libappstream5) | `532cdb01d8b8bc522719bba46fa61d16f91a3efbad32394466b97d4a69340a7d` |
| [libstemmer0d 2.2.0-4+b2](https://packages.debian.org/trixie/libstemmer0d) | `ee9510a4f48b6efad845cad80b8773d72219291d325e4e3c3d07b3930a7bf2ee` |
| [libxmlb2 0.3.22-1](https://packages.debian.org/trixie/libxmlb2) | `21288db65dd4b5b4e7f054674d383a5af328663d0cd81e6871e8bcde221b2f0e` |

В выделенную папку инструментов скопируйте `appstreamcli`,
`libappstream.so.5`, `libstemmer.so.0d` и `libxmlb.so.2` как
**обычные файлы** с этими именами, разыменовав ссылки из проверенных .deb
на их цели внутри извлечённого дерева. Код сверяет точные включённые
digest каждого из четырёх файлов. Остальные динамические зависимости
поставляются доверенной системой с подходящей ABI. Приведённый набор
не выдаётся за доступный или поддержанный на других хостах; при отличии
байтов следует честный NOT_RUN, а не автоматический запуск неподтверждённой
замены.

## Один пример, одна пара метаданных

```sh
export BUNDLE_CLI="$(realpath target/debug/bundle)"
work=$(mktemp -d)
bash examples/metadata-app/build.sh "$work/new-output" /trusted/metadata-tools
```

Скрипт собирает собственный простой статический бинарник, берёт авторские
Desktop Entry, MetaInfo и иконку из одного места, выполняет проверку
метаданных, затем штатные **pack → verify → inspect**. Пакет и JSON-отчёт
пишутся рядом. Пример не запускает приложение или песочницу.

AppDir содержит `AppRun`, один корневой `.desktop`, иконку 128×128 PNG
и `.DirIcon` (ссылку на эту иконку), а исходные файлы также находятся
в `usr/share/applications`, `usr/share/metainfo` и
`usr/share/icons/hicolor/128x128/apps`. Та же пара метаданных и та же
иконка могут быть установлены Flatpak-сборкой в соответствующие
`/app/share/...`. Это демонстрация общего **исходного материала**, а не
сборка AppImage/Flatpak, проверка магазина, установка внешнего приложения
или подтверждение совместимости с GTK/KDE.

Источники: [AppStream upstream metadata](https://www.freedesktop.org/software/appstream/docs/chap-Metadata.html),
[AppStream CLI Debian](https://manpages.debian.org/trixie/appstream/appstreamcli.1.en.html),
[Desktop Entry locales](https://specifications.freedesktop.org/desktop-entry-spec/latest/localized-keys.html),
[AppDir](https://docs.appimage.org/reference/appdir.html) и
[Flatpak conventions](https://docs.flatpak.org/en/latest/conventions.html).

Для проверки реальных ярлыков из корня исходников (нужны оба валидатора,
`cc` со статической libc, `mkfs.erofs`, утилиты XDG и собранные рядом CLI
и runtime):

```sh
python3 tests/metadata-launch-review.py --cli ./target/debug/bundle \
    --appstream-root /trusted/metadata-tools
```

Проверка собирает собственный неподписанный EROFS-пакет, регистрирует его
обоими способами в одноразовом XDG-каталоге и читает созданные ярлыки.
Она не запускает приложение, не открывает терминал и не проверяет
поведение меню конкретной графической среды.
