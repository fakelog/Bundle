# SDK для издателей Bundle

[tree-v1](tree-v1.md) доступен только как явная нативная упаковка
ограниченного дерева обычных файлов/каталогов. Статический SDK-отчёт
о библиотеках не является проверкой пригодности к tree-v1, проверки
его ограничений, поддержки встроенного loader note или готовности
к запуску. Импорт AppImage и воспроизводимый EROFS-профиль не расширены
на tree-v1.

```sh
bundle sdk inspect ./AppDir --id org.example.Reader --json > reader.dependencies.json
bundle sdk inspect ./AppDir --manifest ./reader.toml --json > reader.dependencies.json
```

Нужны Linux с `openat2` (ядро ≥ 5.6, `/proc`), установленный
GNU binutils `/usr/bin/readelf` и место для временных файлов. SDK не ищет
`readelf` в пользовательском PATH; при отсутствии утилиты команда вернёт
ошибку с инструкцией. Не нужны FUSE, KDE, сеть или root. Для самих примеров
ещё нужны компилятор C и статическая libc (static), GNU-совместимый линкер
(shared), Python 3, `mkfs.erofs`, Bundle CLI и соседний загрузчик той же сборки.

`sdk inspect` не исполняет, не монтирует и не устанавливает AppDir,
не вызывает `ldd` и не выполняет команды из манифеста. В автоматическом
режиме он распознаёт `AppRun`, тот же ограниченный шаблон однострочной
обёртки и метаданные одного корневого `.desktop`, что упаковщик. Если ID
не задан, `org.example.Preview` явно отмечается как временный и не должен
использоваться как ID релиза. Явный манифест используется вместо автоимпорта.
SDK консервативно не пересекает точки монтирования и не следует по ссылкам
при инвентаризации дерева. Вход предполагается законченным, не изменяемым
другим процессом во время проверки.

## Экспорт пакета и отчёта

В корне исходников:

```sh
export BUNDLE_CLI="$(realpath target/debug/bundle)"
work=$(mktemp -d)
sh examples/sdk/build.sh static "$work/static"
sh examples/sdk/build.sh shared "$work/shared"
```

Каждый рецепт собирает программу в новый AppDir, создаёт и проверяет JSON
об ABI, упаковывает AppDir с фиксированным манифестом и делает `bundle verify`.
Оба результата сохраняются рядом: `org.example.Sdk*.bundle` и
`org.example.Sdk*.dependencies.json`. Shared-пример использует цепочку
`bin/sdk-example → libbundle-sdk-answer.so.1 → libbundle-sdk-seed.so.1`;
исполняемый файл имеет `RUNPATH=$ORIGIN/../lib`, а первая библиотека
ищет вторую в собственном `$ORIGIN`. Это проверяет состав пакета,
но не подтверждает запуск на другом дистрибутиве. Для него используйте
отдельные сборочные доказательства и целевую VM.

Укажете `BUNDLE_CLI` только как доверенный бинарник; в скрипте нет скачивания
инструментов или зависимостей приложения. При переносе примера на реальный
продукт закрепите версию toolchain и публикуйте отчёт о **точно том же** AppDir,
который упаковываете. SDK-отчёт не является подписанным SBOM и сам по себе
не утверждает происхождение файла или его совместимость.

## JSON schema 1 для CI

- `app_id`, `app_id_source`, `temporary_id`, `desktop`: идентификация выборки.
- Только если явный манифест задаёт `home_layout = "xdg-v1"`, поле
  `home_layout: "xdg-v1"` отражает эту декларацию. При отсутствии поля
  формат отчёта не меняется. Это не проверка подготовки частных каталогов,
  доступа к хостовому HOME или совместимости запуска.
- Только при явном `local_profile = "native-v1"` присутствует поле
  `local_profile: "native-v1"`. Оно отражает декларацию строгого локального
  профиля без получателей документов, не выдачу прав, проверку профиля
  хоста или успешный запуск. При отсутствии поля формат отчёта не меняется.
- Только при явном `managed_launch_actions = "permission-v1"` или
  `"permission-documents-v1"`, `"permission-documents-folders-v1"` или
  `"permission-documents-folders-write-v1"` или
  `"permission-documents-folders-write-copy-v1"` выводится одноимённое поле. Оно отражает декларацию контракта аргументов собственного
  управляемого входа, не факт предоставления прав или проверку диалога/запуска.
- `entrypoint`: объявленный путь, разрешённый относительный путь и тип
  `elf`, `script` или `other`. Для скрипта указывается только первый
  токен декларации shebang, не тело и не интерпретация `env`.
- `objects`: ELF-файлы в порядке относительных путей. У каждого есть класс,
  архитектура, порядок байтов, тип ELF, `interpreter`, `soname`,
  `needed`, `runpath`, `rpath` и связанные с библиотеками требования
  `GLIBC_*`, `GLIBCXX_*`, `CXXABI_*` (если их удалось разобрать).
  Дополнительные версии символов не перечисляются. Списки имён и версий
  сортируются, а очередность сегментов поиска сохраняется. Частично
  прочитанный ELF обозначается через `notices`, а не как «нет зависимостей».
- По каждому `NEEDED`: `bundled_candidate` означает единственный подходящий
  ELF с совпадающим именем/SONAME, достижимый через поддерживаемый
  литеральный `$ORIGIN`/`${ORIGIN}` и с совпадающим классом, машиной и
  порядком байтов. `host_candidate` означает только известное имя общей
  Linux ABI; наличие библиотеки на хосте **не проверялось**.
  `unknown` отличается по `reason`: например, отсутствие имени,
  недостижимость через поддерживаемые пути, конфликт ELF или SONAME,
  неоднозначные кандидаты или неполный инвентарь. `candidate_count` считает
  уникальные распознанные ELF-цели; список содержит до восьми первых путей.
- Разбор сегментов помечает `origin_relative`, `absolute`, `empty`,
  `unsupported` и `outside_appdir`. Учитывается `RUNPATH`, если есть,
  иначе `RPATH` **этого объекта**; пути не наследуются между объектами.
  У библиотек свои зависимости. Не моделируются `dlopen`, плагины, кэш
  загрузчика, аппаратные подкаталоги, `LD_LIBRARY_PATH`, приоритеты
  реального загрузчика, `$LIB`, директивы из конфигов или доступность ABI.
- Для пути, который нельзя представить в UTF‑8, `path.unix_hex` содержит
  точные байты, а `display` предназначено только для человека. Необычные
  абсолютные пути, записанные в бинарниках, редактируются для приватности;
  системные пути ABI сохраняются. Отчёт не добавляет дату сборщика, абсолютный
  путь сканируемого дерева или данные окружения.

Разберите JSON, проверьте `schema == 1`, `partial == false`,
`temporary_id == false` и нужный `app_id`, затем примените свою
политику допустимых `host_candidate` / `unknown`. Например, сборщик
может разрешить `libc.so.6` только на образах с минимально требуемой
версией GLIBC после отдельной валидации. Нулевой код выхода означает
**отчёт создан**, а не «приложение совместимо»; отчёты с `partial: true`
сохраняют доступные сведения для диагностики. Ошибки команды или манифеста
возвращают ненулевой код.

Практические пределы schema 1: глубина 12, 4096 записей, 128 ELF,
до 64 МиБ для одного ELF и 256 МиБ суммарно. За один вызов readelf:
3 с по настенным часам, 2 с CPU, 256 МиБ адресного пространства,
1 МиБ на stdout и stderr по отдельности; отдельно ограничены количество и
размер распознаваемых записей. Лимиты, нераспознанный ELF или диагностика
readelf помечают отчёт как partial. Порядок отчёта стабилен для одного
неизменного дерева, одинаковых инструментов и успешно выполненных операций;
сравнивать результаты разных версий readelf следует с учётом формата вывода.

См. [ELF Dynamic Linking](https://gabi.xinuos.com/elf/08-dynamic.html),
[GNU readelf](https://sourceware.org/binutils/docs/binutils/readelf.html)
и [правила поиска ld.so](https://man7.org/linux/man-pages/man8/ld.so.8.html).

Для общих Desktop Entry и AppStream метаданных см. [проверку издателя](publisher-metadata.md).

## Bound authored sample for a host-fit review

For the checked-in Linux amd64 samples, build a **new** output directory using
the exact approved CLI release and explicitly selected signing key:

```sh
ci/host-package.sh build-sdk-sample static --sign-key "$LOCAL_SIGNING_KEY" \
  --output "$NEW_OUTPUT" --release-root "$RELEASE" \
  --expected-sha256 "$RELEASE_DESCRIPTOR_SHA" \
  --commit "$RELEASE_COMMIT" --tree "$RELEASE_TREE"
```

Use `shared` for the glibc executable with two reachable bundled libraries.
The `static` sample is freestanding and does not link libc. Both need local
compiler/binutils and the release pack/sign prerequisites. This command builds
only repository-authored samples in an isolated temporary directory, inventories
the private AppDir, packs it, signs the finished package and publishes exactly
`app.bundle` and `artifact-sdk.json` without replacing existing output.
It never launches the AppDir and never imports its signing key into trust.
The temporary private sample AppDir is removed after authoring.

The JSON report has its own whole-file pin and binds the exact emitted signed
artifact, not just its name. Review and convey the two whole-file SHA-256
values, app ID, Bundle digest and publisher fingerprint independently; when
needed, approve/import the publisher key on the recipient separately.
The report remains external, is not embedded in or signed by the Bundle,
and is scoped to the original static SDK inventory plus limited symbol
observations. It is not a portability certificate. The narrow
[artifact-specific host preflight](host-setup.md#проверка-конкретного-bundle-на-debian-необязательно)
reads and verifies the exact package bytes and metadata without extracting,
mounting or launching the application payload.

## План перехода с AppImage

Если у вас есть исходный AppDir, не запускайте и не распаковывайте
сторонний AppImage для миграции. Возьмите подготовленный AppDir из своей
сборки и явно выберите ID приложения:

~~~sh
bundle sdk migrate appimage inspect ./release.AppImage --json
bundle sdk migrate appimage inspect ./release.AppImage --expected-sha256 "$EXPECTED_SHA256" --json
bundle sdk migrate appimage plan --appdir ./AppDir --id org.example.Reader --json
~~~

Первая команда читает не более 64 байт обычного локального файла и
проверяет идентификацию ELF и маркер по смещению 8. Маркер Type 2
обязательный, а у старого Type 1 он мог отсутствовать. Без маркера команда
не пробует искать встроенную файловую систему. См. [черновик спецификации
AppImage](https://github.com/AppImage/AppImageSpec/blob/master/draft.md).
Если оператор передал ожидаемый SHA-256, команда читает весь тот же файл
(до 4 ГиБ), сравнивает хэш и возвращает ошибку при несовпадении. Нельзя
заменять проверку происхождения файла хэшем из того же непроверенного
источника. Отчёт **MARKER_ONLY** не подтверждает, что AppImage рабочий.
Образ файловой системы, ABI, подпись и данные обновления не проверяются.

План читает метаданные подготовленного AppDir, не изменяя его. Он принимает
прямой ELF, относительную ссылку AppRun на ELF и поддерживаемую буквально
заданную однострочную обёртку. Сложный скрипт, двусмысленные Desktop Entry
или небезопасный путь оставляют **NEEDS_AUTHOR_REVIEW**. Обе команды
возвращают JSON-отчёт при успешном анализе; нулевой код выхода не означает
успешную миграцию. Ни AppRun, ни приложение, ни команды из метаданных
не выполняются, образ не монтируется и не извлекается.

**READY_FOR_EXPLICIT_PACK** означает, что найдена точка входа и основные
настольные метаданные. Это не проверка ABI и не перенос разрешений.
Сверьте ID, Desktop Entry, AppStream и путь входа. Проверьте инвентарь ABI
отдельно. Сохраните вручную выбранный Bundle manifest и явно упакуйте:

~~~sh
bundle sdk inspect ./AppDir --manifest ./bundle.toml --json
bundle pack ./AppDir --manifest ./bundle.toml -o ./reader.bundle
bundle verify ./reader.bundle
~~~

Для запуска на другой системе, подписи, установки, обновлений и переноса
разрешений нужны отдельные проверки. Этот путь не заменяет AppImage
runtime или appimagetool.
