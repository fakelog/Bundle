# Локальная цепочка поставки: SBOM и доказательства релиза

Здесь два разных результата: **Cargo SBOM** описывает зависимости исходного
Rust workspace, а **release-evidence.json** связывает неизменные байты
выбранного архива, отчётов и SBOM. Это не подпись издателя, не сертификат
SLSA, не внешний аудит и не доказательство, что указанные автором проверки
действительно выполнялись в независимой доверенной среде.

## Закреплённый генератор и официальная схема

Используется официальный [cargo-cyclonedx 0.5.10](https://github.com/CycloneDX/cyclonedx-rust-cargo/releases/tag/cargo-cyclonedx-0.5.10).
Скрипт принимает **только** бинарник GNU/Linux x86_64 из этой версии:

- Архив `cargo-cyclonedx-x86_64-unknown-linux-gnu.tar.xz`: SHA‑256
  `2e4ef64a53c0a38d4b7d805c593b5f47ecd29821e98d81e484d03abaa0edb95f`.
- Исполняемый файл внутри: SHA‑256
  `5f428d2accd14bda6ae8d95efccda5d921a3562c526c170c3715e2251b560e57`.
- Источник JSON-схем: [CycloneDX/specification tag 1.5.1](https://github.com/CycloneDX/specification/tree/1.5.1/schema);
  нужны `bom-1.5.schema.json`, `spdx.schema.json` и
  `jsf-0.82.schema.json`. Точные SHA‑256 закреплены в `ci/sbom.py`.

Загрузите файлы с официальной страницы на этапе подготовки инструментов.
Сверьте опубликованную сумму и закреплённую выше, затем извлеките один
известный регулярный файл, не запуская скрипт установки. При необходимости
проверьте опубликованную аттестацию самого **генератора** отдельно; эта
проверка не проводится здесь и не аттестует Bundle. Для валидации нужны
Python 3 с `jsonschema` 4.22+ и `referencing`, а также готовый offline
Cargo cache (в нём должны быть разрешаемые версии из `Cargo.lock`).

```sh
bash ci/sbom.sh --generator /trusted/tools/cargo-cyclonedx \
  --schema-dir /trusted/tools/cyclonedx-1.5.1 --target x86_64-unknown-linux-musl \
  --output "$KIT/sbom"
```

SBOM создаётся из отдельного временного каталога с `git archive HEAD`,
а не из изменённого рабочего дерева; `cargo metadata --locked --offline`
проверяет доступность точного графа, генератор также запускается offline,
а `Cargo.lock` сравнивается до и после. Результат: по одному стандартному
CycloneDX 1.5 JSON на каждый Cargo workspace member и `index.json`. Для
повторяемости фиксируется дата исходного коммита и заменяются временные
локальные ссылки Cargo на стабильные идентификаторы рабочей области.
Граф ссылок сохраняется. Каждый итоговый CycloneDX документ валидируется
по закреплённым официальным схемам **offline**, без удалённого резолвинга.
Документы содержат точную строку Cargo target и Cargo-граф по умолчанию,
а не результат анализа линковки.

**Вне охвата:** Qt и другие системные библиотеки, загруженные хостом;
Bubblewrap, EROFS/FUSE, OpenSSL, ядро и libc, Rust standard library и
toolchain, произвольные полезные нагрузки в файлах `.bundle`. Включение
FFI crate не означает включение инвентаря связанного системного пакета.
Отчёт `docs/build-inputs.md` или `build.json` может содержать версии
некоторых этих инструментов, но они не подменяют отдельный SBOM среды /
системных библиотек и приложений. Это не полный SBOM бинарного архива.

## Сбор локального комплекта

1. Постройте обычный release kit через `ci/build-release.sh`: `build.json`,
   `artifacts/*.tar.gz` и checksum sidecars. Поместите в тот же каталог
   `sbom/` для **того же Git-коммита, дерева и Cargo.lock**.
2. Выберите один профиль `cli` или `desktop`. Передавайте ожидаемые
   значения отдельно от JSON (из проверенной ветки/сборочного задания):

```sh
coords=(--root "$KIT" --commit "$COMMIT" --tree "$TREE" \
        --target x86_64-unknown-linux-musl --profile cli)
python3 ci/release_evidence.py qualification-template "${coords[@]}" \
  --output "$KIT/qualification.json"
```

Шаблон отмечает все проверки `NOT_RUN`. Это честный RC, а не отказ
утилиты. Если проверку реально выполнили, поместите её отчёт в kit под
относительным путём без ссылок и сформируйте запись явного результата:

```sh
python3 ci/release_evidence.py gate-record "${coords[@]}" \
  --gate headless --status PASS --observation evidence/headless.log \
  --output "$KIT/evidence/headless.json"
```

Только после ручной оценки поменяйте соответствующее значение
`gates.headless` в `qualification.json` на
`{"status":"PASS","proofs":["evidence/headless.json"]}`. Вложение файла
не превращает проверку в PASS: нужны явно записанный результат и
content-bound observations. Запись привязана к тем же source, profile,
Cargo target и SHA‑256 архива. При недоказанной применимости к этим
байтам оставьте `NOT_RUN`; `FAIL` тоже честно записывается с доказательством
и не проходит production. Отредактируйте только шаблон своего комплекта,
не результаты чужой проверки.

Production требует явный PASS для **headless**, **reproducibility**,
**enterprise-operator**, **target-vm**, **independent-distro**,
**independent-security-review**, а для desktop также **qt-desktop**.
Для reproducibility PASS нужны наблюдения `rebuild.json` и оба отдельных
`build-a/build.json`, `build-b/build.json` из `ci/rebuild-release.py`.
Проверяется совпадение обеих с тем же выбранным архивом, его stage,
ELF и заявленным разделением корней/кэшей. Это сверка отчётов о двух
сборках, а не удостоверение независимости людей или машин.
Для остальных типов запись содержит локальные наблюдения ответственного
проверяющего; офлайн-биндер не запускает VM, не верифицирует kernel isolation
и не устанавливает происхождение audit-логов. При `--classification rc`
неполные проверки не скрываются.

```sh
python3 ci/release_evidence.py make "${coords[@]}" --classification rc \
  --schema-dir /trusted/tools/cyclonedx-1.5.1 \
  --output "$KIT/release-evidence.json"
```

`make` сверяет состав архива и точные режимы/размеры/SHA‑256 файлов
с `build.json` потоково (без извлечения и без запуска файла). Проверка
ELF удостоверяет начало стандартного x86_64 ELF, не динамическую
совместимость, отсутствие нежелательной функциональности или корректность
песочницы. Полный build pipeline проверяет static ELF отдельно.

## Независимая проверка байтов

Передайте контрольную сумму **самого дескриптора** получателю через
независимый доверенный канал. Не берите ожидаемую SHA‑256 из той же
непроверенной папки после её получения. Команда не выполняет сетевых
запросов, загрузок, доверения ключам, извлечения или выполнения бинарников:

```sh
python3 ci/release_evidence.py verify "${coords[@]}" \
  --expected-sha256 "$EXPECTED_DESCRIPTOR_SHA256" \
  --check-archive --schema-dir /trusted/tools/cyclonedx-1.5.1
```

Ожидаемые commit/tree/target/profile и SHA‑256 обязательны. Режим
`--check-archive` дополнительно читает каждый член архива и сравнивает
его с точным stage/ELF. С `--schema-dir` официальная схема проверяется
повторно offline; без него проверяются отметка предыдущей валидации,
формат/область/координаты, полные байты и основной набор полей.
`--require-production` требует полный production-дескриптор, а не RC.
Совпадение SHA‑256 позволяет заключить только, что это **ожидаемый**
набор байтов, не кем он сделан и не кем опубликован.

Комплект для проверки можно передать отдельно от исходного ZIP с патчами:
выбранный архив и sidecar, `build.json`, `sbom/`, `qualification.json`,
`release-evidence.json` и всё перечисленное в поле `files`. Не включайте
кэши компиляторов, ключи, рабочие пути, исходные конфигурации пользователей,
неотфильтрованные журналы или временный каталог staged; для проверки
достаточно архива. Выдать архив и отчёты пользователю не значит опубликовать
их от имени проекта.

## Local materialization policy

To stage approved local files under an immutable scope label, use the
[release admission profiles](release-admission.md). A verified archive or descriptor
alone does not authorize a scope or create an admitted output.

For the two shipped CLI ELF files, exact Debian declarations and unshipped host requirements, see the [companion dependency inventory](release-dependencies.md). It does not extend release admission or Cargo SBOM scope.
