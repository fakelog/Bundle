#include "system_apps.h"
#include "ops_json.h"

#include <QAbstractItemView>
#include <QCloseEvent>
#include <QComboBox>
#include <QDialog>
#include <QEvent>
#include <QCoreApplication>
#include <QHBoxLayout>
#include <QLabel>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QSignalBlocker>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>
#include <QWidget>

namespace {

enum class Request {
    List, Inspect, Review, Revoke, PostReview, RetryReview, Retry, PostRetryReview,
    GrantReview, Grant, PostGrantReview, ReaffirmReview, Reaffirm, PostReaffirmReview,
    OptionalReview, OptionalRevoke, PostOptionalReview
};

bool isWriter(Request r) {
    return r == Request::Revoke || r == Request::Retry || r == Request::Grant
        || r == Request::Reaffirm || r == Request::OptionalRevoke;
}
bool isPostRead(Request r) {
    return r == Request::PostReview || r == Request::PostRetryReview
        || r == Request::PostGrantReview || r == Request::PostReaffirmReview
        || r == Request::PostOptionalReview;
}
bool isReviewRead(Request r) {
    return r == Request::Review || r == Request::RetryReview || r == Request::GrantReview
        || r == Request::ReaffirmReview || r == Request::OptionalReview;
}
bool isRetryLane(Request r) {
    return r == Request::RetryReview || r == Request::Retry || r == Request::PostRetryReview;
}
bool isGrantLane(Request r) {
    return r == Request::GrantReview || r == Request::Grant || r == Request::PostGrantReview;
}
bool isReaffirmLane(Request r) {
    return r == Request::ReaffirmReview || r == Request::Reaffirm || r == Request::PostReaffirmReview;
}
bool isOptionalLane(Request r) {
    return r == Request::OptionalReview || r == Request::OptionalRevoke || r == Request::PostOptionalReview;
}

QLabel *plainLabel(const QString &text, const char *name)
{
    auto *label = new QLabel;
    label->setObjectName(name);
    label->setTextFormat(Qt::PlainText);
    label->setWordWrap(true);
    label->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
    label->setText(text);
    return label;
}

QString code(const std::optional<QString> &value)
{
    return value.value_or(QString("не сообщён"));
}

QString scopes(const QStringList &names)
{
    return names.isEmpty() ? QString("нет") : names.join(", ");
}

QString slotPath(const QString &id)
{
    // Only validated, suffix-bounded ASCII IDs enter this display. Never
    // use this computed label as a CLI input pathname.
    return "/usr/lib/bundle/system-apps/" + id + ".bundle";
}

QString observedSlot(const QString &status)
{
    return status == "metadata_observed" ? "Метаданные наблюдались"
                                         : "Небезопасен или недоступен";
}

QString savedDecision(const QString &state)
{
    if (state == "granted") return "выдано (сохранённое решение)";
    if (state == "denied") return "явно запрещено";
    if (state == "retry_pending") return "разрешён повтор запроса";
    if (state == "undecided") return "нет решения";
    return "не подтверждено";
}

QString prospectiveEffect(const QString &effect)
{
    if (effect == "candidate_preapproval") return "кандидат на предварительное согласие (НЕ выданное право)";
    if (effect == "saved_grant") return "сохранённая выдача (не подтверждение запуска)";
    if (effect == "blocked") return "явное запрещение";
    if (effect == "user_consent_required") return "потребуется обычное решение пользователя";
    if (effect == "not_authorized") return "иное обязательное право запрещено";
    return "не подтверждено";
}

QString inspectText(const Ops::SystemInspection &report)
{
    QString out = "Запрошенный системный слот:\n" + slotPath(report.id)
        + "\nОжидаемый путь политики:\n/etc/bundle/system-apps/" + report.id + ".json";
    out += "\nДополнительная диагностика вручную (только чтение):\nbundle permissions explain "
        + slotPath(report.id) + " --json";
    out += "\n\nЭто наблюдение файла, не происхождения исполняемого процесса, "
           "не разрешение или результат запуска.\nexecution_origin: unchecked";
    if (!report.artifact || !report.diagnosis) {
        out += "\n\nСнимок пакета и наблюдение политики не подтверждены."
               "\nСостояние: " + report.status + "\nСлот: " + report.slotStatus
            + "\nКод причины: " + code(report.reason);
        return out;
    }
    const auto &artifact = *report.artifact;
    const auto &d = *report.diagnosis;
    out += "\n\nПроверенный снимок файла"
        "\nID манифеста: " + artifact.manifestId
        + "\nSHA-256 сборки: " + artifact.digest
        + "\nПодписавший издатель (SHA-256): " + artifact.publisher.value_or(QString("нет подписи"))
        + "\nФормат образа: " + artifact.filesystem
        + "\nРазмер файла, байт: " + QString::number(artifact.bytes);
    if (artifact.manifestId != report.id)
        out += "\nНесовпадение ID манифеста и имени слота. Системный допуск не подтверждён.";
    if (!artifact.publisher)
        out += "\nСборка неподписанная: не соответствует требованию системного допуска.";
    out += "\nВстроенные запросы (не выданные права):";
    if (artifact.declared.isEmpty())
        out += " нет";
    for (const auto &row : artifact.declared)
        out += "\n  " + row.scope + (row.required ? " — обязательный" : " — необязательный или legacy");
    out += "\nИменованные запросы устройств: " + QString::number(artifact.namedDeviceRequests);
    if (artifact.namedDeviceRequests != 0)
        out += " (не допускаются системной политикой)";

    out += "\n\nНаблюдение root-политики\nСостояние: ";
    if (d.rootPolicyMatch == "matched")
        out += "правило совпало с данным снимком (не разрешение на запуск)";
    else if (d.rootPolicyMatch == "blocked")
        out += "допуск данным правилом не подтверждён / заблокирован";
    else
        out += "совпадение неизвестно";
    out += "\nКод состояния: " + d.rootPolicyMatch + "\nSHA-256 политики: " + code(d.policySha);
    if (d.selectedRule) {
        const auto &r = *d.selectedRule;
        out += "\nВыбранное правило: " + r.digest
            + "\n  Издатель: " + r.publisher
            + "\n  Допустимые запросы (потолок): " + scopes(r.allowed)
            + "\n  Перечень предварительного согласия: " + scopes(r.preapproved);
    } else {
        out += "\nВыбранное правило не подтверждено.";
    }

    out += "\n\nЛокальные наблюдения (только сохранённые решения)";
    if (d.account == "ordinary_profile")
        out += "\nПрофиль: обычные HOME/XDG данного процесса (не канонический режим).";
    else if (d.account == "ok")
        out += "\nКаноническая локальная учётная запись наблюдалась.";
    else if (d.account == "not_checked")
        out += "\nЛокальные данные не проверялись после несовпадения или неизвестного root-допуска.";
    else
        out += "\nКаноническая учётная запись не подтверждена.";
    out += "\naccount_status: " + d.account
        + "\nprofile_status: " + d.profile
        + "\nЛокальное доверие: " + d.localTrust
        + "\nlocal_decisions_status: " + d.localDecisions;
    if (d.required.isEmpty())
        out += "\nСтрок обязательных решений нет (нет наблюдения либо обязательных запросов).";
    for (const auto &r : d.required) {
        out += "\n\n  " + r.scope
            + "\n    В перечне предварительного согласия: " + (r.preapproved ? "да" : "нет")
            + "\n    Сохранённое: " + savedDecision(r.savedDecision)
            + "\n    Возможное действие: " + prospectiveEffect(r.prospectiveEffect)
            + "\n    Код: " + r.reasonCode;
    }
    out += "\n\nНаблюдаемые препятствия:\n" + (d.blockers.isEmpty() ? QString("не сообщены")
                                                                  : d.blockers.join("\n"));
    out += "\n\nНеопределённые сведения:\n" + (d.unknowns.isEmpty() ? QString("не сообщены")
                                                                : d.unknowns.join("\n"));
    out += "\n\nПредварительное согласие не является сохранённым правом. "
           "Не проверены порталы, доставка запроса, блокировка диалога, ресурсы, "
           "песочница, будущий исполняемый процесс и версия фактически используемого "
           "встроенного загрузчика. Отсутствие известных препятствий не доказывает "
           "готовность к запуску.";
    return out;
}

QString targetText(const Ops::SystemReductionTarget &target)
{
    return "ID: " + target.id + "\nSHA-256 сборки: " + target.digest
        + "\nSHA-256 подписавшего издателя: " + target.publisher
        + "\nSHA-256 root-политики: " + target.policySha
        + "\nОбязательное право: " + target.scope;
}

QString reviewEffect(const QString &effect)
{
    if (effect == "saved") return "сохранённая выдача";
    if (effect == "blocked") return "явный отказ";
    if (effect == "candidate_only") return "кандидат на предварительное согласие, НЕ выдача права";
    if (effect == "ordinary_consent") return "обычное решение пользователя";
    return "не подтверждено";
}

QString reviewText(const Ops::SystemReductionTarget &target, const Ops::SystemPermissionReview &review)
{
    return targetText(target)
        + "\nВ перечне предварительного согласия: "
        + (review.preapprovedByRule ? (*review.preapprovedByRule ? "да" : "нет") : "не подтверждено")
        + "\nСохранённое решение: " + savedDecision(review.savedDecision)
        + "\nВозможное действие: " + reviewEffect(review.effect)
        + "\nКанонический профиль: " + review.profileStatus
        + "\nЛокальное доверие не проверялось для уменьшения прав. "
          "Это наблюдение, не подтверждение запуска."
        + "\nКод причины: " + code(review.reason);
}

QString receiptText(const Ops::SystemReductionTarget &target, const Ops::SystemPermissionRevoke &value)
{
    return targetText(target) + "\nРезультат операции: " + value.status
        + "\nИсходное решение: " + savedDecision(value.before.value_or(QString("unknown")))
        + "\nКонечное решение в отчёте: " + savedDecision(value.after.value_or(QString("unknown")))
        + "\nПопытка изменения маркеров: " + (value.mutationAttempted ? "да" : "нет")
        + "\nПодготовка каталога профиля: " + value.profileProvisioning
        + "\nПодготовка блокировки: " + value.choicesProvisioning
        + "\nКод причины: " + code(value.reason);
}

QString retryReviewText(const Ops::SystemReductionTarget &target, const Ops::SystemPermissionRetryReview &value)
{
    QString trust = "не подтверждено";
    if (value.localTrust == "trusted")
        trust = "точный подписант сейчас доверен в каноническом профиле";
    else if (value.localTrust == "not_checked")
        trust = "не проверялось";
    return targetText(target)
        + "\nВ перечне предварительного согласия: "
        + (value.preapprovedByRule ? (*value.preapprovedByRule ? "да" : "нет") : "не подтверждено")
        + "\nСохранённое решение: " + savedDecision(value.savedDecision)
        + "\nКанонический профиль: " + value.profileStatus
        + "\nРевизия решения: " + value.revisionStatus
        + "\nБлокировка диалога: " + value.promptLockStatus
        + "\nЛокальное доверие: " + trust
        + "\nКод причины: " + code(value.reason)
        + "\nЭто наблюдение, не право доступа или подтверждение запуска.";
}

QString retryReceiptText(const Ops::SystemReductionTarget &target, const Ops::SystemPermissionRetryReceipt &value)
{
    return targetText(target) + "\nРезультат операции: " + value.status
        + "\nИсходное решение: " + savedDecision(value.before.value_or(QString("unknown")))
        + "\nКонечное решение в отчёте: " + savedDecision(value.after.value_or(QString("unknown")))
        + "\nИзменение ревизии: " + value.revisionChange
        + "\nПодготовка блокировки диалога: " + value.promptLockProvisioning
        + "\nПопытка создания отметки повтора: " + (value.retryMarkerAttempted ? "да" : "нет")
        + "\nЛокальное доверие: " + value.localTrust
        + "\nКод причины: " + code(value.reason);
}

// The risk strings have already passed the strict per-scope wire validator.
// Never present arbitrary backend prose or an unvalidated grant response.
// Keep the exact CLI risk alongside a localized explanation for the user;
// neither describes actual resources observed on this machine.
QString grantRiskText(const Ops::SystemReductionTarget &target, const QString &exactRisk)
{
    QString localized;
    if (target.scope == "network")
        localized = "Доступ к сети хоста, включая локальные службы; без фильтра по доменам.";
    else if (target.scope == "wayland")
        localized = "Текущий композитор Wayland и разрешённые им протоколы окон, ввода и буфера "
                    "обмена; нет изоляции буфера обмена для каждого приложения.";
    else if (target.scope == "audio")
        localized = "Общая звуковая служба: воспроизведение, микрофон и захват системного звука.";
    else if (target.scope == "notifications")
        localized = "Фильтрованный доступ к методам уведомлений; исходящие широковещательные "
                    "сообщения D-Bus без адресата также могут быть возможны.";
    else if (target.scope == "device=dri")
        localized = "Все предоставленные узлы рендеринга DRI и интерфейсы их драйверов.";
    else if (target.scope == "x11")
        localized = "Общий X11 может раскрывать ввод, буфер обмена и содержимое окон других "
                    "приложений, а также допускать внедрение событий ввода; конфликтует с "
                    "действующим доступом к сети хоста.";
    else if (target.scope == "cups")
        localized = "Раскрывает имя локальной учётной записи и UID/GID; общий планировщик CUPS "
                    "может допускать просмотр заданий и очередей, печать, администрирование "
                    "и удалённые серверные обработчики, а не только печать.";
    else if (target.scope == "pcsc")
        localized = "Общая служба PC/SC и все карты/токены, доступные по правилам демона; "
                    "возможны чтение и запись данных, аутентификация, подписание, использование "
                    "разблокированных карт, управление считывателем и попытки ввода PIN, "
                    "включая блокировку карты; согласие на каждую операцию не гарантируется.";
    return QString("РИСК ЗАПРОШЕННОГО ПРАВА: ") + localized
        + "\nТочное описание CLI: " + exactRisk;
}

QString grantReviewText(const Ops::SystemReductionTarget &target, const Ops::SystemPermissionGrantReview &value)
{
    QString trust = "не подтверждено";
    if (value.localTrust == "trusted")
        trust = "точный подписант сейчас доверен в каноническом профиле";
    else if (value.localTrust == "not_checked")
        trust = "не проверялось";
    return grantRiskText(target, value.scopeRisk)
        + "\n\n" + targetText(target)
        + "\nВ перечне предварительного согласия: "
        + (value.preapprovedByRule ? (*value.preapprovedByRule ? "да" : "нет") : "не подтверждено")
        + "\nСохранённое решение: " + savedDecision(value.savedDecision)
        + "\nКанонический профиль: " + value.profileStatus
        + "\nРевизия решения: " + value.revisionStatus
        + "\nБлокировка диалога: " + value.promptLockStatus
        + "\nЛокальное доверие: " + trust
        + "\nКод причины: " + code(value.reason)
        + "\nЭто наблюдение, не подтверждение фактического доступа или запуска.";
}

QString grantReceiptText(const Ops::SystemReductionTarget &target, const Ops::SystemPermissionGrantReceipt &value)
{
    return grantRiskText(target, value.scopeRisk)
        + "\n\n" + targetText(target)
        + "\nРезультат операции: " + value.status
        + "\nИсходное решение: " + savedDecision(value.before.value_or(QString("unknown")))
        + "\nКонечное решение в отчёте: " + savedDecision(value.after.value_or(QString("unknown")))
        + "\nИзменение ревизии: " + value.revisionChange
        + "\nПодготовка блокировки диалога: " + value.promptLockProvisioning
        + "\nПопытка создания маркера выдачи: " + (value.grantMarkerAttempted ? "да" : "нет")
        + "\nЛокальное доверие: " + value.localTrust
        + "\nКод причины: " + code(value.reason);
}

QString reaffirmReviewText(const Ops::SystemReductionTarget &target,
                           const Ops::SystemPermissionReaffirmReview &value)
{
    return targetText(target)
        + "\nВ перечне предварительного согласия: "
        + (value.preapprovedByRule ? (*value.preapprovedByRule ? "да" : "нет") : "не подтверждено")
        + "\nСохранённое решение: " + savedDecision(value.savedDecision)
        + "\nКанонический профиль: " + value.profileStatus
        + "\nБлокировка выбора: " + value.choicesLockStatus
        + "\nБлокировка диалога: " + value.promptLockStatus
        + "\nРевизия решения: " + value.revisionStatus
        + "\nЛокальное доверие издателю не проверялось для создания отсутствующей ревизии. "
          "Это не согласие на доступ и не проверка готовности запуска."
        + "\nКод причины: " + code(value.reason);
}

QString reaffirmReceiptText(const Ops::SystemReductionTarget &target,
                            const Ops::SystemPermissionReaffirmReceipt &value)
{
    return targetText(target) + "\nРезультат операции: " + value.status
        + "\nИсходное решение: " + savedDecision(value.before.value_or(QString("unknown")))
        + "\nИсходная ревизия: " + code(value.revisionBefore)
        + "\nКонечное решение в отчёте: " + savedDecision(value.after.value_or(QString("unknown")))
        + "\nКонечная ревизия в отчёте: " + code(value.revisionAfter)
        + "\nСоздание отсутствующей ревизии: " + value.revisionInitialization
        + "\nПопытка изменения маркеров права этой командой: "
        + (value.permissionMarkerMutationAttempted ? "да" : "нет")
        + "\nЛокальное доверие издателю не проверялось."
        + "\nКод причины: " + code(value.reason);
}

// Optional management describes two independent local markers. Neither
// request-marker observation nor its absence is a live-process assertion.
QString optionalTargetText(const Ops::SystemReductionTarget &target)
{
    return "ID: " + target.id + "\nSHA-256 сборки: " + target.digest
        + "\nSHA-256 подписавшего издателя: " + target.publisher
        + "\nSHA-256 root-политики: " + target.policySha
        + "\nНеобязательное право: " + target.scope;
}

QString optionalSaved(const QString &state)
{
    if (state == "granted") return "выдано";
    if (state == "disabled") return "не выдано";
    return "не подтверждено";
}

QString optionalRequestMarker(const QString &state)
{
    if (state == "present") return "есть";
    if (state == "absent") return "нет";
    return "не подтверждено";
}

QString optionalReviewText(const Ops::SystemReductionTarget &target,
                           const Ops::SystemOptionalPermissionReview &value)
{
    return optionalTargetText(target)
        + "\nКаноническое root-правило: " + (value.canonicalRuleConfirmed == true ? "подтверждено" : "не подтверждено")
        + "\nКанонический профиль: " + value.profileStatus
        + "\nБлокировка выбора: " + value.choicesLockStatus
        + "\nСохранённая выдача: " + optionalSaved(value.savedDecision)
        + "\nСлужебная отметка явного запроса: " + optionalRequestMarker(value.requestMarkerStatus)
        + "\nЛокальное доверие издателю не проверялось для уменьшения доступа."
          "\nСлужебная отметка нужна для отмены ещё не использованного явного запроса. "
          "Она не является выдачей и не доказывает, что существует диалог, действующий запрос "
          "или неиспользованное одноразовое согласие. Её отсутствие не доказывает отсутствие "
          "работающего приложения или уже использованного одноразового согласия."
        + "\nОтсутствие сохранённой выдачи не означает постоянный запрет. "
          "Доступ к ресурсу и готовность запуска не проверялись."
        + "\nКод причины: " + code(value.reason);
}

QString optionalReceiptText(const Ops::SystemReductionTarget &target,
                            const Ops::SystemOptionalPermissionReceipt &value)
{
    return optionalTargetText(target) + "\nРезультат операции: " + value.status
        + "\nКаноническое root-правило в отчёте: "
        + (value.canonicalRuleConfirmed == true ? "подтверждено" : "не подтверждено")
        + "\nИсходная сохранённая выдача: " + optionalSaved(value.before.value_or(QString("unknown")))
        + "\nИсходная служебная отметка запроса: " + optionalRequestMarker(value.requestMarkerBefore.value_or(QString("unknown")))
        + "\nКонечная сохранённая выдача в отчёте: " + optionalSaved(value.after.value_or(QString("unknown")))
        + "\nКонечная служебная отметка запроса в отчёте: " + optionalRequestMarker(value.requestMarkerAfter.value_or(QString("unknown")))
        + "\nПопытка снять отметку запроса: " + (value.requestCancellationAttempted ? "да" : "нет")
        + "\nПопытка снять сохранённую выдачу: " + (value.grantRemovalAttempted ? "да" : "нет")
        + "\nЛокальное доверие не проверялось."
        + "\nКод причины: " + code(value.reason);
}

class SystemApps final : public QWidget {
    using Target = Ops::SystemReductionTarget;
    using Review = Ops::SystemPermissionReview;
    using RetryReview = Ops::SystemPermissionRetryReview;
    using GrantReview = Ops::SystemPermissionGrantReview;
    using ReaffirmReview = Ops::SystemPermissionReaffirmReview;
    using OptionalReview = Ops::SystemOptionalPermissionReview;
    QPushButton *refresh = new QPushButton("Обновить список");
    QPushButton *inspect = new QPushButton("Проверить выбранный слот");
    QPushButton *cancel = new QPushButton("Отменить чтение");
    QPushButton *reviewButton = new QPushButton("Проверить право для запрета…");
    QPushButton *retryReviewButton = new QPushButton("Проверить возможность повторного запроса…");
    QPushButton *grantReviewButton = new QPushButton("Проверить возможность постоянной выдачи…");
    QPushButton *reaffirmReviewButton = new QPushButton("Проверить ревизию прежнего отказа…");
    QPushButton *optionalReviewButton = new QPushButton("Проверить необязательное право…");
    QComboBox *scopeChoice = new QComboBox;
    QComboBox *optionalScopeChoice = new QComboBox;
    QLabel *status = plainLabel("Список не запрашивался. Нажмите «Обновить список».", "systemAppsStatus");
    QLabel *detailStatus = plainLabel("Выберите слот после чтения списка.", "systemAppsDetailStatus");
    QTableWidget *table = new QTableWidget;
    QPlainTextEdit *detail = new QPlainTextEdit;
    QVector<Ops::SystemSlot> rows;
    QVector<Target> eligible;
    // Distinct typed lane: shared exact tuple shape with preapproved=false,
    // populated solely from candidate non-required declarations. A required
    // selector can never authorize this lane, even for an overlapping name.
    QVector<Target> optionalEligible;
    QProcess *job = nullptr;
    QMessageBox *confirmation = nullptr;
    QMessageBox *acknowledgement = nullptr;
    Request request = Request::List;
    QString requestId;
    quint64 generation = 0;
    QByteArray output;
    qsizetype errorSize = 0;
    bool poisoned = false;
    bool closeRequested = false;
    bool quitRequested = false;
    bool quitGuard = false;
    QString historicalReceipt;

    bool writing() const { return job && isWriter(request); }
    const Ops::SystemSlot *selectedRow() const {
        const int row = table->currentRow();
        if (row < 0 || row >= rows.size() || !table->item(row, 0)
            || !table->item(row, 0)->isSelected())
            return nullptr;
        const auto &slot = rows.at(row);
        return Ops::isSystemAppId(slot.id) ? &slot : nullptr;
    }
    std::optional<QString> selectedId() const {
        const auto *slot = selectedRow();
        if (!slot || slot->status != "metadata_observed")
            return {};
        return slot->id;
    }
    std::optional<Target> selectedTarget() const {
        const int index = scopeChoice->currentIndex();
        if (index < 0 || index >= eligible.size())
            return {};
        const auto &target = eligible.at(index);
        if (selectedId() != target.id || !Ops::isSystemReductionScope(target.scope)
            || !Ops::isSha(target.digest) || !Ops::isSha(target.publisher) || !Ops::isSha(target.policySha))
            return {};
        return target;
    }
    bool sameTarget(const Target &target) const {
        const auto selected = selectedTarget();
        return selected && *selected == target;
    }
    std::optional<Target> selectedOptionalTarget() const {
        const int index = optionalScopeChoice->currentIndex();
        if (index < 0 || index >= optionalEligible.size())
            return {};
        const auto &target = optionalEligible.at(index);
        if (selectedId() != target.id || target.preapproved
            || !Ops::isSystemOptionalReductionScope(target.scope)
            || !Ops::isSha(target.digest) || !Ops::isSha(target.publisher) || !Ops::isSha(target.policySha))
            return {};
        return target;
    }
    bool sameOptionalTarget(const Target &target) const {
        const auto selected = selectedOptionalTarget();
        return selected && *selected == target;
    }
    void updateButtons() {
        const bool idle = !job && !confirmation && !acknowledgement;
        refresh->setEnabled(idle);
        inspect->setEnabled(idle && selectedId().has_value());
        cancel->setEnabled(job && !writing());
        table->setEnabled(idle || (job && request == Request::Inspect));
        scopeChoice->setEnabled(idle && !eligible.isEmpty());
        reviewButton->setEnabled(idle && selectedTarget().has_value());
        retryReviewButton->setEnabled(idle && selectedTarget().has_value());
        grantReviewButton->setEnabled(idle && selectedTarget().has_value());
        reaffirmReviewButton->setEnabled(idle && selectedTarget().has_value());
        optionalScopeChoice->setEnabled(idle && !optionalEligible.isEmpty());
        optionalReviewButton->setEnabled(idle && selectedOptionalTarget().has_value());
    }
    void clearEligibility() {
        const QSignalBlocker block(scopeChoice);
        const QSignalBlocker optionalBlock(optionalScopeChoice);
        eligible.clear();
        optionalEligible.clear();
        scopeChoice->clear();
        optionalScopeChoice->clear();
        scopeChoice->setCurrentIndex(-1);
        optionalScopeChoice->setCurrentIndex(-1);
    }
    void offerPermissionActions(const Ops::SystemInspection &report) {
        clearEligibility();
        // Eligibility comes solely from the freshly parsed exact root tuple
        // and actual declaration summary. Optional rows here are candidates
        // only: the nonempty matched system rule requires grouped permission
        // declarations, and the fresh CLI independently verifies the exact
        // optional scope against the actual signed artifact. A local trust/decision diagnosis
        // can be unknown or revoked. Fresh reduction review checks its own
        // canonical profile without trust. Fresh reaffirm-denied-review
        // independently requires an existing exact denial and a genuinely
        // missing revision, without trust lookup. Fresh retry-review and
        // grant-review must instead independently confirm the current
        // exact trusted pin and denied valid revision.
        if (report.status != "observed" || report.slotStatus != "observed_matching_slot"
            || selectedId() != report.id || !report.artifact || !report.diagnosis)
            return;
        const auto &artifact = *report.artifact;
        const auto &d = *report.diagnosis;
        if (!artifact.publisher || artifact.manifestId != report.id || artifact.namedDeviceRequests != 0
            || d.rootPolicyMatch != "matched" || !d.policySha || !d.selectedRule
            || d.selectedRule->digest != artifact.digest || d.selectedRule->publisher != *artifact.publisher
            || d.selectedRule->preapproved.isEmpty())
            return;
        const QSignalBlocker block(scopeChoice);
        const QSignalBlocker optionalBlock(optionalScopeChoice);
        for (const auto &row : artifact.declared) {
            if (!d.selectedRule->allowed.contains(row.scope))
                continue;
            const bool listed = d.selectedRule->preapproved.contains(row.scope);
            if (row.required && Ops::isSystemReductionScope(row.scope)) {
                eligible.append(Target{report.id, artifact.digest, *artifact.publisher, *d.policySha,
                                       row.scope, listed});
                scopeChoice->addItem(row.scope);
            } else if (!row.required && !listed && Ops::isSystemOptionalReductionScope(row.scope)) {
                optionalEligible.append(Target{report.id, artifact.digest, *artifact.publisher, *d.policySha,
                                               row.scope, false});
                optionalScopeChoice->addItem(row.scope);
            }
        }
        // Neither selector automatically chooses a scope.
        scopeChoice->setCurrentIndex(-1);
        optionalScopeChoice->setCurrentIndex(-1);
    }
    void clearList() {
        clearEligibility();
        rows.clear();
        table->clearSelection();
        table->setRowCount(0);
        detail->clear();
    }
    void stopRead() {
        // Never call kill() for a mutating child, regardless of selection,
        // timeout, output overflow, error or window lifetime.
        if (job && !writing() && job->state() != QProcess::NotRunning)
            job->kill();
    }
    void invalidateRead(const QString &why) {
        if (writing())
            return;
        ++generation;
        output.clear();
        clearEligibility();
        if (isPostRead(request)) {
            detail->setPlainText(historicalReceipt
                + "\n\nТекущее состояние неизвестно: повторное чтение не завершено.");
        } else {
            detail->clear();
        }
        if (request == Request::List) {
            clearList();
            status->setText(why);
            detailStatus->setText("Наблюдение слота отсутствует.");
        } else {
            detailStatus->setText(why);
        }
        stopRead();
        updateButtons();
    }
    void poisonWriter() {
        if (!writing())
            return;
        poisoned = true;
        output.clear();
        detailStatus->setText((isOptionalLane(request) ? QString("Ответ отзыва необязательного права")
                              : isReaffirmLane(request) ? QString("Ответ создания ревизии")
                              : isGrantLane(request) ? QString("Ответ постоянной выдачи")
                              : isRetryLane(request) ? QString("Ответ разрешения повторного запроса")
                                                     : QString("Ответ отзыва"))
                              + " повреждён или недоступен; результат не подтверждён. "
                                "Ожидается естественное завершение операции, без отмены и повтора.");
    }
    bool current(QProcess *p, quint64 token) const {
        return job == p && generation == token;
    }
    void removeQuitGuard() {
        if (quitGuard) {
            if (auto *app = QCoreApplication::instance())
                app->removeEventFilter(this);
            quitGuard = false;
        }
    }
    void release(QProcess *p) {
        if (job != p)
            return;
        const bool wasWriter = writing();
        job = nullptr;
        output.clear();
        disconnect(p, nullptr, this, nullptr);
        // A parentless writer owns its own finished/FailedToStart cleanup.
        // This path is reached only after natural exit or failure to start.
        if (!wasWriter)
            p->deleteLater();
        updateButtons();
    }
    void drain(QProcess *p, QProcess::ProcessChannel channel, quint64 token) {
        if (job != p)
            return;
        p->setReadChannel(channel);
        char buffer[8192];
        while (p->bytesAvailable() > 0) {
            const auto n = p->read(buffer, sizeof buffer);
            if (n <= 0)
                break;
            if (!current(p, token) || poisoned)
                continue; // continue draining poisoned writers without retaining bytes
            const auto cap = request == Request::List ? Ops::systemAppsListLimit
                : request == Request::Inspect ? Ops::systemAppsInspectLimit : Ops::systemReductionLimit;
            const bool err = channel == QProcess::StandardError;
            if (n > (err ? 65536 - errorSize : cap - output.size())) {
                if (writing())
                    poisonWriter();
                else
                    invalidateRead("Превышен предел ответа; наблюдение отброшено.");
                continue;
            }
            if (err)
                errorSize += n;
            else
                output.append(buffer, n);
        }
    }

    void render(const Ops::SystemSlots &list) {
        clearList();
        if (list.status == "unknown") {
            status->setText("Состояние системного каталога неизвестно. Код: " + code(list.reason));
            detailStatus->setText("Это не пустой список. Повторите чтение вручную.");
            return;
        }
        rows = list.entries;
        table->setRowCount(static_cast<int>(rows.size()));
        for (qsizetype i = 0; i < rows.size(); ++i) {
            const auto &row = rows.at(i);
            table->setItem(static_cast<int>(i), 0, new QTableWidgetItem(row.id));
            table->setItem(static_cast<int>(i), 1, new QTableWidgetItem(observedSlot(row.status)));
            table->setItem(static_cast<int>(i), 2, new QTableWidgetItem(
                row.bytes ? QString::number(*row.bytes) : QString("не подтверждён")));
        }
        table->setCurrentCell(-1, -1);
        table->clearSelection();
        table->resizeColumnsToContents();
        if (list.status == "absent")
            status->setText("Системный каталог отсутствовал при наблюдении. Слотов, некорректных имён и прочих записей: 0. Код: "
                            + code(list.reason));
        else {
            QString s = rows.isEmpty() ? "Системный каталог наблюдался, подходящих имён слотов нет."
                                      : QString("Наблюдалось слотов: %1. Только имена и метаданные.").arg(rows.size());
            status->setText(s + "\nНекорректных имён .bundle: " + QString::number(*list.invalidSlotNames)
                            + "; прочих записей: " + QString::number(*list.otherEntries)
                            + ". Подписи и политика списком не проверялись.");
        }
        detailStatus->setText(rows.isEmpty() ? "Нет наблюдаемого слота для проверки."
                                            : "Выберите один слот и запросите свежую проверку.");
    }

    void completeAction(const QString &text, const QString &notice) {
        clearEligibility();
        historicalReceipt.clear();
        detail->setPlainText(text);
        detailStatus->setText(notice + " Для следующего действия заново проверьте текущий слот.");
        if (closeRequested || quitRequested) {
            // The requested close/normal quit is deferred through the
            // outcome (including a cancelled post-review), and the user
            // sees the summary before it is honored.
            auto *box = acknowledgement = new QMessageBox(QMessageBox::Information,
                "Результат операции", notice, QMessageBox::Ok, this);
            box->setTextFormat(Qt::PlainText);
            box->setDetailedText(text);
            box->setDefaultButton(QMessageBox::Ok);
            connect(box, &QMessageBox::finished, this, [this, box] {
                if (acknowledgement != box)
                    return;
                acknowledgement = nullptr;
                const bool quit = quitRequested;
                closeRequested = quitRequested = false;
                removeQuitGuard();
                box->deleteLater();
                if (quit)
                    QTimer::singleShot(0, QCoreApplication::instance(), [] { QCoreApplication::quit(); });
                else
                    close();
            });
            box->QDialog::open();
        } else {
            removeQuitGuard();
        }
        updateButtons();
    }
    void postUnknown(const QString &fresh = {}) {
        completeAction(historicalReceipt
            + "\n\nОтзыв был подтверждён отчётом завершившейся команды, "
              "но новое наблюдение не подтвердило сохранение отказа." + fresh,
            "Исторический отзыв подтверждён; текущее состояние неизвестно или изменилось.");
    }
    void postRetryUnknown(const QString &fresh = {}) {
        completeAction(historicalReceipt
            + "\n\nРазрешение повторного запроса подтверждено завершившейся командой, "
              "но новое наблюдение не подтвердило сохранение этой возможности." + fresh,
            "Исторический результат подтверждён; текущее состояние неизвестно или изменилось. "
            "Эта команда не выдавала доступа.");
    }
    void postGrantUnknown(const QString &fresh = {}) {
        completeAction(historicalReceipt
            + "\n\nПостоянная выдача подтверждена отчётом завершившейся команды, "
              "но новое наблюдение не подтвердило сохранение выдачи." + fresh,
            "Историческая выдача подтверждена; текущее сохранённое решение неизвестно или изменилось. "
            "Фактический доступ и запуск не проверялись.");
    }
    void postReaffirmUnknown(const QString &fresh = {}) {
        completeAction(historicalReceipt
            + "\n\nСоздание ревизии подтверждено отчётом завершившейся команды, "
              "но новое наблюдение не подтвердило сохранение отказа и действительной ревизии." + fresh,
            "Исторический результат подтверждён; текущее решение или ревизия неизвестны или изменились. "
            "Эта команда не выдавала право и не разрешала повтор запроса.");
    }
    void postOptionalUnknown(const QString &fresh = {}) {
        completeAction(historicalReceipt
            + "\n\nУменьшение необязательного права подтверждено отчётом завершившейся команды, "
              "но новое наблюдение не подтвердило отсутствие обоих маркеров." + fresh,
            "Историческое уменьшение подтверждено; текущие маркеры неизвестны или изменились. "
            "Постоянный запрет или прекращение уже использованного доступа не устанавливались.");
    }
    void postReadFailed(Request completed) {
        if (completed == Request::PostOptionalReview)
            postOptionalUnknown();
        else if (completed == Request::PostReaffirmReview)
            postReaffirmUnknown();
        else if (completed == Request::PostGrantReview)
            postGrantUnknown();
        else if (completed == Request::PostRetryReview)
            postRetryUnknown();
        else
            postUnknown();
    }
    void cancelConfirmation() {
        if (!confirmation)
            return;
        auto *box = confirmation;
        confirmation = nullptr;
        ++generation;
        disconnect(box, nullptr, this, nullptr);
        box->reject();
        box->deleteLater();
        clearEligibility();
        detail->clear();
        detailStatus->setText(isOptionalLane(request)
            ? "Отзыв необязательного права не начат. Для нового действия заново проверьте слот."
            : isReaffirmLane(request)
            ? "Создание ревизии не начато. Для нового действия заново проверьте слот."
            : isGrantLane(request)
            ? "Постоянная выдача не начата. Для нового действия заново проверьте слот."
            : isRetryLane(request)
            ? "Команда разрешения повторного запроса не начата. Для нового действия заново проверьте слот."
            : "Отзыв не начат. Для нового действия заново проверьте слот.");
        updateButtons();
    }
    void confirmReduction(const Target &target, const Review &value) {
        if (job || confirmation || !sameTarget(target) || !value.stateSha
            || !Ops::isSha(*value.stateSha) || value.savedDecision == "denied") {
            clearEligibility();
            updateButtons();
            return;
        }
        const auto token = ++generation;
        auto *box = confirmation = new QMessageBox(QMessageBox::Warning,
            "Запретить одно обязательное право?",
            reviewText(target, value)
                + "\n\nЯвный отказ относится к каноническому профилю текущей учётной записи "
                  "и точной сборке. Он может заблокировать будущий запуск с поддерживающим "
                  "встроенным runtime, в том числе при предварительном согласии администратора. "
                  "Обычный или переносимый запуск той же сборки может читать эти маркеры, "
                  "если использует тот же профиль. Старый runtime может не соблюдать этот запрет."
                  "\n\nУже работающие приложения и открытые дескрипторы не останавливаются; "
                  "записи порталов, доверие издателю, root-политика и установка не меняются."
                  "\n\nВ существующем защищённом корне состояния может быть создан отсутствующий "
                  "точный каталог сборки и/или файл блокировки выбора. При ошибке могут остаться "
                  "пустой каталог, блокировка или частично изменённые маркеры; прежнее состояние "
                  "не восстанавливается автоматически.",
            QMessageBox::Cancel, this);
        box->setTextFormat(Qt::PlainText);
        auto *deny = box->addButton("Запретить это обязательное право", QMessageBox::DestructiveRole);
        box->setDefaultButton(QMessageBox::Cancel);
        box->setEscapeButton(QMessageBox::Cancel);
        connect(box, &QMessageBox::finished, this, [this, box, deny, token, target, value] {
            if (confirmation != box)
                return;
            confirmation = nullptr;
            const bool accepted = generation == token && box->clickedButton() == deny
                && sameTarget(target) && !job;
            disconnect(box, nullptr, this, nullptr);
            box->deleteLater();
            if (!accepted) {
                ++generation;
                clearEligibility();
                detail->clear();
                detailStatus->setText("Отзыв не начат. Для нового действия заново проверьте слот.");
                updateButtons();
                return;
            }
            // Freeze the typed review, consume its token in exactly one
            // invocation. No cached earlier inspection remains actionable.
            start(Request::Revoke, target.id, target, value);
        });
        updateButtons();
        box->QDialog::open();
    }
    void confirmRetry(const Target &target, const RetryReview &value) {
        if (job || confirmation || !sameTarget(target) || request != Request::RetryReview
            || value.status != "observed" || value.savedDecision != "denied"
            || value.profileStatus != "existing" || value.revisionStatus != "valid"
            || value.localTrust != "trusted"
            || (value.promptLockStatus != "existing" && value.promptLockStatus != "absent")
            || !value.retryStateSha || !Ops::isSha(*value.retryStateSha)
            || value.preapprovedByRule != target.preapproved || value.reason) {
            clearEligibility();
            updateButtons();
            return;
        }
        const auto token = ++generation;
        auto *box = confirmation = new QMessageBox(QMessageBox::Warning,
            "Разрешить повторный запрос одного обязательного права?",
            retryReviewText(target, value)
                + "\n\nСохранённый явный отказ остаётся. Разрешается снова запросить только "
                  "выбранное право при будущем подходящем интерактивном открытии с поддерживающим runtime, "
                  "даже если право входит в перечень предварительного согласия администратора. "
                  "Доступ не выдаётся, приложение и диалог сейчас не запускаются. "
                  "Появление уведомления не гарантируется: другие права и условия запуска "
                  "проверяются независимо. Старый runtime может по-прежнему видеть запрет. "
                  "Обычный или переносимый запуск той же сборки может читать те же маркеры, "
                  "если использует тот же профиль."
                  "\n\nВ существующем профиле может быть создан только отсутствующий точный "
                  "файл блокировки диалога; обновится служебная ревизия и может появиться "
                  "отметка нового запроса. При ошибке возможны частичные изменения без автоматического "
                  "отката. Другие права, доверие, root-политика, установка, порталы и работающие "
                  "процессы не изменяются.",
            QMessageBox::Cancel, this);
        box->setTextFormat(Qt::PlainText);
        auto *retry = box->addButton("Разрешить повторный запрос этого обязательного права",
                                     QMessageBox::AcceptRole);
        box->setDefaultButton(QMessageBox::Cancel);
        box->setEscapeButton(QMessageBox::Cancel);
        connect(box, &QMessageBox::finished, this, [this, box, retry, token, target, value] {
            if (confirmation != box)
                return;
            confirmation = nullptr;
            const bool accepted = generation == token && box->clickedButton() == retry
                && sameTarget(target) && !job && request == Request::RetryReview;
            disconnect(box, nullptr, this, nullptr);
            box->deleteLater();
            if (!accepted) {
                ++generation;
                clearEligibility();
                detail->clear();
                detailStatus->setText("Команда разрешения повторного запроса не начата. "
                                      "Для нового действия заново проверьте слот.");
                updateButtons();
                return;
            }
            // The positive retry token is separate from the reduction
            // token and only this explicit confirmation starts the writer.
            start(Request::Retry, target.id, target, {}, value);
        });
        updateButtons();
        box->QDialog::open();
    }

    void confirmGrant(const Target &target, const GrantReview &value) {
        if (job || confirmation || !sameTarget(target) || request != Request::GrantReview
            || value.status != "observed" || value.savedDecision != "denied"
            || value.profileStatus != "existing" || value.revisionStatus != "valid"
            || value.localTrust != "trusted"
            || (value.promptLockStatus != "existing" && value.promptLockStatus != "absent")
            || !value.grantStateSha || !Ops::isSha(*value.grantStateSha)
            || value.preapprovedByRule != target.preapproved || value.reason || value.scopeRisk.isEmpty()) {
            clearEligibility();
            updateButtons();
            return;
        }
        const auto token = ++generation;
        auto *box = confirmation = new QMessageBox(QMessageBox::Warning,
            "Постоянно выдать одно обязательное право?",
            grantReviewText(target, value)
                + "\n\nВНИМАНИЕ: это постоянное сохранённое разрешение, а не разрешение на один запуск, "
                  "повтор запроса или предварительное согласие администратора. "
                  "Вы подтверждаете замену текущего сохранённого отказа выдачей выбранного права; "
                  "маркер принятого решения сохраняется, отметка повтора отсутствует. "
                  "Сохранённое право действует для будущих запусков этой точной сборки "
                  "в этом профиле до явного отзыва. Оно не переносится на другой SHA-256."
                  "\n\nОбычный или переносимый запуск той же сборки, использующий тот же профиль, "
                  "а также старый runtime могут учитывать эту выдачу. Это НЕ ограничение только системным слотом. "
                  "Приложение и уведомление сейчас не запускаются, работающие процессы не останавливаются. "
                  "Доступность ресурса, прочие разрешения и конфликты (например, X11 и сеть) "
                  "проверяются независимо при запуске; выдача не подтверждает готовность или фактический доступ."
                  "\n\nВ существующем профиле может быть создан только отсутствующий точный файл "
                  "блокировки диалога, обновится служебная ревизия решения и может появиться "
                  "маркер выдачи. Даже при ошибке выданное право МОЖЕТ уже учитываться: "
                  "не считайте, что прежний отказ сохранился. Нет автоматического отката, повтора или отзыва. "
                  "Другие права, доверие, root-политика, установка и порталы не меняются.",
            QMessageBox::Cancel, this);
        box->setTextFormat(Qt::PlainText);
        auto *grant = box->addButton("Сохранить постоянную выдачу этого обязательного права",
                                     QMessageBox::DestructiveRole);
        box->setDefaultButton(QMessageBox::Cancel);
        box->setEscapeButton(QMessageBox::Cancel);
        connect(box, &QMessageBox::finished, this, [this, box, grant, token, target, value] {
            if (confirmation != box)
                return;
            confirmation = nullptr;
            const bool accepted = generation == token && box->clickedButton() == grant
                && sameTarget(target) && !job && request == Request::GrantReview;
            disconnect(box, nullptr, this, nullptr);
            box->deleteLater();
            if (!accepted) {
                ++generation;
                clearEligibility();
                detail->clear();
                detailStatus->setText("Постоянная выдача не начата. "
                                      "Для нового действия заново проверьте слот.");
                updateButtons();
                return;
            }
            // The literal acknowledgement and the distinct grant token
            // originate only from this explicit persistent-warning modal.
            start(Request::Grant, target.id, target, {}, {}, value);
        });
        updateButtons();
        box->QDialog::open();
    }

    void confirmReaffirm(const Target &target, const ReaffirmReview &value) {
        if (job || confirmation || !sameTarget(target) || request != Request::ReaffirmReview
            || value.status != "observed" || value.savedDecision != "denied"
            || value.profileStatus != "existing" || value.choicesLockStatus != "existing"
            || value.revisionStatus != "missing" || value.localTrust != "not_checked_for_reaffirm"
            || (value.promptLockStatus != "existing" && value.promptLockStatus != "absent")
            || !value.reaffirmStateSha || !Ops::isSha(*value.reaffirmStateSha)
            || value.preapprovedByRule != target.preapproved || value.reason) {
            clearEligibility();
            updateButtons();
            return;
        }
        const auto token = ++generation;
        auto *box = confirmation = new QMessageBox(QMessageBox::Warning,
            "Создать отсутствующую ревизию сохранённого отказа?",
            reaffirmReviewText(target, value)
                + "\n\nСоздаётся только отсутствующая служебная ревизия уже существующего явного отказа. "
                  "Маркеры права не меняются: отметка принятого отказа сохраняется, "
                  "маркеры выдачи и повторного запроса отсутствуют. Не создаются профиль, "
                  "блокировки выбора или диалога и записи доверия. Действительная или повреждённая "
                  "ревизия не заменяется и не ремонтируется."
                  "\n\nПодпись точной системной сборки проверяется, но локальное доверие издателю "
                  "не проверяется и не меняется. Эта операция не выдаёт доступ, не разрешает повтор "
                  "запроса, не запускает приложение или уведомление, не останавливает процессы, "
                  "не меняет root-политику, права порталов или установку. Для любой будущей выдачи "
                  "или разрешения повторного запроса нужны новая независимая строгая проверка "
                  "доверенного подписанта и отдельное явное решение."
                  "\n\nПри ошибке ревизия или служебный файл подготовки могут уже существовать. "
                  "Отката, удаления или автоматического повтора нет. Команда не изменяет маркеры права, "
                  "но внешние изменения возможны; неизвестный результат не доказывает сохранение отказа.",
            QMessageBox::Cancel, this);
        box->setTextFormat(Qt::PlainText);
        auto *reaffirm = box->addButton("Создать ревизию, сохранив отказ", QMessageBox::AcceptRole);
        box->setDefaultButton(QMessageBox::Cancel);
        box->setEscapeButton(QMessageBox::Cancel);
        connect(box, &QMessageBox::finished, this, [this, box, reaffirm, token, target, value] {
            if (confirmation != box)
                return;
            confirmation = nullptr;
            const bool accepted = generation == token && box->clickedButton() == reaffirm
                && sameTarget(target) && !job && request == Request::ReaffirmReview;
            disconnect(box, nullptr, this, nullptr);
            box->deleteLater();
            if (!accepted) {
                ++generation;
                clearEligibility();
                detail->clear();
                detailStatus->setText("Создание ревизии не начато. "
                                      "Для нового действия заново проверьте слот.");
                updateButtons();
                return;
            }
            // Never reuse a positive or reduction token. This explicit
            // modal accepts only the distinct missing-revision review.
            start(Request::Reaffirm, target.id, target, {}, {}, {}, value);
        });
        updateButtons();
        box->QDialog::open();
    }

    void confirmOptional(const Target &target, const OptionalReview &value) {
        if (job || confirmation || !sameOptionalTarget(target) || request != Request::OptionalReview
            || target.preapproved || value.status != "observed"
            || value.canonicalRuleConfirmed != true || value.revocable != true
            || value.profileStatus != "existing" || value.choicesLockStatus != "existing"
            || (value.savedDecision != "granted" && value.savedDecision != "disabled")
            || (value.requestMarkerStatus != "present" && value.requestMarkerStatus != "absent")
            || (value.savedDecision != "granted" && value.requestMarkerStatus != "present")
            || value.localTrust != "not_checked_for_reduction"
            || !value.optionalStateSha || !Ops::isSha(*value.optionalStateSha) || value.reason) {
            clearEligibility();
            updateButtons();
            return;
        }
        const bool requestMarker = value.requestMarkerStatus == "present";
        const bool savedGrant = value.savedDecision == "granted";
        const QString action = requestMarker && savedGrant ? "Отменить отметку запроса и снять выдачу"
            : requestMarker ? "Отменить отметку запроса" : "Снять выдачу";
        const auto token = ++generation;
        auto *box = confirmation = new QMessageBox(QMessageBox::Warning,
            "Уменьшить доступ по одному необязательному праву?",
            optionalReviewText(target, value)
                + "\n\nБудет выполнено: " + action + "."
                  "\nЭто относится только к точной сборке и текущему каноническому профилю. "
                  "Сначала отменяется наблюдавшаяся служебная отметка, затем снимается наблюдавшаяся "
                  "сохранённая выдача (если они есть). Отмена отметки может прервать ещё не использованный "
                  "явный запрос поддерживающего runtime, но не обещает закрытия уже показанного диалога."
                  "\n\nЭто не постоянный запрет: пользователь сможет отдельно запросить это optional-право позднее. "
                  "Будущие обычные или переносимые запуски той же сборки в том же профиле могут учитывать "
                  "снятие выдачи, старый runtime может не учитывать отмену запроса. Уже запущенные процессы, "
                  "использованное одноразовое согласие и открытые дескрипторы не отзываются немедленно."
                  "\n\nОперация не создаёт профиль, блокировки или решения по обязательным правам, не меняет "
                  "доверие, root-политику, данные, портальные записи или установку. "
                  "При ошибке один маркер мог быть снят, а другой нет. Прежнее состояние не считается "
                  "сохранённым; нет автоматического повтора, восстановления выдачи или остановки приложения.",
            QMessageBox::Cancel, this);
        box->setTextFormat(Qt::PlainText);
        auto *remove = box->addButton(action, QMessageBox::DestructiveRole);
        box->setDefaultButton(QMessageBox::Cancel);
        box->setEscapeButton(QMessageBox::Cancel);
        connect(box, &QMessageBox::finished, this, [this, box, remove, token, target, value] {
            if (confirmation != box)
                return;
            confirmation = nullptr;
            const bool accepted = generation == token && box->clickedButton() == remove
                && sameOptionalTarget(target) && !job && request == Request::OptionalReview;
            disconnect(box, nullptr, this, nullptr);
            box->deleteLater();
            if (!accepted) {
                ++generation;
                clearEligibility();
                detail->clear();
                detailStatus->setText("Отзыв необязательного права не начат. "
                                      "Для нового действия заново проверьте слот.");
                updateButtons();
                return;
            }
            // Use only the distinct optional comparison token, once.
            start(Request::OptionalRevoke, target.id, target, {}, {}, {}, {}, value);
        });
        updateButtons();
        box->QDialog::open();
    }

    void handleRetryResult(Request next, const Target &target,
                           const std::optional<RetryReview> &accepted,
                           bool usable, int exit, const QByteArray &wire) {
        if (next == Request::Retry) {
            const auto result = usable && accepted
                ? Ops::systemPermissionRetry(wire, target, *accepted) : std::nullopt;
            if (result && result->status == "confirmed" && exit == 0) {
                historicalReceipt = retryReceiptText(target, *result)
                    + "\n\nКоманда подтвердила долговечную отметку возможности повторного запроса. "
                      "Сохранённый отказ остаётся; доступ не выдан.";
                detail->setPlainText(historicalReceipt);
                start(Request::PostRetryReview, target.id, target);
            } else if (result && result->status != "confirmed" && exit == 1) {
                completeAction(retryReceiptText(target, *result)
                    + "\n\nДаже если попытки создания отметки не было, ревизия или блокировка "
                      "могли измениться. Текущее состояние не подтверждено; отката или повтора нет.",
                    "Разрешение повторного запроса не подтверждено. Текущее состояние неизвестно. "
                    "Автоматического повтора нет.");
            } else {
                completeAction(targetText(target)
                    + "\n\nНет пригодного отчёта об операции. Отметка повторного запроса, "
                      "ревизия или состояние блокировки могли измениться.",
                    "Результат разрешения повторного запроса неизвестен. Автоматического повтора нет.");
            }
            return;
        }
        // Both reads use the same strict positive-review schema; a normal
        // nonzero exit is meaningful for a *known blocked* observation.
        const auto value = usable ? Ops::systemPermissionRetryReview(wire, target) : std::nullopt;
        const bool observed = value && value->status == "observed" && exit == 0;
        const bool nonAction = value && value->status != "observed" && exit == 1;
        if (next == Request::PostRetryReview) {
            // A correctly armed retry is no longer Denied, so the exact
            // positive CLI review should be blocked, with a known pending
            // state and no new positive token. This is an informational
            // confirmation of pending, NOT a failed writer or a grant.
            if (nonAction && value->status == "blocked" && value->savedDecision == "retry_pending"
                && value->profileStatus == "existing" && value->revisionStatus == "valid"
                && value->promptLockStatus == "existing" && value->localTrust == "trusted"
                && value->preapprovedByRule == target.preapproved
                && value->reason == QString("canonical_retry_denial_required")
                && !value->retryStateSha && selectedId() == target.id) {
                completeAction(historicalReceipt + "\n\nНовое наблюдение:\n" + retryReviewText(target, *value),
                    "Отметка повторного запроса подтверждена; в новом наблюдении новое согласие "
                    "разрешено запросить. Доступ не выдан и появление диалога не гарантировано. "
                    "Состояние может измениться после наблюдения.");
            } else {
                // Never open a modal here, even if the post-read supplies
                // a fresh valid token for a now-denied state. It is discarded.
                postRetryUnknown((observed || nonAction)
                    ? "\n\nНовое наблюдение:\n" + retryReviewText(target, *value) : QString());
            }
            return;
        }
        if (next != Request::RetryReview)
            return;
        if (observed && sameTarget(target)) {
            detail->setPlainText(retryReviewText(target, *value));
            confirmRetry(target, *value);
        } else {
            clearEligibility();
            QString text = nonAction ? retryReviewText(target, *value) : targetText(target);
            if (nonAction && value->status == "blocked" && value->savedDecision == "denied"
                && value->revisionStatus == "missing" && value->profileStatus == "existing"
                && value->localTrust == "trusted" && value->reason == QString("canonical_retry_revision_unverified")) {
                text += "\n\nИсторический отказ не имеет служебной ревизии. Заново проверьте текущий "
                        "слот, выберите то же право и отдельно нажмите «Проверить ревизию прежнего отказа…». "
                        "Создание отсутствующей ревизии оставляет отказ и не выдаёт право; нужно "
                        "своё явное подтверждение. После этого отдельно запросите свежую проверку "
                        "нужного действия. Окно ничего не запускает автоматически.";
            } else if (nonAction && value->revisionStatus == "unknown") {
                text += "\n\nРевизия неизвестна или повреждена. Не изменяйте и не удаляйте "
                        "служебные записи вручную. Новая условная операция не начата; "
                        "текущее решение не утверждается.";
            }
            detail->setPlainText(text);
            if (nonAction && value->status == "blocked" && value->savedDecision == "retry_pending"
                && value->revisionStatus == "valid" && value->localTrust == "trusted"
                && value->reason == QString("canonical_retry_denial_required")) {
                detailStatus->setText("В свежем наблюдении возможность повторного запроса уже сохранена. "
                                      "Новая запись не начата; для следующего действия заново проверьте слот.");
            } else {
                detailStatus->setText("Пригодное наблюдение для разрешения повторного запроса не получено. "
                                      "Операция не начата; для нового действия заново проверьте слот и право.");
            }
        }
    }

    void handleGrantResult(Request next, const Target &target,
                           const std::optional<GrantReview> &accepted,
                           bool usable, int exit, const QByteArray &wire) {
        if (next == Request::Grant) {
            const auto result = usable && accepted
                ? Ops::systemPermissionGrant(wire, target, *accepted) : std::nullopt;
            if (accepted && result && result->scopeRisk == accepted->scopeRisk
                && result->status == "confirmed" && exit == 0) {
                historicalReceipt = grantReceiptText(target, *result)
                    + "\n\nКоманда подтвердила долговечную сохранённую выдачу. "
                      "Фактический доступ, ресурсы и запуск не проверялись.";
                detail->setPlainText(historicalReceipt);
                start(Request::PostGrantReview, target.id, target);
            } else if (accepted && result && result->scopeRisk == accepted->scopeRisk
                       && result->status != "confirmed" && exit == 1) {
                completeAction(grantReceiptText(target, *result)
                    + "\n\nДаже при ошибке выданное право может уже учитываться. "
                      "Ревизия или блокировка могли измениться и без попытки создания маркера выдачи. "
                      "Не считайте прежний отказ сохранённым. Текущее состояние неизвестно; "
                      "проверьте слот вручную и при необходимости отдельно запросите отзыв.",
                    "Постоянная выдача не подтверждена; право уже может быть выдано. "
                    "Автоматического повтора, отката или отзыва нет.");
            } else {
                completeAction(targetText(target)
                    + "\n\nНет пригодного отчёта об операции. Право может уже быть выдано; "
                      "ревизия или блокировка также могли измениться. Не считайте прежний отказ "
                      "сохранённым. Проверьте точный слот вручную.",
                    "Результат постоянной выдачи неизвестен. Автоматического повтора, отката или отзыва нет.");
            }
            return;
        }
        const auto value = usable ? Ops::systemPermissionGrantReview(wire, target) : std::nullopt;
        const bool observed = value && value->status == "observed" && exit == 0;
        const bool nonAction = value && value->status != "observed" && exit == 1;
        if (next == Request::PostGrantReview) {
            // A positive review of a now-Granted scope correctly returns
            // blocked/nonzero, with a known saved grant and no token. A
            // post-read is never a fresh mutation opportunity. The parser
            // requires the same exact target's fixed risk in every reply.
            if (nonAction && value->status == "blocked" && value->savedDecision == "granted"
                && value->profileStatus == "existing" && value->revisionStatus == "valid"
                && value->promptLockStatus == "existing" && value->localTrust == "trusted"
                && value->preapprovedByRule == target.preapproved
                && value->reason == QString("canonical_grant_denial_required")
                && !value->grantStateSha && selectedId() == target.id) {
                completeAction(historicalReceipt + "\n\nНовое наблюдение:\n" + grantReviewText(target, *value),
                    "Долговечная постоянная выдача подтверждена; в новом наблюдении право выдано "
                    "как сохранённое решение. Фактический доступ и готовность к запуску не проверялись. "
                    "Состояние может измениться после наблюдения.");
            } else {
                // Any new token from a now-Denied post-read is discarded.
                postGrantUnknown((observed || nonAction)
                    ? "\n\nНовое наблюдение:\n" + grantReviewText(target, *value) : QString());
            }
            return;
        }
        if (next != Request::GrantReview)
            return;
        if (observed && sameTarget(target)) {
            detail->setPlainText(grantReviewText(target, *value));
            confirmGrant(target, *value);
        } else {
            clearEligibility();
            QString text = nonAction ? grantReviewText(target, *value) : targetText(target);
            if (nonAction && value->status == "blocked" && value->savedDecision == "denied"
                && value->revisionStatus == "missing" && value->profileStatus == "existing"
                && value->localTrust == "trusted" && value->reason == QString("canonical_grant_revision_unverified")) {
                text += "\n\nИсторический отказ не имеет служебной ревизии. Заново проверьте текущий "
                        "слот, выберите то же право и отдельно нажмите «Проверить ревизию прежнего отказа…». "
                        "Создание отсутствующей ревизии оставляет отказ и не выдаёт право; нужно "
                        "своё явное подтверждение. После этого отдельно запросите свежую проверку "
                        "нужного действия. Окно ничего не запускает автоматически.";
            } else if (nonAction && value->revisionStatus == "unknown") {
                text += "\n\nРевизия неизвестна или повреждена. Не изменяйте и не удаляйте "
                        "служебные записи вручную. Новая условная операция не начата; "
                        "текущее решение не утверждается.";
            }
            detail->setPlainText(text);
            if (nonAction && value->status == "blocked" && value->savedDecision == "granted"
                && value->revisionStatus == "valid" && value->localTrust == "trusted"
                && value->reason == QString("canonical_grant_denial_required")) {
                detailStatus->setText("В свежем наблюдении право уже выдано как сохранённое решение. "
                                      "Новая выдача не начата; запуск и фактический доступ не проверялись.");
            } else {
                detailStatus->setText("Пригодное наблюдение для постоянной выдачи не получено. "
                                      "Операция не начата; для нового действия заново проверьте слот и право.");
            }
        }
    }

    void handleReaffirmResult(Request next, const Target &target,
                              const std::optional<ReaffirmReview> &accepted,
                              bool usable, int exit, const QByteArray &wire) {
        if (next == Request::Reaffirm) {
            const auto result = usable && accepted
                ? Ops::systemPermissionReaffirm(wire, target, *accepted) : std::nullopt;
            if (result && result->status == "confirmed" && exit == 0) {
                historicalReceipt = reaffirmReceiptText(target, *result)
                    + "\n\nКоманда подтвердила создание долговечной ревизии прежнего отказа. "
                      "Маркеры права этой командой не менялись; доступ не выдавался.";
                detail->setPlainText(historicalReceipt);
                start(Request::PostReaffirmReview, target.id, target);
            } else if (result && result->status != "confirmed" && exit == 1) {
                completeAction(reaffirmReceiptText(target, *result)
                    + "\n\nПри неподтверждённой инициализации ревизия или служебный файл "
                      "подготовки могут уже существовать. Не удаляйте записи вручную. "
                      "Команда не пыталась менять маркеры права, но внешние изменения возможны; "
                      "текущее состояние не подтверждено. Проверьте точный слот вручную.",
                    "Создание ревизии не подтверждено. Текущее состояние неизвестно. "
                    "Автоматического повтора, отката или выдачи права нет.");
            } else {
                completeAction(targetText(target)
                    + "\n\nНет пригодного отчёта. Ревизия или служебный файл подготовки "
                      "могли появиться. Текущие маркеры и решение не подтверждены. "
                      "Проверьте слот вручную; не удаляйте записи и не повторяйте команду автоматически.",
                    "Результат создания ревизии неизвестен. Автоматического повтора или выдачи права нет.");
            }
            return;
        }
        const auto value = usable ? Ops::systemPermissionReaffirmReview(wire, target) : std::nullopt;
        const bool observed = value && value->status == "observed" && exit == 0;
        const bool nonAction = value && value->status != "observed" && exit == 1;
        if (next == Request::PostReaffirmReview) {
            // Denied+Valid is correctly blocked for Missing-only
            // initialization. The post-read is purely informational, even
            // if an external change would now permit another review token.
            if (nonAction && value->status == "blocked" && value->savedDecision == "denied"
                && value->profileStatus == "existing" && value->choicesLockStatus == "existing"
                && value->revisionStatus == "valid"
                && (value->promptLockStatus == "existing" || value->promptLockStatus == "absent")
                && value->localTrust == "not_checked_for_reaffirm"
                && value->preapprovedByRule == target.preapproved
                && value->reason == QString("canonical_reaffirm_revision_present")
                && !value->reaffirmStateSha && selectedId() == target.id) {
                completeAction(historicalReceipt + "\n\nНовое наблюдение:\n" + reaffirmReviewText(target, *value),
                    "Создание ревизии подтверждено; в новом наблюдении сохранён явный отказ "
                    "и действительная ревизия. Доступ не выдан, повтор запроса не разрешён. "
                    "Локальное доверие и запуск не проверялись. Состояние может измениться.");
            } else {
                postReaffirmUnknown((observed || nonAction)
                    ? "\n\nНовое наблюдение:\n" + reaffirmReviewText(target, *value) : QString());
            }
            return;
        }
        if (next != Request::ReaffirmReview)
            return;
        if (observed && sameTarget(target)) {
            detail->setPlainText(reaffirmReviewText(target, *value));
            confirmReaffirm(target, *value);
        } else {
            clearEligibility();
            QString text = nonAction ? reaffirmReviewText(target, *value) : targetText(target);
            if (nonAction && value->status == "blocked" && value->savedDecision == "denied"
                && value->revisionStatus == "valid"
                && value->reason == QString("canonical_reaffirm_revision_present")) {
                detailStatus->setText("В свежем наблюдении явный отказ уже имеет действительную ревизию. "
                                      "Новая запись не начата; доступ не выдан. "
                                      "Для любого нового действия заново проверьте слот.");
            } else {
                if (nonAction && value->revisionStatus == "unknown") {
                    text += "\n\nРевизия неизвестна или повреждена. Не изменяйте и не удаляйте "
                            "служебные записи вручную. Неопределённость не является отсутствием.";
                }
                detailStatus->setText("Пригодное наблюдение для создания отсутствующей ревизии не получено. "
                                      "Операция не начата; для нового действия заново проверьте слот и право.");
            }
            detail->setPlainText(text);
        }
    }

    void handleOptionalResult(Request next, const Target &target,
                              const std::optional<OptionalReview> &accepted,
                              bool usable, int exit, const QByteArray &wire) {
        if (next == Request::OptionalRevoke) {
            const auto result = usable && accepted
                ? Ops::systemOptionalPermissionRevoke(wire, target, *accepted) : std::nullopt;
            if (result && result->status == "confirmed" && exit == 0) {
                historicalReceipt = optionalReceiptText(target, *result)
                    + "\n\nКоманда подтвердила долговечное снятие наблюдавшихся маркеров "
                      "этого необязательного права. Постоянный запрет не установлен, "
                      "работающие процессы не останавливались.";
                detail->setPlainText(historicalReceipt);
                start(Request::PostOptionalReview, target.id, target);
            } else if (result && result->status != "confirmed" && exit == 1) {
                completeAction(optionalReceiptText(target, *result)
                    + "\n\nПопытка не равна подтверждению удаления. Служебная отметка или выдача "
                      "могли быть сняты частично; текущее состояние не подтверждено. "
                      "Проверьте точный слот заново.",
                    "Уменьшение необязательного права не подтверждено. Автоматического повтора, "
                    "восстановления выдачи, отката или остановки процессов нет.");
            } else {
                completeAction(optionalTargetText(target)
                    + "\n\nНет пригодного отчёта. Один или оба маркера могли измениться. "
                      "Доступ или его отсутствие сейчас не подтверждены. Проверьте слот вручную.",
                    "Результат отзыва необязательного права неизвестен. Автоматического повтора или отката нет.");
            }
            return;
        }
        const auto value = usable ? Ops::systemOptionalPermissionReview(wire, target) : std::nullopt;
        const bool observed = value && value->status == "observed" && exit == 0;
        const bool nonAction = value && value->status != "observed" && exit == 1;
        if (next == Request::PostOptionalReview) {
            // Only the exact fresh point observation can confirm both local
            // markers absent. A now-missing profile may have been removed
            // externally; this is not proof of profile continuity. No
            // post-read can start a new writer, even if it returns a token.
            if (observed && value->canonicalRuleConfirmed == true
                && value->savedDecision == "disabled" && value->requestMarkerStatus == "absent"
                && value->revocable == false && !value->optionalStateSha
                && selectedId() == target.id) {
                QString fresh = "\n\nНовое наблюдение:\n" + optionalReviewText(target, *value);
                if (value->profileStatus == "absent") {
                    fresh += "\nПрофиль отсутствовал при этом новом наблюдении; это не доказывает "
                             "непрерывность состояния профиля и может быть внешним изменением.";
                }
                completeAction(historicalReceipt + fresh,
                    "Историческое уменьшение подтверждено; в новом наблюдении оба маркера отсутствуют. "
                    "Это не постоянный запрет и не подтверждение прекращения уже использованного доступа. "
                    "Состояние может измениться после наблюдения.");
            } else {
                postOptionalUnknown((observed || nonAction)
                    ? "\n\nНовое наблюдение:\n" + optionalReviewText(target, *value) : QString());
            }
            return;
        }
        if (next != Request::OptionalReview)
            return;
        if (observed && sameOptionalTarget(target)) {
            detail->setPlainText(optionalReviewText(target, *value));
            if (value->revocable == true) {
                confirmOptional(target, *value);
            } else {
                clearEligibility();
                detailStatus->setText("В свежем наблюдении сохранённая выдача не установлена и отметка запроса отсутствует. "
                                      "Отзыв не начат; это не постоянный запрет и не проверка действующего доступа. "
                                      "Для нового действия заново проверьте слот.");
            }
        } else {
            clearEligibility();
            detail->setPlainText(nonAction ? optionalReviewText(target, *value) : optionalTargetText(target));
            detailStatus->setText("Текущее необязательное право не подтверждено. Отзыв не начат; "
                                  "для нового действия заново проверьте слот и право.");
        }
    }

    void handleResult(Request next, const QString &id, const std::optional<Target> &target,
                      const std::optional<Review> &accepted,
                      const std::optional<RetryReview> &acceptedRetry,
                      const std::optional<GrantReview> &acceptedGrant,
                      const std::optional<ReaffirmReview> &acceptedReaffirm,
                      const std::optional<OptionalReview> &acceptedOptional, bool usable, int exit,
                      const QByteArray &wire) {
        if (next == Request::List) {
            if (!usable)
                return;
            const auto list = Ops::systemSlots(wire);
            if (list && (list->status == "unknown" ? exit != 0 : exit == 0))
                render(*list);
            else {
                clearList();
                status->setText("Список недоступен: ответ некорректен или несовместим.");
                detailStatus->setText("Это не пустой список. Обновите вручную.");
            }
            return;
        }
        if (next == Request::Inspect) {
            if (!usable)
                return;
            const auto value = selectedId() == id ? Ops::systemInspect(wire, id) : std::nullopt;
            if (value && (value->status == "observed" ? exit == 0 : exit != 0)) {
                detail->setPlainText(inspectText(*value));
                offerPermissionActions(*value);
                detailStatus->setText(value->status == "observed"
                    ? (eligible.isEmpty() && optionalEligible.isEmpty()
                        ? "Проверенный снимок; запуск не подтверждён."
                        : "Выберите одно право в соответствующей строке и отдельное действие проверки. Запуск не подтверждён.")
                    : "Сведения о слоте не подтверждены. Повторите чтение вручную.");
            } else {
                clearEligibility();
                detail->clear();
                detailStatus->setText("Ответ некорректен, недоступен или уже не соответствует выбору. "
                                      "Наблюдение отброшено; повторите вручную.");
            }
            return;
        }
        if (!target)
            return; // Every required-right request has an exact target.
        if (isOptionalLane(next)) {
            handleOptionalResult(next, *target, acceptedOptional, usable, exit, wire);
            return;
        }
        if (isReaffirmLane(next)) {
            handleReaffirmResult(next, *target, acceptedReaffirm, usable, exit, wire);
            return;
        }
        if (isGrantLane(next)) {
            handleGrantResult(next, *target, acceptedGrant, usable, exit, wire);
            return;
        }
        if (isRetryLane(next)) {
            handleRetryResult(next, *target, acceptedRetry, usable, exit, wire);
            return;
        }
        if (next == Request::Revoke) {
            const auto result = usable && accepted
                ? Ops::systemPermissionRevoke(wire, *target, *accepted) : std::nullopt;
            if (result && result->status == "confirmed" && exit == 0) {
                historicalReceipt = receiptText(*target, *result)
                    + "\n\nКоманда подтвердила долговечный явный отказ.";
                detail->setPlainText(historicalReceipt);
                start(Request::PostReview, target->id, *target);
            } else if (result && result->status != "confirmed" && exit != 0) {
                completeAction(receiptText(*target, *result)
                    + "\n\nДаже если изменение маркера не начато, подготовка каталога/блокировки "
                      "могла произойти. Нет утверждения об изменении или неизменности текущего права.",
                    "Отзыв не подтверждён. Текущее состояние неизвестно. Автоматического повтора нет.");
            } else {
                completeAction(targetText(*target)
                    + "\n\nНет пригодного отчёта об отзыве. Право или состояние профиля могли измениться.",
                    "Результат отзыва неизвестен. Автоматического повтора нет.");
            }
            return;
        }
        const auto value = usable ? Ops::systemPermissionReview(wire, *target) : std::nullopt;
        const bool observed = value && value->status == "observed" && exit == 0;
        if (next == Request::PostReview) {
            // The post-read is informational, never a new mutation opportunity.
            if (observed && value->savedDecision == "denied" && !value->stateSha
                && value->effect == "blocked" && value->profileStatus == "existing"
                && selectedId() == target->id) {
                completeAction(historicalReceipt + "\n\nНовое наблюдение:\n" + reviewText(*target, *value),
                    "Долговечный отказ подтверждён; в новом наблюдении право явно запрещено. "
                    "Состояние может измениться после наблюдения.");
            } else {
                postUnknown(value && (value->status == "observed" ? exit == 0 : exit != 0)
                    ? "\n\nНовое наблюдение:\n" + reviewText(*target, *value) : QString());
            }
            return;
        }
        if (observed && sameTarget(*target)) {
            detail->setPlainText(reviewText(*target, *value));
            if (value->savedDecision == "denied") {
                clearEligibility();
                detailStatus->setText("Право уже явно запрещено при свежем наблюдении. "
                                      "Отзыв не начат; для нового действия заново проверьте слот.");
            } else {
                confirmReduction(*target, *value);
            }
        } else {
            clearEligibility();
            detail->setPlainText(value && value->status != "observed" && exit != 0
                ? reviewText(*target, *value) : targetText(*target));
            detailStatus->setText("Текущее решение не подтверждено; отзыв не начат. "
                                  "Заново проверьте слот и право.");
        }
    }

    void start(Request next, const QString &id = {}, std::optional<Target> target = {},
               std::optional<Review> accepted = {}, std::optional<RetryReview> acceptedRetry = {},
               std::optional<GrantReview> acceptedGrant = {},
               std::optional<ReaffirmReview> acceptedReaffirm = {},
               std::optional<OptionalReview> acceptedOptional = {}) {
        if (job || confirmation || acknowledgement)
            return;
        if (next == Request::Inspect && (!Ops::isSystemAppId(id) || selectedId() != id))
            return;
        if ((isReviewRead(next) || isWriter(next))
            && (!target || (isOptionalLane(next) ? !sameOptionalTarget(*target) : !sameTarget(*target))
                || target->id != id))
            return;
        if (isPostRead(next) && (!target || target->id != id))
            return;
        if (isOptionalLane(next)
            && (!target || target->preapproved || !Ops::isSystemOptionalReductionScope(target->scope)
                || !Ops::isSystemAppId(target->id) || !Ops::isSha(target->digest)
                || !Ops::isSha(target->publisher) || !Ops::isSha(target->policySha)))
            return;
        if ((accepted && next != Request::Revoke) || (acceptedRetry && next != Request::Retry)
            || (acceptedGrant && next != Request::Grant)
            || (acceptedReaffirm && next != Request::Reaffirm)
            || (acceptedOptional && next != Request::OptionalRevoke))
            return;
        QStringList args;
        if (next == Request::List)
            args = {"system-apps", "list", "--json"};
        else if (next == Request::Inspect)
            args = {"system-apps", "inspect", id, "--json"};
        else {
            const QString verb = next == Request::Revoke ? "revoke"
                : next == Request::Retry ? "retry"
                : next == Request::Grant ? "grant"
                : next == Request::Reaffirm ? "reaffirm-denied-revision"
                : next == Request::OptionalRevoke ? "optional-revoke"
                : isOptionalLane(next) ? "optional-review"
                : isReaffirmLane(next) ? "reaffirm-denied-review"
                : isGrantLane(next) ? "grant-review"
                : isRetryLane(next) ? "retry-review" : "review";
            args = {"system-apps", "permissions", verb,
                    "--sha256", target->digest, "--publisher-sha256", target->publisher,
                    "--policy-sha256", target->policySha};
            if (next == Request::Revoke) {
                if (!accepted || !accepted->stateSha || !Ops::isSha(*accepted->stateSha)) {
                    clearEligibility();
                    updateButtons();
                    return;
                }
                args << "--if-state" << *accepted->stateSha;
                // Keep only reviewed metadata for receipt checking, not the
                // one-use comparison token.
                accepted->stateSha.reset();
            } else if (next == Request::Retry) {
                // Only a typed positive review accepted in the separate
                // modal can supply --if-retry-state. Do not retain its token.
                if (!acceptedRetry || !acceptedRetry->retryStateSha
                    || !Ops::isSha(*acceptedRetry->retryStateSha)) {
                    clearEligibility();
                    updateButtons();
                    return;
                }
                args << "--if-retry-state" << *acceptedRetry->retryStateSha;
                acceptedRetry->retryStateSha.reset();
            } else if (next == Request::Grant) {
                if (!acceptedGrant || !acceptedGrant->grantStateSha
                    || !Ops::isSha(*acceptedGrant->grantStateSha)) {
                    clearEligibility();
                    updateButtons();
                    return;
                }
                args << "--if-grant-state" << *acceptedGrant->grantStateSha << "--confirm-persistent-grant";
                // The frozen receipt metadata outlives the token; only
                // this invocation receives the one-use comparison value.
                acceptedGrant->grantStateSha.reset();
            } else if (next == Request::Reaffirm) {
                if (!acceptedReaffirm || !acceptedReaffirm->reaffirmStateSha
                    || !Ops::isSha(*acceptedReaffirm->reaffirmStateSha)) {
                    clearEligibility();
                    updateButtons();
                    return;
                }
                args << "--if-reaffirm-state" << *acceptedReaffirm->reaffirmStateSha;
                // Retain only reviewed metadata for strict receipt parsing.
                acceptedReaffirm->reaffirmStateSha.reset();
            } else if (next == Request::OptionalRevoke) {
                if (!acceptedOptional || !acceptedOptional->optionalStateSha
                    || !Ops::isSha(*acceptedOptional->optionalStateSha)) {
                    clearEligibility();
                    updateButtons();
                    return;
                }
                args << "--if-optional-state" << *acceptedOptional->optionalStateSha;
                // Keep only the reviewed pair for validating the receipt.
                acceptedOptional->optionalStateSha.reset();
            }
            args << target->id << target->scope << "--json";
        }
        request = next;
        requestId = id;
        output.clear();
        errorSize = 0;
        poisoned = false;
        if (next == Request::List) {
            clearList();
            status->setText("Читается список системного места…");
            detailStatus->setText("Слот не выбран.");
        } else if (next == Request::Inspect) {
            clearEligibility();
            detail->clear();
            detailStatus->setText("Проверяется точный слот: " + id + "…");
        } else if (next == Request::Review) {
            detailStatus->setText("Проверяется каноническое решение для права " + target->scope + "…");
        } else if (next == Request::RetryReview) {
            detailStatus->setText("Проверяется возможность повторного запроса права " + target->scope + "…");
        } else if (next == Request::GrantReview) {
            detailStatus->setText("Проверяется возможность постоянной выдачи права " + target->scope + "…");
        } else if (next == Request::ReaffirmReview) {
            detailStatus->setText("Проверяется отсутствующая ревизия прежнего отказа права " + target->scope + "…");
        } else if (next == Request::OptionalReview) {
            detailStatus->setText("Проверяются сохранённая выдача и отметка запроса права " + target->scope + "…");
        } else if (isWriter(next)) {
            clearEligibility();
            detail->setPlainText(next == Request::OptionalRevoke
                ? "Принятое наблюдение перед командой (не текущая проверка):\n\n"
                    + optionalReviewText(*target, *acceptedOptional)
                : next == Request::Reaffirm
                ? "Принятое наблюдение перед командой (не текущая проверка):\n\n"
                    + reaffirmReviewText(*target, *acceptedReaffirm)
                : next == Request::Grant
                ? "Принятое наблюдение перед командой (не текущая проверка):\n\n"
                    + grantReviewText(*target, *acceptedGrant)
                : targetText(*target));
            detailStatus->setText(next == Request::OptionalRevoke
                ? "Выполняется один подтверждённый отзыв необязательного права. Не прерывайте операцию."
                : next == Request::Reaffirm
                ? "Выполняется одно подтверждённое создание отсутствующей ревизии. Не прерывайте операцию."
                : next == Request::Grant
                ? "Выполняется одна явно подтверждённая постоянная выдача. Не прерывайте операцию."
                : next == Request::Retry
                ? "Выполняется одна подтверждённая команда разрешения повторного запроса. Не прерывайте операцию."
                : "Выполняется один подтверждённый пользователем запрос отзыва. Не прерывайте операцию.");
        } else {
            detailStatus->setText(next == Request::PostOptionalReview
                ? "Контрольное чтение после подтверждённого уменьшения необязательного права…"
                : next == Request::PostReaffirmReview
                ? "Контрольное чтение после подтверждённого создания ревизии отказа…"
                : next == Request::PostGrantReview
                ? "Контрольное чтение после подтверждённого отчёта о постоянной выдаче…"
                : next == Request::PostRetryReview
                ? "Контрольное чтение после подтверждённого разрешения повторного запроса…"
                : "Повторное чтение после подтверждённого отчёта об отзыве…");
        }
        const auto token = ++generation;
        const bool writer = isWriter(next);
        // The mutator must outlive the widget if an exceptional external
        // destruction occurs. Do not give it a QWidget/QApplication parent.
        auto *p = job = new QProcess(writer ? nullptr : this);
        if (writer) {
            QCoreApplication::instance()->installEventFilter(this);
            quitGuard = true;
            connect(p, &QProcess::finished, p, [p](int, QProcess::ExitStatus) { p->deleteLater(); });
            connect(p, &QProcess::errorOccurred, p, [p](QProcess::ProcessError e) {
                if (e == QProcess::FailedToStart)
                    p->deleteLater();
            });
        }
        p->setProgram(QCoreApplication::applicationDirPath() + "/bundle");
        p->setArguments(args);
        p->setStandardInputFile(QProcess::nullDevice());
        p->setProcessChannelMode(QProcess::SeparateChannels);
        // Keep the caller's actual HOME/XDG and credentials. No shell,
        // environment correction, generic pathname or launcher.
        connect(p, &QProcess::started, this, [this, p, token] {
            if (job == p && !current(p, token) && !writing())
                stopRead();
        });
        connect(p, &QProcess::readyReadStandardOutput, this, [this, p, token] {
            drain(p, QProcess::StandardOutput, token);
        });
        connect(p, &QProcess::readyReadStandardError, this, [this, p, token] {
            drain(p, QProcess::StandardError, token);
        });
        connect(p, &QProcess::errorOccurred, this, [this, p, token, next, target](QProcess::ProcessError e) {
            if (job != p)
                return;
            if (writing()) {
                if (e == QProcess::FailedToStart) {
                    release(p);
                    completeAction((next == Request::OptionalRevoke ? optionalTargetText(*target) : targetText(*target))
                                       + "\n\nCLI не удалось запустить; дочерний процесс не начался.",
                                   next == Request::OptionalRevoke
                                       ? "Команда отзыва необязательного права не начата; текущее состояние не проверено."
                                       : next == Request::Reaffirm
                                       ? "Команда создания ревизии не начата; текущее состояние не проверено."
                                       : next == Request::Grant
                                       ? "Команда постоянной выдачи не начата; текущее состояние не проверено."
                                       : next == Request::Retry
                                       ? "Команда разрешения повторного запроса не начата; текущее состояние не проверено."
                                       : "Отзыв не начат этой командой; текущее состояние не проверено.");
                } else {
                    poisonWriter(); // never kill/terminate; wait for natural completion
                }
                return;
            }
            if (current(p, token))
                invalidateRead("Не удалось прочитать сведения через Bundle. Наблюдение отброшено.");
            if (e == QProcess::FailedToStart) {
                release(p);
                if (isPostRead(next))
                    postReadFailed(next);
            }
        });
        connect(p, &QProcess::finished, this,
            [this, p, token, next, id, target, accepted, acceptedRetry, acceptedGrant, acceptedReaffirm, acceptedOptional](int exit, QProcess::ExitStatus how) {
            if (job != p)
                return;
            drain(p, QProcess::StandardOutput, token);
            drain(p, QProcess::StandardError, token);
            const bool generationMatches = current(p, token);
            const bool usable = generationMatches && !poisoned && how == QProcess::NormalExit;
            const QByteArray wire = output;
            release(p);
            if (!generationMatches && !isPostRead(next) && !isWriter(next))
                return;
            if (!usable && (next == Request::List || next == Request::Inspect)) {
                detailStatus->setText("Чтение не подтверждено. Повторите вручную.");
                return;
            }
            handleResult(next, id, target, accepted, acceptedRetry, acceptedGrant, acceptedReaffirm, acceptedOptional, usable, exit, wire);
            updateButtons();
        });
        QTimer::singleShot(next == Request::List ? 30000 : 120000, this, [this, p, token] {
            if (!current(p, token))
                return;
            if (writing()) {
                if (isOptionalLane(request)) {
                    detailStatus->setText(poisoned
                        ? "Ответ отзыва необязательного права не подтверждён, операция ещё выполняется. Прервать её нельзя."
                        : "Отзыв необязательного права ещё выполняется. Прервать его нельзя; ожидается естественное завершение.");
                } else if (isReaffirmLane(request)) {
                    detailStatus->setText(poisoned
                        ? "Ответ создания ревизии не подтверждён, операция ещё выполняется. Прервать её нельзя."
                        : "Команда создания ревизии ещё выполняется. Прервать её нельзя; ожидается естественное завершение.");
                } else if (isGrantLane(request)) {
                    detailStatus->setText(poisoned
                        ? "Ответ постоянной выдачи не подтверждён, операция ещё выполняется. Прервать её нельзя."
                        : "Команда постоянной выдачи ещё выполняется. Прервать её нельзя; ожидается естественное завершение.");
                } else if (isRetryLane(request)) {
                    detailStatus->setText(poisoned
                        ? "Ответ разрешения повторного запроса не подтверждён, операция ещё выполняется. Прервать её нельзя."
                        : "Команда разрешения повторного запроса ещё выполняется. Прервать её нельзя; ожидается естественное завершение.");
                } else {
                    detailStatus->setText(poisoned
                        ? "Ответ отзыва не подтверждён, операция ещё выполняется. Прервать её нельзя."
                        : "Отзыв ещё выполняется. Прервать его нельзя; ожидается естественное завершение.");
                }
            } else {
                invalidateRead("Время чтения истекло. Наблюдение отброшено.");
            }
        });
        updateButtons();
        p->start();
    }

    bool eventFilter(QObject *object, QEvent *event) override {
        if (object == QCoreApplication::instance() && event->type() == QEvent::Quit && quitGuard) {
            quitRequested = true;
            if (writing()) {
                detailStatus->setText(isOptionalLane(request)
                    ? "Завершение приложения отложено до результата отзыва необязательного права. Операция не прерывается."
                    : isReaffirmLane(request)
                    ? "Завершение приложения отложено до результата создания ревизии. Операция не прерывается."
                    : isGrantLane(request)
                    ? "Завершение приложения отложено до результата постоянной выдачи. Операция не прерывается."
                    : isRetryLane(request)
                    ? "Завершение приложения отложено до результата разрешения повторного запроса. Операция не прерывается."
                    : "Завершение приложения отложено до результата отзыва. Операция не прерывается.");
            } else if (job && isPostRead(request)) {
                invalidateRead("Повторное чтение отменено для завершения приложения. Текущее состояние неизвестно.");
            }
            // Also defer a second normal quit until a pending outcome
            // acknowledgement, after the writer was already reaped.
            return true;
        }
        return QWidget::eventFilter(object, event);
    }
    void closeEvent(QCloseEvent *event) override {
        if (writing()) {
            closeRequested = true;
            event->ignore();
            detailStatus->setText(isOptionalLane(request)
                ? "Закрытие отложено до результата отзыва необязательного права. Операция не прерывается."
                : isReaffirmLane(request)
                ? "Закрытие отложено до результата создания ревизии. Операция не прерывается."
                : isGrantLane(request)
                ? "Закрытие отложено до результата постоянной выдачи. Операция не прерывается."
                : isRetryLane(request)
                ? "Закрытие отложено до результата разрешения повторного запроса. Операция не прерывается."
                : "Закрытие отложено до результата отзыва. Операция не прерывается.");
            return;
        }
        if (acknowledgement) {
            event->ignore();
            return;
        }
        if (confirmation)
            cancelConfirmation();
        if (job && isPostRead(request)) {
            closeRequested = true;
            event->ignore();
            invalidateRead("Повторное чтение отменено. Текущее состояние неизвестно.");
            return;
        }
        if (job)
            invalidateRead("Чтение отменено.");
        QWidget::closeEvent(event);
    }

public:
    explicit SystemApps(QWidget *parent) : QWidget(parent, Qt::Window) {
        setWindowTitle("Системные приложения Bundle");
        resize(920, 760);
        auto *root = new QVBoxLayout(this);
        root->addWidget(plainLabel(
            "Системное место установки /usr/lib/bundle/system-apps. Список, проверка слота и "
            "проверка решения доступны только для чтения. Отдельно можно явно запретить одно "
            "обязательное право точной сборки в каноническом профиле или отдельно разрешить "
            "повторный запрос либо постоянную выдачу одного ранее запрещённого права после "
            "отдельной строгой проверки и явного подтверждения. Для прежнего отказа без ревизии "
            "отдельно можно создать только отсутствующую ревизию, не меняя права. "
            "В отдельной строке доступен отзыв сохранённой выдачи или отметки запроса одного "
            "необязательного права, без постоянного запрета. Нет установки или запуска; "
            "происхождение будущего процесса и фактический доступ не проверяются.",
            "systemAppsDisclaimer"));
        auto *bar = new QHBoxLayout;
        refresh->setObjectName("systemAppsRefresh");
        inspect->setObjectName("systemAppsInspect");
        cancel->setObjectName("systemAppsCancel");
        bar->addWidget(refresh);
        bar->addWidget(inspect);
        bar->addStretch();
        bar->addWidget(cancel);
        root->addLayout(bar);
        root->addWidget(status);
        table->setObjectName("systemAppsSlots");
        table->setAccessibleName("Системные слоты");
        table->setColumnCount(3);
        table->setHorizontalHeaderLabels({"ID приложения", "Слот", "Байт (метаданные)"});
        table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->setSortingEnabled(false);
        table->setWordWrap(false);
        table->setTextElideMode(Qt::ElideNone);
        table->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
        root->addWidget(table, 1);
        auto *reduction = new QHBoxLayout;
        scopeChoice->setObjectName("systemAppsRequiredScope");
        scopeChoice->setAccessibleName("Одно обязательное право");
        scopeChoice->setPlaceholderText("Выберите обязательное право");
        reviewButton->setObjectName("systemAppsReviewRequired");
        retryReviewButton->setObjectName("systemAppsRetryReviewRequired");
        grantReviewButton->setObjectName("systemAppsGrantReviewRequired");
        reaffirmReviewButton->setObjectName("systemAppsReaffirmReviewRequired");
        reduction->addWidget(scopeChoice, 1);
        reduction->addWidget(reviewButton);
        reduction->addWidget(reaffirmReviewButton);
        root->addLayout(reduction);
        auto *positive = new QHBoxLayout;
        positive->addWidget(retryReviewButton, 1);
        positive->addWidget(grantReviewButton, 1);
        root->addLayout(positive);
        auto *optional = new QHBoxLayout;
        optionalScopeChoice->setObjectName("systemAppsOptionalScope");
        optionalScopeChoice->setAccessibleName("Одно необязательное право");
        optionalScopeChoice->setPlaceholderText("Выберите необязательное право");
        optionalReviewButton->setObjectName("systemAppsReviewOptional");
        optional->addWidget(optionalScopeChoice, 1);
        optional->addWidget(optionalReviewButton);
        root->addLayout(optional);
        root->addWidget(detailStatus);
        detail->setObjectName("systemAppsDetail");
        detail->setAccessibleName("Наблюдение пакета, политики и локальных решений");
        detail->setReadOnly(true);
        detail->setUndoRedoEnabled(false);
        root->addWidget(detail, 2);
        connect(refresh, &QPushButton::clicked, this, [this] { start(Request::List); });
        connect(inspect, &QPushButton::clicked, this, [this] {
            if (auto id = selectedId())
                start(Request::Inspect, *id);
        });
        connect(reviewButton, &QPushButton::clicked, this, [this] {
            if (auto target = selectedTarget())
                start(Request::Review, target->id, *target);
        });
        connect(retryReviewButton, &QPushButton::clicked, this, [this] {
            if (auto target = selectedTarget())
                start(Request::RetryReview, target->id, *target);
        });
        connect(grantReviewButton, &QPushButton::clicked, this, [this] {
            if (auto target = selectedTarget())
                start(Request::GrantReview, target->id, *target);
        });
        connect(reaffirmReviewButton, &QPushButton::clicked, this, [this] {
            if (auto target = selectedTarget())
                start(Request::ReaffirmReview, target->id, *target);
        });
        connect(optionalReviewButton, &QPushButton::clicked, this, [this] {
            if (auto target = selectedOptionalTarget())
                start(Request::OptionalReview, target->id, *target);
        });
        connect(optionalScopeChoice, &QComboBox::currentIndexChanged, this, [this](int) {
            if (writing()) {
                // The live writer has no selectable scope; a contradictory
                // externally changed selection must never retarget it.
                if (isOptionalLane(request) && optionalScopeChoice->currentIndex() != -1)
                    poisonWriter();
                return;
            }
            if (confirmation)
                cancelConfirmation();
            else if (job && isReviewRead(request))
                invalidateRead("Выбрано другое право; предыдущее наблюдение отброшено.");
            updateButtons();
        });
        connect(scopeChoice, &QComboBox::currentIndexChanged, this, [this](int) {
            if (confirmation)
                cancelConfirmation();
            else if (job && isReviewRead(request))
                invalidateRead("Выбрано другое право; предыдущее наблюдение отброшено.");
            updateButtons();
        });
        connect(cancel, &QPushButton::clicked, this, [this] {
            if (job && !writing())
                invalidateRead("Чтение отменено. Наблюдение отброшено.");
        });
        connect(table, &QTableWidget::itemSelectionChanged, this, [this] {
            if (writing()) {
                if (selectedId() != requestId)
                    poisonWriter(); // no authority transfer or cancellation
                return;
            }
            if (confirmation)
                cancelConfirmation();
            if (acknowledgement)
                return;
            if (job && request == Request::PostOptionalReview) {
                // Keep the historical confirmed receipt while a read-only
                // post observation is cancelled or its selected ID changes.
                if (selectedId() != requestId)
                    invalidateRead("Выбран другой слот; текущее состояние неизвестно.");
                updateButtons();
                return;
            }
            clearEligibility();
            detail->clear();
            if (job && request != Request::List && selectedId() != requestId)
                invalidateRead("Выбран другой слот; предыдущее наблюдение отброшено.");
            if (const auto *slot = selectedRow(); slot && slot->status != "metadata_observed")
                detailStatus->setText("Метаданные выбранного слота небезопасны или недоступны. "
                                      "Проверка из этой строки не запускается; обновите список вручную.");
            else if (!job)
                detailStatus->setText(selectedId() ? "Запросите свежую проверку выбранного ID."
                                                  : "Выберите один слот.");
            updateButtons();
        });
        updateButtons();
        // Intentionally no scan here. The operator chooses when to read.
    }

    ~SystemApps() override {
        removeQuitGuard();
        if (job) {
            auto *p = job;
            disconnect(p, nullptr, this, nullptr);
            if (writing()) {
                // Defensive external destruction (normal close is refused).
                // Do not delete/wait/kill/terminate the parentless writer.
                // If the event loop remains alive, drain and discard its
                // output and let its own terminal callbacks reap it.
                connect(p, &QProcess::readyReadStandardOutput, p, [p] { p->readAllStandardOutput(); });
                connect(p, &QProcess::readyReadStandardError, p, [p] { p->readAllStandardError(); });
                p->readAllStandardOutput();
                p->readAllStandardError();
            } else {
                stopRead();
                p->waitForFinished(1500);
            }
        }
    }
};

} // namespace

QWidget *createSystemApps(QWidget *parent)
{
    return new SystemApps(parent);
}
