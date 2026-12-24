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

enum class Request { List, Inspect, Review, Revoke, PostReview };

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

class SystemApps final : public QWidget {
    using Target = Ops::SystemReductionTarget;
    using Review = Ops::SystemPermissionReview;
    QPushButton *refresh = new QPushButton("Обновить список");
    QPushButton *inspect = new QPushButton("Проверить выбранный слот");
    QPushButton *cancel = new QPushButton("Отменить чтение");
    QPushButton *reviewButton = new QPushButton("Проверить право для запрета…");
    QComboBox *scopeChoice = new QComboBox;
    QLabel *status = plainLabel("Список не запрашивался. Нажмите «Обновить список».", "systemAppsStatus");
    QLabel *detailStatus = plainLabel("Выберите слот после чтения списка.", "systemAppsDetailStatus");
    QTableWidget *table = new QTableWidget;
    QPlainTextEdit *detail = new QPlainTextEdit;
    QVector<Ops::SystemSlot> rows;
    QVector<Target> eligible;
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

    bool writing() const { return job && request == Request::Revoke; }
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
    void updateButtons() {
        const bool idle = !job && !confirmation && !acknowledgement;
        refresh->setEnabled(idle);
        inspect->setEnabled(idle && selectedId().has_value());
        cancel->setEnabled(job && !writing());
        table->setEnabled(idle || (job && request == Request::Inspect));
        scopeChoice->setEnabled(idle && !eligible.isEmpty());
        reviewButton->setEnabled(idle && selectedTarget().has_value());
    }
    void clearEligibility() {
        const QSignalBlocker block(scopeChoice);
        eligible.clear();
        scopeChoice->clear();
        scopeChoice->setCurrentIndex(-1);
    }
    void offerReduction(const Ops::SystemInspection &report) {
        clearEligibility();
        // Eligibility comes solely from the freshly parsed exact root tuple
        // and actual required declarations. A local trust/decision diagnosis
        // can be unknown or revoked; fresh reduction review checks its own
        // canonical account/profile without consulting the publisher pin.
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
        for (const auto &row : artifact.declared) {
            if (!row.required || !Ops::isSystemReductionScope(row.scope)
                || !d.selectedRule->allowed.contains(row.scope))
                continue;
            eligible.append(Target{report.id, artifact.digest, *artifact.publisher, *d.policySha,
                                   row.scope, d.selectedRule->preapproved.contains(row.scope)});
            scopeChoice->addItem(row.scope);
        }
        // The user must deliberately select one exact scope.
        scopeChoice->setCurrentIndex(-1);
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
        if (request == Request::PostReview) {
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
        detailStatus->setText("Ответ отзыва повреждён или недоступен; результат не подтверждён. "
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
        detailStatus->setText("Отзыв не начат. Для нового действия заново проверьте слот.");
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
    void handleResult(Request next, const QString &id, const std::optional<Target> &target,
                      const std::optional<Review> &accepted, bool usable, int exit,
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
                offerReduction(*value);
                detailStatus->setText(value->status == "observed"
                    ? (eligible.isEmpty() ? "Проверенный снимок; запуск не подтверждён."
                                          : "Выберите одно обязательное право для отдельной проверки. Запуск не подтверждён.")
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
            return; // Internal invariant: every reduction-path request has an exact target.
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
               std::optional<Review> accepted = {}) {
        if (job || confirmation || acknowledgement)
            return;
        if (next == Request::Inspect && (!Ops::isSystemAppId(id) || selectedId() != id))
            return;
        if ((next == Request::Review || next == Request::Revoke)
            && (!target || !sameTarget(*target) || target->id != id))
            return;
        if (next == Request::PostReview && (!target || target->id != id))
            return;
        QStringList args;
        if (next == Request::List)
            args = {"system-apps", "list", "--json"};
        else if (next == Request::Inspect)
            args = {"system-apps", "inspect", id, "--json"};
        else {
            args = {"system-apps", "permissions", next == Request::Revoke ? "revoke" : "review",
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
        } else if (next == Request::Revoke) {
            clearEligibility();
            detail->setPlainText(targetText(*target));
            detailStatus->setText("Выполняется один подтверждённый пользователем запрос отзыва. "
                                  "Не прерывайте операцию.");
        } else {
            detailStatus->setText("Повторное чтение после подтверждённого отчёта об отзыве…");
        }
        const auto token = ++generation;
        const bool writer = next == Request::Revoke;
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
                    completeAction(targetText(*target) + "\n\nCLI не удалось запустить; дочерний процесс не начался.",
                                   "Отзыв не начат этой командой; текущее состояние не проверено.");
                } else {
                    poisonWriter(); // never kill/terminate; wait for natural completion
                }
                return;
            }
            if (current(p, token))
                invalidateRead("Не удалось прочитать сведения через Bundle. Наблюдение отброшено.");
            if (e == QProcess::FailedToStart) {
                release(p);
                if (next == Request::PostReview)
                    postUnknown();
            }
        });
        connect(p, &QProcess::finished, this,
            [this, p, token, next, id, target, accepted](int exit, QProcess::ExitStatus how) {
            if (job != p)
                return;
            drain(p, QProcess::StandardOutput, token);
            drain(p, QProcess::StandardError, token);
            const bool generationMatches = current(p, token);
            const bool usable = generationMatches && !poisoned && how == QProcess::NormalExit;
            const QByteArray wire = output;
            release(p);
            if (!generationMatches && next != Request::PostReview && next != Request::Revoke)
                return;
            if (!usable && (next == Request::List || next == Request::Inspect)) {
                detailStatus->setText("Чтение не подтверждено. Повторите вручную.");
                return;
            }
            handleResult(next, id, target, accepted, usable, exit, wire);
            updateButtons();
        });
        QTimer::singleShot(next == Request::List ? 30000 : 120000, this, [this, p, token] {
            if (!current(p, token))
                return;
            if (writing()) {
                detailStatus->setText(poisoned
                    ? "Ответ отзыва не подтверждён, операция ещё выполняется. Прервать её нельзя."
                    : "Отзыв ещё выполняется. Прервать его нельзя; ожидается естественное завершение.");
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
                detailStatus->setText("Завершение приложения отложено до результата отзыва. Операция не прерывается.");
            } else if (job && request == Request::PostReview) {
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
            detailStatus->setText("Закрытие отложено до результата отзыва. Операция не прерывается.");
            return;
        }
        if (acknowledgement) {
            event->ignore();
            return;
        }
        if (confirmation)
            cancelConfirmation();
        if (job && request == Request::PostReview) {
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
            "обязательное право точной сборки в каноническом профиле. Нет выдачи прав, повторного "
            "запроса, установки или запуска; происхождение будущего процесса не проверяется.",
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
        reduction->addWidget(scopeChoice, 1);
        reduction->addWidget(reviewButton);
        root->addLayout(reduction);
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
        connect(scopeChoice, &QComboBox::currentIndexChanged, this, [this](int) {
            if (confirmation)
                cancelConfirmation();
            else if (job && request == Request::Review)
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
