#include "managed_apps.h"
#include "ops_json.h"

#include <QCloseEvent>
#include <QCoreApplication>
#include <QHBoxLayout>
#include <QLabel>
#include <QListWidget>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QSignalBlocker>
#include <QTimer>
#include <QVBoxLayout>
#include <csignal>
#include <unistd.h>

namespace {
enum class Request { Inventory, Review, RequiredReview, RequiredApply };

struct Target {
    QString id;
    Ops::Revision active;
    bool operator==(const Target &other) const {
        return id == other.id && active == other.active;
    }
};

template<class T> T *named(T *item, const char *name) {
    item->setObjectName(name);
    return item;
}
QLabel *plainLabel(const QString &text) {
    auto *label = new QLabel(text);
    label->setTextFormat(Qt::PlainText);
    label->setWordWrap(true);
    label->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
    return label;
}

QString identity(const Target &target) {
    return "ID: " + target.id + "\nАктивный SHA-256 Bundle: " + target.active.digest
        + "\nИздатель по реестру: "
        + (target.active.publisher.isEmpty() ? "без подписи по записи реестра" : target.active.publisher);
}
QString integrityText(const QString &state) {
    if (state == "verified") return "Содержимое и соответствие записи реестра проверены";
    if (state == "missing") return "Объект отсутствует";
    if (state == "unavailable") return "Объект недоступен для чтения";
    if (state == "verification_failed") return "Проверка содержимого не завершилась успешно";
    if (state == "identity_mismatch") return "Объект не соответствует записи реестра";
    return "Не подтверждено";
}
QString trustText(const QString &state) {
    if (state == "trusted") return "Ключ издателя локально доверенный";
    if (state == "unsigned_allowed") return "Локальная политика допускает сборку без подписи";
    if (state == "revoked") return "Локальное доверие отозвано";
    if (state == "signature_required") return "Локально требуется подпись";
    if (state == "untrusted") return "Ключ издателя локально не доверенный";
    return "Неизвестно";
}
QString summaryText(const QString &state) {
    if (state == "no_required_scopes") return "Обязательных запросов нет";
    if (state == "all_required_locally_saved") return "Все обязательные выдачи сохранены локально";
    if (state == "pending_local_consent") return "Есть обязательные запросы в ожидании локального решения";
    if (state == "explicit_local_denial") return "Есть явный локальный запрет обязательного запроса";
    return "Неизвестно";
}
QString auditText(const QString &state) {
    if (state == "audit_state_busy") return "Локальное состояние занято";
    if (state == "audit_state_changed") return "Локальное состояние изменилось при чтении";
    if (state == "audit_state_invalid") return "Локальное состояние некорректно";
    return "Локальное состояние недоступно";
}
QString kindText(const QString &kind) {
    if (kind == "required") return "обязательное";
    if (kind == "optional") return "необязательное";
    return "старое объявление (legacy)";
}
QString savedText(const QString &state) {
    if (state == "granted") return "сохранена локальная выдача";
    if (state == "not_granted") return "нет локально сохранённой выдачи";
    if (state == "undecided") return "решение ещё не сохранено";
    if (state == "denied") return "явный локальный запрет";
    if (state == "retry_pending") return "разрешён повторный запрос; доступ не выдан";
    return "неизвестно";
}
QString scopeText(const QString &key) {
    if (key == "network") return "Сеть (network)";
    if (key == "wayland") return "Окна Wayland (wayland)";
    if (key == "x11") return "X11 (x11)";
    if (key == "audio") return "Звук (audio)";
    if (key == "device=dri") return "Графика DRI (device=dri)";
    if (key == "notifications") return "Уведомления (notifications)";
    if (key == "documents") return "Документы (documents)";
    if (key == "document-folders") return "Папки (document-folders)";
    if (key == "document-folders-write") return "Редактирование выбранной папки проекта (document-folders-write)";
    if (key == "documents-write") return "Запись документов (documents-write)";
    if (key == "portal-notifications") return "Уведомления через XDG-портал (portal-notifications)";
    if (key == "open-uri-https") return "Открытие HTTPS-ссылок через портал (open-uri-https)";
    if (key == "desktop-settings") return "Настройки рабочего стола (desktop-settings)";
    if (key == "regional-settings") return "Язык и регион (regional-settings)";
    if (key == "user-fonts") return "Пользовательские шрифты (user-fonts)";
    if (key == "cups") return "Печать CUPS (cups)";
    if (key == "pcsc") return "Смарт-карты PC/SC (pcsc)";
    // The strict report parser allows only declared logical device keys
    // here. Actual device paths, names from the host and IDs never enter.
    return "Устройство (" + key + ")";
}
QString reductionReasonText(const QString &reason) {
    if (reason == "active_changed") return "Активная версия или запись реестра изменилась.";
    if (reason == "token_mismatch") return "Точное ранее проверенное состояние уже изменилось.";
    if (reason == "authority_changed") return "Не удалось удержать подтверждённую идентичность хранилища или профиля.";
    if (reason == "identity_mismatch") return "Пакет не соответствует выбранной записи.";
    if (reason == "verification_failed") return "Проверка пакета не завершилась успешно.";
    if (reason == "registry_unavailable") return "Управляемый реестр недоступен для точной проверки.";
    if (reason == "object_unavailable") return "Объект хранилища недоступен для точной проверки.";
    if (reason == "unsupported_scope") return "Право или его объявление не поддерживает этот точный отзыв.";
    if (reason == "profile_missing") return "Локальный профиль отсутствует.";
    if (reason == "choices_unavailable") return "Не удалось открыть точное состояние локальных решений.";
    if (reason == "choices_busy") return "Локальные решения заняты.";
    if (reason == "state_not_granted") return "Сохранённой выдачи больше нет.";
    if (reason == "state_unavailable") return "Локальное состояние не подтверждено.";
    if (reason == "revision_unconfirmed") return "Изменение ревизии локального решения не подтверждено.";
    if (reason == "tombstone_unconfirmed") return "Подтверждение маркера запрета не завершилось.";
    if (reason == "grant_unconfirmed") return "Удаление сохранённой выдачи не подтверждено.";
    if (reason == "durability_unconfirmed") return "Надёжная запись изменения на диск не подтверждена.";
    return "Причина не подтверждена.";
}
QString selectorText(const QString &type) {
    if (type == "paths") return "селектор путей";
    if (type == "hardware") return "селектор USB/PCI";
    if (type == "serial") return "последовательные порты";
    return "DRI";
}
QString reportText(const Ops::ManagedPermissions &report) {
    QStringList lines;
    lines << identity({report.id, report.active})
        << QString("Целостность: ") + integrityText(report.integrity)
        << QString("Локальное доверие: ") + trustText(report.trust)
        << QString("Обязательные запросы: ") + summaryText(report.requiredSummary);
    if (report.recipientScheme) {
        lines << QString("Схема получателя документов по манифесту: ")
            + (*report.recipientScheme == "none" ? "без получателей документов"
                : *report.recipientScheme == "profile-v2" ? "profile-v2" : "legacy");
    }
    if (report.auditError)
        lines << QString("Обзор неполон: ") + auditText(*report.auditError) + ".";
    lines << "" << "Показаны только локальные сохранённые решения по этой сборке."
        << "Снимок не подтверждает доступ в работающем или следующем запуске."
        << "Не проверены: права удалённого портала, фактические разрешения запуска, одноразовое согласие, "
           "работающие процессы, административные решения и наличие ресурсов.";
    if (!report.scopes) {
        lines << "" << "Запрошенные разрешения не подтверждены: проверка сборки не завершена.";
        return lines.join('\n');
    }
    if (report.scopes->isEmpty()) {
        lines << "" << "Запрошенных разрешений нет.";
        return lines.join('\n');
    }
    for (const auto &row : *report.scopes) {
        lines << "" << scopeText(row.scope) + " — " + kindText(row.kind)
            << QString("  Локальное состояние: ") + savedText(row.savedState);
        if (row.portalRemote)
            lines << "  Источник: локальный маркер; права портала не проверены.";
        if (row.selectorType)
            lines << QString("  Объявленный селектор: ") + selectorText(*row.selectorType);
        if (row.deviceMode) {
            if (*row.deviceMode == "none")
                lines << "  Сохранённый выбор устройств: нет.";
            else if (*row.deviceMode == "all_matching")
                lines << "  Сохранённый выбор устройств: все совпадающие с селектором.";
            else
                lines << QString("  Сохранено выбранных путей устройств: %1 (сами пути не показаны).")
                    .arg(*row.selectedPathCount);
        } else if (row.selectorType && *row.selectorType != "dri") {
            lines << "  Сохранённый выбор устройств: неизвестен.";
        }
    }
    return lines.join('\n');
}

class ManagedApps final : public QWidget {
    const int deadline;
    QPushButton *refresh = named(new QPushButton("Обновить список"), "managedRefresh"),
                *review = named(new QPushButton("Проверить разрешения"), "managedReview"),
                *revoke = named(new QPushButton("Проверить отзыв выбранного права…"), "managedRequiredRevoke"),
                *cancel = named(new QPushButton("Отменить чтение"), "managedCancel");
    QLabel *status = named(plainLabel(""), "managedStatus"),
           *selectedIdentity = named(plainLabel("Приложение не выбрано."), "managedIdentity");
    QListWidget *ids = named(new QListWidget, "managedApps"),
                *scopes = named(new QListWidget, "managedRequiredScopes");
    QPlainTextEdit *detail = named(new QPlainTextEdit, "managedDetail");
    QVector<Target> apps; // Only active identity from the passive registry list.
    // The passive report is only an eligibility filter. It contains no
    // comparison token and never authorizes mutation. It is cleared before
    // every fresh command, selection invalidation or failed observation.
    std::optional<Target> observed;
    QVector<QString> eligibleScopes;
    QProcess *job = nullptr;
    std::optional<Request> activeRequest;
    std::optional<Target> applyingTarget;
    QString applyingScope;
    bool confirming = false;
    bool stopping = false; // an invalidated child is still being reaped
    QByteArray output;
    qsizetype errorSize = 0;
    quint64 generation = 0;

    std::optional<Target> selection() const {
        const auto row = ids->currentRow();
        if (row < 0 || row >= apps.size())
            return {};
        return apps.at(row);
    }
    std::optional<QString> scopeSelection() const {
        const auto row = scopes->currentRow();
        if (!observed || !(selection() == observed) || row < 0 || row >= eligibleScopes.size())
            return {};
        return eligibleScopes.at(row);
    }
    bool applying() const {
        return job && activeRequest == Request::RequiredApply;
    }
    bool checkingReduction() const {
        return job && activeRequest == Request::RequiredReview;
    }
    void controls() {
        const bool idle = !job && !confirming;
        refresh->setEnabled(idle);
        review->setEnabled(idle && selection().has_value());
        scopes->setEnabled(idle && !eligibleScopes.isEmpty());
        revoke->setEnabled(idle && scopeSelection().has_value());
        ids->setEnabled(!confirming && !applying() && !checkingReduction());
        cancel->setEnabled(job != nullptr && !confirming && !stopping);
        cancel->setText(applying() ? "Прервать (итог может быть неизвестен)"
                                  : "Отменить чтение");
    }
    void showIdentity() {
        const auto target = selection();
        selectedIdentity->setText(target ? identity(*target)
            + "\nЭто запись реестра, сама по себе она не подтверждает целостность или доверие."
            : QString("Приложение не выбрано."));
    }
    void clearReport() {
        const QSignalBlocker block(scopes);
        observed.reset();
        eligibleScopes.clear();
        scopes->clear();
        detail->clear();
    }
    void clearList() {
        const QSignalBlocker block(ids);
        apps.clear();
        ids->clear();
        clearReport();
        showIdentity();
    }
    void stopJob() {
        if (!job || job->state() == QProcess::NotRunning)
            return;
        // Only our subprocess group (including the fixed system verifier).
        const auto pid = job->processId();
        if (pid > 0)
            ::kill(-pid, SIGKILL);
        job->kill();
    }
    void unconfirmed(const QString &reason) {
        const QString affected = applyingTarget
            ? "\n" + identity(*applyingTarget) + "\nРазрешение: " + scopeText(applyingScope)
            : QString();
        status->setText("Итог отзыва не подтверждён. Изменение могло произойти. "
            "Не повторяйте отзыв автоматически; сначала обновите список и проверьте разрешения.\n"
            + reason + affected);
    }
    void invalidate(const QString &reason) {
        const bool mayHaveMutated = applying();
        const bool firstStop = job && !stopping;
        if (firstStop)
            stopping = true;
        ++generation;
        clearReport();
        output.clear();
        if (mayHaveMutated)
            unconfirmed(reason);
        else
            status->setText(reason);
        if (firstStop)
            stopJob();
        // Keep job non-null until reaped; no repeated cancel or second command.
        controls();
    }
    void release(QProcess *p) {
        if (job != p)
            return;
        job = nullptr;
        activeRequest.reset();
        stopping = false;
        applyingTarget.reset();
        applyingScope.clear();
        output.clear();
        controls();
        p->deleteLater();
    }
    void drain(QProcess *p, QProcess::ProcessChannel channel, qsizetype cap, quint64 token) {
        if (job != p || token != generation)
            return;
        p->setReadChannel(channel);
        char buffer[16384];
        while (p->bytesAvailable() > 0) {
            const auto n = p->read(buffer, sizeof buffer);
            if (n <= 0)
                break;
            const bool err = channel == QProcess::StandardError;
            if (n > cap - (err ? errorSize : output.size())) {
                invalidate("Превышен предел ответа. Отчёт отброшен.");
                return;
            }
            if (err) errorSize += n;
            else output.append(buffer, n);
        }
    }
    void renderInventory(const Ops::Inventory &inventory) {
        const QSignalBlocker block(ids);
        apps.clear();
        ids->clear();
        for (const auto &app : inventory.apps) {
            apps.append(Target{app.id, app.active.revision});
            ids->addItem(app.id);
        }
        if (!apps.isEmpty())
            ids->setCurrentRow(0);
        clearReport();
        showIdentity();
        status->setText(inventory.absent ? "Управляемый реестр пользователя отсутствует."
            : apps.isEmpty() ? "Управляемый реестр пользователя пуст."
            : QString("Приложений в реестре: %1. Выберите приложение и проверьте разрешения.").arg(apps.size()));
    }
    void renderDashboard(const Ops::ManagedPermissions &report) {
        clearReport();
        detail->setPlainText(reportText(report));
        status->setText(report.status == "observed" ? "Локальный снимок выбранной сборки получен."
            : "Локальный снимок неполон. Неизвестные решения не означают выдачу или отказ.");
        if (report.status != "observed" || report.integrity != "verified" || report.auditError || !report.scopes)
            return;
        const Target target{report.id, report.active};
        if (!(selection() == std::optional<Target>(target)))
            return;
        const QSignalBlocker block(scopes);
        observed = target;
        for (const auto &row : *report.scopes) {
            // Exactly the grouped locally saved required builtins; no
            // legacy, optional, named device or portal permission action.
            if (row.kind != "required" || row.savedState != "granted"
                || row.savedStateSource != "local_saved_decision" || row.portalRemote
                || !Ops::managedRequiredRevokeScope(row.scope))
                continue;
            eligibleScopes.append(row.scope);
            scopes->addItem(scopeText(row.scope));
        }
        // Do not select a destructive action's scope implicitly.
        scopes->setCurrentRow(-1);
    }
    QString publisherArgument(const Target &target) const {
        return target.active.publisher.isEmpty() ? QString("unsigned") : target.active.publisher;
    }
    QStringList actionArguments(const Target &target, const QString &scope, const QString &verb) const {
        return {"app", verb, target.id, scope, "--sha256", target.active.digest,
                "--expected-publisher", publisherArgument(target)};
    }
    void reviewUnavailable(const Ops::ManagedRequiredReview &result) {
        // Fixed vocabulary only. A nonreviewed result carries no token.
        const QString reason = reductionReasonText(result.reason.value_or(QString()));
        if (result.status == "not_revocable")
            status->setText("Выбранное право не допускает этот точный отзыв. "
                "Локальное состояние: " + savedText(result.savedState)
                + ". " + reason + " Обновите список и снова проверьте разрешения.");
        else
            status->setText("Не удалось подтвердить точный отзыв для выбранной сборки. "
                "Изменений эта проверка не выполняла. " + reason + " Обновите список и снова проверьте разрешения.");
    }
    void renderReceipt(const Ops::ManagedRequiredReceipt &receipt) {
        if (receipt.status == "complete") {
            status->setText("Отзыв подтверждён: локальная выдача заменена явным запретом. "
                "Будущие запуски этой сборки в том же профиле учитывают запрет, пока он сохранён; "
                "работающие процессы, открытые дескрипторы и административная политика не изменены. "
                "Для нового снимка проверьте разрешения.");
        } else if (receipt.attempted) {
            unconfirmed(QString(receipt.status == "partial" ? "Подтверждена только часть шагов отзыва. "
                                                            : "Команда не подтвердила завершение отзыва. ")
                        + reductionReasonText(receipt.reason.value_or(QString())));
        } else {
            status->setText(QString(receipt.status == "stale"
                ? "Выбранная сборка или локальное решение могли измениться. "
                : "Отзыв заблокирован или состояние не подтверждено. ")
                + "Команда не пыталась изменить разрешение. "
                + reductionReasonText(receipt.reason.value_or(QString()))
                + " Обновите список и снова проверьте разрешения.");
        }
    }
    void confirmReduction(Target target, QString scope,
                          Ops::ManagedRequiredReview accepted, quint64 token) {
        if (job || confirming || token != generation || !(selection() == std::optional<Target>(target))
            || accepted.status != "reviewed" || accepted.savedState != "granted" || !accepted.stateSha
            || !Ops::managedRequiredRevokeScope(scope))
            return;
        // Only the fresh exact review can reach this modal. Nothing has
        // been written; the token belongs solely to this invocation.
        confirming = true;
        controls();
        status->setText("Точная локальная выдача подтверждена. Требуется явное согласие на отзыв.");
        QMessageBox box(QMessageBox::Warning, "Отозвать обязательное разрешение",
                        "", QMessageBox::NoButton, this);
        box.setTextFormat(Qt::PlainText);
        box.setWindowModality(Qt::WindowModal);
        box.setText("ID приложения: " + target.id
            + "\nАктивный SHA-256 Bundle: " + target.active.digest
            + "\nОжидаемый издатель: " + (target.active.publisher.isEmpty()
                ? QString("unsigned (без подписи)") : target.active.publisher)
            + "\nРазрешение: " + scopeText(scope)
            + "\nЛокальное состояние: сохранена выдача → явный запрет.");
        box.setInformativeText("Запрет касается всех будущих запусков этой точной сборки "
            "в том же корне локального состояния. "
            "Другие версии не затрагиваются. Уже работающие процессы и открытые дескрипторы "
            "не отзываются немедленно. Административная политика не меняется. "
            "Подтвердите, только если действительно хотите сохранить запрет.");
        auto *approve = box.addButton("Отозвать (сохранить запрет)", QMessageBox::AcceptRole);
        auto *decline = box.addButton(QMessageBox::Cancel);
        box.setDefaultButton(decline);
        box.setEscapeButton(decline);
        box.exec();
        const bool approved = box.clickedButton() == approve;
        confirming = false;
        // Nested modal event handling must never permit a stale generation,
        // changed selection or replacement command to use this token.
        if (!approved || job || token != generation || !(selection() == std::optional<Target>(target))) {
            if (token == generation)
                invalidate("Подтверждение отменено. Отзыв не запускался. Снова проверьте разрешения.");
            else
                controls();
            return;
        }
        begin(Request::RequiredApply, target, scope, *accepted.stateSha);
    }
    void begin(Request request, std::optional<Target> target = {},
               const QString &scope = {}, const QString &stateSha = {}) {
        if (job || confirming)
            return;
        const bool list = request == Request::Inventory;
        const bool action = request == Request::RequiredReview || request == Request::RequiredApply;
        const bool apply = request == Request::RequiredApply;
        if (!list && (!target || !(selection() == target)))
            return;
        if (action && !Ops::managedRequiredRevokeScope(scope))
            return;
        if (apply && !Ops::isSha(stateSha))
            return;
        clearReport();
        QStringList args;
        if (list) {
            clearList();
            // List is always passive: no --verify, path lookup, trust
            // enrollment, or permission-profile access.
            args = {"ops", "inventory", "--json"};
        } else if (request == Request::Review) {
            args = {"app", "permissions", target->id, "--sha256", target->active.digest, "--json"};
        } else if (apply) {
            args = actionArguments(*target, scope, "permission-revoke");
            args << "--expected-state-sha256" << stateSha << "--confirm" << "--json";
        } else {
            args = actionArguments(*target, scope, "permission-review");
            args << "--json";
        }
        const quint64 token = ++generation;
        auto *p = job = new QProcess(this);
        activeRequest = request;
        stopping = false;
        if (apply) {
            applyingTarget = target;
            applyingScope = scope;
        }
        p->setChildProcessModifier([] { if (::setpgid(0, 0) != 0) ::_exit(126); });
        connect(p, &QProcess::started, this, [this, p, token] {
            if (job == p && token != generation)
                stopJob(); // invalidated while Starting
        });
        const auto dir = QCoreApplication::applicationDirPath();
        p->setWorkingDirectory(dir);
        p->setProgram(dir + "/bundle");
        p->setArguments(args);
        p->setStandardInputFile(QProcess::nullDevice());
        p->setProcessChannelMode(QProcess::SeparateChannels);
        output.clear();
        errorSize = 0;
        controls();
        status->setText(list ? "Чтение реестра…" : apply
            ? "Выполняется подтверждённый точный отзыв… Не прерывайте, если хотите получить итог."
            : action ? "Проверка точного сохранённого обязательного права для отзыва…"
                     : "Проверка точной выбранной сборки и локальных решений…");
        const auto cap = list ? Ops::inventoryLimit : action
            ? Ops::managedRequiredActionLimit : Ops::managedPermissionsLimit;
        auto readOut = [this, p, cap, token] { drain(p, QProcess::StandardOutput, cap, token); };
        auto readErr = [this, p, token] { drain(p, QProcess::StandardError, 65536, token); };
        connect(p, &QProcess::readyReadStandardOutput, this, readOut);
        connect(p, &QProcess::readyReadStandardError, this, readErr);
        connect(p, &QProcess::errorOccurred, this, [this, p, token](QProcess::ProcessError error) {
            if (job != p)
                return;
            if (token == generation)
                invalidate("Не удалось завершить команду Bundle. Достоверного ответа нет.");
            if (error == QProcess::FailedToStart)
                release(p);
        });
        connect(p, &QProcess::finished, this,
            [this, p, token, request, list, action, apply, target, scope, readOut, readErr]
            (int code, QProcess::ExitStatus exit) {
            if (job != p)
                return;
            readOut();
            readErr();
            if (token == generation) {
                if (exit != QProcess::NormalExit || (!action && code != 0)) {
                    if (apply)
                        unconfirmed("Команда завершилась без подтверждённого ответа.");
                    else
                        status->setText(list ? "Не удалось прочитать реестр. Списка нет."
                            : "Не удалось подтвердить выбранную активную версию. Обновите список вручную.");
                } else if (list) {
                    auto value = Ops::inventory(output, false);
                    if (value) renderInventory(*value);
                    else status->setText("Некорректный или неподдерживаемый ответ реестра. Списка нет.");
                } else if (!target || !(selection() == target)) {
                    if (apply)
                        unconfirmed("Выбор изменён. Ответ отброшен.");
                    else
                        status->setText("Выбор изменён. Отчёт отброшен.");
                } else if (request == Request::Review) {
                    auto value = Ops::managedPermissions(output, target->id, target->active);
                    if (!value)
                        status->setText("Ответ не подтверждает точную выбранную сборку. Отчёта нет. Обновите список вручную.");
                    else
                        renderDashboard(*value);
                } else if (apply) {
                    // Nonzero exit statuses are meaningful only together
                    // with a fully valid exact structured receipt.
                    auto receipt = Ops::managedRequiredReceipt(output, target->id, target->active, scope, code);
                    if (receipt)
                        renderReceipt(*receipt);
                    else
                        unconfirmed("Некорректный или несогласованный ответ об отзыве.");
                } else {
                    auto accepted = Ops::managedRequiredReview(output, target->id, target->active, scope, code);
                    if (!accepted) {
                        status->setText("Некорректный ответ проверки отзыва. Отзыв не запускался.");
                    } else if (accepted->status != "reviewed") {
                        reviewUnavailable(*accepted);
                    } else {
                        // Reap/release the read-only child before opening
                        // a nested modal; its old timer no longer owns any
                        // pending job. The fresh exact generation stays.
                        release(p);
                        confirmReduction(*target, scope, *accepted, token);
                        return;
                    }
                }
            }
            release(p);
        });
        QTimer::singleShot(deadline, p, [this, p, token] {
            if (job == p && token == generation)
                invalidate(applying() ? "Время ожидания ответа об отзыве истекло."
                                      : "Время чтения истекло. Отчёт отброшен.");
        });
        p->start();
    }

    void closeEvent(QCloseEvent *event) override {
        if (applying() || confirming) {
            // Do not silently hide an in-flight mutation or abandon its
            // receipt. The explicit cancel action still reports uncertainty.
            event->ignore();
            return;
        }
        if (job)
            invalidate("Чтение отменено.");
        QWidget::closeEvent(event);
    }
public:
    explicit ManagedApps(int deadlineMs) : deadline(deadlineMs) {
        setWindowTitle("Bundle: разрешения установленных приложений");
        resize(860, 720);
        auto *root = new QVBoxLayout(this);
        root->addWidget(plainLabel("Приложения из управляемого реестра текущего пользователя. "
            "Выберите точную активную сборку для обзора её локальных сохранённых разрешений. "
            "Обзор ничего не изменяет и не запускает приложение. "
            "Точный отзыв доступен только для выбранного сохранённого обязательного права после отдельного подтверждения."));
        auto *bar = new QHBoxLayout;
        bar->addWidget(refresh);
        bar->addWidget(review);
        bar->addStretch();
        bar->addWidget(cancel);
        root->addLayout(bar);
        root->addWidget(status);
        auto *results = new QHBoxLayout;
        auto *right = new QVBoxLayout;
        ids->setAccessibleName("Установленные приложения Bundle");
        detail->setAccessibleName("Локальные сохранённые разрешения выбранной сборки");
        detail->setReadOnly(true);
        detail->setUndoRedoEnabled(false);
        scopes->setAccessibleName("Сохранённые обязательные права, доступные для точного отзыва");
        scopes->setMaximumHeight(150);
        right->addWidget(selectedIdentity);
        right->addWidget(detail, 1);
        right->addWidget(plainLabel("Выберите сохранённое обязательное право для отдельной проверки отзыва:"));
        right->addWidget(scopes);
        right->addWidget(revoke);
        results->addWidget(ids, 1);
        results->addLayout(right, 3);
        root->addLayout(results, 1);
        connect(ids, &QListWidget::currentRowChanged, this, [this] {
            invalidate("Выбор изменён. Нажмите «Проверить разрешения» для нового снимка.");
            showIdentity();
        });
        connect(scopes, &QListWidget::currentRowChanged, this, [this] { controls(); });
        connect(refresh, &QPushButton::clicked, this, [this] { begin(Request::Inventory); });
        connect(review, &QPushButton::clicked, this, [this] { begin(Request::Review, selection()); });
        connect(revoke, &QPushButton::clicked, this, [this] {
            const auto scope = scopeSelection();
            if (scope)
                begin(Request::RequiredReview, selection(), *scope);
        });
        connect(cancel, &QPushButton::clicked, this, [this] {
            invalidate(applying() ? "Ожидание ответа об отзыве прервано." : "Чтение отменено.");
        });
        controls();
        // --apps is an explicit request for the list; only the passive
        // registry read starts automatically. Never auto-review or apply.
        begin(Request::Inventory);
    }
    ~ManagedApps() override {
        if (job) {
            disconnect(job, nullptr, this, nullptr);
            stopJob();
            job->waitForFinished(1500);
            // QProcess destruction also reaps a still-running child.
            // Destroy it explicitly before QWidget tears down its children.
            delete job;
            job = nullptr;
        }
    }
};

} // namespace

QWidget *createManagedApps(int deadlineMs) { return new ManagedApps(deadlineMs); }
