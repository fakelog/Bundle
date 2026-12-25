#include "managed_apps.h"
#include "ops_json.h"

#include <QCloseEvent>
#include <QCoreApplication>
#include <QHBoxLayout>
#include <QLabel>
#include <QListWidget>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QSignalBlocker>
#include <QTimer>
#include <QVBoxLayout>
#include <csignal>
#include <unistd.h>

namespace {
enum class Request { Inventory, Review };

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
    if (key == "documents-write") return "Запись документов (documents-write)";
    if (key == "desktop-settings") return "Настройки рабочего стола (desktop-settings)";
    if (key == "regional-settings") return "Язык и регион (regional-settings)";
    if (key == "user-fonts") return "Пользовательские шрифты (user-fonts)";
    if (key == "cups") return "Печать CUPS (cups)";
    if (key == "pcsc") return "Смарт-карты PC/SC (pcsc)";
    // The strict report parser allows only declared logical device keys
    // here. Actual device paths, names from the host and IDs never enter.
    return "Устройство (" + key + ")";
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
            + (*report.recipientScheme == "profile-v2" ? "profile-v2" : "legacy");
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
                *cancel = named(new QPushButton("Отменить чтение"), "managedCancel");
    QLabel *status = named(plainLabel(""), "managedStatus"),
           *selectedIdentity = named(plainLabel("Приложение не выбрано."), "managedIdentity");
    QListWidget *ids = named(new QListWidget, "managedApps");
    QPlainTextEdit *detail = named(new QPlainTextEdit, "managedDetail");
    QVector<Target> apps; // Only active identity from the passive registry list.
    QProcess *job = nullptr;
    QByteArray output;
    qsizetype errorSize = 0;
    quint64 generation = 0;

    std::optional<Target> selection() const {
        const auto row = ids->currentRow();
        if (row < 0 || row >= apps.size())
            return {};
        return apps.at(row);
    }

    void controls() {
        refresh->setEnabled(!job);
        review->setEnabled(!job && selection().has_value());
        cancel->setEnabled(job != nullptr);
    }
    void showIdentity() {
        const auto target = selection();
        selectedIdentity->setText(target ? identity(*target)
            + "\nЭто запись реестра, сама по себе она не подтверждает целостность или доверие."
            : QString("Приложение не выбрано."));
    }
    void clearList() {
        const QSignalBlocker block(ids);
        apps.clear();
        ids->clear();
        detail->clear();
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
    void invalidate(const QString &reason) {
        ++generation;
        detail->clear();
        output.clear();
        status->setText(reason);
        stopJob();
        // Keep job non-null until reaped; no second command during cancel.
        controls();
    }
    void release(QProcess *p) {
        if (job != p)
            return;
        job = nullptr;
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
        detail->clear();
        showIdentity();
        status->setText(inventory.absent ? "Управляемый реестр пользователя отсутствует."
            : apps.isEmpty() ? "Управляемый реестр пользователя пуст."
            : QString("Приложений в реестре: %1. Выберите приложение и проверьте разрешения.").arg(apps.size()));
    }
    void start(Request request) {
        if (job)
            return;
        const bool list = request == Request::Inventory;
        const auto target = selection();
        if (!list && !target)
            return;
        detail->clear();
        QStringList args;
        if (list) {
            clearList();
            // List is always passive: no --verify, path lookup, trust
            // enrollment, or permission-profile access.
            args = {"ops", "inventory", "--json"};
        } else {
            args = {"app", "permissions", target->id, "--sha256", target->active.digest, "--json"};
        }
        const quint64 token = ++generation;
        auto *p = job = new QProcess(this);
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
        status->setText(list ? "Чтение реестра…"
            : "Проверка точной выбранной сборки и локальных решений…");
        const auto cap = list ? Ops::inventoryLimit : Ops::managedPermissionsLimit;
        auto readOut = [this, p, cap, token] { drain(p, QProcess::StandardOutput, cap, token); };
        auto readErr = [this, p, token] { drain(p, QProcess::StandardError, 65536, token); };
        connect(p, &QProcess::readyReadStandardOutput, this, readOut);
        connect(p, &QProcess::readyReadStandardError, this, readErr);
        connect(p, &QProcess::errorOccurred, this, [this, p, token](QProcess::ProcessError error) {
            if (job != p)
                return;
            if (token == generation)
                invalidate("Не удалось завершить чтение через Bundle. Отчёта нет.");
            if (error == QProcess::FailedToStart)
                release(p);
        });
        connect(p, &QProcess::finished, this, [this, p, token, list, target, readOut, readErr]
            (int code, QProcess::ExitStatus exit) {
            if (job != p)
                return;
            readOut();
            readErr();
            if (token == generation) {
                if (exit != QProcess::NormalExit || code != 0) {
                    status->setText(list ? "Не удалось прочитать реестр. Списка нет."
                        : "Не удалось подтвердить выбранную активную версию. Обновите список вручную.");
                } else if (list) {
                    auto value = Ops::inventory(output, false);
                    if (value) renderInventory(*value);
                    else status->setText("Некорректный или неподдерживаемый ответ реестра. Списка нет.");
                } else if (!target || !(selection() == target)) {
                    status->setText("Выбор изменён. Отчёт отброшен.");
                } else {
                    auto value = Ops::managedPermissions(output, target->id, target->active);
                    if (!value) {
                        status->setText("Ответ не подтверждает точную выбранную сборку. Отчёта нет. Обновите список вручную.");
                    } else {
                        detail->setPlainText(reportText(*value));
                        status->setText(value->status == "observed" ? "Локальный снимок выбранной сборки получен."
                            : "Локальный снимок неполон. Неизвестные решения не означают выдачу или отказ.");
                    }
                }
            }
            release(p);
        });
        QTimer::singleShot(deadline, p, [this, p, token] {
            if (job == p && token == generation)
                invalidate("Время чтения истекло. Отчёт отброшен.");
        });
        p->start();
    }

    void closeEvent(QCloseEvent *event) override {
        invalidate("Чтение отменено.");
        QWidget::closeEvent(event);
    }
public:
    explicit ManagedApps(int deadlineMs) : deadline(deadlineMs) {
        setWindowTitle("Bundle: разрешения установленных приложений");
        resize(860, 660);
        auto *root = new QVBoxLayout(this);
        root->addWidget(plainLabel("Приложения из управляемого реестра текущего пользователя. "
            "Выберите точную активную сборку для обзора её локальных сохранённых разрешений. "
            "Обзор ничего не изменяет и не запускает приложение."));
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
        right->addWidget(selectedIdentity);
        right->addWidget(detail, 1);
        results->addWidget(ids, 1);
        results->addLayout(right, 3);
        root->addLayout(results, 1);
        connect(ids, &QListWidget::currentRowChanged, this, [this] {
            invalidate("Выбор изменён. Нажмите «Проверить разрешения» для нового снимка.");
            showIdentity();
        });
        connect(refresh, &QPushButton::clicked, this, [this] { start(Request::Inventory); });
        connect(review, &QPushButton::clicked, this, [this] { start(Request::Review); });
        connect(cancel, &QPushButton::clicked, this, [this] { invalidate("Чтение отменено."); });
        controls();
        // --apps is an explicit request for the list; only the passive
        // registry read starts automatically. Never auto-review a revision.
        start(Request::Inventory);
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
