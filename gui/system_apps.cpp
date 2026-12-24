#include "system_apps.h"
#include "ops_json.h"

#include <QAbstractItemView>
#include <QCloseEvent>
#include <QCoreApplication>
#include <QHBoxLayout>
#include <QLabel>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>
#include <QWidget>

namespace {

enum class Request { List, Inspect };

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

class SystemApps final : public QWidget {
    QPushButton *refresh = new QPushButton("Обновить список");
    QPushButton *inspect = new QPushButton("Проверить выбранный слот");
    QPushButton *cancel = new QPushButton("Отменить чтение");
    QLabel *status = plainLabel("Список не запрашивался. Нажмите «Обновить список».", "systemAppsStatus");
    QLabel *detailStatus = plainLabel("Выберите слот после чтения списка.", "systemAppsDetailStatus");
    QTableWidget *table = new QTableWidget;
    QPlainTextEdit *detail = new QPlainTextEdit;
    QVector<Ops::SystemSlot> rows;
    QProcess *job = nullptr;
    Request request = Request::List;
    QString requestId;
    quint64 generation = 0;
    QByteArray output;
    qsizetype errorSize = 0;

    const Ops::SystemSlot *selectedRow() const {
        const int row = table->currentRow();
        if (row < 0 || row >= rows.size() || !table->item(row, 0)
            || !table->item(row, 0)->isSelected())
            return nullptr;
        const auto &slot = rows.at(row);
        // Never derive a command argument from a visible table cell.
        return Ops::isSystemAppId(slot.id) ? &slot : nullptr;
    }
    std::optional<QString> selectedId() const {
        const auto *slot = selectedRow();
        if (!slot || slot->status != "metadata_observed")
            return {};
        return slot->id;
    }
    void updateButtons() {
        refresh->setEnabled(!job);
        inspect->setEnabled(!job && selectedId().has_value());
        cancel->setEnabled(job != nullptr);
        table->setEnabled(!job || request == Request::Inspect);
    }
    void clearList() {
        rows.clear();
        table->clearSelection();
        table->setRowCount(0);
        detail->clear();
    }
    void stopJob() {
        // Only our exact managed read-only child. No process-group or PID
        // traversal; a fixed verifier subprocess may finish independently.
        if (job && job->state() != QProcess::NotRunning)
            job->kill();
    }
    void invalidate(const QString &why) {
        ++generation;
        output.clear();
        detail->clear();
        if (request == Request::List) {
            clearList();
            status->setText(why);
            detailStatus->setText("Наблюдение слота отсутствует.");
        } else {
            detailStatus->setText(why);
        }
        stopJob();
        updateButtons();
    }
    bool current(QProcess *p, quint64 token) const {
        return job == p && generation == token;
    }
    void release(QProcess *p) {
        if (job != p)
            return;
        job = nullptr;
        output.clear();
        disconnect(p, nullptr, this, nullptr);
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
            if (!current(p, token))
                continue;
            const auto cap = request == Request::List ? Ops::systemAppsListLimit : Ops::systemAppsInspectLimit;
            const bool err = channel == QProcess::StandardError;
            if (n > (err ? 65536 - errorSize : cap - output.size())) {
                invalidate("Превышен предел ответа; наблюдение отброшено.");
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

    void start(Request next, const QString &id = {}) {
        if (job)
            return;
        if (next == Request::Inspect && (!Ops::isSystemAppId(id) || selectedId() != id))
            return;
        request = next;
        requestId = id;
        output.clear();
        errorSize = 0;
        if (next == Request::List) {
            clearList();
            status->setText("Читается список системного места…");
            detailStatus->setText("Слот не выбран.");
        } else {
            detail->clear();
            detailStatus->setText("Проверяется точный слот: " + id + "…");
        }
        const auto token = ++generation;
        auto *p = job = new QProcess(this);
        p->setProgram(QCoreApplication::applicationDirPath() + "/bundle");
        p->setArguments(next == Request::List
            ? QStringList{"system-apps", "list", "--json"}
            : QStringList{"system-apps", "inspect", id, "--json"});
        p->setStandardInputFile(QProcess::nullDevice());
        p->setProcessChannelMode(QProcess::SeparateChannels);
        // Keep the user's environment: canonical/ordinary HOME and XDG
        // observations must reflect that process, not a synthetic profile.
        connect(p, &QProcess::started, this, [this, p, token] {
            if (job == p && !current(p, token))
                stopJob();
        });
        connect(p, &QProcess::readyReadStandardOutput, this, [this, p, token] {
            drain(p, QProcess::StandardOutput, token);
        });
        connect(p, &QProcess::readyReadStandardError, this, [this, p, token] {
            drain(p, QProcess::StandardError, token);
        });
        connect(p, &QProcess::errorOccurred, this, [this, p, token](QProcess::ProcessError e) {
            if (job != p)
                return;
            if (current(p, token))
                invalidate("Не удалось прочитать сведения через Bundle. Наблюдение отброшено.");
            if (e == QProcess::FailedToStart)
                release(p);
        });
        connect(p, &QProcess::finished, this, [this, p, token, next, id](int exit, QProcess::ExitStatus how) {
            if (job != p)
                return;
            drain(p, QProcess::StandardOutput, token);
            drain(p, QProcess::StandardError, token);
            if (current(p, token)) {
                if (next == Request::List) {
                    const auto list = how == QProcess::NormalExit ? Ops::systemSlots(output) : std::nullopt;
                    if (list && (list->status == "unknown" ? exit != 0 : exit == 0)) {
                        render(*list);
                    } else {
                        clearList();
                        status->setText("Список недоступен: ответ некорректен или несовместим.");
                        detailStatus->setText("Это не пустой список. Обновите вручную.");
                    }
                } else {
                    const auto value = how == QProcess::NormalExit && selectedId() == id
                        ? Ops::systemInspect(output, id) : std::nullopt;
                    if (value && (value->status == "observed" ? exit == 0 : exit != 0)) {
                        detail->setPlainText(inspectText(*value));
                        detailStatus->setText(value->status == "observed"
                            ? "Проверенный снимок; запуск не подтверждён."
                            : "Сведения о слоте не подтверждены. Повторите чтение вручную.");
                    } else {
                        detail->clear();
                        detailStatus->setText("Ответ некорректен, недоступен или уже не соответствует выбору. "
                                              "Наблюдение отброшено; повторите вручную.");
                    }
                }
            }
            release(p);
        });
        QTimer::singleShot(next == Request::List ? 30000 : 120000, this, [this, p, token] {
            if (current(p, token))
                invalidate("Время чтения истекло. Наблюдение отброшено.");
        });
        updateButtons();
        p->start();
    }
    void closeEvent(QCloseEvent *event) override {
        if (job)
            invalidate("Чтение отменено.");
        QWidget::closeEvent(event);
    }

public:
    explicit SystemApps(QWidget *parent) : QWidget(parent, Qt::Window) {
        setWindowTitle("Системные приложения Bundle");
        resize(920, 680);
        auto *root = new QVBoxLayout(this);
        root->addWidget(plainLabel(
            "Только чтение системного места установки /usr/lib/bundle/system-apps. "
            "Не проверяет происхождение будущего процесса; ничего не устанавливает, "
            "не запускает и не меняет разрешения.", "systemAppsDisclaimer"));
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
        connect(cancel, &QPushButton::clicked, this, [this] {
            if (job)
                invalidate("Чтение отменено. Наблюдение отброшено.");
        });
        connect(table, &QTableWidget::itemSelectionChanged, this, [this] {
            detail->clear();
            if (job && request == Request::Inspect && selectedId() != requestId)
                invalidate("Выбран другой слот; предыдущее наблюдение отброшено.");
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
        if (job) {
            disconnect(job, nullptr, this, nullptr);
            stopJob();
            job->waitForFinished(1500);
        }
    }
};

} // namespace

QWidget *createSystemApps(QWidget *parent)
{
    return new SystemApps(parent);
}
