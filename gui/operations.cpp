#include "operations.h"
#include "ops_json.h"

#include <QCheckBox>
#include <QCloseEvent>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QTimer>
#include <QTemporaryDir>
#include <csignal>
#include <memory>
#include <unistd.h>
#include <QVBoxLayout>

namespace {
enum class Request { Inventory, Plan };

template<class T> T *named(T *item, const char *name) { item->setObjectName(name); return item; }
QLabel *label(const QString &s) {
    auto *l = new QLabel(s); l->setTextFormat(Qt::PlainText); l->setWordWrap(true);
    l->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
    return l;
}
QString revisionText(const Ops::Revision &r) {
    return "Дайджест Bundle (SHA-256): " + r.digest + "\n  Издатель: " + (r.publisher.isEmpty() ? "нет (без подписи)" : r.publisher);
}
QString recordText(const QString &title, const Ops::Record &r) {
    const QString scopes = !r.scopes ? "не проверены" : r.scopes->isEmpty() ? "нет" : r.scopes->join(", ");
    return title + "\n  " + revisionText(r.revision) + "\n  Целостность: " + r.integrity +
        "\n  Локальное доверие: " + r.trust + "\n  Запрошенные разрешения (не выданные): " + scopes;
}
QString entryText(const QString &title, const Ops::Entry &e) {
    return title + "\nАктивная:\n  " + revisionText(e.active) + "\nПредыдущая: " +
        (e.previous ? "\n  " + revisionText(*e.previous) : "нет");
}

class Operations final : public QWidget {
    const int deadline;
    QLineEdit *kit = named(new QLineEdit, "kit"), *policy = named(new QLineEdit, "policy"),
              *expected = named(new QLineEdit, "expectedSha");
    QCheckBox *verify = named(new QCheckBox("Проверить каждую ревизию"), "verify");
    QPushButton *inventory = named(new QPushButton("Прочитать реестр"), "inventory"),
                *plan = named(new QPushButton("Сверить план"), "reviewPlan"),
                *cancel = named(new QPushButton("Отменить чтение"), "cancel");
    QLabel *status = named(label("Выберите действие. Ничего не изменяется."), "opsStatus");
    QListWidget *ids = named(new QListWidget, "apps");
    QPlainTextEdit *detail = named(new QPlainTextEdit, "detail");
    QStringList rows;
    QProcess *job = nullptr;
    std::unique_ptr<QTemporaryDir> scratch;
    QByteArray output;
    qsizetype errorSize = 0;
    quint64 generation = 0;

    void clear() {
        rows.clear(); ids->clear(); detail->clear();
    }
    void busy(bool b) { inventory->setEnabled(!b); plan->setEnabled(!b); cancel->setEnabled(b); }
    // Invalidate synchronously. Do not enable a new job until the old one is reaped.
    void stopJob() {
        if (!job || job->state() == QProcess::NotRunning) return;
        // This child is the leader of its own process group (see setup below).
        // Stop its fixed system verifier too; never signal our own group.
        const auto pid = job->processId();
        if (pid > 0) ::kill(-pid, SIGKILL);
        job->kill();
    }
    void invalidate(const QString &reason) {
        ++generation; clear(); output.clear(); status->setText(reason);
        stopJob();
    }
    void release(QProcess *p) {
        if (job != p) return;
        job = nullptr; scratch.reset(); output.clear(); busy(false); p->deleteLater();
    }
    void drain(QProcess *p, QProcess::ProcessChannel channel, qsizetype limit, quint64 token) {
        if (job != p || token != generation) return;
        p->setReadChannel(channel);
        char buf[16384];
        while (p->bytesAvailable() > 0) {
            const qint64 n = p->read(buf, sizeof buf);
            if (n <= 0) break;
            const bool err = channel == QProcess::StandardError;
            if (n > limit - (err ? errorSize : output.size())) {
                invalidate("Превышен предел ответа; результат отброшен."); return;
            }
            if (err) errorSize += n; else output.append(buf, n);
        }
    }
    void showRows(const QStringList &names) {
        ids->addItems(names);
        if (!names.isEmpty()) ids->setCurrentRow(0);
    }
    void render(const Ops::Inventory &in) {
        QStringList names;
        for (const auto &a : in.apps) {
            names << a.id;
            rows << a.id + "\n" + recordText("Активная:", a.active) + "\n\n" +
                (a.previous ? recordText("Предыдущая:", *a.previous) : "Предыдущая: нет");
        }
        QString summary = in.absent ? "Реестр пользователя отсутствует." :
            in.apps.isEmpty() ? "Реестр пользователя существует и пуст." :
            QString("Реестр пользователя: приложений %1.").arg(in.apps.size());
        summary += in.verified ? " Проверка запрошена; доверие указано отдельно для каждой ревизии."
                               : " Целостность и доверие не проверялись.";
        status->setText(summary); showRows(names);
    }
    void render(const Ops::Plan &p, const QString &pin) {
        QStringList names;
        for (const auto &a : p.actions) {
            names << a.id;
            rows << a.id + "\nДействие: " + a.action + "\nГотовность отката: " + a.rollback +
                "\nРазмер пакета, байт: " + QString::number(a.packageBytes) + "\n\n" +
                (a.before ? entryText("До:", *a.before) : "До: не установлено") + "\n\n" + entryText("После (план):", a.after);
        }
        const auto bytes = p.stagingBytes ? QString::number(*p.stagingBytes) : QString("неизвестен (переполнение)");
        status->setText("SHA-256 совпал. Это локальный снимок, не разрешение и не результат установки."
                        "\nПлан: " + pin + "\nКомплект: " + p.kitSha + "\nПолитика: " + p.policySha +
                        "\nВерхняя граница места для подготовки, байт: " + bytes);
        showRows(names);
    }
    void start(Request kind) {
        if (job) return;
        clear();
        const bool list = kind == Request::Inventory, checked = verify->isChecked();
        const auto pin = expected->text();
        // No path resolution against cwd, URL interpretation or shell expansion.
        auto absolute = [](const QString &s) { return s.startsWith('/') && !s.contains(QChar::Null); };
        if (!list && (!absolute(kit->text()) || !absolute(policy->text()) || !Ops::isSha(pin))) {
            status->setText("Нужны два абсолютных локальных пути и согласованный SHA-256: 64 строчных hex-символа.");
            return;
        }
        QStringList args;
        if (list) {
            args = {"ops", "inventory", "--json"};
            if (checked) args << "--verify";
        } else args = {"ops", "deploy", "plan", kit->text(), "--policy", policy->text(), "--json"};
        const auto token = ++generation;
        if (!list || checked) {
            // The CLI's system signature verifier uses short-lived scratch
            // files. Own their parent so cancellation cannot strand them.
            scratch = std::make_unique<QTemporaryDir>();
            if (!scratch->isValid()) {
                scratch.reset(); status->setText("Недоступен временный каталог проверки."); return;
            }
        }
        auto *p = job = new QProcess(this);
        p->setChildProcessModifier([] { if (::setpgid(0, 0) != 0) ::_exit(126); });
        if (scratch) {
            auto env = QProcessEnvironment::systemEnvironment();
            env.insert("TMPDIR", scratch->path());
            p->setProcessEnvironment(env);
        }
        connect(p, &QProcess::started, this, [=] {
            if (job == p && token != generation) stopJob(); // canceled during Starting
        });
        const auto dir = QCoreApplication::applicationDirPath();
        p->setWorkingDirectory(dir);
        p->setProgram(dir + "/bundle");
        p->setArguments(args);
        p->setStandardInputFile(QProcess::nullDevice());
        p->setProcessChannelMode(QProcess::SeparateChannels);
        output.clear(); errorSize = 0; busy(true); status->setText("Идёт чтение…");
        const auto cap = list ? Ops::inventoryLimit : Ops::planLimit;
        auto readOut = [=] { drain(p, QProcess::StandardOutput, cap, token); };
        auto readErr = [=] { drain(p, QProcess::StandardError, 65536, token); };
        connect(p, &QProcess::readyReadStandardOutput, this, readOut);
        connect(p, &QProcess::readyReadStandardError, this, readErr);
        connect(p, &QProcess::errorOccurred, this, [=](QProcess::ProcessError err) {
            if (job != p) return;
            if (token == generation) invalidate("Не удалось прочитать данные через Bundle. Результата нет.");
            if (err == QProcess::FailedToStart) release(p);
        });
        connect(p, &QProcess::finished, this, [=](int code, QProcess::ExitStatus exit) {
            if (job != p) return;
            readOut(); readErr();
            if (token == generation) {
                if (exit != QProcess::NormalExit || code != 0) {
                    status->setText("Ошибка чтения: реестр или входные данные недоступны либо некорректны. Результата нет.");
                } else if (!list && QCryptographicHash::hash(output, QCryptographicHash::Sha256).toHex() != pin.toLatin1()) {
                    status->setText("SHA-256 не совпал. Текущий план не показан.");
                } else if (list) {
                    auto value = Ops::inventory(output, checked);
                    if (value) render(*value); else status->setText("Некорректный или неподдерживаемый ответ реестра v1.");
                } else {
                    auto value = Ops::plan(output);
                    if (value) render(*value, pin); else status->setText("Некорректный или неподдерживаемый план v1.");
                }
            }
            release(p);
        });
        QTimer::singleShot(deadline, p, [=] {
            if (job == p && token == generation) invalidate("Время чтения истекло; результат отброшен.");
        });
        p->start();
    }
    void closeEvent(QCloseEvent *e) override {
        invalidate("Чтение отменено."); QWidget::closeEvent(e);
    }
public:
    explicit Operations(int ms) : deadline(ms) {
        setWindowTitle("Оператор Bundle: только чтение");
        resize(800, 680);
        auto *root = new QVBoxLayout(this);
        auto *bar = new QHBoxLayout;
        bar->addWidget(inventory); bar->addWidget(verify); bar->addStretch(); bar->addWidget(cancel);
        root->addLayout(bar);
        root->addWidget(label("Сверка с ранее согласованным планом. Укажите локальные абсолютные пути. "
                              "Получите ожидаемый SHA-256 отдельно от комплекта."));
        auto *form = new QFormLayout;
        form->addRow("&Каталог комплекта:", kit); form->addRow("&Файл политики:", policy);
        form->addRow("&Ожидаемый SHA-256:", expected); root->addLayout(form);
        root->addWidget(plan); root->addWidget(status);
        auto *results = new QHBoxLayout;
        ids->setAccessibleName("Приложения");
        detail->setAccessibleName("Ревизии и действия");
        detail->setReadOnly(true); detail->setUndoRedoEnabled(false);
        results->addWidget(ids, 1); results->addWidget(detail, 3); root->addLayout(results, 1);
        busy(false);
        connect(ids, &QListWidget::currentRowChanged, this, [this](int row) {
            detail->setPlainText(row >= 0 && row < rows.size() ? rows.at(row) : QString());
        });
        auto edited = [this] { invalidate("Данные изменены. Для нового снимка повторите чтение."); };
        for (auto *field : {kit,policy,expected}) connect(field, &QLineEdit::textChanged, this, edited);
        connect(verify, &QCheckBox::toggled, this, edited);
        connect(cancel, &QPushButton::clicked, this, [this] { invalidate("Чтение отменено."); });
        connect(inventory, &QPushButton::clicked, this, [this] { start(Request::Inventory); });
        connect(plan, &QPushButton::clicked, this, [this] { start(Request::Plan); });
    }
    ~Operations() override {
        if (job) {
            disconnect(job, nullptr, this, nullptr);
            stopJob();
            job->waitForFinished(1500);
        }
    }
};
} // namespace

QWidget *createOperations(int deadlineMs) { return new Operations(deadlineMs); }
