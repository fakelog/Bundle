#include "personal_services.h"

#include <QApplication>
#include <QCloseEvent>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QListWidget>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QSet>
#include <QTimer>
#include <QVBoxLayout>
#include <functional>
#include <limits>
#include <memory>
#include <unistd.h>

namespace {
bool serviceId(const QString &id)
{
    static const QRegularExpression re(R"(\A[a-z](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z](?:[a-z0-9-]*[a-z0-9])?)*\z)");
    return id.size() <= 128 && re.match(id).hasMatch();
}
bool sha(const QJsonValue &v)
{
    static const QRegularExpression re(R"(\A[0-9a-f]{64}\z)");
    return re.match(v.toString()).hasMatch();
}
bool revision(const QJsonValue &v)
{
    auto r = v.toObject();
    return sha(r["sha256"]) && sha(r["publisher"]);
}
QString describe(const QJsonValue &v)
{
    const auto r = v.toObject();
    return v.isNull() ? QString("нет") : r["sha256"].toString() + "\n  Издатель: " + r["publisher"].toString();
}
bool own(const QJsonObject &o)
{
    return o["uid"].toInteger(-1) == qint64(getuid()) && serviceId(o["id"].toString());
}
bool selection(const QJsonObject &o)
{
    const auto curr = o["current"], prev = o["previous"];
    return own(o) && o["generation"].toInteger(-1) >= 1 && o["history"].isArray()
        && (curr.isNull() || revision(curr)) && (prev.isNull() || revision(prev));
}
QString requirements(const QJsonObject &p)
{
    const auto entry = p["entrypoint"].toString();
    static const QRegularExpression part(R"(\A[A-Za-z0-9_.-]{1,255}\z)");
    const auto parts = entry.split('/');
    if (entry.size() > 1024 || parts.size() > 32) return {};
    for (const auto &s : parts) if (s == "." || s == ".." || !part.match(s).hasMatch()) return {};
    const auto r = p["resources"].toObject();
    auto cpu = r["cpu_quota_percent"].toInteger(-1), mem = r["memory_max_bytes"].toInteger(-1);
    auto tasks = r["tasks_max"].toInteger(-1);
    if (cpu < 1 || cpu > 1000 || mem < (1LL << 24) || mem > (1LL << 40) || tasks < 1 || tasks > 1024
        || r["network"].toString() != "none") return {};
    return QString("Точка входа: %1\nСеть: нет; CPU: %2%; память: %3 байт; максимум задач: %4.")
        .arg(entry).arg(cpu).arg(mem).arg(tasks);
}

class PersonalServices final : public QWidget {
    QListWidget *ids = new QListWidget;
    QPlainTextEdit *details = new QPlainTextEdit;
    QLabel *status = new QLabel;
    QHBoxLayout *actions = new QHBoxLayout;
    QPushButton *refresh, *install, *update, *rollback, *remove, *preview;
    QProcess *job = nullptr;
    bool changing = false, needsRefresh = true, active = false, previous = false;
    using Response = std::function<bool(const QJsonDocument &)>;

    QString selected() const { return ids->currentItem() ? ids->currentItem()->text() : QString(); }
    void controls() {
        const bool idle = !job, usable = idle && !needsRefresh;
        ids->setEnabled(usable);
        refresh->setEnabled(idle);
        install->setEnabled(usable);
        for (auto *b : {update, remove, preview}) b->setEnabled(usable && active);
        rollback->setEnabled(usable && active && previous);
    }
    void run(const QStringList &args, Response done, bool mutate = false) {
        if (job) return;
        auto *p = job = new QProcess(this);
        changing = mutate;
        controls();
        status->setText(mutate ? "Изменение выбора версии…" : "Чтение…");
        p->setProgram(QCoreApplication::applicationDirPath() + "/bundle");
        p->setArguments(QStringList{"service", "personal"} + args + QStringList{"--json"});
        p->setStandardInputFile(QProcess::nullDevice());
        p->setStandardErrorFile(QProcess::nullDevice());
        auto out = std::make_shared<QByteArray>();
        constexpr qsizetype limit = 4 * 1024 * 1024;
        auto drain = [p, out] {
            if (out->size() <= limit) out->append(p->read(limit + 1 - out->size()));
            if (out->size() > limit) p->kill();
        };
        connect(p, &QProcess::readyReadStandardOutput, this, drain);
        auto finish = [this, p, out, drain, done, mutate](bool ok) {
            if (job != p) return;
            drain();
            job = nullptr;
            changing = false;
            p->deleteLater();
            controls();
            status->clear();
            if (!ok || out->size() > limit || !done(QJsonDocument::fromJson(*out))) {
                if (mutate) { needsRefresh = true; controls(); }
                details->clear();
                status->setText(mutate ? "Результат не подтверждён. Обновите список перед новой попыткой."
                                       : "Не удалось прочитать данные или подтвердить план. Обновите список.");
            }
        };
        connect(p, &QProcess::finished, this, [finish](int code, QProcess::ExitStatus st) {
            finish(code == 0 && st == QProcess::NormalExit);
        });
        connect(p, &QProcess::errorOccurred, this, [finish](QProcess::ProcessError e) {
            if (e == QProcess::FailedToStart) finish(false);
        });
        QTimer::singleShot(60000, p, [p] { if (p->state() != QProcess::NotRunning) p->kill(); });
        p->start();
    }
    void list(const QString &notice = {}) {
        needsRefresh = true;
        active = previous = false;
        ids->clear();
        details->clear();
        run({"list"}, [this, notice](const QJsonDocument &d) {
            if (!d.isArray()) return false;
            QStringList list;
            QSet<QString> seen;
            for (const auto &v : d.array()) {
                auto o = v.toObject();
                const auto id = o["id"].toString();
                if (!selection(o) || seen.contains(id)) return false;
                seen.insert(id);
                list << id;
            }
            ids->addItems(list);
            needsRefresh = false;
            controls();
            status->setText(!notice.isEmpty() ? notice : (list.isEmpty() ? "Личных служб пока нет." : "Выберите службу."));
            return true;
        });
    }
    void info() {
        const auto id = selected();
        active = previous = false;
        details->clear();
        controls();
        if (id.isEmpty() || needsRefresh) return;
        run({"info", id}, [this, id](const QJsonDocument &d) {
            const auto o = d.object();
            if (!selection(o) || o["id"].toString() != id) return false;
            details->setPlainText("Служба: " + id + "\nВыбранная версия: " + describe(o["current"])
                + "\nПредыдущая версия: " + describe(o["previous"]));
            active = !o["current"].isNull();
            previous = !o["previous"].isNull();
            controls();
            return true;
        });
    }
    void review(const QString &op, const QString &label) {
        const auto expectedId = op == "install" ? QString() : selected();
        bool file = op == "install" || op == "update";
        const auto arg = file ? QFileDialog::getOpenFileName(this, "Выберите подписанный пакет службы") : expectedId;
        if (arg.isEmpty()) return;
        run({op + "-plan", arg}, [=](const QJsonDocument &d) {
            const auto env = d.object(), plan = env["plan"].toObject();
            const auto id = plan["id"].toString(), hash = env["plan_sha256"].toString();
            const auto gen = plan["generation"].toInteger(-1);
            if (!own(plan) || plan["scope"].toString() != "personal-user" || plan["operation"].toString() != op
                || (!expectedId.isEmpty() && id != expectedId) || !sha(env["plan_sha256"]) || gen < 0) return false;
            QString report = "Служба: " + id + "\nУчётная запись: " + QString::number(getuid()) + "\n";
            const auto req = requirements(plan);
            if (op == "start") {
                if (plan["version"].toInt(-1) != 1 || gen == 0 || req.isEmpty() || !revision(plan["revision"])
                    || !sha(plan["selection_sha256"]) || !env["execution_attempted"].isBool()
                    || env["execution_attempted"].toBool() || !env["readiness_claimed"].isBool()
                    || env["readiness_claimed"].toBool()) return false;
                details->setPlainText(report + "Проверенная версия: " + describe(plan["revision"]) + "\n" + req);
                status->setText("Это только план. Служба не запускалась; готовность не проверялась.");
                return true;
            }
            const auto curr = plan["current"], target = plan["target"];
            if (gen == std::numeric_limits<qint64>::max()
                || (gen == 0 ? !plan["prior_state_sha256"].isNull() : !sha(plan["prior_state_sha256"]))
                || (op == "install" ? !curr.isNull() : (gen == 0 || !revision(curr)))
                || (op == "remove" ? (!target.isNull() || !plan["resources"].isNull() || !plan["entrypoint"].isNull())
                                   : (!revision(target) || req.isEmpty() || curr == target))) return false;
            report += "Текущая версия: " + describe(curr) + "\nПосле изменения: " + describe(target)
                + (op == "remove" ? QString() : "\n" + req)
                + "\nSHA-256 плана: " + hash + "\n\nМеняется только выбор версии. Данные службы не откатываются и не удаляются. Служба не будет запущена.";
            details->setPlainText(report);
            QMessageBox box(QMessageBox::Question, label, label + "?\n\n" + report,
                            QMessageBox::Yes | QMessageBox::Cancel, this);
            box.setTextFormat(Qt::PlainText);
            box.setDefaultButton(QMessageBox::Cancel);
            if (box.exec() != QMessageBox::Yes) {
                status->setText("Отменено. Изменение не запрашивалось.");
                return true;
            }
            run({op, arg, "--expected-plan-sha256", hash, "--confirm"}, [=](const QJsonDocument &receipt) {
                const auto o = receipt.object();
                if (!selection(o) || o["id"].toString() != id || o["generation"].toInteger() != gen + 1
                    || o["current"] != target || o["previous"] != (target.isNull() ? target : curr)) return false;
                list(target.isNull() ? "Выбор версии снят. Данные службы сохранены."
                                     : "Выбор версии сохранён. Служба не запускалась.");
                return true;
            }, true);
            return true;
        });
    }
    void closeEvent(QCloseEvent *event) override {
        if (!changing) { QWidget::closeEvent(event); return; }
        event->ignore();
        status->setText("Дождитесь результата изменения.");
    }
public:
    PersonalServices() {
        setWindowTitle("Личные службы Bundle");
        resize(840, 460);
        auto *layout = new QVBoxLayout(this);
        layout->addWidget(new QLabel("Версии служб вашей учётной записи. Запуск служб пока недоступен."));
        auto *row = new QHBoxLayout;
        ids->setObjectName("services");
        details->setReadOnly(true);
        row->addWidget(ids, 1);
        row->addWidget(details, 3);
        layout->addLayout(row, 1);
        layout->addLayout(actions);
        auto button = [this](const QString &op, const QString &text) {
            auto *b = new QPushButton(text);
            actions->addWidget(b);
            b->setObjectName(op);
            connect(b, &QPushButton::clicked, this, [=] {
                if (op == "list") list(); else review(op, text);
            });
            return b;
        };
        refresh = button("list", "Обновить список");
        install = button("install", "Установить");
        update = button("update", "Обновить версию");
        rollback = button("rollback", "Вернуть предыдущую версию");
        remove = button("remove", "Снять выбор версии");
        preview = button("start", "План запуска");
        layout->addWidget(status);
        status->setTextFormat(Qt::PlainText);
        connect(ids, &QListWidget::currentRowChanged, this, [this] { info(); });
        list();
    }
};
}
QWidget *createPersonalServices() { return new PersonalServices; }
