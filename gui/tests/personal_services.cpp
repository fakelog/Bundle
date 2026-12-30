#include "personal_services.h"
#include <QApplication>
#include <QFileDialog>
#include <QLabel>
#include <QListWidget>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTest>
#include <QTimer>
#include <cstdio>
#include <cstdlib>
#include <memory>

namespace {
void require(bool ok, const char *reason) {
    if (!ok) { std::fprintf(stderr, "%s\n", reason); std::exit(1); }
}
}
int main(int argc, char **argv)
{
    QApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
    QApplication app(argc, argv);
    const QString op = qEnvironmentVariable("OP"), mode = qEnvironmentVariable("MODE");
    const auto file = qEnvironmentVariable("ARTIFACT");
    std::unique_ptr<QWidget> window(createPersonalServices());
    window->show();
    auto *ids = window->findChild<QListWidget *>();
    auto *details = window->findChild<QPlainTextEdit *>();
    auto *button = window->findChild<QPushButton *>(op);
    auto status = [&](const QString &text) {
        for (auto *l : window->findChildren<QLabel *>()) if (l->text().contains(text)) return true;
        return false;
    };
    require(ids && details && button, "missing personal controls");
    require(QTest::qWaitFor([&] { return ids->count() == 1 && ids->isEnabled(); }), "list failed");
    ids->setCurrentRow(0);
    require(QTest::qWaitFor([&] { return details->toPlainText().contains(QString(64, 'a')) && ids->isEnabled(); }),
            "info failed");
    int prompts = 0;
    QTimer answer;
    QObject::connect(&answer, &QTimer::timeout, [&] {
        if (auto *picker = qobject_cast<QFileDialog *>(QApplication::activeModalWidget())) {
            picker->selectFile(file);
            static_cast<QDialog *>(picker)->accept();
        } else if (auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget())) {
            ++prompts;
            require(mode != "invalid" && op != "start", "unreviewed plan prompted for mutation");
            require(box->defaultButton() == box->button(QMessageBox::Cancel), "unsafe default");
            require(box->text().contains(QString(64, 'c')) && box->text().contains("org.test.worker")
                && box->text().contains("Данные службы не откатываются"), "incomplete review");
            box->button(mode == "cancel" ? QMessageBox::Cancel : QMessageBox::Yes)->click();
        }
    });
    answer.start(5);
    button->click();
    if (mode == "invalid")
        require(QTest::qWaitFor([&] { return status("Не удалось"); }), "accepted mismatched plan");
    else if (mode == "stale" || mode == "badreceipt") {
        require(QTest::qWaitFor([&] { return status("Результат не подтверждён"); }), "unconfirmed change reported");
        for (const auto *name : {"install", "update", "rollback", "remove", "start"})
            require(!window->findChild<QPushButton *>(name)->isEnabled(), "unconfirmed change allowed retry");
        window->findChild<QPushButton *>("list")->click();
        require(QTest::qWaitFor([&] { return status("Выберите службу") && ids->isEnabled(); }), "refresh failed");
    } else if (op == "start")
        require(QTest::qWaitFor([&] { return status("Служба не запускалась") && details->toPlainText().contains("bin/worker"); }),
                "start review missing");
    else if (mode == "cancel")
        require(QTest::qWaitFor([&] { return status("Отменено"); }), "cancel failed");
    else
        require(QTest::qWaitFor([&] { return prompts == 1 && status(op == "remove" ? "Выбор версии снят" : "Выбор версии сохранён") && ids->count() == (op == "remove" ? 0 : op == "install" ? 2 : 1); }),
                "confirmed selection not refreshed");
    require(prompts == ((op != "start" && mode != "invalid") ? 1 : 0), "unexpected confirmation count");
}
