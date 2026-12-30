// Exact live-grant review/reduction UI against a private synthetic CLI.
// It proves UI/CLI routing and parser behavior, not a real portal mutation.
#include "manager.h"
#include <QApplication>
#include <QDialog>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QTableWidget>
#include <QTest>
#include <QTimer>
#include <cstdio>
#include <cstdlib>
#include <memory>

static void require(bool ok, const char *message) {
    if (!ok) {
        std::fprintf(stderr, "Live grant manager test: %s\n", message);
        std::exit(1);
    }
}

int main(int argc, char **argv) {
    QApplication app(argc, argv);
    const auto mode = qEnvironmentVariable("FIXTURE_MODE");
    std::unique_ptr<QWidget> manager(createManager("/fixture/editor.bundle"));
    manager->show();
    QPushButton *open = nullptr;
    require(QTest::qWaitFor([&] {
        open = manager->findChild<QPushButton *>("live-file-items");
        return open && open->isEnabled();
    }), "live action not shown");
    require(manager->findChildren<QPushButton *>("live-file-items").size() == 1,
            "duplicate live inventory actions");
    for (const auto &name : {QString("documents"), QString("documents-write")})
        require(!manager->findChild<QPushButton *>("portal-items-" + name)
            && !manager->findChild<QPushButton *>("grant-" + name)
            && !manager->findChild<QPushButton *>("revoke-" + name),
            "persistent document action shown for transient permissions");

    const bool badInventory = mode == "partial" || mode == "malformed"
        || mode == "forged-name" || mode == "wrong-build" || mode == "wrong-rights";
    bool selected = false, confirmed = false, finished = false;
    QTimer driver;
    QObject::connect(&driver, &QTimer::timeout, [&] {
        if (auto *confirm = qobject_cast<QMessageBox *>(QApplication::activeModalWidget())) {
            require(selected && !confirmed && !badInventory && mode != "wrong-inspect", "unexpected confirmation");
            require(confirm->text().contains("lease-AbCdEf0123456789")
                && confirm->text().contains(QString(32, 'b'))
                && confirm->text().contains("same-id")
                && confirm->text().contains("read, write")
                && confirm->text().contains("не закрывает уже открытые")
                && confirm->defaultButton() == confirm->button(QMessageBox::Cancel),
                "exact identity, rights, descriptor warning, or default choice missing");
            confirmed = true;
            confirm->button(mode == "cancel" ? QMessageBox::Cancel : QMessageBox::Yes)->click();
            return;
        }
        auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
        if (!dialog) return;
        auto *table = dialog->findChild<QTableWidget *>("portalItems");
        auto *revoke = dialog->findChild<QPushButton *>("portalRevoke");
        auto *refresh = dialog->findChild<QPushButton *>("portalRefresh");
        auto *notice = dialog->findChild<QLabel *>("portalNotice");
        if (!table || !revoke || !refresh || !notice || !refresh->isEnabled())
            return; // in flight
        if (badInventory) {
            require(!revoke->isEnabled() && !table->isEnabled(),
                "partial or malformed inventory enabled revoke");
            finished = true;
            dialog->close();
            return;
        }
        if (!selected) {
            require(table->isEnabled() && table->rowCount() == 2
                && table->selectedItems().isEmpty() && !revoke->isEnabled(),
                "two-instance inventory or explicit-selection contract lost");
            require(table->item(0, 0)->text() == "lease-AbCdEf0123456789"
                && table->item(1, 0)->text() != table->item(0, 0)->text()
                && table->item(1, 2)->text() == table->item(0, 2)->text(),
                "same document IDs were merged across instances");
            selected = true;
            table->setCurrentCell(0, 0);
            table->selectRow(0);
            require(revoke->isEnabled(), "review action missing");
            revoke->click();
            return;
        }
        if (mode == "ok") {
            require(confirmed && table->isEnabled() && table->rowCount() == 1
                && table->item(0, 0)->text() == "lease-XyZ0123456789abc",
                "confirmed exact reduction did not refresh remaining instance");
        } else if (mode == "cancel") {
            require(confirmed && table->rowCount() == 2 && !revoke->isEnabled(), "cancel mutated or retained old selection");
        } else {
            require(!table->isEnabled() && !revoke->isEnabled(), "unconfirmed receipt left a mutation enabled");
            require(!notice->text().contains("secret-path"), "raw backend diagnostic leaked");
        }
        finished = true;
        dialog->close();
    });
    driver.start(10);
    QTimer::singleShot(12000, [] { require(false, "transaction timed out"); });
    open->click();
    require(finished, "dialog closed before outcome");
    require(confirmed == (!badInventory && mode != "wrong-inspect"),
            "confirmation did not follow verified inspect");
    return 0;
}
