// Offscreen integration with the isolated synthetic CLI in workspace_manager.sh.
// No portal calls, package execution or user state are needed.
#include "manager.h"
#include "ops_json.h"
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
        std::fprintf(stderr, "Workspace manager test: %s\n", message);
        std::exit(1);
    }
}

int main(int argc, char **argv) {
    QApplication app(argc, argv);
    std::unique_ptr<QWidget> manager(createManager("/fixture/project.bundle"));
    manager->show();
    auto button = [&](const QString &name) {
        return manager->findChild<QPushButton *>(name);
    };
    const QString key = "document-folders-write";
    // A response from a different portal scope must never be shown as authority
    // for a workspace, even for the same package and document identifier.
    const QString digest(64, 'a');
    const auto readInventory = QByteArray(R"({"schema":1,"operation":"document_inventory",)"
        R"("id":"org.test.Project","sha256":")") + digest.toLatin1()
        + R"(","scope":"document-folders","local_enabled":true,"portal_status":"ok","entries":[]})";
    require(!Ops::documentInventory(readInventory, "org.test.Project", digest, key),
            "read-only folder receipt was accepted for a writable project");
    require(QTest::qWaitFor([&] { return button("portal-items-" + key) != nullptr; }),
            "workspace row not recognized");
    require(!button("grant-" + key) && !button("revoke-" + key) && !button("retry-" + key),
            "workspace must not expose a generic grant, bulk revoke or retry");
    require(button("portal-items-" + key)->isEnabled(), "cannot inspect portal records");
    require(button("grant-document-folders") && button("grant-documents-write"),
            "existing read-folder and writable-file scopes were not kept independent");

    bool selected = false, confirmed = false, refreshed = false;
    QTimer driver;
    QObject::connect(&driver, &QTimer::timeout, [&] {
        if (auto *confirm = qobject_cast<QMessageBox *>(QApplication::activeModalWidget())) {
            require(selected && !confirmed
                && confirm->text().contains(key) && confirm->text().contains("work-01")
                && confirm->text().contains("read, write")
                && confirm->defaultButton() == confirm->button(QMessageBox::Cancel),
                "unexpected confirmation, rights, or default action");
            confirmed = true;
            confirm->button(QMessageBox::Yes)->click();
            return;
        }
        auto *dialog = qobject_cast<QDialog *>(QApplication::activeModalWidget());
        if (!dialog) return;
        auto *table = dialog->findChild<QTableWidget *>("portalItems");
        auto *revoke = dialog->findChild<QPushButton *>("portalRevoke");
        if (!table || !revoke || !table->isEnabled()) return;
        if (!selected && table->rowCount() == 1) {
            require(!revoke->isEnabled() && table->selectedItems().isEmpty(),
                    "record was preselected");
            require(table->item(0, 0)->text() == "work-01", "wrong portal record");
            selected = true;
            table->setCurrentCell(0, 0);
            table->selectRow(0);
            require(revoke->isEnabled(), "cannot inspect selected entry");
            revoke->click();
        } else if (confirmed && table->rowCount() == 0) {
            refreshed = true;
            dialog->close();
        }
    });
    driver.start(10);
    QTimer::singleShot(10000, [] { require(false, "transaction timed out"); });
    button("portal-items-" + key)->click(); // nested dialog event loop
    require(selected && confirmed && refreshed, "receipt or fresh inventory missing");
    return 0;
}
