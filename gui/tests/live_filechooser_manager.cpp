// Offscreen passive GUI checks. Companion fixture emits synthetic reports;
// no real portal, filesystem access or live application launch.
#include "manager.h"
#include <QApplication>
#include <QLabel>
#include <QPushButton>
#include <QTest>
#include <cstdio>
#include <cstdlib>
#include <memory>

static void require(bool ok, const char *message) {
    if (!ok) {
        std::fprintf(stderr, "Live FileChooser manager test: %s\n", message);
        std::exit(1);
    }
}

int main(int argc, char **argv) {
    QApplication app(argc, argv);
    const auto mode = qEnvironmentVariable("FIXTURE_MODE");
    std::unique_ptr<QWidget> manager(createManager("/fixture/live.bundle"));
    manager->show();
    auto button = [&](const QString &name) {
        return manager->findChild<QPushButton *>(name);
    };
    auto *error = manager->findChild<QLabel *>("error");
    require(error, "no error label");
    require(QTest::qWaitFor([&] {
        return (button("refresh") && button("refresh")->isEnabled())
            && (manager->findChild<QLabel *>("packageId") || error->isVisible());
    }), "manager report did not settle");
    if (mode != "valid") {
        require(error->isVisible() && !manager->findChild<QLabel *>("packageId"),
                "malformed live chooser declaration was accepted");
        return 0;
    }
    require(!error->isVisible(), "valid live chooser report rejected");
    const QString key = "document-folders-write";
    require(!button("grant-" + key) && !button("revoke-" + key) && !button("retry-" + key)
        && !button("portal-items-" + key), "live rights were shown as a persisted scope");
    bool describesLive = false, scopeFound = false;
    for (const auto *label : manager->findChildren<QLabel *>()) {
        describesLive |= label->text().contains("Доступ изолирован для этого экземпляра");
        scopeFound |= label->text() == "Редактирование выбранной папки проекта";
        require(!label->text().contains("--bundle-edit-folder"),
                "live chooser suggested unrelated stage-1 launch argument");
    }
    require(describesLive && scopeFound, "live chooser mode and transient lifetime not visible");
    return 0;
}
