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
    const bool withSettings = mode == "settings-off" || mode == "settings-on";
    const bool withFiles = mode == "files-read" || mode == "files-write" || mode == "files-both" || mode == "files-uri-settings";
    const bool withUri = mode == "uri-off" || mode == "uri-on" || mode == "uri-live" || mode == "files-uri-settings";
    const bool withNotification = mode == "notify-on" || mode == "notify-off";
    const bool withSharedNetwork = mode == "shared-pending" || mode == "shared-granted"
        || mode == "shared-denied";
    if (mode != "valid" && !withNotification && !withSettings && !withUri && !withFiles && !withSharedNetwork) {
        require(error->isVisible() && !manager->findChild<QLabel *>("packageId"),
                "malformed live chooser declaration was accepted");
        return 0;
    }
    require(!error->isVisible(), "valid live chooser report rejected");
    const QString key = "document-folders-write";
    require(!button("grant-" + key) && !button("revoke-" + key) && !button("retry-" + key)
        && !button("portal-items-" + key), "live rights were shown as a persisted scope");
    if (withFiles) {
        for (const auto &fileScope : {QString("documents"), QString("documents-write")}) {
            require(!button("grant-" + fileScope) && !button("revoke-" + fileScope)
                && !button("retry-" + fileScope) && !button("portal-items-" + fileScope),
                "live file scope masquerades as persistent file access");
        }
        require(!button("choose-many") && !button("reserve"),
                "live chooser offered host persistent selection");
    }
    bool describesLive = false, scopeFound = false, describesSettings = false, describesFiles = false;
    bool describesSharedNetwork = false, distinguishesFolder = false, savedNetworkDecision = false;
    if (withSharedNetwork) {
        require(!button("grant-network"), "shared network offered a generic pregrant");
        require((button("revoke-network") != nullptr) == (mode != "shared-denied")
            && (button("retry-network") != nullptr) == (mode == "shared-denied"),
            "required network denial/revoke/retry controls changed");
    }
    require((button("grant-portal-notifications") != nullptr) == (mode == "notify-off")
        && (button("revoke-portal-notifications") != nullptr) == (mode == "notify-on"),
        "Notification must have its own optional grant/revoke controls");
    if (withUri) {
        require((button("grant-open-uri-https") != nullptr) == (mode != "uri-on")
            && (button("revoke-open-uri-https") != nullptr) == (mode == "uri-on"),
            "OpenURI permission must have its own grant/revoke control");
    } else {
        require(!button("grant-open-uri-https") && !button("revoke-open-uri-https"),
                "undeclared OpenURI became a permission action");
    }
    if (withSettings || mode == "uri-off" || mode == "files-uri-settings") {
        require((button("grant-desktop-settings") != nullptr) == (mode == "settings-off" || mode == "uri-off" || mode == "files-uri-settings")
            && (button("revoke-desktop-settings") != nullptr) == (mode == "settings-on"),
            "Settings consent must be independent of live folder selection");
    } else {
        require(!button("grant-desktop-settings") && !button("revoke-desktop-settings"),
                "missing Settings declaration became an action");
    }
    for (const auto *label : manager->findChildren<QLabel *>()) {
        describesLive |= label->text().contains("Доступ изолирован для этого экземпляра");
        scopeFound |= label->text() == "Редактирование выбранной папки проекта";
        describesFiles |= label->text().contains("Нет сохранённой выдачи; каждый запрос требует нового выбора");
        describesSettings |= label->text().contains("через приватный XDG-брокер, без прямого доступа к шине хоста");
        describesSharedNetwork |= label->text().contains("абстрактным UNIX-сокетам хоста")
            && label->text().contains("Приватный XDG-брокер не изолирует эти сокеты")
            && label->text().contains("при обычном запуске");
        distinguishesFolder |= label->text().contains("только выбранной папки, не сети хоста");
        savedNetworkDecision |= label->text() == "Решение сохранено";
        require(!label->text().contains("--bundle-edit-folder"),
                "live chooser suggested unrelated stage-1 launch argument");
    }
    const bool expectChooser = (!withUri && !withFiles && !withNotification) || mode == "uri-live";
    require(describesLive == expectChooser && scopeFound == expectChooser,
            "live chooser mode and transient lifetime mismatch");
    require(describesSharedNetwork == withSharedNetwork && distinguishesFolder == withSharedNetwork,
            "shared-network limitation missing or old isolated modes changed");
    require(savedNetworkDecision == (mode == "shared-granted"),
            "saved shared-network decision misrepresented as current access");
    require(describesFiles == withFiles, "live file declaration description mismatch");
    require(describesSettings == (withSettings || mode == "uri-off" || mode == "files-uri-settings"), "private Settings scope description mismatch");
    return 0;
}
