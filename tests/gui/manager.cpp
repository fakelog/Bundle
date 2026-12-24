#include "manager.h"

#include <QAbstractButton>
#include <QApplication>
#include <QFile>
#include <QLabel>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMessageBox>
#include <QProcess>
#include <QTest>
#include <QTimer>

#include <cstdio>
#include <memory>
#include <stdexcept>

static void require(bool ok, const QString &message)
{
    if (!ok)
        throw std::runtime_error(message.toStdString());
}

static QByteArray cli(const QStringList &args)
{
    QProcess command;
    command.start(QCoreApplication::applicationDirPath() + "/bundle", args);
    const bool ok = command.waitForFinished() && command.exitStatus() == QProcess::NormalExit
                    && command.exitCode() == 0;
    require(ok, args.join(' ') + ": " + QString::fromUtf8(command.readAllStandardError()));
    return command.readAllStandardOutput();
}

int main(int argc, char **argv) try
{
    QApplication app(argc, argv);
    const auto file = app.arguments().at(1);
    const auto publisher = app.arguments().at(2);
    const auto rights = [&] { return cli({"permissions", file}); };
    const auto digest = [&] { return QString::fromUtf8(rights().split('\n').first().split(' ').last()); };
    const QString hash = digest();
    const auto desktop = qEnvironmentVariable("XDG_DATA_HOME")
                         + "/applications/os-medusa-bundle-" + hash + ".desktop";
    std::unique_ptr<QWidget> window(createManager(file));
    window->show();
    require(QTest::qWaitForWindowExposed(window.get()), "Manager window not exposed");
    const auto button = [&](const QString &name) {
        auto *widget = window->findChild<QAbstractButton *>(name);
        require(widget && widget->isVisible(), "Missing button: " + name);
        return widget;
    };
    const auto label = [&](const QString &name) {
        auto *widget = window->findChild<QLabel *>(name);
        require(widget && widget->isVisible(), "Missing label: " + name);
        return widget->text();
    };
    const auto ready = [&](bool expectError = false) {
        auto *refresh = button("refresh");
        auto *error = window->findChild<QLabel *>("error");
        require(error, "Missing error label");
        const bool rendered = QTest::qWaitFor([&] {
            auto *id = window->findChild<QLabel *>("packageId");
            return refresh->isEnabled() && id && id->isVisible();
        });
        require(rendered, "No package details: " + error->text());
        require(error->isVisible() == expectError, "Unexpected error state: " + error->text());
    };
    const auto click = [&](const QString &name, bool expectError = false) {
        std::fprintf(stderr, "Manager test action: %s\n", qPrintable(name));
        auto *action = button(name);
        require(action->isEnabled(), "Unexpected disabled action: " + name);
        action->click();
        ready(expectError);
    };

    // Named-device grants now require an explicit modal confirmation. Exercise
    // both cancellation and the exact synthetic device decision. Do not
    // auto-accept unrelated dialogs or modify the production confirmation.
    const auto deviceGrant = [&](const QString &scope, QMessageBox::StandardButton choice) {
        auto *action = button("grant-" + scope);
        require(action->isEnabled(), "Unexpected disabled device grant: " + scope);
        std::fprintf(stderr, "Manager test confirmation: %s\n", qPrintable(scope));
        bool matched = false;
        QTimer timer;
        timer.setSingleShot(true);
        QObject::connect(&timer, &QTimer::timeout, [&] {
            auto *modal = qobject_cast<QMessageBox *>(QApplication::activeModalWidget());
            if (!modal)
                return;
            matched = modal->windowTitle() == "Разрешить все совпадающие устройства?"
                      && modal->text().contains(scope) && modal->button(choice);
            if (matched)
                modal->button(choice)->click();
            else
                modal->reject();
        });
        timer.start(0);
        action->click(); // the dialog's nested event loop runs the above timer
        timer.stop();
        require(matched, "Missing or unexpected confirmation: " + scope);
        ready();
    };
    const auto deviceState = [&](const QString &scope, bool granted, bool required) {
        QJsonParseError error;
        const auto data = QJsonDocument::fromJson(cli({"permissions", "--json", file}), &error);
        require(error.error == QJsonParseError::NoError && data.isObject(),
                "Invalid permission JSON");
        for (const auto &value : data.object()["permissions"].toArray()) {
            const auto row = value.toObject();
            if (row["name"].toString() != scope)
                continue;
            require(row["granted"].isBool() && row["granted"].toBool() == granted
                    && row["required"].isBool() && row["required"].toBool() == required
                    && row["device_access"].toString() == (granted ? "all_matching" : "none")
                    && (!required || row["decision"].toString() == (granted ? "granted" : "pending")),
                    "Incorrect named device state: " + scope);
            return;
        }
        require(false, "Missing named device state: " + scope);
    };

    ready();
    require(label("packageId") == "org.example.Notes" && label("sha256") == hash
            && label("publisher") == publisher, "Incorrect identity");
    require(window->findChildren<QAbstractButton *>("grant-network").size() == 1,
            "Expected one network row");
    deviceGrant("device=serial", QMessageBox::Cancel);
    deviceState("device=serial", false, true);
    deviceGrant("device=serial", QMessageBox::Yes);
    deviceState("device=serial", true, true);
    click("revoke-device=serial");
    deviceGrant("device=scanner", QMessageBox::Yes);
    deviceState("device=scanner", true, false);
    click("revoke-device=scanner");
    click("grant-audio");
    require(rights().contains("audio: true\n"), "Missing audio grant");
    click("revoke-audio");
    require(rights().contains("audio: false\n"), "Missing audio revocation");
    click("grant-device=dri");
    require(rights().contains("device=dri: true\n"), "CLI did not observe DRI grant");
    click("revoke-device=dri");
    require(rights().contains("device=dri: false\n"), "CLI did not observe DRI revocation");
    click("grant-wayland");
    require(rights().contains("wayland: true\n"), "CLI did not observe Wayland grant");
    require(label("desktopStatus") == "Не создан", "New package has stale desktop state");
    click("install");
    require(label("desktopStatus") == "Создан для этого файла", "Incorrect registered desktop path");
    require(QFile::exists(desktop), "Shortcut not installed");
    const auto receipt = qEnvironmentVariable("XDG_DATA_HOME")
                         + "/bundle-desktop/receipts-v1/os-medusa-bundle-" + hash + ".json";
    require(QFile::rename(receipt, receipt + ".backup"), "Could not preserve receipt");
    {
        QFile broken(receipt);
        require(broken.open(QIODevice::WriteOnly) && broken.write("damaged") == 7,
                "Could not simulate a damaged receipt");
    }
    click("refresh");
    require(label("desktopStatus") == "Состояние неизвестно"
            && !window->findChild<QAbstractButton *>("uninstall"),
            "Unreadable receipt must disable only shortcut actions");
    click("revoke-wayland");
    require(rights().contains("wayland: false\n"), "Cannot revoke with unreadable receipt");
    click("grant-wayland");
    require(QFile::remove(receipt) && QFile::rename(receipt + ".backup", receipt),
            "Could not restore valid receipt");
    click("refresh");
    require(label("desktopStatus") == "Создан для этого файла", "Receipt restoration not shown");
    require(QFile::copy(file, "same-build.bundle"), "Could not copy the portable package");
    {
        std::unique_ptr<QWidget> other(createManager("same-build.bundle"));
        other->show();
        require(QTest::qWaitFor([&] {
            auto *status = other->findChild<QLabel *>("desktopStatus");
            return status && status->text() == "Создан для другой копии";
        }), "Identical file was mistaken for registered path");
    }
    const auto screenshot = qEnvironmentVariable("BUNDLE_MANAGER_SCREENSHOT");
    if (!screenshot.isEmpty())
        require(window->grab().save(screenshot), "Could not capture window");

    require(QFile::rename(file, "saved.bundle") && QFile::rename("update.bundle", file),
            "Could not substitute new build");
    const auto replacement = digest();
    click("grant-network", true);
    require(label("error").contains("does not match expected digest")
            && replacement != hash && label("sha256") == replacement
            && rights().contains("network: false\n"), "Stale grant was not rejected by digest");
    require(QFile::rename(file, "update.bundle") && QFile::rename("saved.bundle", file),
            "Could not return original build");
    click("refresh", true);
    require(label("sha256") == hash, "Refresh did not restore original identity");
    cli({"untrust", "org.example.Notes"});
    click("grant-network", true);
    require(label("error").contains("publisher trust revoked")
            && !button("grant-network")->isEnabled() && rights().contains("network: false\n"),
            "Grant available after trust revocation");
    require(button("revoke-documents")->isEnabled(), "Portal cleanup unavailable");
    click("uninstall");
    require(!QFile::exists(desktop) && !button("install")->isEnabled(),
            "Untrusted shortcut management failed");
    button("revoke-wayland")->click();
    require(!window->close() && QTest::qWaitFor([&] { return !window->isVisible(); }),
            "Close did not wait for pending revocation");
    require(rights().contains("wayland: false\n"), "Revocation did not persist");
    std::puts("Manager permissions, desktop integration and identity OK");
    return 0;
}
catch (const std::exception &error)
{
    std::fprintf(stderr, "Manager test: %s\n", error.what());
    return 1;
}
