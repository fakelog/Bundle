#include "manager.h"
#include "managed_apps.h"
#include "operations.h"
#include "personal_services.h"
#include "system_apps.h"

#include <QApplication>
#include <QCommandLineParser>
#include <QIcon>
#include <QWidget>

#include <memory>

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    app.setApplicationDisplayName("Bundle");
    app.setWindowIcon(QIcon::fromTheme("package-x-generic"));

    QCommandLineParser parser;
    parser.setApplicationDescription("Управление разрешениями пакетов Bundle");
    parser.addHelpOption();
    QCommandLineOption operations("operations", "Операторский обзор без изменения состояния");
    parser.addOption(operations);
    QCommandLineOption systemApps("system-apps", "Системные приложения Bundle (проверка, явный отзыв, разрешение повторного запроса, постоянная выдача или создание отсутствующей ревизии прежнего отказа)");
    parser.addOption(systemApps);
    QCommandLineOption apps("apps", "Обзор локальных сохранённых разрешений управляемых приложений и отдельный явный отзыв обязательного права");
    parser.addOption(apps);
    QCommandLineOption personal("personal-services", "Личные службы: выбор версии без запуска");
    parser.addOption(personal);
    parser.addPositionalArgument("FILE", "Путь к пакету Bundle", "[FILE]");
    parser.process(app);
    const auto files = parser.positionalArguments();
    const int modes = int(parser.isSet(operations)) + int(parser.isSet(systemApps)) + int(parser.isSet(apps)) + int(parser.isSet(personal));
    if (files.size() > 1 || modes > 1 || (modes && !files.isEmpty()))
        parser.showHelp(2);

    if (parser.isSet(personal)) {
        std::unique_ptr<QWidget> window(createPersonalServices());
        window->show();
        return app.exec();
    }

    if (parser.isSet(apps)) {
        std::unique_ptr<QWidget> window(createManagedApps());
        window->show();
        return app.exec();
    }

    if (parser.isSet(systemApps)) {
        std::unique_ptr<QWidget> window(createSystemApps());
        window->show();
        return app.exec();
    }

    if (parser.isSet(operations)) {
        std::unique_ptr<QWidget> window(createOperations());
        window->show();
        return app.exec();
    }

    const QString path = files.isEmpty() ? choosePackage(nullptr) : files.first();
    if (path.isEmpty())
        return 0;

    std::unique_ptr<QWidget> manager(createManager(path));
    manager->show();
    return app.exec();
}
