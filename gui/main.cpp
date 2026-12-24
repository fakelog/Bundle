#include "manager.h"
#include "operations.h"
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
    parser.addPositionalArgument("FILE", "Путь к пакету Bundle", "[FILE]");
    parser.process(app);
    const auto files = parser.positionalArguments();
    if (files.size() > 1
        || ((parser.isSet(operations) || parser.isSet(systemApps)) && !files.isEmpty())
        || (parser.isSet(operations) && parser.isSet(systemApps)))
        parser.showHelp(2);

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
