#include "manager.h"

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
    parser.addPositionalArgument("FILE", "Путь к пакету Bundle", "[FILE]");
    parser.process(app);
    const auto files = parser.positionalArguments();
    if (files.size() > 1)
        parser.showHelp(2);

    const QString path = files.isEmpty() ? choosePackage(nullptr) : files.first();
    if (path.isEmpty())
        return 0;

    std::unique_ptr<QWidget> manager(createManager(path));
    manager->show();
    return app.exec();
}
