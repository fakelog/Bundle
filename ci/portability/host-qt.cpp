#include <QApplication>
#include <QFile>
#include <QLabel>
#include <QString>
#include <QTimer>
#include <QWindow>
#include <cstdio>

int main(int argc, char **argv)
{
    if (!qEnvironmentVariableIsSet("WAYLAND_DISPLAY")) {
        auto message = QStringLiteral("bundle-portability-qt").append("-ok").toUtf8();
        return std::puts(message.constData()) < 0;
    }
    QApplication app(argc, argv);
    if (QGuiApplication::platformName() != "wayland")
        return 2;
    QLabel label("Bundle portability check");
    label.resize(320, 120);
    label.show();
    QTimer timer;
    QObject::connect(&timer, &QTimer::timeout, [&] {
        if (!label.windowHandle() || !label.windowHandle()->isExposed())
            return;
        QFile file(qEnvironmentVariable("XDG_CONFIG_HOME") + "/portability-exposed");
        constexpr auto text = "bundle-portability-qt-wayland-ok\n";
        const bool ok = file.open(QIODevice::WriteOnly) && file.write(text) > 0 && file.flush();
        app.exit(ok ? 0 : 3);
    });
    timer.start(25);
    QTimer::singleShot(20000, &app, [&] { app.exit(4); });
    return app.exec();
}
