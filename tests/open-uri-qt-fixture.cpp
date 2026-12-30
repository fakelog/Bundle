// Opt-in VM acceptance payload. Qt is a test client, not a Bundle runtime dependency.
#include <QCoreApplication>
#include <QDesktopServices>
#include <QFileInfo>
#include <QGuiApplication>
#include <QRegularExpression>
#include <QTimer>
#include <QUrl>
#include <cstdio>
#include <cstring>

static int fail(const char *message)
{
    std::fprintf(stderr, "%s\n", message);
    return 1;
}

int main(int argc, char **argv)
{
    if (argc == 2 && std::strcmp(argv[1], "--version") == 0) {
        std::printf("Qt compile %s runtime %s\n", QT_VERSION_STR, qVersion());
        return 0;
    }
    if (argc != 3 || std::strcmp(argv[1], "qt-allow") != 0)
        return fail("usage: qt-fixture qt-allow <nonce>");
    const auto nonce = QString::fromLatin1(argv[2]);
    if (!QRegularExpression(QStringLiteral("\\A[a-f0-9]{32}\\z")).match(nonce).hasMatch())
        return fail("invalid nonce");
    const auto runtime = qgetenv("XDG_RUNTIME_DIR");
    const auto data = qgetenv("XDG_DATA_HOME");
    if (!runtime.startsWith('/') || !data.startsWith('/') || qgetenv("WAYLAND_DISPLAY").isEmpty()
        || qgetenv("DBUS_SESSION_BUS_ADDRESS") != "unix:path=" + runtime + "/bus")
        return fail("requires a native Wayland Bundle run with its private bus");
    const auto marker = QString::fromLocal8Bit(data) + "/sync-observed-" + nonce;
    if (QFileInfo::exists(marker))
        return fail("refusing stale observer marker");
    // Prevent helpers or in-sandbox MIME defaults from imitating a host handoff.
    qputenv("BROWSER", "/bin/false");
    qputenv("DEFAULT_BROWSER", "/bin/false");
    qputenv("PATH", "/app/no-local-helpers");
    qputenv("XDG_DATA_DIRS", "/app/no-local-handlers");
    qputenv("XDG_CONFIG_DIRS", "/app/no-local-handlers");
    qputenv("QT_QPA_PLATFORM", "wayland");
    QGuiApplication app(argc, argv);
    if (QGuiApplication::platformName() != QStringLiteral("wayland"))
        return fail("Wayland platform integration unavailable");
    const QUrl uri(QStringLiteral("https://bundle-test.invalid/") + nonce + "/qt-allow",
                   QUrl::StrictMode);
    std::printf("sandbox Qt compile %s runtime %s\n", QT_VERSION_STR, qVersion());
    std::fflush(stdout);
    QTimer receipt;
    QObject::connect(&receipt, &QTimer::timeout, &app, [&] {
        if (QFileInfo::exists(marker)) {
            std::puts("completed qt-allow");
            std::fflush(stdout);
            app.exit(0);
        }
    });
    QTimer::singleShot(0, &app, [&] {
        if (!QDesktopServices::openUrl(uri)) {
            app.exit(fail("QDesktopServices::openUrl did not submit request"));
            return;
        }
        // A true return value does not establish that a host handler ran.
        receipt.start(100);
    });
    QTimer::singleShot(150000, &app, [&] {
        app.exit(fail("host observer did not confirm the exact URI"));
    });
    return app.exec();
}
