#include <QApplication>
#include <QFile>
#include <QLabel>
#include <QTimer>
#include <QWindow>
#include <QDir>
#include <cstdio>

int main(int argc,char **argv) {
    if (argc == 2) {
        const bool gpu = QByteArray(argv[1]) == "gpu";
        const auto nodes = QDir("/dev/dri").entryList(QDir::System | QDir::Files);
        const auto render = nodes.filter("renderD");
        if (render.isEmpty() == gpu || !nodes.filter("card").isEmpty() ||
            qEnvironmentVariableIsSet("LIBGL_ALWAYS_SOFTWARE") == gpu ||
            qEnvironmentVariableIsSet("QT_QUICK_BACKEND") == gpu) {
            fprintf(stderr, "GPU expected=%d nodes=%s software=%d quick=%d\n", gpu,
                    qPrintable(nodes.join(',')), qEnvironmentVariableIsSet("LIBGL_ALWAYS_SOFTWARE"),
                    qEnvironmentVariableIsSet("QT_QUICK_BACKEND"));
            return 4;
        }
    }
    QApplication app(argc,argv);
    QLabel label("Bundle • Wayland");
    label.setWindowTitle("Bundle demo");
    label.resize(320,160);
    label.setAlignment(Qt::AlignCenter);
    label.show();
    QTimer timer;
    QObject::connect(&timer,&QTimer::timeout,[&] {
        if(!label.windowHandle()->isExposed()) return;
        QFile file(qEnvironmentVariable("XDG_CONFIG_HOME")+"/visible");
        if(!file.open(QIODevice::Append)) app.exit(2);
        else {
            puts("READY"); fflush(stdout);
            file.write("exposed\n");
            app.exit(0);
        }
    });
    timer.start(10);
    QTimer::singleShot(20000,&app,[&]{ app.exit(3); });
    return app.exec();
}
