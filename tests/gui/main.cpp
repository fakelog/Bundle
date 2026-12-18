#include <QApplication>
#include <QFile>
#include <QLabel>
#include <QTimer>
#include <QWindow>
#include <QDir>

int main(int argc,char **argv) {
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
            file.write("exposed\n");
            app.exit(0);
        }
    });
    timer.start(200);
    QTimer::singleShot(5000,&app,[&]{ app.exit(3); });
    return app.exec();
}
