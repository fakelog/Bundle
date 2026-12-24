#include "manager.h"

#include <unistd.h>

#include <QApplication>
#include <QCloseEvent>
#include <QFileDialog>
#include <QFontDatabase>
#include <QFrame>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QIcon>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QKeySequence>
#include <QLabel>
#include <QLineEdit>
#include <QMap>
#include <QMessageBox>
#include <QProcess>
#include <QProgressBar>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollArea>
#include <QScrollBar>
#include <QSet>
#include <QStyle>
#include <QVBoxLayout>

QString choosePackage(QWidget *parent)
{
    return QFileDialog::getOpenFileName(parent, "Открыть пакет Bundle", {},
                                        "Пакеты Bundle (*.bundle);;Все файлы (*)");
}

namespace {

struct Scope {
    QString icon;
    QString title;
    QString description;
};

const QMap<QString, Scope> scopes{
    {"wayland", {"video-display", "Окна Wayland",
                 "Доступ к выбранному сокету Wayland. Без графических устройств отрисовка программная."}},
    {"x11", {"video-display", "Общий X11-сервер",
             "Приложение может перехватывать ввод, читать буфер обмена и содержимое окон других приложений, отправлять события ввода. Только подписанная доверенная сборка и локальный сеанс без выданной сети; отзыв действует для будущих запусков."}},
    {"cups", {"printer", "Общий планировщик печати CUPS",
              "Доступ к общему локальному планировщику. Приложение получит имя пользователя и UID/GID; возможны просмотр очередей и сведений о заданиях, печать и управление принтерами и настройками по политике сервера. Сервер может использовать свои учётные данные для удалённых принтеров. Только подписанная доверенная сборка."}},
    {"pcsc", {"security-high", "Смарт-карты и токены PC/SC",
              "Общий локальный сервис PC/SC. Карты и считыватели доступны согласно политике сервера: возможны чтение и изменение данных, аутентификация, подпись, команды управления, PIN-попытки и блокировка карты. Отдельное подтверждение каждой операции не гарантируется. Только подписанная доверенная сборка."}},
    {"device=dri", {"video-card", "Устройство рендеринга DRI",
             "Все узлы рендеринга /dev/dri/renderD*. Разрешены команды драйверов DRM."}},
    {"audio", {"audio-volume-high", "Воспроизведение и запись звука",
               "Общий доступ к PulseAudio, включая микрофон и запись системного звука."}},
    {"network", {"network-wired", "Сеть",
                 "Доступ к сети, локальным службам, DNS и системным сертификатам."}},
    {"documents", {"folder-documents", "Документы",
                   "Только чтение выбранных файлов. Можно выбрать до 16 файлов за один раз, не запуская приложение. Кнопка «Отозвать всё» касается всех файлов этой сборки."}},
    {"documents-write", {"document-edit", "Редактирование выбранных файлов",
                         "Приложение сможет изменить, заменить или удалить каждый выбранный файл. Не выбирайте программы или настройки."}},
    {"document-folders", {"folder-open", "Выбранные папки",
                         "Чтение всего содержимого выбранных папок. Отдельно от разрешения на файлы."}},
    {"user-fonts", {"preferences-desktop-font", "Пользовательские шрифты (чтение)",
                    "Приложение сможет прочитать и скопировать сами файлы шрифтов. Выдача и отзыв действуют со следующего запуска; уже сохранённые копии останутся."}},
    {"regional-settings", {"preferences-desktop-locale", "Язык, форматы и часовой пояс",
                           "Приложение узнает язык сеанса, форматы и часовой пояс, по которым можно приблизительно определить регион. Изменение действует со следующего запуска."}},
    {"desktop-settings", {"preferences-desktop", "Настройки рабочего стола (D-Bus)",
                          "Чтение всех опубликованных порталом настроек и получение сигналов их изменений через фильтрованную шину. "
                          "Это не общий режим только чтения: исходящие широковещательные сигналы без адресата могут проходить."}},
    {"notifications", {"preferences-desktop-notification", "Уведомления",
                       "Показ и закрытие уведомлений через фильтрованную шину. "
                       "Служба видит посредник, а не отдельный Bundle ID; возможны исходящие широковещательные сигналы без адресата."}},
};

bool customDevice(const QString &name)
{
    static const QRegularExpression pattern(R"(\Adevice=[a-zA-Z0-9_-]{1,64}\z)");
    return name != "device=dri" && pattern.match(name).hasMatch();
}

// An older CLI may omit both fields. Its grant bit alone cannot describe
// a narrowed record, so do not claim that it represents all matching nodes.
bool validDeviceAccess(const QJsonObject &permission)
{
    const bool hasMode = permission.contains("device_access");
    const bool hasPaths = permission.contains("selected_paths");
    if (!hasMode && !hasPaths)
        return true;
    if (!hasMode || !hasPaths || !permission["device_access"].isString()
        || !permission["selected_paths"].isArray())
        return false;

    const QString mode = permission["device_access"].toString();
    const auto paths = permission["selected_paths"].toArray();
    const bool granted = permission["granted"].toBool();
    if (mode == "none" || mode == "all_matching")
        return paths.isEmpty() && (granted == (mode == "all_matching"));
    if (mode != "selected_paths" || !granted || paths.isEmpty() || paths.size() > 256)
        return false;

    static const QRegularExpression exactPath(R"(\A/dev/[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-]+)*\z)");
    QString previous;
    qsizetype bytes = QByteArray("BUNDLE-DEVICE-PATHS-v1\n").size();
    for (const auto &item : paths) {
        if (!item.isString())
            return false;
        const auto path = item.toString();
        if (!exactPath.match(path).hasMatch() || (!previous.isEmpty() && previous >= path))
            return false;
        bytes += path.toUtf8().size() + 1;
        if (bytes > 65536)
            return false;
        previous = path;
    }
    return true;
}

bool serialSelector(const QJsonObject &selector)
{
    return selector.size() == 1 && selector["serial"].isBool() && selector["serial"].toBool();
}

// A bad saved serial marker is not an empty or broad grant. Classify it as
// unknown so the one safe UI action (withdrawal) remains available.
QString serialAccessMode(const QJsonObject &permission)
{
    if (!permission["granted"].isBool() || permission.contains("decision")
        || !validDeviceAccess(permission))
        return "unknown";
    const QString mode = permission["device_access"].toString();
    if (mode == "none")
        return mode;
    const auto paths = permission["selected_paths"].toArray();
    if (mode != "selected_paths" || paths.isEmpty() || paths.size() > 16)
        return "unknown";
    static const QRegularExpression exactSerial(R"(\A/dev/tty(?:USB|ACM)(0|[1-9][0-9]{0,2})\z)");
    for (const auto &item : paths) {
        const auto match = exactSerial.match(item.toString());
        if (!match.hasMatch() || match.captured(1).toInt() > 255)
            return "unknown";
    }
    return mode;
}

bool validPackage(const QJsonObject &data)
{
    static const QRegularExpression digest("\\A[0-9a-fA-F]{64}\\z");
    if (data["id"].toString().isEmpty() || !digest.match(data["sha256"].toString()).hasMatch()
        || !(data["desktop_name"].isNull() || data["desktop_name"].isString())
        || !(data["publisher_sha256"].isNull()
             || digest.match(data["publisher_sha256"].toString()).hasMatch())
        || !data["allowed"].isBool() || !data["installed"].isBool()
        || !data["permissions"].isArray())
        return false;

    QSet<QString> seen;
    bool hasSerial = false;
    int activeDeviceRows = 0;
    for (const auto &item : data["permissions"].toArray()) {
        const QJsonObject permission = item.toObject();
        const QString name = permission["name"].toString();
        const auto selector = permission["selector"].toObject();
        const bool serial = customDevice(name) && serialSelector(selector);
        if (customDevice(name)) {
            if (!permission["selector"].isObject() || selector.isEmpty())
                return false;
            if (selector.contains("serial") && !serial)
                return false;
            if (serial && (!permission["required"].isBool() || permission["required"].toBool()))
                return false;
            ++activeDeviceRows;
        } else if (!scopes.contains(name)) {
            return false;
        } else if (name == "device=dri") {
            ++activeDeviceRows;
        }
        hasSerial |= serial;
        if ((name == "x11" || name == "cups" || name == "pcsc") && !permission["required"].isBool())
            return false;
        if ((name == "x11" && seen.contains("wayland"))
            || (name == "wayland" && seen.contains("x11")))
            return false;
        if (seen.contains(name)
            || (!permission["granted"].isBool() && !(serial && permission["granted"].isNull()))
            || (permission.contains("required") && !permission["required"].isBool()))
            return false;
        if (customDevice(name)) {
            if (!serial && !validDeviceAccess(permission))
                return false;
        } else if (permission.contains("device_access") || permission.contains("selected_paths")) {
            return false;
        }
        // Older CLIs do not report a decision. Never infer a denial from
        // granted:false: a pending first request has the same grant bit.
        if (!serial && permission.contains("decision")) {
            const QString decision = permission["decision"].toString();
            if (!permission["required"].toBool()
                || (decision != "granted" && decision != "denied" && decision != "pending")
                || (permission["granted"].toBool() != (decision == "granted")))
                return false;
        }
        seen.insert(name);
    }
    return !hasSerial || activeDeviceRows == 1;
}

QLabel *label(const QString &text, bool bold = false)
{
    auto *result = new QLabel;
    result->setTextFormat(Qt::PlainText);
    result->setText(text);
    if (bold) {
        QFont font = result->font();
        font.setBold(true);
        result->setFont(font);
    }
    return result;
}

QLabel *valueLabel(const QString &name, const QString &text)
{
    auto *result = label(text);
    result->setObjectName(name);
    result->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
    result->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    result->setWordWrap(true);
    return result;
}

QLabel *symbol(const QString &name)
{
    auto *result = new QLabel;
    const int side = result->style()->pixelMetric(QStyle::PM_SmallIconSize);
    result->setPixmap(QIcon::fromTheme(name).pixmap(side, side));
    return result;
}

QVBoxLayout *description(const QString &title, const QString &text)
{
    auto *layout = new QVBoxLayout;
    layout->setSpacing(1);
    layout->addWidget(label(title, true));
    auto *summary = label(text);
    summary->setWordWrap(true);
    layout->addWidget(summary);
    return layout;
}

class Manager final : public QWidget
{
public:
    explicit Manager(const QString &initialPath)
    {
        setWindowTitle("Разрешения пакета — Bundle");
        resize(744, 504);
        auto *root = new QVBoxLayout(this);
        auto *toolbar = new QHBoxLayout;
        open = new QPushButton(QIcon::fromTheme("document-open"), "&Открыть…");
        open->setObjectName("open");
        open->setShortcut(QKeySequence::Open);
        file->setReadOnly(true);
        file->setAccessibleName("Путь к пакету");
        file->setPlaceholderText("Выберите пакет Bundle");
        refresh = new QPushButton(QIcon::fromTheme("view-refresh"), "Обновить");
        refresh->setObjectName("refresh");
        refresh->setShortcut(QKeySequence::Refresh);
        toolbar->addWidget(open);
        toolbar->addWidget(file, 1);
        toolbar->addWidget(refresh);
        root->addLayout(toolbar);

        auto *status = new QHBoxLayout(activity);
        status->setContentsMargins(0, 0, 0, 0);
        auto *progress = new QProgressBar;
        progress->setRange(0, 0);
        progress->setAccessibleName("Выполнение операции");
        status->addWidget(message);
        status->addWidget(progress, 1);
        root->addWidget(activity);
        root->addWidget(error);
        root->addWidget(receiptLabel);
        receiptLabel->hide();
        root->addLayout(content, 1);
        activity->hide();
        error->hide();

        connect(open, &QPushButton::clicked, this, [this] {
            const QString selected = choosePackage(this);
            if (!selected.isEmpty())
                load(selected);
        });
        connect(refresh, &QPushButton::clicked, this, [this] { run(); });
        connect(&cli, &QProcess::errorOccurred, this, [this](QProcess::ProcessError reason) {
            if (reason == QProcess::FailedToStart)
                complete("Не удалось запустить bundle: " + cli.errorString());
        }, Qt::QueuedConnection);
        connect(&cli, &QProcess::finished, this, [this](int code, QProcess::ExitStatus exitStatus) {
            if (exitStatus == QProcess::NormalExit && code == 0) {
                complete({});
                return;
            }
            QString detail = QString::fromUtf8(cli.readAllStandardError()).trimmed();
            if (detail.isEmpty())
                detail = exitStatus == QProcess::CrashExit ? "Аварийное завершение bundle."
                                                          : QString("Код выхода bundle: %1.").arg(code);
            complete(detail);
        });
        cli.setProgram(QCoreApplication::applicationDirPath() + "/bundle");
        refresh->setEnabled(!initialPath.isEmpty());
        if (!initialPath.isEmpty())
            load(initialPath);
    }

    ~Manager() override
    {
        cli.disconnect(this);
    }

private:
    QProcess cli;
    QPushButton *open;
    QPushButton *refresh;
    QLineEdit *file = new QLineEdit;
    QWidget *activity = new QWidget;
    QLabel *message = label({});
    QLabel *error = valueLabel("error", {});
    QLabel *receiptLabel = valueLabel("writableReservedPath", {});
    QString reservedPath;
    int confirmedReadCount = 0;
    QString appId;
    QVBoxLayout *content = new QVBoxLayout;
    QWidget *details = nullptr;
    QScrollArea *permissions = nullptr;
    QString path;
    QString digest;
    bool allowed = false;
    bool signedPublisher = false;
    bool mutating = false;
    bool closeRequested = false;

    void closeEvent(QCloseEvent *event) override
    {
        if (!mutating) {
            QWidget::closeEvent(event);
            return;
        }
        event->ignore();
        closeRequested = true;
        message->setText(choosingDocument()
                             ? "Завершите выбор файла. При отмене или ошибке окно останется открытым."
                             : "Окно закроется после успешного завершения операции.");
    }

    bool choosingDocument() const
    {
        const auto args = cli.arguments();
        return (args.value(0) == "grant" && (args.last() == "documents" || args.last() == "document-folders" || args.last() == "documents-write")) || reservingName() || choosingReadBatch();
    }

    bool choosingReadBatch() const
    {
        return cli.arguments() == QStringList{"documents", "choose-many", "--sha256", digest, path, "--json"};
    }

    bool reservingName() const
    {
        const auto args = cli.arguments();
        return args == QStringList{"documents", "writable", "reserve", "--sha256", digest, path, "--json"};
    }

    QString validateReceipt(const QByteArray &bytes) const
    {
        if (bytes.size() > 16384)
            return {};
        const auto obj = QJsonDocument::fromJson(bytes).object();
        if (obj["schema"].toInt() != 1 || obj["id"].toString() != appId
            || obj["sha256"].toString() != digest || !obj["local_enabled"].toBool())
            return {};
        return checkedDocumentPath(obj, "bundle-writable-documents");
    }

    static QString checkedDocumentPath(const QJsonObject &obj, const QString &mount)
    {
        const QString id = obj["document_id"].toString();
        const QString relative = obj["relative_path"].toString();
        const QStringList parts = relative.split('/');
        static const QRegularExpression idPattern(R"(\A[A-Za-z0-9_.-]{1,255}\z)");
        static const QRegularExpression unsafeName(R"([\p{Cc}\x{200b}-\x{200f}\x{2028}-\x{202e}\x{2060}-\x{206f}\x{feff}])");
        if (!idPattern.match(id).hasMatch() || id == "." || id == ".."
            || parts.size() != 2 || parts.first() != id || parts.last().trimmed().isEmpty()
            || parts.last().startsWith('.') || parts.last().toUtf8().size() > 255
            || unsafeName.match(parts.last()).hasMatch())
            return {};
        for (const auto codePoint : parts.last().toUcs4())
            if (!QChar::isPrint(codePoint))
                return {};
        const QString expected = QString("/run/user/%1/").arg(geteuid()) + mount + '/' + relative;
        return obj["sandbox_path"].toString() == expected ? expected : QString{};
    }

    // The GUI only reports a count. Never display arbitrary CLI output as a
    // receipt or infer a partial grant after a non-zero or malformed response.
    int batchCount(const QJsonObject &obj) const
    {
        if (obj["schema"].toInt() != 1 || obj["scope"].toString() != "read_documents_batch"
            || obj["status"].toString() != "confirmed" || obj["id"].toString() != appId
            || obj["sha256"].toString() != digest || !obj["local_enabled"].toBool()
            || !obj["documents"].isArray())
            return 0;
        const auto documents = obj["documents"].toArray();
        if (documents.isEmpty() || documents.size() > 16)
            return 0;
        QSet<QString> ids;
        for (const auto &entry : documents) {
            const auto document = entry.toObject();
            const auto id = document["document_id"].toString();
            if (ids.contains(id) || checkedDocumentPath(document, "doc").isEmpty())
                return 0;
            ids.insert(id);
        }
        return static_cast<int>(documents.size());
    }

    void clearDetails()
    {
        delete details;
        details = nullptr;
        permissions = nullptr;
    }

    void load(const QString &selected)
    {
        clearDetails();
        path = selected;
        file->setText(path);
        run();
    }

    void readPackage()
    {
        message->setText("Чтение пакета…");
        cli.setArguments({"permissions", "--json", path});
        cli.start();
    }

    void run(const QStringList &args = {})
    {
        receiptLabel->hide();
        reservedPath.clear();
        confirmedReadCount = 0;
        error->clear();
        error->hide();
        open->setEnabled(false);
        refresh->setEnabled(false);
        if (details)
            details->setEnabled(false);
        activity->show();
        if (args.isEmpty()) {
            readPackage();
            return;
        }
        mutating = true;
        cli.setArguments(args);
        if (choosingReadBatch())
            message->setText("Выберите от 1 до 16 файлов для чтения…");
        else if (choosingDocument())
            message->setText("Выберите файл в системном диалоге…");
        else
            message->setText("Применение изменений…");
        cli.start();
    }

    void showError(const QString &text)
    {
        error->setText(error->text().isEmpty() ? text : error->text() + '\n' + text);
        error->show();
    }

    void complete(const QString &failure)
    {
        if (mutating) {
            mutating = false;
            if (choosingReadBatch()) {
                const auto bytes = cli.readAllStandardOutput();
                const auto obj = bytes.size() <= 65536 ? QJsonDocument::fromJson(bytes).object() : QJsonObject{};
                if (failure.isEmpty())
                    confirmedReadCount = batchCount(obj);
                if (confirmedReadCount == 0) {
                    const bool cancelled = !failure.isEmpty() && obj["schema"].toInt() == 1
                        && obj["scope"].toString() == "read_documents_batch"
                        && obj["status"].toString() == "cancelled" && obj["id"].toString() == appId
                        && obj["sha256"].toString() == digest;
                    showError(cancelled ? "Выбор файлов отменён."
                                        : "Выдача прав на весь выбор не подтверждена. Перед повтором проверьте записи командой bundle documents list.");
                }
            } else if (reservingName()) {
                if (failure.isEmpty())
                    reservedPath = validateReceipt(cli.readAllStandardOutput());
                if (reservedPath.isEmpty())
                    showError("Результат не подтверждён. Обновите список записей перед повтором." +
                              (failure.isEmpty() ? QString{} : "\n" + failure));
            } else if (!failure.isEmpty()) {
                showError("Не удалось применить изменение: " + failure);
            }
            readPackage();
            return;
        }

        const auto data = failure.isEmpty() ? QJsonDocument::fromJson(cli.readAllStandardOutput()).object()
                                            : QJsonObject{};
        const bool changed = details && data["sha256"].toString() != digest;
        const int offset = permissions && !changed ? permissions->verticalScrollBar()->value() : 0;
        clearDetails();
        if (!failure.isEmpty())
            showError("Не удалось прочитать пакет: " + failure);
        else if (!validPackage(data))
            showError("Команда bundle вернула некорректные сведения о пакете.");
        else {
            if (changed)
                showError("Файл изменился. Показаны разрешения новой сборки.");
            if (!reservedPath.isEmpty() && !changed && data["id"].toString() == appId && data["sha256"].toString() == digest) {
                receiptLabel->setText("Путь внутри приложения (файл ещё не создан Bundle):\n" + reservedPath);
                receiptLabel->show();
            }
            if (confirmedReadCount > 0 && !changed && data["id"].toString() == appId && data["sha256"].toString() == digest) {
                receiptLabel->setText(QString("Выдано чтение для выбранных файлов: %1. Приложение не запускалось.").arg(confirmedReadCount));
                receiptLabel->show();
            }
            showPackage(data);
            permissions->verticalScrollBar()->setValue(offset);
        }
        activity->hide();
        open->setEnabled(true);
        refresh->setEnabled(true);
        if (closeRequested) {
            closeRequested = false;
            if (error->isHidden())
                close();
        }
    }

    QPushButton *action(const QString &verb, const QString &caption, const QString &name = {})
    {
        auto *button = new QPushButton(caption);
        button->setObjectName(name.isEmpty() ? verb : verb + "-" + name);
        QStringList args{verb, "--sha256", digest, path};
        if (verb == "choose-many")
            args = {"documents", "choose-many", "--sha256", digest, path, "--json"};
        if (verb == "reserve")
            args = {"documents", "writable", "reserve", "--sha256", digest, path, "--json"};
        if (verb == "retry")
            args.prepend("permissions");
        if (!name.isEmpty()) {
            args.append(name);
            button->setAccessibleName(caption + ": " + (customDevice(name) ? name : scopes.value(name).title));
        }
        if (!allowed && (verb == "grant" || verb == "install" || verb == "retry" || verb == "reserve" || verb == "choose-many")) {
            button->setEnabled(false);
            button->setToolTip("Локальная политика блокирует запуск этой сборки.");
        }
        if (name == "x11" && !signedPublisher && (verb == "grant" || verb == "retry")) {
            button->setEnabled(false);
            button->setToolTip("X11 доступен только подписанной сборке с доверенным издателем.");
        }
        if (name == "cups" && !signedPublisher && (verb == "grant" || verb == "retry")) {
            button->setEnabled(false);
            button->setToolTip("CUPS доступен только подписанной сборке с доверенным издателем.");
        }
        if (name == "pcsc" && !signedPublisher && (verb == "grant" || verb == "retry")) {
            button->setEnabled(false);
            button->setToolTip("PC/SC доступен только подписанной сборке с доверенным издателем.");
        }
        connect(button, &QPushButton::clicked, this, [this, args, verb, name] {
            if (verb == "grant" && name == "pcsc") {
                QMessageBox confirm(QMessageBox::Warning, "Разрешить доступ к смарт-картам и токенам?",
                    "Приложение получит полный доступ к локальному PC/SC-сервису и разрешённым сервером картам. "
                    "Возможны чтение и изменение данных, использование уже разблокированных карт, аутентификация, "
                    "подпись и команды управления считывателем. Попытки PIN могут заблокировать карту. "
                    "Подтверждение каждой операции не гарантируется. Решение относится к этой сборке; "
                    "отзыв не закрывает уже открытое соединение и не отменяет выполненные операции.",
                    QMessageBox::Yes | QMessageBox::Cancel, this);
                confirm.setTextFormat(Qt::PlainText);
                confirm.setDefaultButton(QMessageBox::Cancel);
                confirm.setEscapeButton(QMessageBox::Cancel);
                if (confirm.exec() != QMessageBox::Yes) {
                    run();
                    return;
                }
            }
            if (verb == "grant" && name == "cups") {
                QMessageBox confirm(QMessageBox::Warning, "Разрешить доступ к планировщику CUPS?",
                    "Это не разрешение только на печать: приложение получит имя пользователя и UID/GID, "
                    "может видеть сведения об очередях и заданиях, печатать и управлять принтерами и их настройками "
                    "согласно политике сервера. Сервер может использовать свои учётные данные для удалённых "
                    "принтеров. Решение относится к этой сборке; отзыв не закрывает уже открытое соединение.",
                    QMessageBox::Yes | QMessageBox::Cancel, this);
                confirm.setTextFormat(Qt::PlainText);
                confirm.setDefaultButton(QMessageBox::Cancel);
                confirm.setEscapeButton(QMessageBox::Cancel);
                if (confirm.exec() != QMessageBox::Yes) {
                    run();
                    return;
                }
            }
            if (verb == "grant" && name == "x11") {
                QMessageBox confirm(QMessageBox::Warning, "Разрешить доступ к общему X11-серверу?",
                    "Приложение может перехватывать ввод, читать буфер обмена и содержимое окон "
                    "других приложений, отправлять события ввода. Решение применяется к этой сборке; "
                    "при выданной сети совместный доступ не предоставляется. Отзыв не завершает "
                    "уже запущенные приложения.",
                    QMessageBox::Yes | QMessageBox::Cancel, this);
                confirm.setTextFormat(Qt::PlainText);
                confirm.setDefaultButton(QMessageBox::Cancel);
                confirm.setEscapeButton(QMessageBox::Cancel);
                if (confirm.exec() != QMessageBox::Yes) {
                    run();
                    return;
                }
            }
            if (verb == "grant" && customDevice(name)) {
                QMessageBox confirm(QMessageBox::Warning, "Разрешить все совпадающие устройства?",
                    "Это выдаст приложению широкий доступ по запросу " + name
                    + ". Будут доступны все подходящие узлы при каждом следующем запуске, "
                      "включая новые совпадения. Если ранее были выбраны только отдельные пути, "
                      "это заменит ограничение. Доступ к устройствам может затрагивать несколько функций.",
                    QMessageBox::Yes | QMessageBox::Cancel, this);
                confirm.setTextFormat(Qt::PlainText);
                confirm.setDefaultButton(QMessageBox::Cancel);
                confirm.setEscapeButton(QMessageBox::Cancel);
                if (confirm.exec() != QMessageBox::Yes) {
                    run();
                    return;
                }
            }
            run(args);
        });
        return button;
    }

    void showPackage(const QJsonObject &data)
    {
        digest = data["sha256"].toString();
        appId = data["id"].toString();
        allowed = data["allowed"].toBool();
        signedPublisher = !data["publisher_sha256"].isNull();
        details = new QWidget;
        auto *panel = new QVBoxLayout(details);
        panel->setContentsMargins(0, 0, 0, 0);
        auto *heading = new QHBoxLayout;
        auto *title = label(data["desktop_name"].toString("Пакет Bundle"), true);
        title->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        title->setWordWrap(true);
        heading->addWidget(title, 1);
        heading->addWidget(symbol(allowed ? "dialog-ok" : "dialog-warning"));
        heading->addWidget(label(allowed ? "Политика издателей: разрешено" : "Политика издателей: заблокировано"));
        panel->addLayout(heading);

        auto *identity = new QGridLayout;
        identity->setVerticalSpacing(2);
        identity->setColumnStretch(1, 1);
        auto *id = valueLabel("packageId", data["id"].toString());
        auto *hash = valueLabel("sha256", digest);
        auto *publisher = valueLabel("publisher", data["publisher_sha256"].toString("Пакет не подписан"));
        const auto fixed = QFontDatabase::systemFont(QFontDatabase::FixedFont);
        hash->setFont(fixed);
        if (!data["publisher_sha256"].isNull()) {
            publisher->setFont(fixed);
            publisher->setToolTip("Отпечаток открытого ключа издателя (SHA-256)");
        }
        identity->addWidget(label("ID приложения:"), 0, 0);
        identity->addWidget(id, 0, 1);
        identity->addWidget(label("Хеш Bundle (SHA-256):"), 1, 0);
        identity->addWidget(hash, 1, 1);
        identity->addWidget(label("Издатель (SHA-256):"), 2, 0);
        identity->addWidget(publisher, 2, 1);
        panel->addLayout(identity);
        if (!allowed)
            panel->addWidget(label("Можно только отозвать разрешения и удалить ярлык."));

        auto *section = new QHBoxLayout;
        section->addWidget(label("Разрешения", true));
        section->addStretch();
        section->addWidget(label("Изменения вступят в силу при следующем запуске."));
        panel->addLayout(section);
        permissions = new QScrollArea;
        permissions->setWidgetResizable(true);
        permissions->setAccessibleName("Запрошенные разрешения");
        permissions->setWidget(permissionRows(data["permissions"].toArray()));
        panel->addWidget(permissions, 1);

        const bool installed = data["installed"].toBool();
        auto *desktop = new QHBoxLayout;
        desktop->addWidget(symbol("applications-other"));
        const QString state = data["desktop_status"].toString(installed ? "legacy_untracked" : "none");
        const QMap<QString, QString> states{
            {"none", "Не создан"}, {"this_path", "Создан для этого файла"},
            {"other_path", "Создан для другой копии"}, {"modified", "Изменён вручную"},
            {"legacy_untracked", "Старый ярлык без записи об установке"},
            {"pending_install", "Создание не завершено"}, {"pending_remove", "Удаление не завершено"},
            {"entry_missing", "Файл ярлыка отсутствует"}
        };
        QString hint = "Удаление ярлыка сохранит пакет и его данные.";
        if (state == "other_path")
            hint = "Удаление затронет ярлык другой копии этой же сборки, но не сам пакет.";
        else if (state == "modified")
            hint = "Bundle не перезапишет этот файл. Проверьте ярлык в каталоге приложений.";
        else if (state == "legacy_untracked")
            hint = "Для старых ярлыков без записи используйте исходный путь пакета.";
        else if (state == "none")
            hint = "Также добавится обработчик файлов .bundle.";
        else if (state == "unknown")
            hint = "Не удалось прочитать сведения о ярлыке. Разрешения по-прежнему доступны.";
        desktop->addLayout(description("Ярлык в меню приложений", hint), 1);
        auto *stateLabel = label(states.value(state, "Состояние неизвестно"));
        stateLabel->setObjectName("desktopStatus");
        desktop->addWidget(stateLabel);
        if (state == "none" || state == "pending_install" || state == "entry_missing")
            desktop->addWidget(action("install", state == "none" ? "Создать ярлык" : "Восстановить ярлык"));
        if (states.contains(state) && state != "none" && state != "modified")
            desktop->addWidget(action("uninstall", "Удалить ярлык"));
        panel->addLayout(desktop);
        content->addWidget(details);
    }

    QWidget *permissionRows(const QJsonArray &items)
    {
        auto *list = new QWidget;
        auto *grid = new QGridLayout(list);
        if (items.isEmpty()) {
            grid->addWidget(label("Пакет не запрашивает разрешений."), 0, 0, Qt::AlignCenter);
            return list;
        }
        grid->setColumnStretch(1, 1);
        int row = 0;
        for (const auto &item : items) {
            if (row) {
                auto *line = new QFrame;
                line->setFrameShape(QFrame::HLine);
                line->setFrameShadow(QFrame::Sunken);
                grid->addWidget(line, row++, 0, 1, 4);
            }
            const QJsonObject permission = item.toObject();
            const QString name = permission["name"].toString();
            Scope scope = scopes.value(name);
            const bool named = customDevice(name);
            const bool serial = named && serialSelector(permission["selector"].toObject());
            const QString deviceMode = serial ? serialAccessMode(permission)
                                              : permission["device_access"].toString();
            if (named) {
                if (serial) {
                    scope = {"preferences-devices", "Последовательный порт (" + name + ")",
                             "Доступ к сырым данным порта и управлению оборудованием (termios, модемные сигналы, break). "
                             "Разрешённые ioctl действуют для всех дескрипторов приложения. Имена узлов не идентифицируют физическое устройство. "
                             "Только подписанная доверенная сборка и от 1 до 16 явно выбранных путей. "
                             "Сетевая выдача или действующее разрешение X11 исключают передачу порта."};
                } else {
                    const auto selector = QJsonDocument(permission["selector"].toObject());
                    scope = {"preferences-devices", name,
                             "Устройства вне DRM разрешают почти все команды ioctl для всех дескрипторов приложения. " + QString::fromUtf8(selector.toJson(QJsonDocument::Compact))};
                }
                if (deviceMode == "selected_paths") {
                    QStringList paths;
                    for (const auto &item : permission["selected_paths"].toArray())
                        paths.append(item.toString());
                    scope.description += "\nСохранённые пути (доступность проверяется при запуске): "
                        + paths.join(", ");
                }
                if (serial) {
                    const QString label = name.mid(7); // strip "device="
                    scope.description += "\nПроверьте список: bundle devices list FILE " + label
                        + "\nВведите точные выбранные пути: bundle devices grant-paths --sha256 " + digest
                        + " FILE " + label
                        + " -- /dev/ttyUSB0";
                    if (deviceMode == "unknown")
                        scope.description += "\nСостояние записи не удалось подтвердить; отзовите право, затем при необходимости задайте новый проверенный набор путей.";
                } else {
                    scope.description += "\nВыбор отдельных путей: bundle devices grant-paths.";
                }
            }
            if (permission.contains("required"))
                scope.description.prepend(permission["required"].toBool()
                    ? "Обязательно для запуска. " : "Необязательно. ");
            const bool granted = permission["granted"].toBool();
            const bool folders = name == "document-folders";
            const bool editable = name == "documents-write";
            const bool documents = name == "documents" || folders || editable;
            grid->addWidget(symbol(scope.icon), row, 0);
            grid->addLayout(description(scope.title, scope.description), row, 1);
            const QString decision = permission["decision"].toString();
            QString state = documents ? (granted ? "Включено" : "Отключено")
                                      : (granted ? "Доступ есть" : "Нет доступа");
            if (name == "x11")
                state = granted ? "Разрешено" : "Не выдано";
            else if (name == "cups" || name == "pcsc")
                state = granted ? "Разрешение сохранено" : "Не выдано";
            if (serial) {
                if (deviceMode == "selected_paths")
                    state = QString("Сохранено путей: %1").arg(permission["selected_paths"].toArray().size());
                else if (deviceMode == "none")
                    state = "Не выдано";
                else
                    state = "Состояние неизвестно";
            } else if (named) {
                if (deviceMode == "all_matching")
                    state = "Все совпадающие";
                else if (deviceMode == "selected_paths")
                    state = QString("Выбрано путей: %1").arg(permission["selected_paths"].toArray().size());
                else if (deviceMode.isEmpty())
                    state = "Объём не сообщён";
            }
            if (!serial && decision == "denied")
                state = "Запрещено";
            else if (!serial && decision == "pending")
                state = "Ожидает решения";
            grid->addWidget(label(state), row, 2);
            auto *actions = new QVBoxLayout;
            if (documents)
                actions->addWidget(action("grant", folders ? (granted ? "Добавить папку…" : "Выбрать папку…")
                                                       : editable ? "Выбрать файл для изменения…"
                                                       : (granted ? "Добавить файл…" : "Выбрать файл…"), name));
            else if (named && !serial && deviceMode != "all_matching")
                actions->addWidget(action("grant", "Разрешить все совпадения…", name));
            else if (!named && !granted)
                actions->addWidget(action("grant", "Разрешить", name));
            if (name == "documents")
                actions->addWidget(action("choose-many", "Выбрать несколько файлов…"));
            if (editable)
                actions->addWidget(action("reserve", "Выбрать новое имя…"));
            if (!serial && allowed && decision == "denied")
                actions->addWidget(action("retry", "Спросить при следующем открытии", name));
            if (serial)
                actions->addWidget(action("revoke", "Отозвать", name));
            else if (decision == "pending")
                actions->addWidget(action("revoke", "Запретить", name));
            else if (granted || documents || (named && deviceMode.isEmpty()))
                actions->addWidget(action("revoke", documents ? "Отозвать всё" : "Отозвать", name));
            grid->addLayout(actions, row++, 3);
        }
        grid->setRowStretch(row, 1);
        return list;
    }
};

}

QWidget *createManager(const QString &path)
{
    return new Manager(path);
}
