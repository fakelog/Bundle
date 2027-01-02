#include "manager.h"
#include "ops_json.h"
#include "system_apps.h"

#include <unistd.h>
#include <algorithm>

#include <QApplication>
#include <QAbstractItemView>
#include <QCloseEvent>
#include <QDialog>
#include <QDialogButtonBox>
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
#include <QListWidget>
#include <QMap>
#include <QMessageBox>
#include <QPointer>
#include <QProcess>
#include <QProgressBar>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollArea>
#include <QScrollBar>
#include <QSet>
#include <QStyle>
#include <QTableWidget>
#include <QTimer>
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
    {"document-folders-write", {"folder-open", "Редактирование выбранной папки проекта",
                               "При запуске установленной доверенной сборки с --bundle-edit-folder пользователь выбирает одну папку через портал. "
                               "Приложение сможет создавать, изменять и удалять файлы во всём выбранном дереве, в том числе скрытые. "
                               "Обычный запуск не подключает ранее выбранные проекты."}},
    {"user-fonts", {"preferences-desktop-font", "Пользовательские шрифты (чтение)",
                    "Приложение сможет прочитать и скопировать сами файлы шрифтов. Выдача и отзыв действуют со следующего запуска; уже сохранённые копии останутся."}},
    {"regional-settings", {"preferences-desktop-locale", "Язык, форматы и часовой пояс",
                           "Приложение узнает язык сеанса, форматы и часовой пояс, по которым можно приблизительно определить регион. Изменение действует со следующего запуска."}},
    {"portal-notifications", {"preferences-desktop-notification", "Уведомления через XDG-портал",
                               "Отдельное разрешение для установленной доверенной сборки: текстовые уведомления через приватный брокер, без подключения к шине хоста. Показ зависит от рабочего стола."}},
    {"open-uri-https", {"internet-web-browser", "HTTPS-ссылки через системный портал",
                        "Установленная доверенная сборка может попросить открыть HTTPS-ссылку в приложении хоста. "
                        "Каждый адрес требует отдельного подтверждения; это не сетевой доступ приложения."}},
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
    for (const auto &item : paths)
        if (!Ops::isSerialPath(item.toString()))
            return "unknown";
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

    const bool liveChooser = data.contains("live_file_chooser");
    const auto liveMode = data["live_file_chooser"].toString();
    const bool sharedNetwork = liveMode == "directory-write-shared-network-v1";
    const bool liveWorkspace = liveMode == "directory-write-v1" || sharedNetwork;
    const bool liveFiles = liveMode == "files-v1";
    if (liveChooser && ((!liveWorkspace && !liveFiles) || data.contains("local_profile")))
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
        // Host networking is a separate required permission only in the
        // explicitly named shared-network directory mode. All other live
        // modes retain their previous exclusions.
        if (liveChooser && (name == "document-folders"
                || (!sharedNetwork && name == "network") || name == "x11" || name == "notifications"))
            return false;
        if (sharedNetwork && (name == "desktop-settings" || name == "open-uri-https"
                || name == "portal-notifications"))
            return false;
        if (sharedNetwork && name == "network"
            && (!permission["required"].isBool() || !permission["required"].toBool()))
            return false;
        if (sharedNetwork && name == "document-folders-write"
            && (!permission["required"].isBool() || permission["required"].toBool()
                || !permission["granted"].isBool() || permission["granted"].toBool()))
            return false;
        if (liveWorkspace && (name == "documents" || name == "documents-write"))
            return false;
        if (liveFiles && name == "document-folders-write")
            return false;
        // Live file scopes are eligibility declarations. Do not trust
        // a report claiming an aggregate saved file grant for this mode.
        if (liveFiles && (name == "documents" || name == "documents-write")
            && (!permission["required"].isBool() || permission["required"].toBool()
                || !permission["granted"].isBool() || permission["granted"].toBool()))
            return false;
        if ((liveChooser || data.contains("local_profile")) && name == "desktop-settings"
            && (!permission["required"].isBool() || permission["required"].toBool()))
            return false;
        // A writable project is never an implicit, required or legacy right.
        if ((name == "document-folders-write" || name == "open-uri-https" || name == "portal-notifications")
            && (!permission["required"].isBool() || permission["required"].toBool()))
            return false;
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
    if (seen.contains("open-uri-https") || seen.contains("portal-notifications")) {
        if ((liveChooser && data.contains("local_profile"))
            || (!liveChooser && data["local_profile"].toString() != "native-v1"))
            return false;
        for (const auto &name : {"document-folders", "network", "x11", "notifications"})
            if (seen.contains(name))
                return false;
        if (!liveFiles && (seen.contains("documents") || seen.contains("documents-write")))
            return false;
        if (!liveChooser && seen.contains("document-folders-write"))
            return false;
    }
    return (!liveWorkspace || seen.contains("document-folders-write"))
        && (!sharedNetwork || seen.contains("network"))
        && (!liveFiles || seen.contains("documents") || seen.contains("documents-write"))
        && (!hasSerial || activeDeviceRows == 1);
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

// A separate modal transaction owns its exact package identity and one child
// process at a time. The main manager remains disabled throughout; no
// portal receipt is reused as a command-line path or broad grant.
struct PortalTarget {
    QString file, id, digest, scope, publisher; // publisher is display-only
    bool live = false;
};

bool documentScope(const QString &scope)
{
    return scope == "documents" || scope == "document-folders" || scope == "documents-write"
        || scope == "document-folders-write";
}

class PortalItemsDialog final : public QDialog
{
public:
    PortalItemsDialog(const PortalTarget &pinned, const QString &program, QWidget *parent)
        : QDialog(parent), target(pinned), executable(program)
    {
        setWindowTitle(target.live ? "Файлы работающих экземпляров" : "Сохранённые записи портала");
        setWindowModality(Qt::WindowModal);
        resize(790, 520);
        auto *layout = new QVBoxLayout(this);
        const auto publisher = target.publisher.isEmpty() ? QString("Пакет не подписан")
                                                           : target.publisher;
        layout->addWidget(valueLabel("portalIdentity",
            "ID приложения: " + target.id + "\nSHA-256 сборки: " + target.digest
            + "\nОбласть: " + (target.live ? QString("Временные файловые выдачи") : target.scope)
            + "\nИздатель в предыдущем снимке: " + publisher));
        if (target.live)
            localMarker->setText("Только временные выдачи работающих экземпляров; не сохранённые разрешения.");
        layout->addWidget(localMarker);
        layout->addWidget(status);
        auto *hint = label(target.live
            ? "Выберите одну выдачу. Её отзыв ограничит последующее открытие через этот портал, "
              "но не отменит изменения и не закроет уже открытые файловые дескрипторы. "
              "Обычный подтверждённый отзыв не запрашивает остановку. При неопределённом результате Bundle может завершить затронутый экземпляр. Список может быть неполным."
            : "Каждая строка — отдельная сохранённая запись портала, не путь хоста. "
                           "Локальное разрешение и записи портала могут отличаться. "
                           "Выберите одну строку; её актуальные права будут проверены перед подтверждением.");
        hint->setWordWrap(true);
        layout->addWidget(hint);
        table->setObjectName("portalItems");
        table->setAccessibleName(target.live ? "Временные записи портала" : "Сохранённые записи портала");
        table->setColumnCount(target.live ? 6 : 2);
        if (target.live)
            table->setHorizontalHeaderLabels({"Экземпляр", "Выдача", "ID документа", "Имя", "Область", "Права"});
        else
            table->setHorizontalHeaderLabels({"ID записи", "Имя"});
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->setSortingEnabled(false); // exact sorted order of the observation
        table->setWordWrap(false);
        table->setTextElideMode(Qt::ElideNone);
        table->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
        layout->addWidget(table, 1);
        layout->addWidget(notice);
        auto *buttons = new QHBoxLayout;
        refresh->setObjectName("portalRefresh");
        revoke->setObjectName("portalRevoke");
        refresh->setAutoDefault(false);
        revoke->setAutoDefault(false);
        buttons->addWidget(refresh);
        buttons->addStretch(1);
        buttons->addWidget(revoke);
        auto *close = new QPushButton("Закрыть");
        close->setDefault(true);
        buttons->addWidget(close);
        layout->addLayout(buttons);
        connect(table, &QTableWidget::itemSelectionChanged, this, [this] { updateButtons(); });
        connect(refresh, &QPushButton::clicked, this, [this] {
            if (stage == Stage::Idle)
                loadInventory(false);
        });
        connect(revoke, &QPushButton::clicked, this, [this] { inspectSelection(); });
        connect(close, &QPushButton::clicked, this, [this] { requestClose(); });
        updateButtons();
        refresh->setEnabled(false); // the initial read starts once on opening
        QTimer::singleShot(0, this, [this] {
            if (stage == Stage::Idle && isVisible())
                loadInventory(false);
        });
    }

    // Closing an idle dialog or cancelling a read/confirmation is safe.
    // During the mutating subprocess the close request is not accepted:
    // its result could otherwise be lost after an external side effect.
    bool requestClose()
    {
        if (stage == Stage::Apply) {
            notice->setText("Отзыв уже выполняется. Дождитесь ответа; операция не прерывается при закрытии.");
            return false;
        }
        if (stage == Stage::Confirm && confirmation) {
            closePending = true;
            confirmation->reject();
            return true;
        }
        if (active && readOnly(stage)) {
            closePending = true;
            invalid = true;
            if (stage == Stage::Verify)
                uncertainty = true;
            if (active->state() != QProcess::NotRunning)
                active->kill(); // only a read-only child
            return true;
        }
        QDialog::reject();
        return true;
    }

    bool currentStateUnconfirmed() const { return uncertainty; }

protected:
    void reject() override { requestClose(); }
    void closeEvent(QCloseEvent *event) override
    {
        if (stage == Stage::Idle && !active) {
            QDialog::closeEvent(event);
            return;
        }
        event->ignore();
        requestClose();
    }

private:
    enum class Stage { Idle, Inventory, Inspect, Confirm, Apply, Verify };
    const PortalTarget target;
    const QString executable;
    Stage stage = Stage::Idle;
    QProcess *active = nullptr;
    quint64 generation = 0;
    bool invalid = false;
    bool closePending = false;
    bool uncertainty = false;
    bool inventoryKnown = false;
    QByteArray output;
    qsizetype errorSize = 0;
    QVector<Ops::DocumentEntry> rows;
    QVector<Ops::LiveFileEntry> liveRows;
    QString selectedId, selectedInstance;
    QMessageBox *confirmation = nullptr;
    QTableWidget *table = new QTableWidget;
    QPushButton *refresh = new QPushButton("Обновить список");
    QPushButton *revoke = new QPushButton("Проверить и отозвать…");
    QLabel *localMarker = valueLabel("portalLocalMarker", "Локальное разрешение: состояние неизвестно");
    QLabel *status = valueLabel("portalStatus", "Список ещё не прочитан");
    QLabel *notice = valueLabel("portalNotice", {});

    static bool readOnly(Stage s)
    {
        return s == Stage::Inventory || s == Stage::Inspect || s == Stage::Verify;
    }

    static QString displayName(const Ops::DocumentEntry &entry)
    {
        return entry.name.value_or(QString("Имя недоступно"));
    }

    void marker(std::optional<bool> enabled)
    {
        if (target.live)
            return;
        localMarker->setText(!enabled.has_value() ? "Локальное разрешение: состояние неизвестно"
                            : *enabled ? "Локальное разрешение: включено"
                                       : "Локальное разрешение: выключено");
    }

    std::optional<QString> explicitRow() const
    {
        const int row = table->currentRow();
        if (!inventoryKnown || row < 0 || row >= (target.live ? liveRows.size() : rows.size())
            || !table->item(row, 0) || !table->item(row, 0)->isSelected())
            return {};
        return target.live ? liveRows.at(row).grant : rows.at(row).id;
    }

    void updateButtons()
    {
        const bool idle = stage == Stage::Idle && !active;
        refresh->setEnabled(idle);
        table->setEnabled(idle && inventoryKnown);
        revoke->setEnabled(idle && explicitRow().has_value());
    }

    void clearRows()
    {
        inventoryKnown = false;
        rows.clear();
        liveRows.clear();
        table->clearSelection();
        table->setRowCount(0);
    }

    void idle()
    {
        stage = Stage::Idle;
        closePending = false;
        updateButtons();
    }

    QStringList args(const QString &operation, const QString &id = {},
                     const QString &token = {}) const
    {
        QStringList argv{"documents"};
        if (target.live)
            argv.append("live");
        else if (target.scope == "document-folders")
            argv.append("folders");
        else if (target.scope == "documents-write")
            argv.append("writable");
        else if (target.scope == "document-folders-write")
            argv.append("workspaces");
        argv += QStringList{operation, "--sha256", target.digest};
        if (!token.isEmpty())
            argv += QStringList{"--if-entry-state", token};
        argv.append(target.file);
        if (!id.isEmpty()) {
            if (target.live)
                argv.append(selectedInstance);
            argv.append(id);
        }
        argv.append("--json");
        return argv;
    }

    void loadInventory(bool afterRevoke)
    {
        clearRows();
        marker({});
        status->setText(target.live ? "Чтение временных записей…" : "Чтение сохранённых записей…");
        if (!afterRevoke) {
            selectedId.clear();
            selectedInstance.clear();
            notice->clear();
        }
        start(afterRevoke ? Stage::Verify : Stage::Inventory, args("inventory"));
    }

    void inspectSelection()
    {
        if (stage != Stage::Idle)
            return;
        const auto id = explicitRow();
        if (!id)
            return;
        selectedId = *id;
        if (target.live)
            selectedInstance = liveRows.at(table->currentRow()).instance;
        notice->clear();
        status->setText("Проверка текущей записи и фактических прав…");
        start(Stage::Inspect, args("inspect", selectedId));
    }

    bool current(QProcess *process, quint64 serial) const
    {
        return active == process && generation == serial;
    }

    void drain(QProcess *process, QProcess::ProcessChannel channel)
    {
        process->setReadChannel(channel);
        char buffer[8192];
        while (process->bytesAvailable() > 0) {
            const auto n = process->read(buffer, sizeof buffer);
            if (n <= 0)
                break;
            if (invalid)
                continue;
            if (channel == QProcess::StandardError) {
                if (n > 65536 - errorSize)
                    invalid = true;
                else
                    errorSize += n;
            } else if (n > Ops::documentInventoryLimit - output.size()) {
                invalid = true;
            } else {
                output.append(buffer, n);
            }
            if (invalid) {
                output.clear();
                if (readOnly(stage) && process->state() != QProcess::NotRunning)
                    process->kill();
            }
        }
    }

    void start(Stage next, const QStringList &arguments)
    {
        if (active)
            return;
        stage = next;
        output.clear();
        errorSize = 0;
        invalid = false;
        closePending = false;
        auto *process = new QProcess(this);
        active = process;
        const quint64 serial = ++generation;
        process->setProgram(executable);
        process->setArguments(arguments);
        process->setStandardInputFile(QProcess::nullDevice());
        process->setProcessChannelMode(QProcess::SeparateChannels);
        connect(process, &QProcess::readyReadStandardOutput, this, [this, process, serial] {
            if (current(process, serial))
                drain(process, QProcess::StandardOutput);
        });
        connect(process, &QProcess::readyReadStandardError, this, [this, process, serial] {
            if (current(process, serial))
                drain(process, QProcess::StandardError);
        });
        connect(process, &QProcess::started, this, [this, process, serial] {
            if (current(process, serial) && invalid && readOnly(stage))
                process->kill();
        });
        connect(process, &QProcess::errorOccurred, this,
                [this, process, serial](QProcess::ProcessError e) {
            if (!current(process, serial))
                return;
            invalid = true;
            if (e == QProcess::FailedToStart)
                complete(process, serial, false, -1);
        });
        connect(process, &QProcess::finished, this,
                [this, process, serial](int code, QProcess::ExitStatus exit) {
            if (current(process, serial))
                complete(process, serial, exit == QProcess::NormalExit, code);
        });
        QTimer::singleShot(target.live ? 90000 : 60000, this, [this, process, serial] {
            if (!current(process, serial) || process->state() == QProcess::NotRunning)
                return;
            if (readOnly(stage)) {
                invalid = true;
                process->kill();
            } else if (stage == Stage::Apply) {
                notice->setText("Отзыв ещё выполняется. Ожидаем ответ, не повторяем операцию.");
            }
        });
        updateButtons();
        process->start();
    }

    void unknown(const QString &why, std::optional<bool> local = {})
    {
        clearRows();
        marker(local);
        status->setText("Текущий список не подтверждён");
        notice->setText(why);
        idle();
    }

    void showInventory(const Ops::DocumentInventory &inventory, bool afterRevoke)
    {
        clearRows();
        marker(inventory.localEnabled);
        if (!inventory.available) {
            status->setText("Портал недоступен: число записей неизвестно");
            notice->setText(afterRevoke
                ? "Ответ об отзыве получен, но текущее отсутствие записи не подтверждено. Обновите список вручную."
                : "Список не удалось прочитать. Это не подтверждённый пустой список. Обновите вручную.");
            if (afterRevoke)
                uncertainty = true;
            idle();
            return;
        }
        rows = inventory.entries;
        table->setRowCount(static_cast<int>(rows.size()));
        for (qsizetype i = 0; i < rows.size(); ++i) {
            // QTableWidgetItem's standard text delegate displays literal text.
            table->setItem(static_cast<int>(i), 0, new QTableWidgetItem(rows.at(i).id));
            table->setItem(static_cast<int>(i), 1, new QTableWidgetItem(displayName(rows.at(i))));
        }
        table->setCurrentCell(-1, -1);
        table->clearSelection();
        table->resizeColumnsToContents();
        inventoryKnown = true;
        uncertainty = false;
        status->setText(rows.isEmpty() ? "Подтверждённый пустой список (0 записей)"
                                       : QString("Подтверждённый снимок: %1 записей").arg(rows.size()));
        if (afterRevoke) {
            const bool present = std::any_of(rows.begin(), rows.end(), [this](const auto &r) {
                return r.id == selectedId;
            });
            notice->setText(present
                ? "Отзыв был подтверждён, но запись с тем же ID присутствует в новом списке. "
                  "Текущее отсутствие не подтверждено. Автоматического повтора нет."
                : "Отзыв подтверждён; в новом снимке этой записи нет. "
                  "Список может измениться после чтения.");
        } else {
            notice->setText("Это снимок сохранённых записей, не проверка живого доступа.");
        }
        selectedId.clear();
        idle();
    }

    void showLiveInventory(const Ops::LiveFileInventory &inventory, bool afterRevoke)
    {
        clearRows();
        liveRows = inventory.entries;
        table->setRowCount(static_cast<int>(liveRows.size()));
        for (qsizetype i = 0; i < liveRows.size(); ++i) {
            const auto &r = liveRows.at(i);
            table->setItem(static_cast<int>(i), 0, new QTableWidgetItem(r.instance));
            table->setItem(static_cast<int>(i), 1, new QTableWidgetItem(r.grant));
            table->setItem(static_cast<int>(i), 2, new QTableWidgetItem(r.documentId));
            table->setItem(static_cast<int>(i), 3, new QTableWidgetItem(r.name.value_or(QString("Имя недоступно"))));
            table->setItem(static_cast<int>(i), 4, new QTableWidgetItem(r.scope));
            table->setItem(static_cast<int>(i), 5, new QTableWidgetItem(r.rights.join(", ")));
        }
        table->setCurrentCell(-1, -1);
        table->clearSelection();
        table->resizeColumnsToContents();
        inventoryKnown = inventory.status == "ok";
        if (!inventoryKnown) {
            status->setText(QString("Неполный список: неизвестных наблюдений %1").arg(inventory.unknown));
            notice->setText("Неполное состояние не подтверждает отсутствие файлов. Обновите вручную; отзыв недоступен.");
            if (afterRevoke)
                uncertainty = true;
        } else {
            uncertainty = false;
            status->setText(QString("Подтверждённый снимок проверенных экземпляров: %1 выдач").arg(liveRows.size()));
            if (afterRevoke) {
                const bool present = std::any_of(liveRows.begin(), liveRows.end(), [this](const auto &r) {
                    return r.instance == selectedInstance && r.grant == selectedId;
                });
                uncertainty = present;
                notice->setText(present
                    ? "Отзыв подтверждался, но эта выдача есть в новом списке. Состояние неизвестно; повтора нет."
                    : "Точная выдача отозвана; в новом снимке её нет. Уже открытые дескрипторы не отозваны.");
            } else {
                notice->setText("Это снимок проверенных экземпляров, а не перечень открытых файловых дескрипторов.");
            }
        }
        selectedId.clear();
        selectedInstance.clear();
        idle();
    }

    void confirmLiveSelection(const Ops::LiveFileEntry &entry)
    {
        stage = Stage::Confirm;
        updateButtons();
        QMessageBox confirm(QMessageBox::Warning, "Отозвать одну временную выдачу?",
            "ID приложения: " + target.id + "\nSHA-256 сборки: " + target.digest
            + "\nЭкземпляр: " + entry.instance + "\nВыдача: " + entry.grant
            + "\nОбласть: " + entry.scope + "\nID документа: " + entry.documentId
            + "\nИмя: " + entry.name.value_or(QString("Имя недоступно"))
            + "\nПрава: " + entry.rights.join(", ")
            + "\n\nОтзыв ограничивает последующее открытие через эту точную выдачу. "
              "Он не закрывает уже открытые файловые дескрипторы, не отменяет "
              "изменения или копии. Обычный подтверждённый отзыв не запрашивает остановку. "
              "При неопределённом результате Bundle может завершить затронутый экземпляр для изоляции; "
              "несохранённая работа может быть потеряна. Продолжить?",
            QMessageBox::Yes | QMessageBox::Cancel, this);
        confirmation = &confirm;
        confirm.setTextFormat(Qt::PlainText);
        confirm.setDefaultButton(QMessageBox::Cancel);
        confirm.setEscapeButton(QMessageBox::Cancel);
        const int choice = confirm.exec();
        confirmation = nullptr;
        if (closePending) {
            idle();
            QDialog::reject();
            return;
        }
        if (choice != QMessageBox::Yes || selectedId != entry.grant
            || selectedInstance != entry.instance || !entry.entryState) {
            table->clearSelection();
            status->setText("Предыдущий снимок списка");
            notice->setText("Отзыв не начат. Для нового выбора будет заново проверена текущая выдача.");
            idle();
            return;
        }
        clearRows();
        status->setText("Отзыв одной точной временной выдачи…");
        uncertainty = true;
        start(Stage::Apply, args("revoke", selectedId, *entry.entryState));
    }

    void completeLive(Stage completed, bool response, int code, const QByteArray &wire)
    {
        if (completed == Stage::Inventory || completed == Stage::Verify) {
            const bool afterRevoke = completed == Stage::Verify;
            const auto inventory = response ? Ops::liveFileInventory(wire, target.id, target.digest) : std::nullopt;
            if (inventory && (inventory->status == "ok" ? code == 0 : code != 0)) {
                showLiveInventory(*inventory, afterRevoke);
                return;
            }
            if (afterRevoke)
                uncertainty = true;
            unknown("Текущие временные выдачи не подтверждены. Обновите список вручную.");
        } else if (completed == Stage::Inspect) {
            const auto observed = response ? Ops::liveFileInspect(wire, target.id, target.digest,
                selectedInstance, selectedId) : std::nullopt;
            if (observed && observed->status == "ok" && code == 0 && observed->entry) {
                confirmLiveSelection(*observed->entry);
                return;
            }
            unknown("Выбранную временную выдачу не удалось подтвердить. Отзыв не начат; обновите список.");
        } else if (completed == Stage::Apply) {
            const auto receipt = response ? Ops::liveFileRevoke(wire, target.id, target.digest,
                selectedInstance, selectedId) : std::nullopt;
            if (receipt && code == 0 && receipt->status == "confirmed"
                && receipt->attempted == true && receipt->acknowledged == true && receipt->selectedAbsent == true) {
                loadInventory(true);
                return;
            }
            uncertainty = true;
            unknown(receipt && code != 0 && receipt->status == "stale"
                ? "Выдача изменилась после проверки. Отзыв не начат; обновите список."
                : receipt && code != 0 && receipt->status == "blocked"
                ? "Отзыв заблокирован до выполнения. Обновите список."
                : "Результат отзыва не подтверждён. Выдача могла измениться; автоматического повтора нет.");
        }
    }

    void confirmSelection(const Ops::DocumentDetails &entry)
    {
        stage = Stage::Confirm;
        updateButtons();
        const auto name = entry.entry.name ? "«" + *entry.entry.name + "»"
                                           : QString("Имя недоступно");
        const auto rights = entry.rights.join(", "); // strict present receipt: nonempty actual rights
        QMessageBox confirm(QMessageBox::Warning, "Отозвать одну запись?",
            "ID приложения: " + target.id + "\nSHA-256 сборки: " + target.digest
            + "\nОбласть: " + target.scope + "\nID записи: " + entry.entry.id
            + "\nТекущее имя: " + name + "\nФактические права портала: " + rights
            + "\n\nОтзыв касается только этой записи. Он не восстанавливает изменённое "
              "содержимое и не закрывает уже открытые дескрипторы. Продолжить?",
            QMessageBox::Yes | QMessageBox::Cancel, this);
        confirmation = &confirm;
        confirm.setTextFormat(Qt::PlainText);
        confirm.setDefaultButton(QMessageBox::Cancel);
        confirm.setEscapeButton(QMessageBox::Cancel);
        const int choice = confirm.exec();
        confirmation = nullptr;
        if (closePending) {
            idle();
            QDialog::reject();
            return;
        }
        if (choice != QMessageBox::Yes || selectedId != entry.entry.id || !Ops::isSha(entry.stateSha)) {
            table->clearSelection();
            status->setText("Предыдущий снимок списка");
            notice->setText("Отзыв не начат. Для нового выбора будет заново проверена текущая запись.");
            idle();
            return;
        }
        clearRows();
        marker({});
        status->setText("Отзыв одной точной записи…");
        uncertainty = true;
        start(Stage::Apply, args("revoke", selectedId, entry.stateSha));
    }

    void complete(QProcess *process, quint64 serial, bool normalExit, int code)
    {
        if (!current(process, serial))
            return;
        drain(process, QProcess::StandardOutput);
        drain(process, QProcess::StandardError);
        const Stage completed = stage;
        const bool response = normalExit && !invalid;
        const QByteArray wire = output;
        output.clear();
        active = nullptr;
        ++generation;
        process->disconnect(this);
        process->deleteLater();

        if (closePending && readOnly(completed)) {
            idle();
            QDialog::reject();
            return;
        }
        if (target.live) {
            completeLive(completed, response, code, wire);
            return;
        }
        // No arbitrary output or stderr is displayed. A valid unavailable
        // response is intentionally distinct from a confirmed empty array.
        if (completed == Stage::Inventory || completed == Stage::Verify) {
            const bool afterRevoke = completed == Stage::Verify;
            const auto inventory = response ? Ops::documentInventory(wire, target.id, target.digest,
                                                       target.scope) : std::nullopt;
            if (inventory && (inventory->available ? code == 0 : code != 0)) {
                showInventory(*inventory, afterRevoke);
                return;
            }
            if (afterRevoke)
                uncertainty = true;
            unknown(afterRevoke
                ? "После подтверждённого ответа об отзыве не удалось прочитать новый список. "
                  "Текущее состояние неизвестно; обновите вручную."
                : "Не удалось подтвердить список записей. Обновите вручную.");
            return;
        }
        if (completed == Stage::Inspect) {
            const auto observed = response ? Ops::documentInspect(wire, target.id, target.digest,
                                                target.scope, selectedId) : std::nullopt;
            if (observed && observed->status == "present" && code == 0 && observed->entry) {
                marker(observed->localEnabled);
                confirmSelection(*observed->entry);
                return;
            }
            unknown(observed && observed->status == "absent" && code != 0
                ? "Выбранная запись не обнаружена при новом наблюдении. Отзыв не начат; обновите список."
                : "Текущая запись или права не подтверждены. Отзыв не начат; обновите список.",
                observed && observed->status != "present" && code != 0
                    ? observed->localEnabled : std::nullopt);
            return;
        }
        if (completed == Stage::Apply) {
            const auto receipt = response ? Ops::documentRevoke(wire, target.id, target.digest,
                                               target.scope, selectedId) : std::nullopt;
            if (receipt && code == 0 && receipt->status == "confirmed" && receipt->attempted
                && receipt->acknowledged == true && receipt->selectedAbsent == true) {
                // The receipt proves only that operation. Exactly one new
                // read-only observation is needed before displaying current rows.
                loadInventory(true);
                return;
            }
            uncertainty = true;
            unknown(receipt && code != 0 && receipt->status == "stale"
                ? "Запись изменилась после проверки. Отзыв не начат. Обновите список и решите заново."
                : receipt && code != 0 && receipt->status == "blocked"
                ? "Отзыв не начат: операция заблокирована. Обновите список."
                : "Результат отзыва не подтверждён; запись могла измениться. "
                  "Обновите список вручную. Автоматического повтора нет.");
        }
    }
};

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
        auto *systems = new QPushButton("Системные приложения…");
        systems->setObjectName("systemApps");
        systems->setAccessibleName("Системные приложения Bundle: проверка, явный отзыв, разрешение повторного запроса, постоянная выдача или создание отсутствующей ревизии прежнего отказа");
        toolbar->addWidget(systems);
        root->addLayout(toolbar);
        connect(systems, &QPushButton::clicked, this, [this] {
            if (!systemAppsWindow) {
                // Independent top-level: closing Manager must not destroy a system-app writer.
                systemAppsWindow = createSystemApps(nullptr);
                systemAppsWindow->setAttribute(Qt::WA_DeleteOnClose);
            }
            systemAppsWindow->show();
            systemAppsWindow->raise();
            systemAppsWindow->activateWindow();
        });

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
        serialCli.setProgram(cli.program());
        serialCli.setStandardInputFile(QProcess::nullDevice());
        serialCli.setProcessChannelMode(QProcess::SeparateChannels);
        connect(&serialCli, &QProcess::readyReadStandardOutput, this,
                [this] { drainSerial(QProcess::StandardOutput); });
        connect(&serialCli, &QProcess::readyReadStandardError, this,
                [this] { drainSerial(QProcess::StandardError); });
        connect(&serialCli, &QProcess::started, this, [this] {
            if (serialTimedOut && (serialStage == SerialStage::Inventory || serialStage == SerialStage::Verify))
                serialCli.kill();
        });
        connect(&serialCli, &QProcess::errorOccurred, this, [this](QProcess::ProcessError reason) {
            if (serialStage == SerialStage::Idle || serialStage == SerialStage::Choosing)
                return;
            serialInvalid = true;
            if (reason == QProcess::FailedToStart)
                completeSerial(false);
        });
        connect(&serialCli, &QProcess::finished, this, [this](int code, QProcess::ExitStatus status) {
            completeSerial(status == QProcess::NormalExit && code == 0);
        });
        refresh->setEnabled(!initialPath.isEmpty());
        if (!initialPath.isEmpty())
            load(initialPath);
    }

    ~Manager() override
    {
        cli.disconnect(this);
        serialCli.disconnect(this);
    }

private:
    enum class SerialStage { Idle, Inventory, Choosing, Apply, Verify };
    struct SerialTarget {
        QString file, id, digest, publisher, name;
    };

    QProcess cli;
    QProcess serialCli;
    QPointer<QWidget> systemAppsWindow;
    PortalItemsDialog *portalDialog = nullptr;
    bool portalParentCloseRequested = false;
    SerialStage serialStage = SerialStage::Idle;
    std::optional<SerialTarget> serialTarget;
    QStringList serialChosen;
    QString serialToken;
    QByteArray serialOutput;
    qsizetype serialErrorSize = 0;
    qsizetype serialOutputLimit = 0;
    quint64 serialGeneration = 0;
    bool serialInvalid = false;
    bool serialTimedOut = false;
    bool serialCloseRequested = false;
    QDialog *serialDialog = nullptr;
    QPushButton *serialPicker = nullptr;
    QLabel *serialState = nullptr;
    QString publisherSha;
    QJsonObject shownPackage;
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
        if (portalDialog) {
            event->ignore();
            if (portalDialog->requestClose())
                portalParentCloseRequested = true;
            return;
        }
        if (serialStage != SerialStage::Idle) {
            event->ignore();
            serialCloseRequested = true;
            if (serialStage == SerialStage::Choosing && serialDialog)
                serialDialog->reject();
            else if (serialStage == SerialStage::Inventory)
                message->setText("Дождитесь завершения чтения: выдача не начнётся.");
            else
                message->setText("Окно закроется после подтверждённого результата. При ошибке останется открытым.");
            return;
        }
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
        serialPicker = nullptr;
        serialState = nullptr;
        shownPackage = QJsonObject{};
        delete details;
        details = nullptr;
        permissions = nullptr;
    }

    void load(const QString &selected)
    {
        if (portalDialog)
            return;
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
        if (serialStage != SerialStage::Idle || portalDialog)
            return;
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

    bool portalTargetStillShown(const PortalTarget &target) const
    {
        static const QRegularExpression idPattern(R"(\A[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\z)");
        if (!details || target.file != path || target.id != appId || target.digest != digest
            || target.id.size() > 255 || !idPattern.match(target.id).hasMatch()
            || !Ops::isSha(target.digest))
            return false;
        const bool liveFiles = shownPackage["live_file_chooser"].toString() == "files-v1";
        if (target.live)
            return liveFiles && target.scope.isEmpty();
        if (liveFiles || !documentScope(target.scope))
            return false;
        for (const auto &row : shownPackage["permissions"].toArray())
            if (row.toObject()["name"].toString() == target.scope)
                return true;
        return false;
    }

    void beginPortalItems(const PortalTarget &target)
    {
        if (portalDialog || mutating || cli.state() != QProcess::NotRunning
            || serialStage != SerialStage::Idle || serialCli.state() != QProcess::NotRunning
            || !portalTargetStillShown(target))
            return;
        PortalItemsDialog dialog(target, cli.program(), this);
        portalDialog = &dialog;
        portalParentCloseRequested = false;
        open->setEnabled(false);
        refresh->setEnabled(false);
        details->setEnabled(false);
        dialog.exec();
        portalDialog = nullptr;
        if (details)
            details->setEnabled(true);
        open->setEnabled(true);
        refresh->setEnabled(true);
        if (dialog.currentStateUnconfirmed())
            showError(QString("Текущее состояние портальной записи не подтверждено. ")
                      + (target.live ? QString("Откройте «Текущие выдачи…» для нового наблюдения.")
                                     : QString("Откройте «Сохранённые записи…» для нового наблюдения.")));
        if (portalParentCloseRequested) {
            portalParentCloseRequested = false;
            close();
        }
    }

    QPushButton *portalItemsAction(const QString &name)
    {
        auto *button = new QPushButton("Сохранённые записи…");
        button->setObjectName("portal-items-" + name);
        button->setAccessibleName("Сохранённые записи: " + name);
        PortalTarget target{path, appId, digest, name, publisherSha};
        // Withdrawal/inventory remain available after local disable, unsigned
        // or blocked publisher policy. Exact digest and scope are still required.
        button->setEnabled(portalTargetStillShown(target));
        connect(button, &QPushButton::clicked, this, [this, target] { beginPortalItems(target); });
        return button;
    }

    QPushButton *liveFileItemsAction()
    {
        auto *button = new QPushButton("Текущие выдачи…");
        button->setObjectName("live-file-items");
        button->setAccessibleName("Проверить временные файловые выдачи работающих экземпляров");
        PortalTarget target{path, appId, digest, {}, publisherSha, true};
        button->setEnabled(portalTargetStillShown(target));
        connect(button, &QPushButton::clicked, this, [this, target] { beginPortalItems(target); });
        return button;
    }

    bool serialTargetStillShown(const SerialTarget &target) const
    {
        return details && allowed && signedPublisher && target.file == path
            && target.id == appId && target.digest == digest && target.publisher == publisherSha
            && Ops::isSha(target.digest) && Ops::isSha(target.publisher)
            && customDevice("device=" + target.name);
    }

    void drainSerial(QProcess::ProcessChannel channel)
    {
        if (serialStage == SerialStage::Idle || serialStage == SerialStage::Choosing)
            return;
        serialCli.setReadChannel(channel);
        char buffer[8192];
        while (serialCli.bytesAvailable() > 0) {
            const qint64 n = serialCli.read(buffer, sizeof buffer);
            if (n <= 0)
                break;
            // Never retain unlimited child output, including stderr. In an
            // applying stage keep draining on error but never kill the writer.
            if (serialInvalid)
                continue;
            if (channel == QProcess::StandardError) {
                if (n > 65536 - serialErrorSize)
                    serialInvalid = true;
                else
                    serialErrorSize += n;
            } else if (n > serialOutputLimit - serialOutput.size()) {
                serialInvalid = true;
            } else {
                serialOutput.append(buffer, n);
            }
            if (serialInvalid) {
                serialOutput.clear();
                if ((serialStage == SerialStage::Inventory || serialStage == SerialStage::Verify)
                    && serialCli.state() != QProcess::NotRunning)
                    serialCli.kill(); // bounded, read-only response
            }
        }
    }

    void startSerialProcess(SerialStage stage, const QStringList &args, qsizetype limit)
    {
        serialStage = stage;
        serialOutput.clear();
        serialErrorSize = 0;
        serialOutputLimit = limit;
        serialInvalid = false;
        serialTimedOut = false;
        const quint64 generation = ++serialGeneration;
        // Read-only discovery/re-observation can be discarded on timeout.
        // Applying a grant can have changed disk already. Never kill that
        // process or permit another mutation until its result is known.
        QTimer::singleShot(60000, this, [this, generation] {
            if (generation != serialGeneration || serialCli.state() == QProcess::NotRunning)
                return;
            if (serialStage == SerialStage::Apply) {
                message->setText("Выдача ещё выполняется. Не закрывайте окно; ожидаем результат.");
                return;
            }
            if (serialStage == SerialStage::Inventory || serialStage == SerialStage::Verify) {
                serialTimedOut = true;
                serialInvalid = true;
                serialCli.kill(); // only a read-only child
            }
        });
        serialCli.setArguments(args);
        serialCli.start();
    }

    std::optional<QJsonObject> unconfirmedSerialPackage(const SerialTarget &target) const
    {
        if (!serialTargetStillShown(target) || !validPackage(shownPackage)
            || shownPackage["id"].toString() != target.id
            || shownPackage["sha256"].toString() != target.digest
            || shownPackage["publisher_sha256"].toString() != target.publisher)
            return {};
        QJsonObject data = shownPackage;
        auto rows = data["permissions"].toArray();
        for (qsizetype i = 0; i < rows.size(); ++i) {
            auto row = rows.at(i).toObject();
            if (row["name"].toString() != "device=" + target.name)
                continue;
            if (!serialSelector(row["selector"].toObject()) || !row["required"].isBool()
                || row["required"].toBool())
                return {};
            row["granted"] = QJsonValue(QJsonValue::Null);
            row["device_access"] = "unknown";
            row["selected_paths"] = QJsonArray{};
            rows[i] = row;
            data["permissions"] = rows;
            if (!validPackage(data))
                return {};
            // This is a local display invalidation, never a permission write
            // or a claim that another scope was freshly observed.
            return data;
        }
        return {};
    }

    void finishSerial(const QString &problem = {}, bool verified = false)
    {
        const bool closeAfter = serialCloseRequested && problem.isEmpty();
        const auto unconfirmed = !problem.isEmpty() && serialTarget
            ? unconfirmedSerialPackage(*serialTarget) : std::nullopt;
        serialStage = SerialStage::Idle;
        serialTarget.reset();
        serialChosen.clear();
        serialToken.clear();
        serialOutput.clear();
        ++serialGeneration;
        serialCloseRequested = false;

        activity->hide();
        open->setEnabled(true);
        refresh->setEnabled(true);
        if (details)
            details->setEnabled(true);
        if (!problem.isEmpty()) {
            // A stale or ambiguous result is not evidence of the previous
            // state. Do not render a grant as confirmed or offer a stale
            // selection again; leave the explicit digest-pinned revoke.
            if (unconfirmed) {
                const auto offset = permissions ? permissions->verticalScrollBar()->value() : 0;
                clearDetails();
                showPackage(*unconfirmed);
                permissions->verticalScrollBar()->setValue(offset);
            }
            if (serialState)
                serialState->setText("Состояние не подтверждено");
            if (serialPicker) {
                serialPicker->setEnabled(false);
                serialPicker->setToolTip("Обновите сведения о пакете или явно отзовите право.");
            }
            showError(problem);
            if (!unconfirmed && serialState)
                showError("Показанные ранее пути относятся к прежнему снимку; их текущее состояние не подтверждено.");
        } else if (verified) {
            receiptLabel->setText("Сохранённый выбор последовательных портов подтверждён для этой сборки. "
                                  "Остальные сведения — из предыдущего снимка; для полного перечитывания нажмите «Обновить».");
            receiptLabel->show();
        }
        if (closeAfter)
            close();
    }

    void beginSerialPicker(const SerialTarget &target)
    {
        if (serialStage != SerialStage::Idle || portalDialog || mutating || cli.state() != QProcess::NotRunning
            || !serialTargetStillShown(target) || !serialPicker || !serialPicker->isEnabled())
            return;
        serialTarget = target;
        serialCloseRequested = false;
        receiptLabel->hide();
        reservedPath.clear();
        confirmedReadCount = 0;
        error->clear();
        error->hide();
        open->setEnabled(false);
        refresh->setEnabled(false);
        details->setEnabled(false);
        activity->show();
        message->setText("Чтение проверенного списка последовательных портов…");
        startSerialProcess(SerialStage::Inventory,
            {"devices", "list", "--sha256", target.digest, target.file, target.name, "--json"},
            Ops::serialInventoryLimit);
    }

    QStringList chooseSerialPaths(const SerialTarget &target, const Ops::SerialInventory &inventory)
    {
        QDialog dialog(this);
        serialDialog = &dialog;
        dialog.setWindowTitle("Выбор точных последовательных портов");
        dialog.setWindowModality(Qt::WindowModal);
        dialog.resize(610, 530);
        auto *layout = new QVBoxLayout(&dialog);
        layout->addWidget(valueLabel("serialTarget", target.id + " · device=" + target.name
            + "\nSHA-256 сборки: " + target.digest + "\nИздатель (SHA-256): " + target.publisher));
        auto *warning = label("Приложение сможет читать и отправлять сырые данные портов, "
            "управлять линией, модемными сигналами и break. Ограниченный список ioctl действует "
            "для всех дескрипторов приложения. Имена узлов не закрепляют физический прибор; "
            "переподключение может изменить устройство. При действующем network или x11 "
            "необязательный Serial пропускается без автоматического отзыва. Изменения и отзыв "
            "действуют при следующем запуске, не закрывая уже открытые порты.", true);
        warning->setWordWrap(true);
        layout->addWidget(warning);
        auto *hint = label("Отметьте заново от 1 до 16 точных путей. Ничего не выбрано автоматически. "
            "Сохранённые ранее отметки — только справка; новый выбор целиком заменит прежний набор.");
        hint->setWordWrap(true);
        layout->addWidget(hint);
        if (!inventory.absent.isEmpty()) {
            auto *missing = label("Ранее сохранены, но сейчас не подходят (будут исключены при замене):\n"
                                  + inventory.absent.join(", "));
            missing->setWordWrap(true);
            layout->addWidget(missing);
        }

        auto *list = new QListWidget;
        list->setObjectName("serialCandidates");
        list->setAccessibleName("Подходящие последовательные порты");
        for (const auto &candidate : inventory.candidates) {
            auto *item = new QListWidgetItem(candidate.path
                + (candidate.previouslySelected ? " · сохранён ранее" : ""), list);
            item->setData(Qt::UserRole, candidate.path);
            item->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable | Qt::ItemIsUserCheckable);
            item->setCheckState(Qt::Unchecked);
        }
        layout->addWidget(list, 1);
        auto *count = label("Выбрано: 0 (максимум 16)");
        count->setObjectName("serialSelectedCount");
        layout->addWidget(count);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        auto *replace = buttons->button(QDialogButtonBox::Ok);
        replace->setObjectName("serialReplace");
        replace->setText("Заменить выбор…");
        replace->setAutoDefault(false);
        replace->setEnabled(false);
        buttons->button(QDialogButtonBox::Cancel)->setDefault(true);
        layout->addWidget(buttons);

        const auto checked = [list] {
            QStringList paths;
            for (int i = 0; i < list->count(); ++i) {
                const auto *item = list->item(i);
                if (item->checkState() == Qt::Checked)
                    paths.append(item->data(Qt::UserRole).toString());
            }
            return paths;
        };
        connect(list, &QListWidget::itemChanged, &dialog, [=](QListWidgetItem *) {
            const auto n = checked().size();
            replace->setEnabled(n >= 1 && n <= 16);
            count->setText(n > 16 ? QString("Выбрано: %1. Оставьте не более 16.").arg(n)
                                  : QString("Выбрано: %1 (максимум 16)").arg(n));
        });
        QStringList selected;
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        connect(buttons, &QDialogButtonBox::accepted, &dialog, [&] {
            const auto paths = checked();
            if (paths.isEmpty() || paths.size() > 16 || serialCloseRequested)
                return;
            QMessageBox confirm(QMessageBox::Warning, "Заменить сохранённый набор?",
                "ID приложения: " + target.id + "\nСелектор: device=" + target.name
                + "\nSHA-256 сборки: " + target.digest + "\nИздатель (SHA-256): " + target.publisher
                + "\n\nДля этой сборки останутся только следующие порты:\n"
                + paths.join("\n") + "\n\nВсе ранее выданные порты вне списка, включая сейчас отсутствующие, "
                  "будут исключены. Это разрешение на сырые данные и управление оборудованием, "
                  "не на физически идентифицированные устройства. Ограниченный список ioctl действует "
                  "для всех дескрипторов приложения. При действующем network или x11 необязательный "
                  "Serial пропускается без автоматического отзыва. Изменения и отзыв действуют при "
                  "следующем запуске, не закрывая уже открытые порты. Применить весь набор?",
                QMessageBox::Yes | QMessageBox::Cancel, &dialog);
            confirm.setTextFormat(Qt::PlainText);
            confirm.setDefaultButton(QMessageBox::Cancel);
            confirm.setEscapeButton(QMessageBox::Cancel);
            if (confirm.exec() != QMessageBox::Yes || serialCloseRequested)
                return;
            selected = paths;
            dialog.accept();
        });
        const int result = dialog.exec();
        serialDialog = nullptr;
        return result == QDialog::Accepted ? selected : QStringList{};
    }

    std::optional<QJsonObject> confirmedSerialPackage(const Ops::SerialInventory &observed,
                                                       const SerialTarget &target) const
    {
        // The second strict, digest-pinned inventory confirmed the original
        // signed package, optional selector and current trust. Its selected
        // flags and absent saved paths together describe the stored set,
        // even if a port disappeared after the commit.
        QStringList paths = observed.absent;
        for (const auto &candidate : observed.candidates)
            if (candidate.previouslySelected)
                paths.append(candidate.path);
        paths.sort(Qt::CaseSensitive);
        if (observed.accessMode != "selected_paths" || paths != serialChosen
            || !serialTargetStillShown(target) || !validPackage(shownPackage))
            return {};
        QJsonObject data = shownPackage;
        auto rows = data["permissions"].toArray();
        for (qsizetype i = 0; i < rows.size(); ++i) {
            auto row = rows.at(i).toObject();
            if (row["name"].toString() != "device=" + target.name)
                continue;
            if (!serialSelector(row["selector"].toObject()) || !row["required"].isBool()
                || row["required"].toBool() || serialAccessMode(row) == "unknown")
                return {};
            row["granted"] = true;
            row["device_access"] = "selected_paths";
            row["selected_paths"] = QJsonArray::fromStringList(paths);
            rows[i] = row;
            data["permissions"] = rows;
            // Refresh just the verified Serial row. Other information stays
            // the previous package observation, not a fresh global snapshot.
            if (!validPackage(data))
                return {};
            return data;
        }
        return {};
    }

    void completeSerial(bool success)
    {
        if (serialStage == SerialStage::Idle || serialStage == SerialStage::Choosing || !serialTarget)
            return;
        drainSerial(QProcess::StandardOutput);
        drainSerial(QProcess::StandardError);
        success = success && !serialInvalid;
        const SerialTarget target = *serialTarget;
        const auto stage = serialStage;
        const QByteArray output = serialOutput;
        ++serialGeneration;
        if (stage == SerialStage::Inventory) {
            if (serialCloseRequested) {
                finishSerial(); // no mutation attempted
                return;
            }
            const auto snapshot = success ? Ops::serialInventory(output, target.id, target.digest,
                                      target.publisher, target.name) : std::nullopt;
            if (!snapshot || !serialTargetStillShown(target)) {
                finishSerial("Список портов или состояние разрешения не подтверждены. "
                             "Выдача не выполнялась. Обновите сведения перед новым выбором.");
                return;
            }
            if (snapshot->candidates.isEmpty()) {
                finishSerial("Сейчас нет подходящих портов. Выдача не выполнялась. "
                             "При необходимости отзовите старый набор или обновите список.");
                return;
            }
            serialStage = SerialStage::Choosing;
            message->setText("Выберите порты в отдельном окне.");
            serialToken = snapshot->stateSha;
            serialChosen = chooseSerialPaths(target, *snapshot);
            if (serialChosen.isEmpty() || serialCloseRequested) {
                finishSerial(); // cancellation never writes
                return;
            }
            if (!serialTargetStillShown(target) || !Ops::isSha(serialToken)) {
                finishSerial("Выбранные данные устарели. Выдача не выполнялась. Обновите сведения.");
                return;
            }
            QStringList args{"devices", "grant-paths", "--sha256", target.digest, "--if-state",
                             serialToken, target.file, target.name, "--"};
            args.append(serialChosen);
            message->setText("Применение точного набора портов…");
            startSerialProcess(SerialStage::Apply, args, 4096);
            return;
        }
        if (stage == SerialStage::Apply) {
            const QByteArray expected = ("device=" + target.name + ": selected_paths ("
                                         + QString::number(serialChosen.size()) + ")\n").toLatin1();
            if (!success || output != expected) {
                finishSerial("Результат замены не подтверждён. Текущее состояние неизвестно: запись могла измениться. "
                             "Обновите сведения вручную перед новым выбором или явно отзовите право.");
                return;
            }
            // The command's acknowledgement is not a fresh state snapshot.
            // Observe the exact selected set again, without any further write.
            message->setText("Проверка сохранённого выбора…");
            startSerialProcess(SerialStage::Verify,
                {"devices", "list", "--sha256", target.digest, target.file, target.name, "--json"},
                Ops::serialInventoryLimit);
            return;
        }
        const auto observed = success ? Ops::serialInventory(output, target.id, target.digest,
                                      target.publisher, target.name) : std::nullopt;
        const auto confirmed = observed ? confirmedSerialPackage(*observed, target) : std::nullopt;
        if (!confirmed) {
            finishSerial("Не удалось подтвердить состояние после замены прав. "
                         "Обновите сведения вручную перед новым выбором или явно отзовите право.");
            return;
        }
        const auto offset = permissions ? permissions->verticalScrollBar()->value() : 0;
        clearDetails();
        showPackage(*confirmed);
        permissions->verticalScrollBar()->setValue(offset);
        finishSerial({}, true);
    }

    QPushButton *serialPickerAction(const QString &name, const QString &mode)
    {
        auto *button = new QPushButton("Выбрать порты…");
        button->setObjectName("select-serial-" + name);
        button->setAccessibleName("Выбрать порты для " + name);
        SerialTarget target{path, appId, digest, publisherSha, name.mid(7)};
        button->setEnabled(mode != "unknown" && serialTargetStillShown(target));
        if (!button->isEnabled())
            button->setToolTip("Нужны доверенная подписанная сборка и подтверждённое состояние права. "
                               "Обновите сведения или явно отзовите неизвестную запись.");
        connect(button, &QPushButton::clicked, this, [this, target] { beginSerialPicker(target); });
        serialPicker = button;
        return button;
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
        publisherSha = data["publisher_sha256"].toString();
        shownPackage = data;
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
        const bool standalonePortal = std::any_of(items.constBegin(), items.constEnd(), [](const QJsonValue &v) {
            const auto scope = v.toObject()["name"].toString();
            return scope == "open-uri-https" || scope == "portal-notifications";
        });
        int row = 0;
        bool addedLiveInventory = false;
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
                    scope.description += (serial ? "\nПути из последнего показанного снимка (доступность проверяется при запуске): "
                                                 : "\nСохранённые пути (доступность проверяется при запуске): ")
                        + paths.join(", ");
                }
                if (serial) {
                    scope.description += "\nКнопка «Выбрать порты…» проверяет свежий список и позволяет явно заменить набор. "
                                         "Сохранённые пути не выбираются автоматически.";
                    if (deviceMode == "unknown")
                        scope.description += "\nСостояние записи не удалось подтвердить. Обновите сведения вручную или явно отзовите право. Отзыв может уменьшить доступ, но не гарантирует восстановление проверяемого состояния. Новый выбор возможен только после подтверждённого наблюдения.";
                } else {
                    scope.description += "\nВыбор отдельных путей: bundle devices grant-paths.";
                }
            }
            const bool workspace = name == "document-folders-write";
            const auto liveMode = shownPackage["live_file_chooser"].toString();
            const bool sharedNetwork = liveMode == "directory-write-shared-network-v1";
            const bool liveWorkspace = workspace
                && (liveMode == "directory-write-v1" || sharedNetwork);
            const bool sharedNetworkScope = sharedNetwork && name == "network";
            if (liveWorkspace)
                scope.description = "Установленная доверенная сборка может обратиться к FileChooser во время работы. "
                    "Каждая папка выбирается в системном диалоге отдельно; "
                    "приложение сможет создавать, изменять и удалять файлы всего выбранного дерева, включая скрытые. "
                    "Доступ изолирован для этого экземпляра, не является сохранённой выдачей. "
                    "Этот экран не проверяет разрешения работающих экземпляров.";
            if (liveWorkspace && sharedNetwork)
                scope.description += " Это ограничение касается только выбранной папки, не сети хоста.";
            if (sharedNetworkScope)
                scope.description = "Доступ к сети хоста, включая потенциальный доступ к абстрактным UNIX-сокетам хоста. "
                    "Приватный XDG-брокер не изолирует эти сокеты. "
                    "Сеть разрешается только отдельным предупреждением при обычном запуске; "
                    "этот экран не выдаёт её заранее. Сохранённое решение не подтверждает текущий доступ.";
            const bool liveFiles = liveMode == "files-v1"
                && (name == "documents" || name == "documents-write");
            if (liveFiles) {
                scope.description = name == "documents"
                    ? "Только чтение файлов, выбранных пользователем через системный диалог работающего экземпляра. "
                    : "Чтение, изменение или удаление только выбранных пользователем файлов через системный диалог работающего экземпляра. "
                      "Отзыв доступа не отменяет уже сделанные изменения. ";
                scope.description += "Нет сохранённой выдачи; каждый запрос требует нового выбора. "
                    "Временные выдачи проверяются отдельно кнопкой «Текущие выдачи…». "
                    "Отзыв не закрывает уже открытые файловые дескрипторы. При неопределённом результате Bundle "
                    "может завершить экземпляр для защиты изоляции.";
            }
            if (name == "desktop-settings"
                && (standalonePortal || shownPackage.contains("live_file_chooser")))
                scope.description = "Отдельное разрешение на ограниченные стандартные настройки внешнего вида "
                    "через приватный XDG-брокер, без прямого доступа к шине хоста. "
                    "Выдача учитывается при запуске; включение не расширяет права текущего экземпляра. "
                    "Сохранённая выдача не подтверждает доступность настроек сейчас.";
            if (permission.contains("required"))
                scope.description.prepend(permission["required"].toBool()
                    ? "Обязательно для запуска. " : "Необязательно. ");
            const bool granted = permission["granted"].toBool();
            const bool folders = name == "document-folders";
            const bool editable = name == "documents-write";
            const bool documents = documentScope(name);
            grid->addWidget(symbol(scope.icon), row, 0);
            grid->addLayout(description(scope.title, scope.description), row, 1);
            const QString decision = permission["decision"].toString();
            QString state = documents ? (granted ? "Включено" : "Отключено")
                                      : (granted ? "Доступ есть" : "Нет доступа");
            // A saved project record is not access on this or a later launch.
            if (liveFiles)
                state = "Отдельный выбор в каждом экземпляре";
            else if (workspace)
                state = liveWorkspace ? "Отдельный выбор в каждом экземпляре" : "Только при явном выборе";
            else if (sharedNetworkScope && granted)
                state = "Решение сохранено";
            else if (name == "x11")
                state = granted ? "Разрешено" : "Не выдано";
            else if (name == "cups" || name == "pcsc" || name == "open-uri-https" || name == "portal-notifications")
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
            auto *stateLabel = label(state);
            if (serial) {
                stateLabel->setObjectName("serialState");
                serialState = stateLabel;
            }
            grid->addWidget(stateLabel, row, 2);
            auto *actions = new QVBoxLayout;
            // Only the signed, trusted managed entry can choose an editable
            // project. Never fall back to a generic grant or bulk action.
            if (documents && !workspace && !liveFiles)
                actions->addWidget(action("grant", folders ? (granted ? "Добавить папку…" : "Выбрать папку…")
                                                       : editable ? "Выбрать файл для изменения…"
                                                       : (granted ? "Добавить файл…" : "Выбрать файл…"), name));
            else if (serial)
                actions->addWidget(serialPickerAction(name, deviceMode));
            else if (named && !serial && deviceMode != "all_matching")
                actions->addWidget(action("grant", "Разрешить все совпадения…", name));
            else if (!named && !documents && !granted && !sharedNetworkScope)
                actions->addWidget(action("grant", "Разрешить", name));
            // Persistent entry inventory is not an inventory of live grants.
            if (documents && !liveWorkspace && !liveFiles)
                actions->addWidget(portalItemsAction(name));
            if (liveFiles && !addedLiveInventory) {
                actions->addWidget(liveFileItemsAction());
                addedLiveInventory = true;
            }
            if (name == "documents" && !liveFiles)
                actions->addWidget(action("choose-many", "Выбрать несколько файлов…"));
            if (editable && !liveFiles)
                actions->addWidget(action("reserve", "Выбрать новое имя…"));
            if (!serial && allowed && decision == "denied")
                actions->addWidget(action("retry", "Спросить при следующем открытии", name));
            if (serial)
                actions->addWidget(action("revoke", "Отозвать", name));
            else if (decision == "pending")
                actions->addWidget(action("revoke", "Запретить", name));
            else if (!workspace && !liveFiles && (granted || documents || (named && deviceMode.isEmpty())))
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
