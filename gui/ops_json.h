#pragma once

#include <QByteArray>
#include <QStringList>
#include <QVector>
#include <optional>

namespace Ops {
constexpr qsizetype inventoryLimit = 4 * 1024 * 1024;
constexpr qsizetype planLimit = 1024 * 1024;
constexpr qsizetype serialInventoryLimit = 64 * 1024;
constexpr int maxApps = 4096;
constexpr int maxActions = 128;

struct Revision {
    QString digest;
    QString publisher; // empty only for an explicitly unsigned inventory revision
    bool operator==(const Revision &r) const { return digest == r.digest && publisher == r.publisher; }
};
struct Record {
    Revision revision;
    QString integrity, trust;
    std::optional<QStringList> scopes; // absent = not checked; empty = no scopes requested
};
struct App {
    QString id;
    Record active;
    std::optional<Record> previous;
};
struct Inventory {
    bool verified; // verification attempted, not a trust verdict
    bool absent;
    QVector<App> apps;
};
struct Entry {
    Revision active;
    std::optional<Revision> previous;
    bool operator==(const Entry &r) const { return active == r.active && previous == r.previous; }
};
struct Action {
    QString id, action, rollback;
    std::optional<Entry> before;
    Entry after;
    quint64 packageBytes;
};
struct Plan {
    QString kitSha, policySha;
    std::optional<quint64> stagingBytes;
    QVector<Action> actions;
};

struct SerialCandidate {
    QString path;
    bool previouslySelected;
};
struct SerialInventory {
    QString accessMode;
    QString stateSha;
    QVector<SerialCandidate> candidates;
    QStringList absent;
};

bool isSha(const QString &s);
bool isSerialPath(const QString &s);
std::optional<SerialInventory> serialInventory(
    const QByteArray &wire, const QString &expectedId, const QString &expectedDigest,
    const QString &expectedPublisher, const QString &expectedName);
std::optional<Inventory> inventory(const QByteArray &wire, bool verificationRequested);
std::optional<Plan> plan(const QByteArray &wire);
} // namespace Ops
