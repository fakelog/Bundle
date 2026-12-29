#pragma once

#include <QByteArray>
#include <QStringList>
#include <QVector>
#include <optional>

namespace Ops {
constexpr qsizetype inventoryLimit = 4 * 1024 * 1024;
constexpr qsizetype planLimit = 1024 * 1024;
constexpr qsizetype serialInventoryLimit = 64 * 1024;
constexpr qsizetype documentInventoryLimit = 4 * 1024 * 1024;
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
// Read-only, exact active-revision report. No paths, portal IDs, runtime
// authority or action tokens can enter this wire profile.
constexpr qsizetype managedPermissionsLimit = 256 * 1024;
constexpr int maxManagedScopes = 79; // 15 builtins plus at most 64 named selectors
struct ManagedPermissionRow {
    QString scope, kind, savedState, savedStateSource;
    std::optional<QString> selectorType, deviceMode, portalRemote;
    std::optional<quint64> selectedPathCount;
};
struct ManagedPermissions {
    QString id;
    Revision active; // publisher is the registry claim, not a trust verdict
    QString status, integrity, trust, requiredSummary;
    std::optional<QString> auditError, recipientScheme;
    std::optional<QVector<ManagedPermissionRow>> scopes;
};
std::optional<ManagedPermissions> managedPermissions(
    const QByteArray &wire, const QString &expectedId, const Revision &expectedActive);
// Separate exact reduction-only wire profiles. The read-only dashboard
// above never carries action tokens, and cannot itself authorize a write.
constexpr qsizetype managedRequiredActionLimit = 32 * 1024;
bool managedRequiredRevokeScope(const QString &scope);
struct ManagedRequiredReview {
    QString status, savedState;
    std::optional<QString> stateSha, reason;
};
struct ManagedRequiredReceipt {
    QString status;
    std::optional<QString> before, after;
    bool attempted;
    QString revision, denial, retryRemoval, grantRemoval;
    std::optional<QString> reason;
};
std::optional<ManagedRequiredReview> managedRequiredReview(
    const QByteArray &wire, const QString &expectedId, const Revision &expectedActive,
    const QString &expectedScope, int exitCode);
std::optional<ManagedRequiredReceipt> managedRequiredReceipt(
    const QByteArray &wire, const QString &expectedId, const Revision &expectedActive,
    const QString &expectedScope, int exitCode);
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

// Portal items have opaque IDs, not filesystem paths. A null display name
// is a valid inventory result; neither the UI nor parser guesses a path.
struct DocumentEntry {
    QString id;
    std::optional<QString> name;
};
struct DocumentInventory {
    std::optional<bool> localEnabled;
    bool available;
    QVector<DocumentEntry> entries;
};
struct DocumentDetails {
    DocumentEntry entry;
    QStringList rights;
    QString stateSha;
};
struct DocumentInspection {
    std::optional<bool> localEnabled;
    QString status;
    std::optional<DocumentDetails> entry;
};
struct DocumentRevocation {
    QString status;
    bool attempted;
    std::optional<bool> acknowledged;
    std::optional<bool> selectedAbsent;
};

// Exact live rows are a separate wire profile, never accepted by the old
// persistent document inventory parser or carried into its actions.
struct LiveFileEntry {
    QString instance, grant, scope, documentId;
    std::optional<QString> name, entryState;
    QStringList rights;
};
struct LiveFileInventory {
    QString status;
    quint64 unknown;
    QVector<LiveFileEntry> entries;
};
struct LiveFileInspection {
    QString status;
    std::optional<LiveFileEntry> entry;
};
struct LiveFileRevocation {
    QString status;
    std::optional<bool> attempted, acknowledged, selectedAbsent;
};

constexpr qsizetype systemAppsListLimit = 512 * 1024;
constexpr qsizetype systemAppsInspectLimit = 256 * 1024;
constexpr int maxSystemSlots = 256;

struct SystemSlot {
    QString id, status;
    std::optional<quint64> bytes;
};
struct SystemSlots {
    QString status;
    QVector<SystemSlot> entries;
    std::optional<quint32> invalidSlotNames, otherEntries;
    std::optional<QString> reason;
};
struct SystemDeclared {
    QString scope;
    bool required;
};
struct SystemArtifact {
    QString manifestId, digest, filesystem;
    std::optional<QString> publisher;
    quint64 bytes;
    QVector<SystemDeclared> declared;
    quint32 namedDeviceRequests;
};
struct SystemRule {
    QString digest, publisher;
    QStringList allowed, preapproved;
};
struct SystemRequired {
    QString scope;
    bool preapproved;
    QString savedDecision, prospectiveEffect, reasonCode;
};
struct SystemDiagnosis {
    QString rootPolicyMatch;
    std::optional<QString> policySha;
    std::optional<SystemRule> selectedRule;
    QString localDecisions, localTrust, account, profile;
    QVector<SystemRequired> required;
    QStringList blockers, unknowns;
};
struct SystemInspection {
    QString id, status, slotStatus;
    std::optional<SystemArtifact> artifact;
    std::optional<SystemDiagnosis> diagnosis;
    std::optional<QString> reason;
};

// The canonical required-right reduction is distinct from ordinary local
// grants. Bind both subprocess reports to the exact inspected root tuple
// and, for a receipt, to the exact review the operator accepted.
constexpr qsizetype systemReductionLimit = 256 * 1024;
struct SystemReductionTarget {
    QString id, digest, publisher, policySha, scope;
    bool preapproved;
    bool operator==(const SystemReductionTarget &r) const {
        return id == r.id && digest == r.digest && publisher == r.publisher
            && policySha == r.policySha && scope == r.scope && preapproved == r.preapproved;
    }
};
struct SystemPermissionReview {
    QString status, savedDecision, profileStatus, effect;
    std::optional<QString> stateSha, reason;
    std::optional<bool> preapprovedByRule;
};
struct SystemPermissionRevoke {
    QString status;
    std::optional<QString> before, after, reason;
    std::optional<bool> preapprovedByRule;
    bool mutationAttempted;
    QString profileProvisioning, choicesProvisioning;
};

// Retry is a distinct positive management action. Its comparison token and
// local trust evidence cannot be substituted for a reduction review.
struct SystemPermissionRetryReview {
    QString status, savedDecision, profileStatus, revisionStatus, promptLockStatus, localTrust;
    std::optional<QString> retryStateSha, reason;
    std::optional<bool> preapprovedByRule;
};
struct SystemPermissionRetryReceipt {
    QString status, revisionChange, promptLockProvisioning, localTrust;
    std::optional<QString> before, after, reason;
    std::optional<bool> preapprovedByRule;
    bool retryMarkerAttempted;
};

// A persistent grant has a distinct comparison domain, marker and fixed
// requested-scope risk. It cannot consume a retry or withdrawal review.
struct SystemPermissionGrantReview {
    QString status, savedDecision, profileStatus, revisionStatus, promptLockStatus, localTrust, scopeRisk;
    std::optional<QString> grantStateSha, reason;
    std::optional<bool> preapprovedByRule;
};
struct SystemPermissionGrantReceipt {
    QString status, revisionChange, promptLockProvisioning, localTrust, scopeRisk;
    std::optional<QString> before, after, reason;
    std::optional<bool> preapprovedByRule;
    bool grantMarkerAttempted;
};

// Reaffirmation initializes only the previously missing non-authority
// revision of an existing denial. Its token is not a positive grant/retry.
struct SystemPermissionReaffirmReview {
    QString status, savedDecision, profileStatus, choicesLockStatus, promptLockStatus, revisionStatus, localTrust;
    std::optional<QString> reaffirmStateSha, reason;
    std::optional<bool> preapprovedByRule;
};
struct SystemPermissionReaffirmReceipt {
    QString status, revisionInitialization, localTrust;
    std::optional<QString> before, revisionBefore, after, revisionAfter, reason;
    std::optional<bool> preapprovedByRule;
    bool permissionMarkerMutationAttempted;
};

// A grouped optional reduction cancels only this build's selected active
// request and/or saved grant, without a required decision or publisher check.
struct SystemOptionalPermissionReview {
    QString status, profileStatus, choicesLockStatus, savedDecision, requestMarkerStatus, localTrust;
    std::optional<bool> canonicalRuleConfirmed, revocable;
    std::optional<QString> optionalStateSha, reason;
};
struct SystemOptionalPermissionReceipt {
    QString status, localTrust;
    std::optional<bool> canonicalRuleConfirmed;
    std::optional<QString> before, requestMarkerBefore, after, requestMarkerAfter, reason;
    bool requestCancellationAttempted, grantRemovalAttempted;
};

bool isSystemAppId(const QString &id);
bool isSystemReductionScope(const QString &scope);
bool isSystemOptionalReductionScope(const QString &scope);
std::optional<SystemPermissionReview> systemPermissionReview(
    const QByteArray &wire, const SystemReductionTarget &target);
std::optional<SystemPermissionRevoke> systemPermissionRevoke(
    const QByteArray &wire, const SystemReductionTarget &target,
    const SystemPermissionReview &accepted);
std::optional<SystemPermissionRetryReview> systemPermissionRetryReview(
    const QByteArray &wire, const SystemReductionTarget &target);
std::optional<SystemPermissionRetryReceipt> systemPermissionRetry(
    const QByteArray &wire, const SystemReductionTarget &target,
    const SystemPermissionRetryReview &accepted);
std::optional<SystemPermissionGrantReview> systemPermissionGrantReview(
    const QByteArray &wire, const SystemReductionTarget &target);
std::optional<SystemPermissionGrantReceipt> systemPermissionGrant(
    const QByteArray &wire, const SystemReductionTarget &target,
    const SystemPermissionGrantReview &accepted);
std::optional<SystemPermissionReaffirmReview> systemPermissionReaffirmReview(
    const QByteArray &wire, const SystemReductionTarget &target);
std::optional<SystemPermissionReaffirmReceipt> systemPermissionReaffirm(
    const QByteArray &wire, const SystemReductionTarget &target,
    const SystemPermissionReaffirmReview &accepted);
std::optional<SystemOptionalPermissionReview> systemOptionalPermissionReview(
    const QByteArray &wire, const SystemReductionTarget &target);
std::optional<SystemOptionalPermissionReceipt> systemOptionalPermissionRevoke(
    const QByteArray &wire, const SystemReductionTarget &target,
    const SystemOptionalPermissionReview &accepted);
std::optional<SystemSlots> systemSlots(const QByteArray &wire);
std::optional<SystemInspection> systemInspect(const QByteArray &wire, const QString &expectedId);

bool isSha(const QString &s);
bool isSerialPath(const QString &s);
std::optional<SerialInventory> serialInventory(
    const QByteArray &wire, const QString &expectedId, const QString &expectedDigest,
    const QString &expectedPublisher, const QString &expectedName);
std::optional<DocumentInventory> documentInventory(
    const QByteArray &wire, const QString &expectedId, const QString &expectedDigest,
    const QString &expectedScope);
std::optional<DocumentInspection> documentInspect(
    const QByteArray &wire, const QString &expectedId, const QString &expectedDigest,
    const QString &expectedScope, const QString &expectedDocument);
std::optional<DocumentRevocation> documentRevoke(
    const QByteArray &wire, const QString &expectedId, const QString &expectedDigest,
    const QString &expectedScope, const QString &expectedDocument);
std::optional<LiveFileInventory> liveFileInventory(
    const QByteArray &wire, const QString &expectedId, const QString &expectedDigest);
std::optional<LiveFileInspection> liveFileInspect(
    const QByteArray &wire, const QString &expectedId, const QString &expectedDigest,
    const QString &expectedInstance, const QString &expectedGrant);
std::optional<LiveFileRevocation> liveFileRevoke(
    const QByteArray &wire, const QString &expectedId, const QString &expectedDigest,
    const QString &expectedInstance, const QString &expectedGrant);
std::optional<Inventory> inventory(const QByteArray &wire, bool verificationRequested);
std::optional<Plan> plan(const QByteArray &wire);
} // namespace Ops
