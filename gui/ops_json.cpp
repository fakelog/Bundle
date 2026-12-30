#include "ops_json.h"

#include <QVariant>
#include <QSet>
#include <algorithm>
#include <charconv>
#include <limits>

namespace Ops {
namespace {
// v1 is a small JSON *wire profile*: every allowed string/key is plain printable
// ASCII without escapes; the Rust serializer never escapes these values. Parse
// only that subset, rejecting duplicates before insertion and keeping u64 exact.
// This avoids Qt's last-key-wins JSON objects and double conversion of large u64s.
struct Invalid {};
void need(bool ok) { if (!ok) throw Invalid{}; }

class Reader {
    const QByteArray &b;
    qsizetype pos = 0;
    int nodesLeft;
    int fieldLimit;
    qsizetype valueStringLimit;
    char peek() const { return pos < b.size() ? b[pos] : '\0'; }
    bool take(char c) { if (peek() != c) return false; ++pos; return true; }
    void space() {
        while (peek() == ' ' || peek() == '\n' || peek() == '\r' || peek() == '\t') ++pos;
    }
    QString string(qsizetype limit = 255) {
        need(take('"'));
        const auto start = pos;
        while (peek() != '"') {
            const unsigned char c = peek();
            need(c >= 0x20 && c <= 0x7e && c != '\\' && pos - start < limit);
            ++pos;
        }
        const auto s = QString::fromLatin1(b.constData() + start, pos - start);
        ++pos;
        return s;
    }
    bool literal(const char *s, int len) {
        if (QByteArrayView(b).sliced(pos).startsWith(QByteArrayView(s, len))) {
            pos += len;
            return true;
        }
        return false;
    }
    QVariant value(int depth) {
        need(depth <= 8 && --nodesLeft >= 0);
        space();
        if (take('{')) {
            QVariantMap m;
            space();
            if (!take('}')) {
                do {
                    space();
                    const auto k = string();
                    need(m.size() < fieldLimit && !m.contains(k));
                    space(); need(take(':'));
                    m.insert(k, value(depth + 1));
                    space();
                } while (take(','));
                need(take('}'));
            }
            return m;
        }
        if (take('[')) {
            QVariantList a;
            space();
            if (!take(']')) {
                do {
                    need(a.size() < maxApps);
                    a.append(value(depth + 1));
                    space();
                } while (take(','));
                need(take(']'));
            }
            return a;
        }
        if (peek() == '"') return string(valueStringLimit);
        if (literal("true", 4)) return true;
        if (literal("false", 5)) return false;
        if (literal("null", 4)) return {};
        const auto start = pos;
        if (!take('0'))
            while (peek() >= '0' && peek() <= '9' && pos - start < 20) ++pos;
        need(pos > start);
        quint64 n = 0;
        auto r = std::from_chars(b.constData() + start, b.constData() + pos, n);
        need(r.ec == std::errc{} && r.ptr == b.constData() + pos);
        return QVariant::fromValue(n);
    }
public:
    Reader(const QByteArray &bytes, qsizetype cap, int maxFields = 10,
           qsizetype maxValueString = 255)
        : b(bytes), nodesLeft(cap == inventoryLimit ? 160000 : 8000),
          fieldLimit(maxFields), valueStringLimit(maxValueString)
    {
        need(b.size() <= cap);
    }
    QVariant read() {
        auto v = value(0); space(); need(pos == b.size()); return v;
    }
};

QVariantMap fields(const QVariant &v, std::initializer_list<const char *> keys) {
    need(v.typeId() == QMetaType::QVariantMap);
    auto m = v.toMap();
    need(m.size() == qsizetype(keys.size()));
    for (const char *key : keys) need(m.contains(QLatin1String(key)));
    return m;
}
QVariantList array(const QVariant &v, qsizetype limit) {
    need(v.typeId() == QMetaType::QVariantList);
    auto a = v.toList(); need(a.size() <= limit); return a;
}
QString str(const QVariant &v) { need(v.typeId() == QMetaType::QString); return v.toString(); }
quint64 number(const QVariant &v) { need(v.typeId() == QMetaType::ULongLong); return v.toULongLong(); }
QString sha(const QVariant &v) { auto s = str(v); need(isSha(s)); return s; }
bool validId(const QString &s, qsizetype limit = 255) {
    if (s.isEmpty() || s.size() > limit)
        return false;
    bool segment = false;
    for (QChar c : s) {
        if (c == '.') {
            if (!segment)
                return false;
            segment = false;
            continue;
        }
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-'))
            return false;
        segment = true;
    }
    return segment;
}
QString idAfter(const QVariant &v, const QString &last) {
    auto s = str(v);
    need(validId(s) && s > last);
    return s;
}
bool oneOf(const QString &s, std::initializer_list<const char *> values) {
    return std::any_of(values.begin(), values.end(), [&](const char *v) { return s == QLatin1String(v); });
}
bool boolean(const QVariant &v) {
    need(v.typeId() == QMetaType::Bool);
    return v.toBool();
}
std::optional<bool> nullableBoolean(const QVariant &v) {
    return v.isValid() ? std::optional<bool>(boolean(v)) : std::nullopt;
}
QString documentId(const QVariant &v) {
    const auto s = str(v);
    need(!s.isEmpty() && s.size() <= 255 && s != "." && s != "..");
    for (const QChar c : s)
        need((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
            || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.');
    return s;
}
std::optional<QString> documentName(const QVariant &v) {
    if (!v.isValid())
        return {};
    const auto hex = str(v);
    need(!hex.isEmpty() && hex.size() <= 510 && hex.size() % 2 == 0);
    for (const auto c : hex)
        need((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
    const auto bytes = QByteArray::fromHex(hex.toLatin1());
    const auto name = QString::fromUtf8(bytes);
    need(name.toUtf8() == bytes && !name.trimmed().isEmpty()
        && !name.startsWith('.') && !name.contains('/'));
    for (const auto c : name.toUcs4()) {
        const auto cat = QChar::category(c);
        // In addition to invalid UTF-8 and ASCII controls, exclude format
        // controls (including bidi overrides/isolates), explicit line and
        // paragraph separators. Never interpret the resulting text as HTML.
        need(QChar::isPrint(c) && cat != QChar::Other_Format
            && cat != QChar::Separator_Line && cat != QChar::Separator_Paragraph);
    }
    return name;
}
void documentAuthority(const QVariantMap &m, const char *operation, const QString &id,
                       const QString &digest, const QString &scope) {
    need(number(m["schema"]) == 1 && str(m["operation"]) == QLatin1String(operation)
        && idAfter(m["id"], {}) == id && sha(m["sha256"]) == digest
        && str(m["scope"]) == scope
        && oneOf(scope, {"documents", "document-folders", "documents-write", "document-folders-write"}));
}
QString liveToken(const QVariant &v) {
    const auto s = str(v);
    need(s.size() == 32);
    for (auto c : s)
        need((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
    return s;
}
QString liveInstance(const QVariant &v) {
    const auto s = str(v);
    need(s.startsWith("lease-") && s.size() == 22);
    for (auto c : s.mid(6))
        need((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'));
    return s;
}
void liveAuthority(const QVariantMap &m, const char *operation, const QString &id,
                   const QString &digest) {
    need(number(m["schema"]) == 1 && str(m["operation"]) == QLatin1String(operation)
        && idAfter(m["id"], {}) == id && sha(m["sha256"]) == digest);
}
LiveFileEntry liveEntry(const QVariant &v, bool reviewing) {
    const auto row = fields(v, {"instance","grant","scope","document_id","basename_utf8_hex","rights","entry_state"});
    LiveFileEntry out{liveInstance(row["instance"]), liveToken(row["grant"]),
                      str(row["scope"]), documentId(row["document_id"]),
                      documentName(row["basename_utf8_hex"]), {}, {}};
    need(oneOf(out.scope, {"documents", "documents-write"})
        && (!out.name || !out.name->contains('\\')));
    const auto rights = array(row["rights"], 2);
    for (const auto &r : rights)
        out.rights.append(str(r));
    need(out.scope == "documents" ? out.rights == QStringList{"read"}
                                  : out.rights == (QStringList{"read", "write"}));
    if (reviewing)
        out.entryState = liveToken(row["entry_state"]);
    else
        need(!row["entry_state"].isValid());
    return out;
}
void liveTarget(const QVariantMap &m, const QString &instance, const QString &grant) {
    need(liveInstance(m["instance"]) == instance && liveToken(m["grant"]) == grant);
}
// System-app inspection carries only bounded canonical fields and fixed
// statuses. Never display unparsed JSON, arbitrary stderr, paths or rich text.
bool builtinScope(const QString &scope) {
    return oneOf(scope, {"audio", "cups", "desktop-settings", "device=dri",
                         "document-folders", "document-folders-write", "documents", "documents-write", "network",
                         "notifications", "open-uri-https", "pcsc", "portal-notifications", "regional-settings", "user-fonts", "wayland", "x11"});
}
bool preapprovalScope(const QString &scope) {
    return oneOf(scope, {"audio", "device=dri", "network", "notifications", "wayland"});
}
bool requiredScope(const QString &scope) {
    return preapprovalScope(scope) || oneOf(scope, {"cups", "pcsc", "x11"});
}
QString reasonCode(const QVariant &value) {
    const auto s = str(value);
    need(!s.isEmpty() && s.size() <= 96 && s.front() >= 'a' && s.front() <= 'z');
    for (const auto ch : s)
        need((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_');
    return s;
}
std::optional<QString> nullableCode(const QVariant &v) {
    return v.isValid() ? std::optional<QString>(reasonCode(v)) : std::nullopt;
}
std::optional<QString> nullableSha(const QVariant &v) {
    return v.isValid() ? std::optional<QString>(sha(v)) : std::nullopt;
}
bool savedReductionDecision(const QString &state) {
    return oneOf(state, {"granted", "undecided", "denied", "retry_pending"});
}
std::optional<QString> nullableReductionDecision(const QVariant &v) {
    if (!v.isValid()) return {};
    const auto state = str(v);
    need(savedReductionDecision(state));
    return state;
}
void systemPermissionAuthority(const QVariantMap &m, const char *operation,
                               const SystemReductionTarget &target) {
    // The only common part of retry and reduction is the exact inspected
    // root tuple. No trust assertion or comparison token is shared.
    need(isSystemAppId(target.id) && isSha(target.digest) && isSha(target.publisher)
        && isSha(target.policySha) && requiredScope(target.scope)
        && (!target.preapproved || preapprovalScope(target.scope)));
    need(number(m["schema"]) == 1 && str(m["operation"]) == QLatin1String(operation)
        && str(m["id"]) == target.id && sha(m["sha256"]) == target.digest
        && sha(m["publisher_sha256"]) == target.publisher
        && sha(m["policy_sha256"]) == target.policySha
        && str(m["scope"]) == target.scope
        && str(m["execution_origin"]) == "unchecked");
}
void reductionAuthority(const QVariantMap &m, const char *operation,
                        const SystemReductionTarget &target) {
    systemPermissionAuthority(m, operation, target);
    // The reduction-only trust value must never be interpreted as positive
    // local publisher trust or as a retry review.
    need(str(m["local_trust"]) == "not_checked_for_reduction");
}
void observedReductionReview(const SystemPermissionReview &review,
                             const SystemReductionTarget &target, bool requireToken) {
    need(review.status == "observed" && review.preapprovedByRule == target.preapproved
        && !review.reason && savedReductionDecision(review.savedDecision)
        && oneOf(review.profileStatus, {"existing", "absent"}));
    // Nonexistent profile means no saved markers, not a saved grant,
    // explicit denial or retry. All three other states require an existing
    // canonical profile. Candidate-only is not an effective grant.
    if (review.profileStatus == "absent")
        need(review.savedDecision == "undecided");
    const char *effect = "ordinary_consent";
    if (review.savedDecision == "granted")
        effect = "saved";
    else if (review.savedDecision == "denied")
        effect = "blocked";
    else if (review.savedDecision == "undecided" && target.preapproved)
        effect = "candidate_only";
    need(review.effect == QLatin1String(effect));
    if (review.savedDecision == "denied") {
        need(!review.stateSha);
    } else {
        // The receipt matcher may receive the accepted review after its
        // one-use token was discarded; the review parser itself always
        // requires the exact actionable SHA.
        need(!requireToken || review.stateSha.has_value());
        need(!review.stateSha || isSha(*review.stateSha));
    }
}
void observedRetryReview(const SystemPermissionRetryReview &review,
                        const SystemReductionTarget &target, bool requireToken) {
    need(review.status == "observed" && review.preapprovedByRule == target.preapproved
        && review.savedDecision == "denied" && review.profileStatus == "existing"
        && review.revisionStatus == "valid"
        && oneOf(review.promptLockStatus, {"existing", "absent"})
        && review.localTrust == "trusted" && !review.reason);
    // The accepted typed review survives one subprocess invocation, but the
    // sensitive-to-staleness comparison token itself need not be retained.
    need(!requireToken || review.retryStateSha.has_value());
    need(!review.retryStateSha || isSha(*review.retryStateSha));
}
// Exact v1 fixed requested-scope risk text from the runtime grant schema.
// Do not trust arbitrary report text, even in a blocked/error reply; this
// description is not a host resource observation or an admission result.
const char *grantScopeRisk(const QString &scope) {
    if (scope == "network")
        return "Host network access, including local services; no domain filter.";
    if (scope == "wayland")
        return "Current Wayland compositor and its permitted window/input/clipboard protocols; not per-application clipboard isolation.";
    if (scope == "audio")
        return "Shared audio service: playback, microphone and system audio capture.";
    if (scope == "notifications")
        return "Filtered notification method access; outgoing destinationless D-Bus broadcasts may also be possible.";
    if (scope == "device=dri")
        return "All exposed DRI render nodes and their driver interfaces.";
    if (scope == "x11")
        return "Shared X11 may expose other applications' input, clipboard and window contents and allow input event injection; conflicts with effective host networking.";
    if (scope == "cups")
        return "Discloses local account name and UID/GID; shared CUPS scheduler may permit job/queue inspection, printing, administration and remote backends, not print-only.";
    if (scope == "pcsc")
        return "Shared PC/SC service and all daemon-authorized cards/tokens; may read/write data, authenticate, sign, use unlocked cards, issue reader control and PIN attempts including card lock; per-operation consent is not guaranteed.";
    throw Invalid{};
}
void observedGrantReview(const SystemPermissionGrantReview &review,
                        const SystemReductionTarget &target, bool requireToken) {
    need(review.status == "observed" && review.preapprovedByRule == target.preapproved
        && review.savedDecision == "denied" && review.profileStatus == "existing"
        && review.revisionStatus == "valid"
        && oneOf(review.promptLockStatus, {"existing", "absent"})
        && review.localTrust == "trusted" && !review.reason
        && review.scopeRisk == QLatin1String(grantScopeRisk(target.scope)));
    // Only the accepted typed grant review can match a later receipt. Its
    // one-use comparison token may already have been discarded by the UI.
    need(!requireToken || review.grantStateSha.has_value());
    need(!review.grantStateSha || isSha(*review.grantStateSha));
}
bool knownRequiredRevision(const QString &state) {
    return oneOf(state, {"missing", "valid", "unknown"});
}
std::optional<QString> nullableRequiredRevision(const QVariant &v) {
    if (!v.isValid()) return {};
    const auto state = str(v);
    need(knownRequiredRevision(state));
    return state;
}
void observedReaffirmReview(const SystemPermissionReaffirmReview &review,
                            const SystemReductionTarget &target, bool requireToken) {
    need(review.status == "observed" && review.preapprovedByRule == target.preapproved
        && review.savedDecision == "denied" && review.profileStatus == "existing"
        && review.choicesLockStatus == "existing"
        && oneOf(review.promptLockStatus, {"existing", "absent"})
        && review.revisionStatus == "missing" && review.localTrust == "not_checked_for_reaffirm"
        && !review.reason);
    need(!requireToken || review.reaffirmStateSha.has_value());
    need(!review.reaffirmStateSha || isSha(*review.reaffirmStateSha));
}
// Optional declarations have their own exact scope allowlist and authority
// shape; never extend the existing grouped-required validator to accept them.
void optionalReductionAuthority(const QVariantMap &m, const char *operation,
                                const SystemReductionTarget &target) {
    need(isSystemAppId(target.id) && isSha(target.digest) && isSha(target.publisher)
        && isSha(target.policySha) && isSystemOptionalReductionScope(target.scope) && !target.preapproved);
    need(number(m["schema"]) == 1 && str(m["operation"]) == QLatin1String(operation)
        && str(m["id"]) == target.id && sha(m["sha256"]) == target.digest
        && sha(m["publisher_sha256"]) == target.publisher && sha(m["policy_sha256"]) == target.policySha
        && str(m["scope"]) == target.scope && str(m["local_trust"]) == "not_checked_for_reduction"
        && str(m["execution_origin"]) == "unchecked");
}
bool knownOptionalSaved(const QString &value) {
    return oneOf(value, {"granted", "disabled"});
}
bool knownOptionalRequest(const QString &value) {
    return oneOf(value, {"present", "absent"});
}
std::optional<QString> nullableOptionalSaved(const QVariant &v) {
    if (!v.isValid()) return {};
    const auto value = str(v);
    need(knownOptionalSaved(value));
    return value;
}
std::optional<QString> nullableOptionalRequest(const QVariant &v) {
    if (!v.isValid()) return {};
    const auto value = str(v);
    need(knownOptionalRequest(value));
    return value;
}
void observedOptionalReductionReview(const SystemOptionalPermissionReview &review, bool requireToken) {
    need(review.status == "observed" && review.canonicalRuleConfirmed == true
        && review.localTrust == "not_checked_for_reduction" && !review.reason
        && knownOptionalSaved(review.savedDecision) && knownOptionalRequest(review.requestMarkerStatus));
    // A present request is not an actual grant. Either exact marker makes
    // local reduction actionable, but an absent digest proves both absent.
    const bool anyMarker = review.savedDecision == "granted" || review.requestMarkerStatus == "present";
    need(review.revocable == anyMarker
        && ((review.profileStatus == "existing" && review.choicesLockStatus == "existing")
            || (review.profileStatus == "absent" && review.choicesLockStatus == "not_checked" && !anyMarker)));
    if (anyMarker) {
        need(!requireToken || review.optionalStateSha.has_value());
        need(!review.optionalStateSha || isSha(*review.optionalStateSha));
    } else {
        need(!review.optionalStateSha);
    }
}
quint32 u32(const QVariant &v) {
    const auto n = number(v);
    need(n <= std::numeric_limits<quint32>::max());
    return static_cast<quint32>(n);
}
std::optional<quint32> nullableU32(const QVariant &v) {
    return v.isValid() ? std::optional<quint32>(u32(v)) : std::nullopt;
}
QStringList sortedCodes(const QVariant &v) {
    QStringList out;
    QString last;
    for (const auto &entry : array(v, 64)) {
        const auto code = reasonCode(entry);
        need(code > last);
        out.append(code);
        last = code;
    }
    return out;
}
QStringList sortedScopes(const QVariant &v, bool preapproved) {
    QStringList out;
    QString last;
    for (const auto &entry : array(v, 15)) {
        const auto scope = str(entry);
        need(scope > last && (preapproved ? preapprovalScope(scope) : builtinScope(scope)));
        out.append(scope);
        last = scope;
    }
    return out;
}
SystemArtifact systemArtifact(const QVariant &v) {
    const auto m = fields(v, {"manifest_id","sha256","publisher_sha256","filesystem","bytes",
                              "declared_builtins","named_device_requests"});
    SystemArtifact a{idAfter(m["manifest_id"], {}), sha(m["sha256"]), str(m["filesystem"]),
                     nullableSha(m["publisher_sha256"]), number(m["bytes"]), {},
                     u32(m["named_device_requests"])};
    need(a.bytes >= 64 && a.bytes <= 4ULL * 1024 * 1024 * 1024
        && a.namedDeviceRequests <= 65536
        && oneOf(a.filesystem, {"erofs", "squashfs", "dwarfs", "tree-v1"})
        && (a.filesystem != "tree-v1" || a.bytes <= 167919820ULL));
    QString last;
    QStringList all, required;
    for (const auto &row : array(m["declared_builtins"], 15)) {
        const auto item = fields(row, {"scope", "required"});
        const auto name = str(item["scope"]);
        const bool mandatory = boolean(item["required"]);
        need(name > last && builtinScope(name) && (!mandatory || requiredScope(name)));
        a.declared.append(SystemDeclared{name, mandatory});
        all.append(name);
        if (mandatory)
            required.append(name);
        last = name;
    }
    // The same independent constraints as the verified grouped manifest.
    need(!all.contains("x11") || !all.contains("wayland"));
    need(!required.contains("x11") || !required.contains("network"));
    return a;
}

SystemRule systemRule(const QVariant &v, const SystemArtifact &artifact, const QString &expectedId) {
    const auto m = fields(v, {"digest","publisher","allowed_requested_scopes","preapproved_required"});
    SystemRule r{sha(m["digest"]), sha(m["publisher"]),
                 sortedScopes(m["allowed_requested_scopes"], false),
                 sortedScopes(m["preapproved_required"], true)};
    // Only a matching signed artifact without named devices may carry a
    // selected root rule. An unsigned or different manifest ID is a valid
    // verified observation, but never a matched admission rule.
    need(artifact.publisher && artifact.manifestId == expectedId && artifact.namedDeviceRequests == 0
        && r.digest == artifact.digest && r.publisher == *artifact.publisher);
    QStringList required;
    for (const auto &scope : artifact.declared) {
        need(r.allowed.contains(scope.scope));
        if (scope.required)
            required.append(scope.scope);
    }
    for (const auto &name : r.preapproved)
        need(r.allowed.contains(name) && required.contains(name));
    return r;
}

void checkRequiredEffects(const SystemDiagnosis &d) {
    const bool observed = d.localDecisions == "observed";
    const bool denied = observed && std::any_of(d.required.begin(), d.required.end(),
        [](const auto &row) { return row.savedDecision == "denied"; });
    need(d.blockers.contains("system_required_explicitly_denied") == denied);
    const bool eligible = observed && !denied && d.rootPolicyMatch == "matched"
        && d.localTrust == "trusted" && d.account == "ok"
        && d.blockers.isEmpty() && d.unknowns.isEmpty();
    for (const auto &r : d.required) {
        need(!observed || r.savedDecision != "unknown");
        // A complete observed vector is the only one that can have a
        // candidate preapproval. A partial ordinary observation may report
        // a known individual state, explicitly as incomplete.
        if (d.localDecisions == "blocked")
            need(r.savedDecision == "unknown");
        if (d.localDecisions == "unknown" && !d.unknowns.contains("system_required_state_incomplete"))
            need(r.savedDecision == "unknown");
        const char *effect = "unknown";
        const char *reason = "required_state_unverified";
        if (r.savedDecision == "denied") {
            effect = "blocked"; reason = "required_explicitly_denied";
        } else if (r.savedDecision == "retry_pending") {
            effect = "user_consent_required"; reason = "required_retry_user_consent_only";
        } else if (r.savedDecision == "granted") {
            effect = "saved_grant"; reason = "required_saved_grant";
        } else if (r.savedDecision == "undecided") {
            if (!r.preapproved) {
                effect = "user_consent_required"; reason = "required_not_preapproved";
            } else if (eligible) {
                effect = "candidate_preapproval"; reason = "required_undecided_rule_selected";
            } else if (denied) {
                effect = "not_authorized"; reason = "other_required_permission_denied";
            } else {
                effect = "unknown"; reason = "preapproval_conditions_unverified";
            }
        } else {
            need(r.savedDecision == "unknown");
        }
        need(r.prospectiveEffect == QLatin1String(effect)
             && r.reasonCode == QLatin1String(reason));
    }
}

SystemDiagnosis systemDiagnosis(const QVariant &v, const SystemArtifact &artifact, const QString &expectedId) {
    const auto m = fields(v, {"classification","execution_origin","slot_status","root_policy_match",
        "policy_sha256","selected_rule","local_decisions_status","local_trust","account_status",
        "profile_status","required","blockers","unknowns","limitations"});
    need(str(m["classification"]) == "reserved_fd_target"
        && str(m["execution_origin"]) == "unchecked" && str(m["slot_status"]) == "observed_matching_slot");
    // The backend's exact safety disclaimer is part of this known wire
    // schema. Render a fixed localized disclaimer, never dynamic prose.
    need(str(m["limitations"]) == "Observation of the supplied file and current local/root policy only, not execution origin, an admission token, an effective grant or launch readiness. No system-overlay resource, portal, prompt delivery or prompt-lock contention, sandbox or application probes. Recheck all authority during an actual direct embedded system launch.");
    SystemDiagnosis d{str(m["root_policy_match"]), nullableSha(m["policy_sha256"]), {},
                      str(m["local_decisions_status"]), str(m["local_trust"]), str(m["account_status"]),
                      str(m["profile_status"]), {}, sortedCodes(m["blockers"]), sortedCodes(m["unknowns"])};
    if (d.rootPolicyMatch != "matched") {
        need(oneOf(d.rootPolicyMatch, {"blocked", "unknown"})
            && !m["selected_rule"].isValid()
            && d.localDecisions == "not_checked" && d.localTrust == "not_checked"
            && d.account == "not_checked" && d.profile == "not_checked"
            && array(m["required"], 15).isEmpty());
        if (d.rootPolicyMatch == "blocked")
            need(!d.blockers.isEmpty() && d.unknowns.isEmpty());
        else
            need(!d.policySha && d.blockers.isEmpty() && !d.unknowns.isEmpty());
        return d;
    }
    need(d.policySha.has_value());
    d.selectedRule = systemRule(m["selected_rule"], artifact, expectedId);
    const bool ordinary = d.selectedRule->preapproved.isEmpty();
    const bool incomplete = d.unknowns.contains("system_required_state_incomplete");
    if (ordinary) {
        need(d.account == "ordinary_profile"
            && oneOf(d.localDecisions, {"observed", "unknown"}));
        if (d.localDecisions == "observed" || incomplete)
            need(d.profile == "not_reported"
                && oneOf(d.localTrust, {"trusted", "revoked", "untrusted"}));
        else
            need(d.profile == "unknown" && d.localTrust == "unknown" && !d.unknowns.isEmpty());
        need(d.blockers.contains("system_local_publisher_revoked") == (d.localTrust == "revoked")
            && d.blockers.contains("system_local_publisher_untrusted") == (d.localTrust == "untrusted"));
    } else {
        need(oneOf(d.account, {"ok", "blocked", "unknown"})
            && oneOf(d.localDecisions, {"observed", "blocked", "unknown"})
            && oneOf(d.profile, {"existing", "absent", "unknown", "not_checked"})
            && oneOf(d.localTrust, {"trusted", "missing", "revoked", "untrusted", "unknown", "not_checked"}));
        if (d.localDecisions == "observed" || incomplete)
            need(d.account == "ok" && oneOf(d.profile, {"existing", "absent"})
                && oneOf(d.localTrust, {"trusted", "missing", "revoked", "untrusted"}));
        else if (d.localDecisions == "blocked")
            need(!d.blockers.isEmpty() && d.unknowns.isEmpty() && d.profile == "not_checked"
                && ((d.account == "blocked" && d.localTrust == "not_checked")
                    || (d.account == "ok" && d.localTrust == "missing")));
        else
            need(!d.unknowns.isEmpty() && d.profile == "unknown"
                && ((d.account == "unknown" && d.localTrust == "unknown")
                    || (d.account == "ok" && oneOf(d.localTrust, {"trusted", "missing", "revoked", "untrusted", "unknown"}))));
        need(d.blockers.contains("canonical_publisher_missing") == (d.localTrust == "missing")
            && d.blockers.contains("canonical_publisher_revoked") == (d.localTrust == "revoked")
            && d.blockers.contains("canonical_publisher_untrusted") == (d.localTrust == "untrusted"));
    }
    need(!incomplete || d.localDecisions == "unknown");
    QStringList required;
    for (const auto &scope : artifact.declared)
        if (scope.required)
            required.append(scope.scope);
    const auto rows = array(m["required"], 15);
    need(rows.size() == required.size());
    qsizetype i = 0;
    for (const auto &entry : rows) {
        const auto r = fields(entry, {"scope","preapproved_by_rule","saved_decision","prospective_effect","reason_code"});
        SystemRequired row{str(r["scope"]), boolean(r["preapproved_by_rule"]),
                           str(r["saved_decision"]), str(r["prospective_effect"]), reasonCode(r["reason_code"])};
        need(row.scope == required.at(i++)
            && row.preapproved == d.selectedRule->preapproved.contains(row.scope));
        if (d.profile == "absent" && d.localDecisions == "observed")
            need(row.savedDecision == "undecided");
        d.required.append(row);
    }
    checkRequiredEffects(d);
    return d;
}

Record record(const QVariant &v, bool verify) {
    const auto m = fields(v, {"digest", "publisher_fingerprint", "integrity", "trust", "requested_scopes"});
    const auto pub = m["publisher_fingerprint"];
    Record r{{sha(m["digest"]), pub.isValid() ? sha(pub) : QString()}, str(m["integrity"]), str(m["trust"]), {}};
    const auto scopes = m["requested_scopes"];
    if (!verify || r.integrity != "ok") {
        need(verify ? oneOf(r.integrity, {"missing","invalid","unreadable","verification_failed"})
                    : r.integrity == "unchecked");
        need(r.trust == "unchecked" && !scopes.isValid());
    } else {
        need(oneOf(r.trust, {"trusted","unsigned_allowed","revoked","signature_required","untrusted","unavailable"}));
        if (oneOf(r.trust, {"trusted","untrusted"})) need(pub.isValid());
        if (oneOf(r.trust, {"unsigned_allowed","signature_required"})) need(!pub.isValid());
        r.scopes.emplace();
        QString last;
        for (const auto &v : array(scopes, 16)) {
            auto s = str(v);
            need(s > last && (s == "device=custom" || builtinScope(s)));
            need(s != "x11" || !r.scopes->contains("wayland"));
            r.scopes->append(s); last = s;
        }
    }
    return r;
}
void slotsAgree(const Revision &a, const Revision &p) {
    need(a.digest != p.digest && a.publisher == p.publisher);
}
Revision revision(const QVariant &v) {
    const auto m = fields(v, {"digest","publisher"});
    return {sha(m["digest"]), sha(m["publisher"])};
}
Entry entry(const QVariant &v) {
    const auto m = fields(v, {"active","previous"});
    Entry e{revision(m["active"]), {}};
    if (m["previous"].isValid()) {
        e.previous = revision(m["previous"]); slotsAgree(e.active, *e.previous);
    }
    return e;
}
} // namespace

bool isSha(const QString &s) {
    return s.size() == 64 && std::all_of(s.begin(), s.end(), [](QChar c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}
bool isSerialPath(const QString &s) {
    const auto usb = QStringLiteral("/dev/ttyUSB"), acm = QStringLiteral("/dev/ttyACM");
    QString suffix;
    if (s.startsWith(usb)) suffix = s.mid(usb.size());
    else if (s.startsWith(acm)) suffix = s.mid(acm.size());
    else return false;
    if (suffix.isEmpty() || suffix.size() > 3 || (suffix.size() > 1 && suffix.startsWith('0')))
        return false;
    if (!std::all_of(suffix.begin(), suffix.end(), [](QChar c) { return c >= '0' && c <= '9'; }))
        return false;
    bool ok = false;
    const auto number = suffix.toUInt(&ok);
    return ok && number <= 255;
}

std::optional<SerialInventory> serialInventory(
    const QByteArray &wire, const QString &expectedId, const QString &expectedDigest,
    const QString &expectedPublisher, const QString &expectedName)
{
    try {
        const auto m = fields(Reader(wire, serialInventoryLimit, 11).read(),
            {"schema", "id", "sha256", "publisher_sha256", "name", "selector", "required",
             "access_mode", "candidates", "stored_absent_paths", "serial_state_sha256"});
        need(number(m["schema"]) == 1 && idAfter(m["id"], {}) == expectedId
            && sha(m["sha256"]) == expectedDigest
            && sha(m["publisher_sha256"]) == expectedPublisher);
        const auto name = str(m["name"]);
        need(name == expectedName && !name.isEmpty() && name.size() <= 64 && name != "dri");
        for (QChar c : name)
            need((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                || (c >= '0' && c <= '9') || c == '-' || c == '_');
        const auto selector = fields(m["selector"], {"serial"});
        need(selector["serial"].typeId() == QMetaType::Bool && selector["serial"].toBool());
        need(m["required"].typeId() == QMetaType::Bool && !m["required"].toBool());

        SerialInventory out{str(m["access_mode"]), sha(m["serial_state_sha256"]), {}, {}};
        need(oneOf(out.accessMode, {"none", "selected_paths"}));
        QString previous;
        QSet<QString> eligible;
        int selectedCount = 0;
        for (const auto &v : array(m["candidates"], 512)) {
            const auto item = fields(v, {"path", "selected"});
            const auto path = str(item["path"]);
            need(isSerialPath(path) && path > previous && item["selected"].typeId() == QMetaType::Bool);
            const bool selected = item["selected"].toBool();
            if (selected) ++selectedCount;
            need(selectedCount <= 16);
            eligible.insert(path);
            out.candidates.append(SerialCandidate{path, selected});
            previous = path;
        }
        previous.clear();
        for (const auto &v : array(m["stored_absent_paths"], 16)) {
            const auto path = str(v);
            need(isSerialPath(path) && path > previous && !eligible.contains(path));
            need(++selectedCount <= 16);
            out.absent.append(path);
            previous = path;
        }
        need(out.accessMode == "none" ? selectedCount == 0 : selectedCount >= 1);
        return out;
    } catch (const Invalid &) { return {}; }
}

std::optional<DocumentInventory> documentInventory(
    const QByteArray &wire, const QString &expectedId, const QString &expectedDigest,
    const QString &expectedScope)
{
    try {
        const auto m = fields(Reader(wire, documentInventoryLimit, 10, 510).read(),
            {"schema","operation","id","sha256","scope","local_enabled","portal_status","entries"});
        documentAuthority(m, "document_inventory", expectedId, expectedDigest, expectedScope);
        const auto status = str(m["portal_status"]);
        need(oneOf(status, {"ok", "unavailable"}));
        DocumentInventory out{nullableBoolean(m["local_enabled"]), status == "ok", {}};
        if (out.available) {
            QString previous;
            for (const auto &v : array(m["entries"], maxApps)) {
                const auto row = fields(v, {"document_id", "name_utf8_hex"});
                auto id = documentId(row["document_id"]);
                need(id > previous);
                out.entries.append(DocumentEntry{id, documentName(row["name_utf8_hex"])});
                previous = id;
            }
        } else {
            need(!m["entries"].isValid());
        }
        return out;
    } catch (const Invalid &) { return {}; }
}

std::optional<DocumentInspection> documentInspect(
    const QByteArray &wire, const QString &expectedId, const QString &expectedDigest,
    const QString &expectedScope, const QString &expectedDocument)
{
    try {
        const auto m = fields(Reader(wire, documentInventoryLimit, 10, 510).read(),
            {"schema","operation","id","sha256","scope","local_enabled","status","entry"});
        documentAuthority(m, "document_inspect", expectedId, expectedDigest, expectedScope);
        const auto status = str(m["status"]);
        need(oneOf(status, {"present", "absent", "unknown"}));
        DocumentInspection out{nullableBoolean(m["local_enabled"]), status, {}};
        if (status == "present") {
            const auto row = fields(m["entry"], {"document_id","name_utf8_hex","rights","entry_state_sha256"});
            const auto id = documentId(row["document_id"]);
            need(id == expectedDocument);
            DocumentDetails details{{id, documentName(row["name_utf8_hex"])}, {},
                                    sha(row["entry_state_sha256"])};
            QString previous;
            for (const auto &v : array(row["rights"], 4)) {
                const auto right = str(v);
                need(right > previous && oneOf(right, {"delete", "grant-permissions", "read", "write"}));
                details.rights.append(right);
                previous = right;
            }
            need(!details.rights.isEmpty());
            out.entry = details;
        } else {
            need(!m["entry"].isValid());
        }
        return out;
    } catch (const Invalid &) { return {}; }
}

std::optional<DocumentRevocation> documentRevoke(
    const QByteArray &wire, const QString &expectedId, const QString &expectedDigest,
    const QString &expectedScope, const QString &expectedDocument)
{
    try {
        const auto m = fields(Reader(wire, documentInventoryLimit).read(),
            {"schema","operation","id","sha256","scope","document_id","status",
             "mutation_attempted","method_acknowledged","selected_absent"});
        documentAuthority(m, "document_revoke", expectedId, expectedDigest, expectedScope);
        need(documentId(m["document_id"]) == expectedDocument);
        DocumentRevocation out{str(m["status"]), boolean(m["mutation_attempted"]),
                               nullableBoolean(m["method_acknowledged"]),
                               nullableBoolean(m["selected_absent"])};
        if (out.status == "confirmed") {
            need(out.attempted && out.acknowledged == true && out.selectedAbsent == true);
        } else if (oneOf(out.status, {"blocked", "stale"})) {
            need(!out.attempted && !out.acknowledged && !out.selectedAbsent);
        } else {
            need(out.status == "unconfirmed" && out.attempted
                && out.acknowledged.has_value() && !out.selectedAbsent);
        }
        return out;
    } catch (const Invalid &) { return {}; }
}

std::optional<LiveFileInventory> liveFileInventory(
    const QByteArray &wire, const QString &expectedId, const QString &expectedDigest)
{
    try {
        const auto m = fields(Reader(wire, documentInventoryLimit, 12, 510).read(),
            {"schema","operation","id","sha256","status","unknown","entries"});
        liveAuthority(m, "live_file_inventory", expectedId, expectedDigest);
        LiveFileInventory out{str(m["status"]), number(m["unknown"]), {}};
        need(oneOf(out.status, {"ok", "unconfirmed"}) && out.unknown <= 4096
            && (out.status == "ok") == (out.unknown == 0));
        QSet<QString> seen;
        for (const auto &v : array(m["entries"], 4096)) {
            auto row = liveEntry(v, false);
            const auto key = row.instance + "/" + row.grant;
            need(!seen.contains(key));
            seen.insert(key);
            out.entries.append(std::move(row));
        }
        return out;
    } catch (const Invalid &) { return {}; }
}

std::optional<LiveFileInspection> liveFileInspect(
    const QByteArray &wire, const QString &expectedId, const QString &expectedDigest,
    const QString &expectedInstance, const QString &expectedGrant)
{
    try {
        const auto m = fields(Reader(wire, documentInventoryLimit, 12, 510).read(),
            {"schema","operation","id","sha256","instance","grant","status","entry"});
        liveAuthority(m, "live_file_inspect", expectedId, expectedDigest);
        liveTarget(m, expectedInstance, expectedGrant);
        LiveFileInspection out{str(m["status"]), {}};
        need(oneOf(out.status, {"ok", "blocked", "stale", "unconfirmed"}));
        if (out.status == "ok") {
            auto row = liveEntry(m["entry"], true);
            need(row.instance == expectedInstance && row.grant == expectedGrant);
            out.entry = std::move(row);
        } else {
            need(!m["entry"].isValid());
        }
        return out;
    } catch (const Invalid &) { return {}; }
}

std::optional<LiveFileRevocation> liveFileRevoke(
    const QByteArray &wire, const QString &expectedId, const QString &expectedDigest,
    const QString &expectedInstance, const QString &expectedGrant)
{
    try {
        const auto m = fields(Reader(wire, documentInventoryLimit, 12).read(),
            {"schema","operation","id","sha256","instance","grant","status",
             "attempted","acknowledged","selected_absent"});
        liveAuthority(m, "live_file_revoke", expectedId, expectedDigest);
        liveTarget(m, expectedInstance, expectedGrant);
        LiveFileRevocation out{str(m["status"]), nullableBoolean(m["attempted"]),
            nullableBoolean(m["acknowledged"]), nullableBoolean(m["selected_absent"])};
        if (out.status == "confirmed")
            need(out.attempted == true && out.acknowledged == true && out.selectedAbsent == true);
        else if (oneOf(out.status, {"stale", "blocked"}))
            need(out.attempted == false && out.acknowledged == false && out.selectedAbsent == false);
        else
            need(out.status == "unconfirmed" && out.selectedAbsent != true
                && (out.acknowledged != true || out.attempted == true));
        return out;
    } catch (const Invalid &) { return {}; }
}

bool isSystemAppId(const QString &id) {
    return validId(id, 248);
}

bool isSystemReductionScope(const QString &scope) {
    return requiredScope(scope);
}

bool isSystemOptionalReductionScope(const QString &scope) {
    return oneOf(scope, {"network", "wayland", "audio", "notifications", "x11", "cups", "pcsc",
                         "device=dri", "desktop-settings", "regional-settings", "user-fonts"});
}

std::optional<SystemPermissionReview> systemPermissionReview(
    const QByteArray &wire, const SystemReductionTarget &target)
{
    try {
        const auto m = fields(Reader(wire, systemReductionLimit, 20).read(),
            {"schema","operation","id","sha256","publisher_sha256","policy_sha256","scope",
             "status","preapproved_by_rule","saved_decision","profile_status","effect",
             "state_sha256","reason_code","local_trust","execution_origin"});
        reductionAuthority(m, "required_permission_review", target);
        SystemPermissionReview out{
            str(m["status"]), str(m["saved_decision"]), str(m["profile_status"]), str(m["effect"]),
            nullableSha(m["state_sha256"]), nullableCode(m["reason_code"]),
            nullableBoolean(m["preapproved_by_rule"])};
        if (out.status == "observed") {
            observedReductionReview(out, target, true);
        } else {
            // Preparation failures have no known root-rule inclusion, and
            // canonical-state observation failures may retain it. Neither
            // failure can carry an actionable token or a known saved state.
            need(oneOf(out.status, {"unknown", "stale", "blocked"})
                && out.savedDecision == "unknown" && out.profileStatus == "unknown"
                && out.effect == "unknown" && !out.stateSha && out.reason
                && (!out.preapprovedByRule || *out.preapprovedByRule == target.preapproved));
        }
        return out;
    } catch (const Invalid &) { return {}; }
}

std::optional<SystemPermissionRevoke> systemPermissionRevoke(
    const QByteArray &wire, const SystemReductionTarget &target,
    const SystemPermissionReview &accepted)
{
    try {
        const auto m = fields(Reader(wire, systemReductionLimit, 20).read(),
            {"schema","operation","id","sha256","publisher_sha256","policy_sha256","scope",
             "status","preapproved_by_rule","before","after","mutation_attempted",
             "profile_provisioning","choices_provisioning","reason_code","local_trust","execution_origin"});
        reductionAuthority(m, "required_permission_revoke", target);
        observedReductionReview(accepted, target, false);
        need(accepted.savedDecision != "denied");

        SystemPermissionRevoke out{
            str(m["status"]), nullableReductionDecision(m["before"]),
            nullableReductionDecision(m["after"]), nullableCode(m["reason_code"]),
            nullableBoolean(m["preapproved_by_rule"]), boolean(m["mutation_attempted"]),
            str(m["profile_provisioning"]), str(m["choices_provisioning"])};
        need(oneOf(out.profileProvisioning, {"not_attempted", "created", "unconfirmed"})
            && oneOf(out.choicesProvisioning, {"not_attempted", "created", "unconfirmed"})
            && (!out.preapprovedByRule || *out.preapprovedByRule == target.preapproved));

        if (out.status == "confirmed") {
            need(out.preapprovedByRule == target.preapproved
                && out.before == accepted.savedDecision && out.after == QString("denied")
                && out.mutationAttempted && !out.reason
                && out.profileProvisioning != "unconfirmed"
                && out.choicesProvisioning != "unconfirmed");
            // An absent reviewed profile needs both exact self-provisions;
            // an existing profile can only need a new choices lock.
            if (accepted.profileStatus == "absent")
                need(out.profileProvisioning == "created" && out.choicesProvisioning == "created");
            else
                need(out.profileProvisioning == "not_attempted"
                    && oneOf(out.choicesProvisioning, {"not_attempted", "created"}));
        } else {
            need(oneOf(out.status, {"stale", "blocked", "unconfirmed", "error"})
                && !out.after && out.reason);
            if (out.mutationAttempted) {
                need(out.status == "unconfirmed" && out.before == accepted.savedDecision);
            } else if (out.status == "unconfirmed") {
                // A root/scratch invalidation after provisional directory
                // or lock creation can be uncertain even without any marker
                // mutation. Do not require a falsely successful/no-op report.
                need(out.profileProvisioning != "not_attempted"
                    || out.choicesProvisioning != "not_attempted");
            }
            // On a stale/blocked/error result, a newly observed before
            // decision can legitimately differ (even Denied). Provisioning
            // may already have happened. No nonconfirmed branch asserts
            // unchanged local state or reuses the old token.
        }
        return out;
    } catch (const Invalid &) { return {}; }
}

std::optional<SystemPermissionRetryReview> systemPermissionRetryReview(
    const QByteArray &wire, const SystemReductionTarget &target)
{
    try {
        const auto m = fields(Reader(wire, systemReductionLimit, 20).read(),
            {"schema","operation","id","sha256","publisher_sha256","policy_sha256","scope",
             "status","preapproved_by_rule","saved_decision","profile_status","revision_status",
             "prompt_lock_status","local_trust","retry_state_sha256","reason_code","execution_origin"});
        systemPermissionAuthority(m, "required_permission_retry_review", target);
        SystemPermissionRetryReview out{
            str(m["status"]), str(m["saved_decision"]), str(m["profile_status"]),
            str(m["revision_status"]), str(m["prompt_lock_status"]), str(m["local_trust"]),
            nullableSha(m["retry_state_sha256"]), nullableCode(m["reason_code"]),
            nullableBoolean(m["preapproved_by_rule"])};
        if (out.status == "observed") {
            observedRetryReview(out, target, true);
        } else if (out.status == "blocked" && out.localTrust == "trusted") {
            // A complete coherent observation can still be ineligible for
            // retry. No token or positive action is implied by trusted here.
            need(out.preapprovedByRule == target.preapproved
                && out.profileStatus == "existing"
                && oneOf(out.promptLockStatus, {"existing", "absent"})
                && savedReductionDecision(out.savedDecision) && !out.retryStateSha);
            need((out.reason == QString("canonical_retry_revision_unverified")
                    && oneOf(out.revisionStatus, {"missing", "unknown"}))
                || (out.reason == QString("canonical_retry_denial_required")
                    && out.revisionStatus == "valid" && out.savedDecision != "denied"));
        } else {
            // An incomplete, busy or changed observation cannot retain old
            // saved facts, trusted status, or any actionable retry token.
            need(oneOf(out.status, {"blocked", "stale", "unknown"})
                && out.savedDecision == "unknown" && out.profileStatus == "unknown"
                && out.revisionStatus == "unknown" && out.promptLockStatus == "unknown"
                && oneOf(out.localTrust, {"not_checked", "not_confirmed"})
                && (!out.preapprovedByRule || *out.preapprovedByRule == target.preapproved)
                && !out.retryStateSha && out.reason);
        }
        return out;
    } catch (const Invalid &) { return {}; }
}

std::optional<SystemPermissionRetryReceipt> systemPermissionRetry(
    const QByteArray &wire, const SystemReductionTarget &target,
    const SystemPermissionRetryReview &accepted)
{
    try {
        const auto m = fields(Reader(wire, systemReductionLimit, 20).read(),
            {"schema","operation","id","sha256","publisher_sha256","policy_sha256","scope",
             "status","preapproved_by_rule","before","after","revision_change",
             "prompt_lock_provisioning","retry_marker_attempted","local_trust","reason_code","execution_origin"});
        systemPermissionAuthority(m, "required_permission_retry", target);
        observedRetryReview(accepted, target, false);
        SystemPermissionRetryReceipt out{
            str(m["status"]), str(m["revision_change"]), str(m["prompt_lock_provisioning"]),
            str(m["local_trust"]), nullableReductionDecision(m["before"]),
            nullableReductionDecision(m["after"]), nullableCode(m["reason_code"]),
            nullableBoolean(m["preapproved_by_rule"]), boolean(m["retry_marker_attempted"])};
        need(oneOf(out.revisionChange, {"not_attempted", "advanced", "unconfirmed"})
            && oneOf(out.promptLockProvisioning, {"not_attempted", "created", "unconfirmed"})
            && (!out.preapprovedByRule || *out.preapprovedByRule == target.preapproved));
        const bool revisionAttempted = out.revisionChange != "not_attempted";
        const bool promptAttempted = out.promptLockProvisioning != "not_attempted";
        const bool attempted = revisionAttempted || promptAttempted || out.retryMarkerAttempted;
        // The protocol can only create the one previously absent prompt
        // lock, then advance the version, then attempt the retry marker.
        if (accepted.promptLockStatus == "existing")
            need(!promptAttempted);
        if (revisionAttempted && accepted.promptLockStatus == "absent")
            need(out.promptLockProvisioning == "created");
        if (out.promptLockProvisioning == "unconfirmed")
            need(!revisionAttempted && !out.retryMarkerAttempted);
        if (out.retryMarkerAttempted)
            need(out.revisionChange == "advanced");

        if (out.status == "confirmed") {
            need(out.preapprovedByRule == target.preapproved
                && out.before == QString("denied") && out.after == QString("retry_pending")
                && out.revisionChange == "advanced" && out.retryMarkerAttempted
                && out.promptLockProvisioning == (accepted.promptLockStatus == "existing"
                    ? "not_attempted" : "created")
                && out.localTrust == "trusted" && !out.reason);
        } else {
            need(oneOf(out.status, {"blocked", "stale", "error", "unconfirmed"})
                && !out.after && out.reason
                && oneOf(out.localTrust, {"not_checked", "not_confirmed"})
                && (out.status == "unconfirmed") == attempted);
            if (attempted)
                need(out.before == QString("denied") && out.localTrust == "not_confirmed");
            // Before a mutation, a newly observed state may differ from
            // the accepted denial; an outer root/scratch invalidation may
            // also preserve that historical before value. It is never a
            // statement that state stayed unchanged or a basis for retry.
        }
        return out;
    } catch (const Invalid &) { return {}; }
}

std::optional<SystemPermissionGrantReview> systemPermissionGrantReview(
    const QByteArray &wire, const SystemReductionTarget &target)
{
    try {
        const auto m = fields(Reader(wire, systemReductionLimit, 20).read(),
            {"schema","operation","id","sha256","publisher_sha256","policy_sha256","scope",
             "status","preapproved_by_rule","saved_decision","profile_status","revision_status",
             "prompt_lock_status","local_trust","grant_state_sha256","reason_code","execution_origin","scope_risk"});
        systemPermissionAuthority(m, "required_permission_grant_review", target);
        SystemPermissionGrantReview out{
            str(m["status"]), str(m["saved_decision"]), str(m["profile_status"]),
            str(m["revision_status"]), str(m["prompt_lock_status"]), str(m["local_trust"]), str(m["scope_risk"]),
            nullableSha(m["grant_state_sha256"]), nullableCode(m["reason_code"]),
            nullableBoolean(m["preapproved_by_rule"])};
        need(out.scopeRisk == QLatin1String(grantScopeRisk(target.scope)));
        if (out.status == "observed") {
            observedGrantReview(out, target, true);
        } else if (out.status == "blocked" && out.localTrust == "trusted") {
            // A complete coherent observation can still be ineligible for
            // grant. No token or positive action is implied by trusted here.
            need(out.preapprovedByRule == target.preapproved
                && out.profileStatus == "existing"
                && oneOf(out.promptLockStatus, {"existing", "absent"})
                && savedReductionDecision(out.savedDecision) && !out.grantStateSha);
            need((out.reason == QString("canonical_grant_revision_unverified")
                    && oneOf(out.revisionStatus, {"missing", "unknown"}))
                || (out.reason == QString("canonical_grant_denial_required")
                    && out.revisionStatus == "valid" && out.savedDecision != "denied"));
        } else {
            // An incomplete, busy or changed observation cannot retain old
            // saved facts, trusted status, or any actionable grant token.
            need(oneOf(out.status, {"blocked", "stale", "unknown"})
                && out.savedDecision == "unknown" && out.profileStatus == "unknown"
                && out.revisionStatus == "unknown" && out.promptLockStatus == "unknown"
                && oneOf(out.localTrust, {"not_checked", "not_confirmed"})
                && (!out.preapprovedByRule || *out.preapprovedByRule == target.preapproved)
                && !out.grantStateSha && out.reason);
        }
        return out;
    } catch (const Invalid &) { return {}; }
}

std::optional<SystemPermissionGrantReceipt> systemPermissionGrant(
    const QByteArray &wire, const SystemReductionTarget &target,
    const SystemPermissionGrantReview &accepted)
{
    try {
        const auto m = fields(Reader(wire, systemReductionLimit, 20).read(),
            {"schema","operation","id","sha256","publisher_sha256","policy_sha256","scope",
             "status","preapproved_by_rule","before","after","revision_change",
             "prompt_lock_provisioning","grant_marker_attempted","local_trust","reason_code","execution_origin","scope_risk"});
        systemPermissionAuthority(m, "required_permission_grant", target);
        observedGrantReview(accepted, target, false);
        SystemPermissionGrantReceipt out{
            str(m["status"]), str(m["revision_change"]), str(m["prompt_lock_provisioning"]),
            str(m["local_trust"]), str(m["scope_risk"]), nullableReductionDecision(m["before"]),
            nullableReductionDecision(m["after"]), nullableCode(m["reason_code"]),
            nullableBoolean(m["preapproved_by_rule"]), boolean(m["grant_marker_attempted"])};
        need(out.scopeRisk == QLatin1String(grantScopeRisk(target.scope)));
        need(oneOf(out.revisionChange, {"not_attempted", "advanced", "unconfirmed"})
            && oneOf(out.promptLockProvisioning, {"not_attempted", "created", "unconfirmed"})
            && (!out.preapprovedByRule || *out.preapprovedByRule == target.preapproved));
        const bool revisionAttempted = out.revisionChange != "not_attempted";
        const bool promptAttempted = out.promptLockProvisioning != "not_attempted";
        const bool attempted = revisionAttempted || promptAttempted || out.grantMarkerAttempted;
        // The protocol can only create the one previously absent prompt
        // lock, then advance the version, then attempt the grant marker.
        if (accepted.promptLockStatus == "existing")
            need(!promptAttempted);
        if (revisionAttempted && accepted.promptLockStatus == "absent")
            need(out.promptLockProvisioning == "created");
        if (out.promptLockProvisioning == "unconfirmed")
            need(!revisionAttempted && !out.grantMarkerAttempted);
        if (out.grantMarkerAttempted)
            need(out.revisionChange == "advanced");

        if (out.status == "confirmed") {
            need(out.preapprovedByRule == target.preapproved
                && out.before == QString("denied") && out.after == QString("granted")
                && out.revisionChange == "advanced" && out.grantMarkerAttempted
                && out.promptLockProvisioning == (accepted.promptLockStatus == "existing"
                    ? "not_attempted" : "created")
                && out.localTrust == "trusted" && !out.reason);
        } else {
            need(oneOf(out.status, {"blocked", "stale", "error", "unconfirmed"})
                && !out.after && out.reason
                && oneOf(out.localTrust, {"not_checked", "not_confirmed"})
                && (out.status == "unconfirmed") == attempted);
            if (attempted)
                need(out.before == QString("denied") && out.localTrust == "not_confirmed");
            // Before a mutation, a newly observed state may differ from
            // the accepted denial; an outer root/scratch invalidation may
            // also preserve that historical before value. It is never a
            // statement that state stayed unchanged or a basis for grant.
        }
        return out;
    } catch (const Invalid &) { return {}; }
}

std::optional<SystemPermissionReaffirmReview> systemPermissionReaffirmReview(
    const QByteArray &wire, const SystemReductionTarget &target)
{
    try {
        const auto m = fields(Reader(wire, systemReductionLimit, 20).read(),
            {"schema","operation","id","sha256","publisher_sha256","policy_sha256","scope",
             "status","preapproved_by_rule","saved_decision","profile_status","choices_lock_status",
             "prompt_lock_status","revision_status","local_trust","reaffirm_state_sha256","reason_code","execution_origin"});
        systemPermissionAuthority(m, "required_permission_reaffirm_denied_review", target);
        SystemPermissionReaffirmReview out{
            str(m["status"]), str(m["saved_decision"]), str(m["profile_status"]),
            str(m["choices_lock_status"]), str(m["prompt_lock_status"]), str(m["revision_status"]),
            str(m["local_trust"]), nullableSha(m["reaffirm_state_sha256"]),
            nullableCode(m["reason_code"]), nullableBoolean(m["preapproved_by_rule"])};
        // Unlike the positive routes, reaffirmation never observes or
        // requires a local publisher pin. Do not interpret its report as trust.
        need(out.localTrust == "not_checked_for_reaffirm");
        if (out.status == "observed") {
            observedReaffirmReview(out, target, true);
        } else {
            need(oneOf(out.status, {"blocked", "stale", "unknown"})
                && !out.reaffirmStateSha && out.reason
                && (!out.preapprovedByRule || *out.preapprovedByRule == target.preapproved));
            if (out.status == "blocked" && out.profileStatus == "existing"
                && out.choicesLockStatus == "existing") {
                // A complete noneligible observation may retain exact
                // saved facts, but never allow initialization of a valid,
                // unreadable, or otherwise ineligible decision revision.
                need(out.preapprovedByRule == target.preapproved
                    && savedReductionDecision(out.savedDecision)
                    && oneOf(out.promptLockStatus, {"existing", "absent"})
                    && knownRequiredRevision(out.revisionStatus));
                need((out.savedDecision != "denied"
                        && out.reason == QString("canonical_reaffirm_denial_required"))
                    || (out.savedDecision == "denied" && out.revisionStatus == "valid"
                        && out.reason == QString("canonical_reaffirm_revision_present"))
                    || (out.savedDecision == "denied" && out.revisionStatus == "unknown"
                        && out.reason == QString("canonical_reaffirm_revision_unverified")));
            } else if (out.status == "blocked" && out.profileStatus == "absent") {
                need(out.preapprovedByRule == target.preapproved && out.savedDecision == "unknown"
                    && out.choicesLockStatus == "not_checked" && out.promptLockStatus == "not_checked"
                    && out.revisionStatus == "not_checked"
                    && out.reason == QString("canonical_reaffirm_profile_missing"));
            } else if (out.status == "blocked" && out.profileStatus == "existing"
                && out.choicesLockStatus == "absent") {
                need(out.preapprovedByRule == target.preapproved && out.savedDecision == "unknown"
                    && out.promptLockStatus == "not_checked" && out.revisionStatus == "not_checked"
                    && out.reason == QString("canonical_reaffirm_choices_missing"));
            } else {
                // A busy, malformed or changed observation cannot carry
                // previously observed local states or a usable token.
                need(out.savedDecision == "unknown" && out.profileStatus == "unknown"
                    && out.choicesLockStatus == "unknown" && out.promptLockStatus == "unknown"
                    && out.revisionStatus == "unknown");
            }
        }
        return out;
    } catch (const Invalid &) { return {}; }
}

std::optional<SystemPermissionReaffirmReceipt> systemPermissionReaffirm(
    const QByteArray &wire, const SystemReductionTarget &target,
    const SystemPermissionReaffirmReview &accepted)
{
    try {
        const auto m = fields(Reader(wire, systemReductionLimit, 20).read(),
            {"schema","operation","id","sha256","publisher_sha256","policy_sha256","scope",
             "status","preapproved_by_rule","before","revision_before","after","revision_after",
             "revision_initialization","permission_marker_mutation_attempted","local_trust","reason_code","execution_origin"});
        systemPermissionAuthority(m, "required_permission_reaffirm_denied_revision", target);
        observedReaffirmReview(accepted, target, false);
        SystemPermissionReaffirmReceipt out{
            str(m["status"]), str(m["revision_initialization"]), str(m["local_trust"]),
            nullableReductionDecision(m["before"]), nullableRequiredRevision(m["revision_before"]),
            nullableReductionDecision(m["after"]), nullableRequiredRevision(m["revision_after"]),
            nullableCode(m["reason_code"]), nullableBoolean(m["preapproved_by_rule"]),
            boolean(m["permission_marker_mutation_attempted"])};
        need(out.localTrust == "not_checked_for_reaffirm" && !out.permissionMarkerMutationAttempted
            && oneOf(out.revisionInitialization, {"not_attempted", "initialized", "unconfirmed"})
            && (!out.preapprovedByRule || *out.preapprovedByRule == target.preapproved));
        const bool attempted = out.revisionInitialization != "not_attempted";
        if (out.status == "confirmed") {
            need(out.preapprovedByRule == target.preapproved
                && out.before == QString("denied") && out.revisionBefore == QString("missing")
                && out.after == QString("denied") && out.revisionAfter == QString("valid")
                && out.revisionInitialization == "initialized" && !out.reason);
        } else {
            need(oneOf(out.status, {"blocked", "stale", "error", "unconfirmed"})
                && !out.after && !out.revisionAfter && out.reason
                && (out.status == "unconfirmed") == attempted);
            if (attempted) {
                need(out.before == QString("denied") && out.revisionBefore == QString("missing"));
            } else {
                // Both historic facts must be absent or both independently
                // observed, even if an outer failure invalidated the result.
                need(out.before.has_value() == out.revisionBefore.has_value());
            }
            // Initialized is a historical auxiliary publication flag when
            // unconfirmed; it is not proof the denial/revision is still current.
        }
        return out;
    } catch (const Invalid &) { return {}; }
}

std::optional<SystemOptionalPermissionReview> systemOptionalPermissionReview(
    const QByteArray &wire, const SystemReductionTarget &target)
{
    try {
        const auto m = fields(Reader(wire, systemReductionLimit, 20).read(),
            {"schema","operation","id","sha256","publisher_sha256","policy_sha256","scope",
             "status","canonical_rule_confirmed","profile_status","choices_lock_status","saved_decision",
             "request_marker_status","revocable","optional_state_sha256","local_trust","reason_code","execution_origin"});
        optionalReductionAuthority(m, "optional_permission_review", target);
        SystemOptionalPermissionReview out{
            str(m["status"]), str(m["profile_status"]), str(m["choices_lock_status"]),
            str(m["saved_decision"]), str(m["request_marker_status"]), str(m["local_trust"]),
            nullableBoolean(m["canonical_rule_confirmed"]), nullableBoolean(m["revocable"]),
            nullableSha(m["optional_state_sha256"]), nullableCode(m["reason_code"])};
        need(!out.canonicalRuleConfirmed || *out.canonicalRuleConfirmed);
        if (out.status == "observed") {
            observedOptionalReductionReview(out, true);
        } else {
            need(oneOf(out.status, {"blocked", "stale", "unknown"})
                && !out.revocable && !out.optionalStateSha && out.reason && out.savedDecision == "unknown");
            if (out.status == "blocked" && out.profileStatus == "existing" && out.choicesLockStatus == "absent") {
                // Proven absent existing choices lock cannot be provisioned
                // here, or substituted for an actual marker observation.
                need(out.canonicalRuleConfirmed == true && out.requestMarkerStatus == "unknown"
                    && out.reason == QString("canonical_optional_reduction_choices_missing"));
            } else {
                need(out.profileStatus == "unknown" && out.choicesLockStatus == "unknown"
                    && out.requestMarkerStatus == "unknown");
            }
        }
        return out;
    } catch (const Invalid &) { return {}; }
}

std::optional<SystemOptionalPermissionReceipt> systemOptionalPermissionRevoke(
    const QByteArray &wire, const SystemReductionTarget &target,
    const SystemOptionalPermissionReview &accepted)
{
    try {
        const auto m = fields(Reader(wire, systemReductionLimit, 20).read(),
            {"schema","operation","id","sha256","publisher_sha256","policy_sha256","scope",
             "status","canonical_rule_confirmed","before","request_marker_before","after","request_marker_after",
             "request_cancellation_attempted","grant_removal_attempted","local_trust","reason_code","execution_origin"});
        optionalReductionAuthority(m, "optional_permission_revoke", target);
        observedOptionalReductionReview(accepted, false);
        need(accepted.revocable == true && accepted.profileStatus == "existing"
            && accepted.choicesLockStatus == "existing");
        SystemOptionalPermissionReceipt out{
            str(m["status"]), str(m["local_trust"]), nullableBoolean(m["canonical_rule_confirmed"]),
            nullableOptionalSaved(m["before"]), nullableOptionalRequest(m["request_marker_before"]),
            nullableOptionalSaved(m["after"]), nullableOptionalRequest(m["request_marker_after"]), nullableCode(m["reason_code"]),
            boolean(m["request_cancellation_attempted"]), boolean(m["grant_removal_attempted"])};
        need(!out.canonicalRuleConfirmed || *out.canonicalRuleConfirmed);
        need(out.before.has_value() == out.requestMarkerBefore.has_value());
        const bool attempted = out.requestCancellationAttempted || out.grantRemovalAttempted;
        const bool originalRequest = accepted.requestMarkerStatus == "present";
        const bool originalGrant = accepted.savedDecision == "granted";
        if (out.status == "confirmed") {
            need(out.canonicalRuleConfirmed == true && attempted
                && out.before == accepted.savedDecision && out.requestMarkerBefore == accepted.requestMarkerStatus
                && out.requestCancellationAttempted == originalRequest && out.grantRemovalAttempted == originalGrant
                && out.after == QString("disabled") && out.requestMarkerAfter == QString("absent") && !out.reason);
        } else {
            need(oneOf(out.status, {"blocked", "stale", "error", "unconfirmed"})
                && !out.after && !out.requestMarkerAfter && out.reason
                && (out.status == "unconfirmed") == attempted);
            if (attempted) {
                need(out.before == accepted.savedDecision && out.requestMarkerBefore == accepted.requestMarkerStatus
                    && (!out.requestCancellationAttempted || originalRequest)
                    && (!out.grantRemovalAttempted || originalGrant));
            }
            // A failed/stale preflight may observe a changed pair of old
            // markers, or neither. Never display an after claim from it.
        }
        return out;
    } catch (const Invalid &) { return {}; }
}

std::optional<SystemSlots> systemSlots(const QByteArray &wire) {
    try {
        const auto m = fields(Reader(wire, systemAppsListLimit).read(),
            {"schema","operation","status","slots","invalid_slot_names","other_entries","reason_code"});
        need(number(m["schema"]) == 1 && str(m["operation"]) == "list");
        SystemSlots result{str(m["status"]), {}, nullableU32(m["invalid_slot_names"]),
                          nullableU32(m["other_entries"]), nullableCode(m["reason_code"])};
        if (result.status == "unknown") {
            need(!m["slots"].isValid() && !result.invalidSlotNames && !result.otherEntries && result.reason);
            return result;
        }
        need(oneOf(result.status, {"observed", "absent"}) && result.invalidSlotNames && result.otherEntries);
        QString last;
        for (const auto &v : array(m["slots"], maxSystemSlots)) {
            const auto r = fields(v, {"id", "slot_status", "bytes"});
            const auto id = str(r["id"]);
            need(isSystemAppId(id) && id > last);
            SystemSlot row{id, str(r["slot_status"]), {}};
            if (row.status == "metadata_observed")
                row.bytes = number(r["bytes"]);
            else
                need(row.status == "unsafe_or_unavailable" && !r["bytes"].isValid());
            result.entries.append(row);
            last = id;
        }
        const quint64 raw = quint64(result.entries.size()) + quint64(*result.invalidSlotNames)
            + quint64(*result.otherEntries);
        need(raw <= 1024);
        if (result.status == "absent")
            need(raw == 0 && result.reason == QString("system_slot_root_missing"));
        else
            need(!result.reason);
        return result;
    } catch (const Invalid &) { return {}; }
}

std::optional<SystemInspection> systemInspect(const QByteArray &wire, const QString &expectedId) {
    try {
        const auto m = fields(Reader(wire, systemAppsInspectLimit, 16, 512).read(),
            {"schema","operation","id","status","slot_status","artifact","system_app","reason_code","execution_origin"});
        need(number(m["schema"]) == 1 && str(m["operation"]) == "inspect"
            && str(m["execution_origin"]) == "unchecked");
        const auto id = str(m["id"]);
        need(isSystemAppId(id) && id == expectedId);
        SystemInspection out{id, str(m["status"]), str(m["slot_status"]), {}, {}, nullableCode(m["reason_code"])};
        if (out.status == "observed") {
            need(out.slotStatus == "observed_matching_slot" && !out.reason);
            out.artifact = systemArtifact(m["artifact"]);
            out.diagnosis = systemDiagnosis(m["system_app"], *out.artifact, id);
        } else {
            need(!m["artifact"].isValid() && !m["system_app"].isValid() && out.reason);
            if (out.status == "unavailable")
                need(oneOf(out.slotStatus, {"observed_matching_slot", "missing", "unsafe_or_unavailable"}));
            else
                need(out.status == "unknown" && oneOf(out.slotStatus, {"changed", "unknown"}));
        }
        return out;
    } catch (const Invalid &) { return {}; }
}

std::optional<Inventory> inventory(const QByteArray &wire, bool verificationRequested) {
    try {
        const auto m = fields(Reader(wire, inventoryLimit).read(), {"schema","scope","verified","registry","apps"});
        need(number(m["schema"]) == 1 && str(m["scope"]) == "user");
        need(m["verified"].typeId() == QMetaType::Bool && m["verified"].toBool() == verificationRequested);
        auto registry = str(m["registry"]);
        need(oneOf(registry, {"absent","ok"}));
        Inventory out{verificationRequested, registry == "absent", {}};
        QString last;
        for (const auto &v : array(m["apps"], maxApps)) {
            need(!out.absent);
            const auto a = fields(v, {"id","active","previous"});
            App app{idAfter(a["id"], last), record(a["active"], out.verified), {}};
            if (a["previous"].isValid()) {
                app.previous = record(a["previous"], out.verified);
                slotsAgree(app.active.revision, app.previous->revision);
            }
            last = app.id; out.apps.append(app);
        }
        return out;
    } catch (const Invalid &) { return {}; }
}

std::optional<ManagedPermissions> managedPermissions(
    const QByteArray &wire, const QString &expectedId, const Revision &expectedActive)
{
    try {
        const auto m = fields(Reader(wire, managedPermissionsLimit, 18).read(),
            {"schema", "operation", "status", "id", "active_digest", "registered_publisher",
             "integrity", "trust", "audit_error", "recipient_scheme", "required_summary", "scopes",
             "portal_remote", "effective", "once", "running", "admin", "host_resources"});
        need(number(m["schema"]) == 1 && str(m["operation"]) == "app_permissions");
        auto nullableString = [](const QVariant &v) -> std::optional<QString> {
            return v.isValid() ? std::optional<QString>(str(v)) : std::nullopt;
        };

        ManagedPermissions out;
        out.id = idAfter(m["id"], {});
        out.active = {sha(m["active_digest"]), nullableSha(m["registered_publisher"]).value_or(QString())};
        need(out.id == expectedId && out.active == expectedActive);
        out.status = str(m["status"]);
        out.integrity = str(m["integrity"]);
        out.trust = str(m["trust"]);
        out.requiredSummary = str(m["required_summary"]);
        out.auditError = nullableString(m["audit_error"]);
        out.recipientScheme = nullableString(m["recipient_scheme"]);
        need(oneOf(out.integrity, {"verified", "missing", "unavailable", "verification_failed", "identity_mismatch"})
            && oneOf(out.trust, {"trusted", "unsigned_allowed", "revoked", "signature_required", "untrusted", "unknown"}));
        for (const auto *key : {"portal_remote", "effective", "once", "running", "admin", "host_resources"})
            need(str(m[key]) == "not_checked");

        if (out.integrity != "verified") {
            need(out.status == "incomplete" && out.trust == "unknown" && !out.auditError
                && !out.recipientScheme && !m["scopes"].isValid() && out.requiredSummary == "unknown");
            return out;
        }
        need(out.recipientScheme && oneOf(*out.recipientScheme, {"legacy", "profile-v2", "none"}));
        const bool known = !out.auditError;
        if (known) {
            need(out.status == "observed" && out.trust != "unknown");
            // Unsigned registry revisions can have unsigned-allowed, a
            // required signature or revoked trust, never a trusted key.
            need(!(out.active.publisher.isEmpty() && oneOf(out.trust, {"trusted", "untrusted"}))
                && !(!out.active.publisher.isEmpty() && oneOf(out.trust, {"unsigned_allowed", "signature_required"})));
        } else {
            need(out.status == "incomplete" && out.trust == "unknown" && out.requiredSummary == "unknown"
                && oneOf(*out.auditError, {"audit_state_busy", "audit_state_changed", "audit_state_invalid", "audit_state_unavailable"}));
        }

        out.scopes.emplace();
        QString last;
        bool hasRequired = false, denied = false, pending = false;
        bool legacy = false, grouped = false, hasProfileDocument = false;
        bool hasX11 = false, hasWayland = false, requiredX11 = false, requiredNetwork = false;
        bool hasSerial = false;
        int requiredDevices = 0, optionalDevices = 0;
        auto namedDevice = [](const QString &scope) {
            if (!scope.startsWith("device=") || scope == "device=dri")
                return false;
            const auto name = scope.mid(7);
            if (name.isEmpty() || name.size() > 64)
                return false;
            for (const auto ch : name)
                if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
                    || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_'))
                    return false;
            return true;
        };
        for (const auto &value : array(m["scopes"], maxManagedScopes)) {
            const auto r = fields(value,
                {"scope", "kind", "saved_state", "saved_state_source", "selector_type",
                 "device_mode", "selected_path_count", "portal_remote"});
            ManagedPermissionRow row{str(r["scope"]), str(r["kind"]), str(r["saved_state"]),
                str(r["saved_state_source"]), nullableString(r["selector_type"]),
                nullableString(r["device_mode"]), nullableString(r["portal_remote"]), {}};
            if (r["selected_path_count"].isValid())
                row.selectedPathCount = number(r["selected_path_count"]);
            const bool named = namedDevice(row.scope), dri = row.scope == "device=dri";
            const bool document = oneOf(row.scope, {"documents", "document-folders", "documents-write", "document-folders-write"});
            const bool required = row.kind == "required", old = row.kind == "legacy";
            need(row.scope > last && (builtinScope(row.scope) || named)
                && oneOf(row.kind, {"required", "optional", "legacy"}));
            last = row.scope;
            legacy |= old; grouped |= !old;
            need(!(legacy && grouped));
            if (old)
                need(oneOf(row.scope, {"network", "wayland", "device=dri", "audio", "documents", "notifications"}));
            if (required)
                need(requiredScope(row.scope) || named);
            if (row.scope == "document-folders-write")
                need(row.kind == "optional" && *out.recipientScheme == "profile-v2");
            if (document) {
                need(*out.recipientScheme != "none");
                need(row.savedStateSource == "local_marker" && row.portalRemote == QString("not_checked"));
                hasProfileDocument |= row.kind == "optional";
            } else {
                need(row.savedStateSource == "local_saved_decision" && !row.portalRemote);
            }

            if (dri) {
                need(row.selectorType == QString("dri") && !row.deviceMode && !row.selectedPathCount);
            } else if (!named) {
                need(!row.selectorType && !row.deviceMode && !row.selectedPathCount);
            } else {
                need(row.selectorType && oneOf(*row.selectorType, {"paths", "hardware", "serial"}));
                if (row.selectorType == QString("serial"))
                    need(row.kind == "optional");
                if (!known) {
                    need(!row.deviceMode && !row.selectedPathCount);
                } else {
                    need(row.deviceMode && row.selectedPathCount
                        && oneOf(*row.deviceMode, {"none", "all_matching", "selected_paths"}));
                    const bool selected = *row.deviceMode == "selected_paths";
                    if (row.selectorType == QString("serial"))
                        need(*row.deviceMode != "all_matching" && *row.selectedPathCount <= 16);
                    need(selected ? (*row.selectedPathCount >= 1 && *row.selectedPathCount <= 256)
                                  : *row.selectedPathCount == 0);
                    need((row.savedState == "granted") == (*row.deviceMode != "none"));
                }
            }

            if (!old) {
                hasX11 |= row.scope == "x11";
                hasWayland |= row.scope == "wayland";
                requiredX11 |= required && row.scope == "x11";
                requiredNetwork |= required && row.scope == "network";
                hasSerial |= row.selectorType == QString("serial");
                if (named || dri) {
                    if (required) need(++requiredDevices <= 32);
                    else need(++optionalDevices <= 32);
                }
            }
            if (known) {
                need(required ? oneOf(row.savedState, {"granted", "undecided", "denied", "retry_pending"})
                              : oneOf(row.savedState, {"granted", "not_granted"}));
            } else {
                need(row.savedState == "unknown");
            }
            if (required) {
                hasRequired = true;
                denied |= row.savedState == "denied";
                pending |= oneOf(row.savedState, {"undecided", "retry_pending"});
            }
            out.scopes->append(row);
        }
        // Verified grouped declarations must obey the same manifest-wide
        // conflicts as the core: X11 and Wayland exclude one another;
        // required X11 excludes required network; typed serial must be the
        // sole active device declaration and optional. DRI=false is absent
        // from this report and does not count. These checks are independent
        // of whether local saved decisions were observable.
        if (grouped) {
            need(!(hasX11 && hasWayland) && !(requiredX11 && requiredNetwork));
            if (hasSerial)
                need(requiredDevices == 0 && optionalDevices == 1);
        }
        if (*out.recipientScheme == "profile-v2")
            need(grouped && !legacy && hasProfileDocument);
        else if (*out.recipientScheme == "none")
            need(!legacy);
        if (known)
            need(out.requiredSummary == (!hasRequired ? "no_required_scopes" : denied ? "explicit_local_denial"
                : pending ? "pending_local_consent" : "all_required_locally_saved"));
        return out;
    } catch (const Invalid &) { return {}; }
}

bool managedRequiredRevokeScope(const QString &scope) {
    return requiredScope(scope);
}

namespace {
void managedRequiredAuthority(const QVariantMap &m, const char *operation,
                              const QString &expectedId, const Revision &expectedActive,
                              const QString &expectedScope) {
    need(validId(expectedId) && isSha(expectedActive.digest)
        && (expectedActive.publisher.isEmpty() || isSha(expectedActive.publisher))
        && managedRequiredRevokeScope(expectedScope));
    const Revision active{sha(m["active_digest"]),
        nullableSha(m["registered_publisher"]).value_or(QString())};
    need(number(m["schema"]) == 1 && str(m["operation"]) == QLatin1String(operation)
        && idAfter(m["id"], {}) == expectedId && active == expectedActive
        && str(m["scope"]) == expectedScope && str(m["kind"]) == "required");
}
std::optional<QString> managedRequiredReason(const QVariant &v) {
    if (!v.isValid())
        return {};
    const auto value = str(v);
    need(oneOf(value, {"unsupported_scope", "profile_missing", "choices_unavailable",
        "choices_busy", "state_not_granted", "state_unavailable", "authority_changed",
        "active_changed", "token_mismatch", "revision_unconfirmed", "tombstone_unconfirmed",
        "grant_unconfirmed", "durability_unconfirmed", "registry_unavailable",
        "object_unavailable", "verification_failed", "identity_mismatch"}));
    return value;
}
QString managedRequiredStep(const QVariant &v) {
    const auto value = str(v);
    need(oneOf(value, {"confirmed", "unconfirmed", "not_attempted"}));
    return value;
}
std::optional<QString> managedRequiredDecision(const QVariant &v, const char *known) {
    if (!v.isValid())
        return {};
    const auto value = str(v);
    need(value == QLatin1String(known));
    return value;
}
} // namespace

std::optional<ManagedRequiredReview> managedRequiredReview(
    const QByteArray &wire, const QString &expectedId, const Revision &expectedActive,
    const QString &expectedScope, int exitCode)
{
    try {
        const auto m = fields(Reader(wire, managedRequiredActionLimit, 16).read(),
            {"schema", "operation", "id", "active_digest", "registered_publisher", "scope", "kind",
             "status", "saved_state", "state_sha256", "reason_code"});
        managedRequiredAuthority(m, "app_permission_review", expectedId, expectedActive, expectedScope);
        ManagedRequiredReview out{str(m["status"]), str(m["saved_state"]),
            nullableSha(m["state_sha256"]), managedRequiredReason(m["reason_code"])};
        if (out.status == "reviewed") {
            need(exitCode == 0 && out.savedState == "granted" && out.stateSha && !out.reason);
        } else {
            need(!out.stateSha && out.reason);
            if (out.status == "not_revocable") {
                need(exitCode == 0 && ((*out.reason == "profile_missing" && out.savedState == "undecided")
                    || (*out.reason == "state_not_granted"
                        && oneOf(out.savedState, {"denied", "undecided", "retry_pending"}))));
            } else if (out.status == "blocked") {
                need(exitCode == 1 && out.savedState == "unknown"
                    && oneOf(*out.reason, {"unsupported_scope", "choices_unavailable", "choices_busy",
                                           "active_changed", "identity_mismatch"}));
            } else {
                need(out.status == "unknown" && exitCode == 1 && out.savedState == "unknown"
                    && oneOf(*out.reason, {"state_unavailable", "authority_changed",
                        "registry_unavailable", "object_unavailable", "verification_failed"}));
            }
        }
        return out;
    } catch (const Invalid &) { return {}; }
}

std::optional<ManagedRequiredReceipt> managedRequiredReceipt(
    const QByteArray &wire, const QString &expectedId, const Revision &expectedActive,
    const QString &expectedScope, int exitCode)
{
    try {
        const auto m = fields(Reader(wire, managedRequiredActionLimit, 16).read(),
            {"schema", "operation", "id", "active_digest", "registered_publisher", "scope", "kind",
             "status", "before", "after", "mutation_attempted", "steps", "reason_code"});
        managedRequiredAuthority(m, "app_permission_revoke", expectedId, expectedActive, expectedScope);
        const auto steps = fields(m["steps"], {"revision", "denial", "retry_removal", "grant_removal"});
        ManagedRequiredReceipt out{str(m["status"]), managedRequiredDecision(m["before"], "granted"),
            managedRequiredDecision(m["after"], "denied"), boolean(m["mutation_attempted"]),
            managedRequiredStep(steps["revision"]), managedRequiredStep(steps["denial"]),
            managedRequiredStep(steps["retry_removal"]), managedRequiredStep(steps["grant_removal"]),
            managedRequiredReason(m["reason_code"])};
        // This action reviews only a genuine granted state with an absent
        // retry marker; it never removes a retry or acts on other states.
        need(out.retryRemoval == "not_attempted");
        if (out.status == "complete") {
            need(exitCode == 0 && out.attempted && out.before && out.after && !out.reason
                && out.revision == "confirmed" && out.denial == "confirmed" && out.grantRemoval == "confirmed");
            return out;
        }
        need(!out.after && out.reason);
        if (!out.attempted) {
            need(exitCode == 1 && !out.before && out.revision == "not_attempted"
                && out.denial == "not_attempted" && out.grantRemoval == "not_attempted"
                && oneOf(out.status, {"stale", "blocked", "unknown"}));
            // The exact per-status reasons are checked before a result may
            // be presented as a non-attempt. No arbitrary reason text.
            if (out.status == "stale")
                need(oneOf(*out.reason, {"active_changed", "token_mismatch", "state_not_granted", "profile_missing", "authority_changed"}));
            else if (out.status == "blocked")
                need(oneOf(*out.reason, {"unsupported_scope", "choices_unavailable", "choices_busy", "identity_mismatch"}));
            else
                need(oneOf(*out.reason, {"state_unavailable", "authority_changed",
                    "registry_unavailable", "object_unavailable", "verification_failed"}));
            return out;
        }
        need(exitCode == 2 && out.before && out.revision != "not_attempted"
            && oneOf(out.status, {"partial", "unknown"}));
        int confirmed = 0;
        bool stopped = false;
        for (const auto &step : {out.revision, out.denial, out.grantRemoval}) {
            if (step == "confirmed") {
                need(!stopped);
                ++confirmed;
            } else {
                // At most the next ordered step can be unconfirmed; later
                // steps are not attempted. Never accept a hole in the prefix.
                if (step == "unconfirmed")
                    need(!stopped);
                stopped = true;
            }
        }
        need(confirmed < 3 && (out.status == "partial") == (confirmed > 0)
            && oneOf(*out.reason, {"authority_changed", "active_changed", "revision_unconfirmed",
                "tombstone_unconfirmed", "grant_unconfirmed", "durability_unconfirmed"}));
        if (*out.reason == "revision_unconfirmed") need(out.revision == "unconfirmed");
        if (*out.reason == "tombstone_unconfirmed") need(out.denial == "unconfirmed");
        if (*out.reason == "grant_unconfirmed") need(out.grantRemoval == "unconfirmed");
        if (*out.reason == "durability_unconfirmed")
            need(out.revision == "unconfirmed" || out.denial == "unconfirmed" || out.grantRemoval == "unconfirmed");
        return out;
    } catch (const Invalid &) { return {}; }
}

std::optional<Plan> plan(const QByteArray &wire) {
    try {
        const auto m = fields(Reader(wire, planLimit).read(), {"schema","kit_sha256","policy_sha256","actions","staging_bytes_upper_bound"});
        need(number(m["schema"]) == 1);
        Plan out{sha(m["kit_sha256"]), sha(m["policy_sha256"]), {}, {}};
        std::optional<quint64> total = 0;
        QString last;
        for (const auto &v : array(m["actions"], maxActions)) {
            const auto a = fields(v, {"id","action","rollback","before","after","package_bytes"});
            Action act{idAfter(a["id"], last), str(a["action"]), str(a["rollback"]), {}, entry(a["after"]), number(a["package_bytes"])};
            need(act.packageBytes > 0);
            if (a["before"].isValid()) act.before = entry(a["before"]);
            if (act.action == "install") {
                need(!act.before && !act.after.previous && act.rollback == "not_applicable");
            } else if (act.action == "noop") {
                need(act.before && *act.before == act.after && act.rollback == "not_applicable");
            } else {
                need(act.action == "update" && act.before && act.after.previous &&
                     *act.after.previous == act.before->active && oneOf(act.rollback, {"eligible","policy_denied"}));
            }
            if (act.action != "noop" && total) {
                if (act.packageBytes > std::numeric_limits<quint64>::max() - *total) total.reset();
                else *total += act.packageBytes;
            }
            last = act.id; out.actions.append(act);
        }
        need(!out.actions.isEmpty());
        if (m["staging_bytes_upper_bound"].isValid()) out.stagingBytes = number(m["staging_bytes_upper_bound"]);
        need(out.stagingBytes == total);
        return out;
    } catch (const Invalid &) { return {}; }
}
} // namespace Ops
