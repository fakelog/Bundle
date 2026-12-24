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
QString idAfter(const QVariant &v, const QString &last) {
    auto s = str(v);
    need(!s.isEmpty() && s.size() <= 255 && s > last);
    bool segment = false;
    for (QChar c : s) {
        if (c == '.') { need(segment); segment = false; continue; }
        need((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
             (c >= '0' && c <= '9') || c == '-');
        segment = true;
    }
    need(segment);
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
        && oneOf(scope, {"documents", "document-folders", "documents-write"}));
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
        for (const auto &v : array(scopes, 15)) {
            auto s = str(v);
            need(s > last && oneOf(s, {"audio","cups","desktop-settings","device=custom","device=dri","document-folders","documents","documents-write","network","notifications","pcsc","regional-settings","user-fonts","wayland","x11"}));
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
