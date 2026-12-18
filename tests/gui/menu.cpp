#include <QCoreApplication>
#include <KServiceGroup>
#include <KService>
#include <cstdio>

bool listed(KServiceGroup *group, const QString &id) {
    if (!group || !group->isValid()) return false;
    for (const auto &entry : group->entries(true,true)) {
        if (entry->isType(KST_KService)) {
            const auto service=static_cast<KService *>(entry.data());
            if (service->storageId()==id) return true;
        } else if (entry->isType(KST_KServiceGroup)) {
            if (listed(static_cast<KServiceGroup *>(entry.data()),id)) return true;
        }
    }
    return false;
}

int main(int argc,char **argv) {
    QCoreApplication app(argc,argv);
    auto root=KServiceGroup::root();
    return argc==2 && listed(root.data(),QString::fromUtf8(argv[1])) ? 0:1;
}
