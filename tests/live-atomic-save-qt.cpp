// Test payload, not a dependency of Bundle. Exercise Qt's real editor save path
// on the one verified SaveFile result; never fall back to overwriting in place.
#include <QByteArray>
#include <QFile>
#include <QFileInfo>
#include <QSaveFile>
#include <QtGlobal>

#include <iostream>
#include <string>

static bool equals(const QString &path, const QByteArray &expected)
{
    QFile file(path);
    return file.open(QIODevice::ReadOnly)
        && file.read(expected.size() + 1) == expected && file.atEnd()
        && file.error() == QFileDevice::NoError;
}

static int fail(const char *message)
{
    std::cerr << "QSaveFile fixture: " << message << '\n';
    return 1;
}

int main(int argc, char **argv)
{
    if (argc == 2 && std::string(argv[1]) == "--version") {
        std::cout << "Qt headers " << QT_VERSION_STR << ", runtime " << qVersion() << '\n';
        return 0;
    }
    if (argc != 4)
        return fail("expected cancel|commit, selected path, synthetic guard");
    const std::string mode(argv[1]);
    const QString target = QFile::decodeName(argv[2]);
    const std::string guard(argv[3]);
    const QFileInfo info(target);
    if ((mode != "cancel" && mode != "commit") || guard.size() != 48
        || guard.find_first_not_of("0123456789abcdef") != std::string::npos
        || !info.isAbsolute() || !info.isFile() || info.isSymLink()
        || info.fileName() != QStringLiteral("existing.txt"))
        return fail("unexpected phase, guard or target");
    const QByteArray prefix(argv[3]);
    const QByteArray before = prefix + ":existing.txt\n";
    const QByteArray after = prefix + ":edited\n";
    if (!equals(target, before))
        return fail("synthetic starting bytes do not match");

    QSaveFile save(target);
    save.setDirectWriteFallback(false);
    if (save.directWriteFallback() || !save.open(QIODevice::WriteOnly))
        return fail("failed to open private staging file (fallback disabled)");
    if (save.write(after) != after.size() || !save.flush() || !equals(target, before))
        return fail("staging failed or visible original changed");

    // Parent and independent host observer inspect the original before
    // allowing the cancel/commit. EOF or a malformed command never commits.
    std::cout << "STAGED" << std::endl;
    std::string command;
    if (!std::getline(std::cin, command) || command != "finish") {
        save.cancelWriting();
        return fail("no confirmed host inspection");
    }
    if (mode == "cancel") {
        save.cancelWriting();
        if (save.commit() || !equals(target, before))
            return fail("cancel did not preserve original bytes");
    } else if (!save.commit() || !equals(target, after)) {
        return fail("commit or reopening the same granted path failed");
    }
    std::cout << "VERIFIED " << mode << std::endl;
    return 0;
}
