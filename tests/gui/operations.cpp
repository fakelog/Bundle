#include "operations.h"
#include "ops_json.h"

#include <QApplication>
#include <QCheckBox>
#include <QCryptographicHash>
#include <QDir>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QFile>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QProcess>
#include <QTest>
#include <cstdio>
#include <memory>
#include <stdexcept>

namespace {
void check(bool ok, const char *why) { if (!ok) throw std::runtime_error(why); }
const QByteArray d(64,'a'), p(64,'b'), old(64,'c');
const QByteArray absent = R"({"schema":1,"scope":"user","verified":false,"registry":"absent","apps":[]})";
QByteArray rev(QByteArray dig = d) {
    return "{\"digest\":\"" + dig + "\",\"publisher\":\"" + p + "\"}";
}
QByteArray ent(QByteArray a = d, QByteArray b = {}) {
    return "{\"active\":" + rev(a) + ",\"previous\":" + (b.isEmpty() ? "null" : rev(b)) + "}";
}
QByteArray action(QByteArray id, QByteArray name, QByteArray before, QByteArray after,
                  QByteArray rollback = "not_applicable", QByteArray size = "13") {
    return "{\"id\":\"" + id + "\",\"action\":\"" + name + "\",\"before\":" + before + ",\"after\":" + after +
        ",\"rollback\":\"" + rollback + "\",\"package_bytes\":" + size + "}";
}
QByteArray wire(QByteArray actions, QByteArray size = "13") {
    return "{\"schema\":1,\"kit_sha256\":\"" + d + "\",\"policy_sha256\":\"" + p + "\",\"actions\":[" +
        actions + "],\"staging_bytes_upper_bound\":" + size + "}\n";
}
QByteArray sample() { return wire(action("A","install","null",ent())); }
QByteArray hash(const QByteArray &s) { return QCryptographicHash::hash(s,QCryptographicHash::Sha256).toHex(); }
void validators() {
    auto inv = [](const QByteArray &b, bool verify = false) { return bool(Ops::inventory(b,verify)); };
    auto pl = [](const QByteArray &b) { return bool(Ops::plan(b)); };
    check(inv(absent) && inv(QByteArray(absent).replace("absent","ok")), "valid inventory");
    for (auto b : {QByteArray(absent).replace("\"schema\":1","\"schema\":2"),
                   QByteArray(absent).replace("\"schema\":1","\"schema\":true"),
                   QByteArray(absent).replace("\"schema\":1","\"schema\":1.0"),
                   QByteArray(absent).replace("\"schema\":1","\"schema\":1e0"),
                   QByteArray(absent).replace("\"schema\":1","\"schema\":1,\"schema\":1"),
                   QByteArray(absent).replace("\"scope\"",R"("\u0073cope")"),
                   QByteArray(absent).replace("\"scope\"","\"unknown\""),
                   QByteArray(absent).replace("false","null"), QByteArray(absent).replace("absent","invalid"),
                   QByteArray(absent).replace("[]","{}"), absent+QByteArray(1,'\0'), absent+"x",
                   QByteArray(Ops::inventoryLimit+1,' ')+absent})
        check(!inv(b),"invalid inventory accepted");
    check(!inv(absent,true), "verification request ignored");
    QByteArray rec = "{\"digest\":\""+d+"\",\"publisher_fingerprint\":\""+p+
        "\",\"integrity\":\"ok\",\"trust\":\"trusted\",\"requested_scopes\":[\"audio\",\"device=custom\"]}";
    auto app = [&](QByteArray id,QByteArray a, QByteArray previous = "null") {
        return "{\"id\":\""+id+"\",\"active\":"+a+",\"previous\":"+previous+"}";
    };
    auto records = [&](QByteArray rows) { return QByteArray(absent).replace("absent","ok").replace("false","true").replace("[]","["+rows+"]"); };
    auto a = app("A",rec,QByteArray(rec).replace(d,old));
    check(inv(records(a),true), "verified two-slot records");
    for (auto row : {a+","+a, app("A.",rec), app("B",rec)+","+app("A",rec), app("A",rec,rec),
                     app("A",rec,QByteArray(rec).replace(d,old).replace(p,d)),
                     app("A",QByteArray(rec).replace("audio","zzz")), app("A",QByteArray(rec).replace("device=custom","audio")),
                     app("A",QByteArray(rec).replace("\"trusted\"","\"unsigned_allowed\"")),
                     app("A",QByteArray(rec).replace("\"ok\"","\"missing\"")),
                     app("A",QByteArray(rec).replace("\"trust\":","\"trust\":\"trusted\",\"trust\":"))})
        check(!inv(records(row),true), "inconsistent inventory accepted");
    const auto inst = action("A","install","null",ent()), nop = action("B","noop",ent(),ent());
    const auto upd = action("B","update",ent(old),ent(d,old),"eligible");
    check(pl(wire(inst)) && pl(wire(nop,"0")) && pl(wire(upd)) && pl(wire(QByteArray(upd).replace("eligible","policy_denied"))),"valid actions");
    check(pl(wire(inst+","+nop)),"noop staging counted");
    QByteArray max = "18446744073709551615";
    auto big = action("A","install","null",ent(),"not_applicable",max);
    check(pl(wire(big,max)) && pl(wire(big+","+upd,"null")), "exact u64/overflow");
    for (auto b : {wire("","0"),wire(inst,"null"),wire(inst,"12"),wire(inst+","+inst,"26"),
                   wire(nop+","+inst),wire(action("A","install",ent(),ent())),
                   wire(action("A","install","null",ent(d,old))),
                   wire(action("A","update",ent(old),ent(),"eligible")),
                   wire(action("A","update",ent(old),ent(d,old),"not_applicable")),
                   wire(action("A","noop",ent(d,old),ent(),"not_applicable"),"0"),
                   wire(action("A","noop",ent(),ent(),"eligible"),"0"),
                   wire(QByteArray(inst).replace("\"previous\":null","\"unexpected\":null")),
                   wire(QByteArray(inst).replace("\"publisher\":","\"publisher\":\""+d+"\",\"publisher\":")),
                   wire(QByteArray(inst).replace("13","13e0")),wire(QByteArray(inst).replace("13","-13")),
                   wire(QByteArray(inst).replace("13","\"13\"")),wire(QByteArray(inst).replace("13","013")),
                   wire(big,max+"0"),wire(QByteArray(inst).replace(d,QByteArray(64,'A'))),sample()+QByteArray(Ops::planLimit,' ')})
        check(!pl(b),"invalid plan accepted");
    auto many = [&app,&rec](int n) {
        QByteArray out;
        for (int i=0; i<n; ++i) { if(i) out+=','; out += app(QByteArray::number(10000+i),rec); }
        return out;
    };
    check(inv(records(many(4096)),true) && !inv(records(many(4097)),true), "inventory row cap");
    QByteArray actions;
    for (int i=0; i<129; ++i) {
        if(i) actions+=',';
        actions+=action(QByteArray::number(1000+i),"install","null",ent());
        if (i==127) check(pl(wire(actions,"1664")), "128 action cap");
    }
    check(!pl(wire(actions,"1677")), "129 actions accepted");
}

// Deterministic test sibling. The production path is not injectable. The shell
// harness copies this executable under the name "bundle" only in the fake pair.
int simulate(int argc, char **argv) {
    QStringList a;
    for (int i=1;i<argc;++i) a << QString::fromLocal8Bit(argv[i]);
    const bool verified = a == QStringList{"ops","inventory","--json","--verify"};
    const bool list = verified || a == QStringList{"ops","inventory","--json"};
    const bool plan = a == QStringList{"ops","deploy","plan","/Пример комплекта","--policy","/Политика 1","--json"};
    if ((!list && !plan) || QFileInfo(QString::fromLocal8Bit(argv[0])).absolutePath() != QDir::currentPath()) return 57;
    auto mode = qgetenv("OPS_TEST_CASE");
    QByteArray buf = list ? absent : sample();
    if (mode=="scratch") {
        const auto parent = qEnvironmentVariable("OPS_TEST_TMP_PARENT");
        const auto child = qEnvironmentVariable("TMPDIR");
        if (parent.isEmpty() || QFileInfo(child).absolutePath() != parent) return 59;
        QFile f(QDir(child).filePath("unfinished-verifier-input"));
        if (!f.open(QIODevice::WriteOnly) || f.write("fixture") != 7) return 60;
        f.close(); QThread::msleep(10000);
    }
    if (verified && mode=="untrusted") {
        const QByteArray rec = "{\"digest\":\""+d+"\",\"publisher_fingerprint\":\""+p+
            "\",\"integrity\":\"ok\",\"trust\":\"untrusted\",\"requested_scopes\":[\"network\"]}";
        buf.replace("false","true").replace("absent","ok").replace("[]","[{\"id\":\"A\",\"active\":"+rec+",\"previous\":null}]");
    }
    if(mode=="slow") QThread::msleep(1400);
    if(mode=="bad") buf = R"({"schema":1,"schema":1})";
    if(mode=="stderr" || mode=="fail") {
        std::fputs("/private/fixture-name\n",stderr);
        if(mode=="fail") { std::fwrite(absent.data(),1,absent.size(),stdout); return 1; }
        QByteArray err(65537,'x'); std::fwrite(err.data(),1,err.size(),stderr);
    }
    if(mode=="large") buf = QByteArray(list?Ops::inventoryLimit+1:Ops::planLimit+1,'x');
    if(mode=="empty") buf.replace("absent","ok");
    std::fwrite(buf.data(),1,buf.size(),stdout);
    return 0;
}
struct Ui {
    std::unique_ptr<QWidget> win;
    template<class T> T *get(const char *name) {
        auto *w = win->findChild<T *>(name); check(w!=nullptr,"missing control"); return w;
    }
    explicit Ui(int timeout = 60000) : win(createOperations(timeout)) { win->show(); QApplication::processEvents(); }
    void click(const char *id) { get<QPushButton>(id)->click(); }
    void set(const char *id, const QString &v) { get<QLineEdit>(id)->setText(v); }
    QString status() { return get<QLabel>("opsStatus")->text(); }
    QString detail() { return get<QPlainTextEdit>("detail")->toPlainText(); }
    void wait() {
        QElapsedTimer t; t.start();
        while(!get<QPushButton>("inventory")->isEnabled() && t.elapsed()<12000) QTest::qWait(10);
        check(get<QPushButton>("inventory")->isEnabled(),"job not reaped");
        check(!status().contains("/private/"),"stderr disclosed");
    }
    void expect(const QString &v) { if (!status().contains(v)) throw std::runtime_error(("unexpected status: " + status()).toStdString()); }
    void inputs(const QString &k,const QString &p,const QString &s) { set("kit",k); set("policy",p); set("expectedSha",s); }
};
void simulatedUi() {
    Ui ui;
    auto run = [&](const char *mode,const char *button) { qputenv("OPS_TEST_CASE",mode); ui.click(button); ui.wait(); };
    ui.click("reviewPlan"); ui.expect("Нужны"); ui.inputs("/Пример комплекта","/Политика 1",hash(sample()));
    run("valid","reviewPlan"); ui.expect("SHA-256 совпал"); check(ui.detail().contains(d),"plan details missing");
    ui.set("expectedSha",hash(sample().chopped(1))); check(ui.detail().isEmpty(),"stale plan after edit");
    run("valid","reviewPlan"); ui.expect("не совпал"); check(ui.detail().isEmpty(),"mismatched details shown");
    ui.set("expectedSha",hash(R"({"schema":1,"schema":1})"));
    run("bad","reviewPlan"); ui.expect("неподдерживаемый");
    ui.set("expectedSha",hash(sample())); run("bad","reviewPlan"); ui.expect("не совпал"); // hash before structure
    run("valid","inventory"); ui.expect("отсутствует");
    run("empty","inventory"); ui.expect("существует и пуст");
    run("bad","inventory"); ui.expect("неподдерживаемый");
    run("fail","inventory"); ui.expect("Ошибка чтения"); check(ui.detail().isEmpty(),"nonzero exit rendered");
    run("stderr","inventory"); ui.expect("предел"); run("large","inventory"); ui.expect("предел");
    run("large","reviewPlan"); ui.expect("предел");
    { Ui shortDeadline(500); qputenv("OPS_TEST_CASE","slow"); shortDeadline.click("inventory");
      shortDeadline.wait(); shortDeadline.expect("истекло"); }
    qputenv("OPS_TEST_CASE","slow"); ui.click("inventory"); check(!ui.get<QPushButton>("reviewPlan")->isEnabled(),"parallel job enabled");
    ui.click("cancel"); ui.wait(); ui.expect("отменено");
    ui.click("inventory"); ui.set("kit","/changed"); ui.wait(); ui.expect("изменены");
    run("valid","inventory"); ui.expect("отсутствует"); // old result cannot replace it
    ui.get<QCheckBox>("verify")->setChecked(true);
    run("untrusted","inventory"); check(ui.detail().contains("Локальное доверие: untrusted"),"local untrusted not shown");
    auto tmpParent = qEnvironmentVariable("OPS_TEST_TMP_PARENT");
    auto scratchDirs = [&] { return QDir(tmpParent).entryList(QDir::Dirs|QDir::NoDotAndDotDot); };
    check(!tmpParent.isEmpty() && scratchDirs().isEmpty(),"scratch not initially empty");
    qputenv("OPS_TEST_CASE","scratch"); ui.click("inventory");
    QElapsedTimer clock; clock.start(); bool scratchCreated=false;
    while (clock.elapsed()<4000 && !scratchCreated) {
        QTest::qWait(5);
        const auto dirs=scratchDirs();
        scratchCreated=dirs.size()==1 && QFileInfo::exists(QDir(tmpParent).filePath(dirs[0]+"/unfinished-verifier-input"));
    }
    check(scratchCreated,"verifier scratch was not private and separate");
    ui.click("cancel"); ui.wait(); ui.expect("отменено"); check(scratchDirs().isEmpty(),"interrupted scratch left behind");
    ui.get<QCheckBox>("verify")->setChecked(false);
    qputenv("OPS_TEST_CASE","slow"); ui.click("inventory");
    QTest::qWait(40); ui.win->close(); ui.wait();
    check(!ui.win->isVisible() && ui.detail().isEmpty(),"close did not cancel");
    for (auto *child : ui.win->findChildren<QProcess *>())
        check(child->state()==QProcess::NotRunning,"child not reaped on close");
}
void actualUi(const QStringList &a) {
    check(a.size()==8,"usage: operations-test real KIT POLICY SHA REGISTRY ACTION ID");
    const auto registry = a[5], action = a[6], id = a[7];
    Ui ui; ui.inputs(a[2],a[3],a[4]);
    ui.click("inventory"); ui.wait();
    if(registry=="absent") ui.expect("отсутствует");
    else if(registry=="broken") { ui.expect("Ошибка чтения"); check(ui.detail().isEmpty(),"broken registry not empty failure"); return; }
    else {
        ui.expect("не проверялись");
        check(ui.detail().contains(id) && ui.detail().count("unchecked") >= 2,"unchecked revision");
    }
    ui.get<QCheckBox>("verify")->setChecked(true); check(ui.detail().isEmpty(),"stale checked details");
    ui.click("inventory"); ui.wait(); ui.expect("Проверка запрошена");
    if(registry!="absent") {
        check(ui.detail().contains("Целостность: ok") && ui.detail().contains("Локальное доверие: trusted") &&
              ui.detail().contains("не выданные"),"verified record");
        if(registry=="two") check(ui.detail().count("Локальное доверие: trusted")==2,"previous record missing");
        if(registry=="missing") check(ui.detail().contains("Целостность: missing") &&
                                      ui.detail().contains("Локальное доверие: unchecked"), "missing previous record not shown");
    }
    if(action=="none") return;
    ui.click("reviewPlan"); ui.wait(); ui.expect("SHA-256 совпал");
    check(ui.detail().contains(id) && ui.detail().contains("Действие: " + action) &&
          ui.detail().contains("До:") && ui.detail().contains("После (план):") &&
          ui.status().contains(a[4]),"plan fields");
    ui.set("expectedSha",QString(64,'0')); check(ui.detail().isEmpty(), "old action visible");
    ui.click("reviewPlan"); ui.wait(); ui.expect("не совпал"); check(ui.detail().isEmpty(), "mismatch shown");
}
} // namespace
int main(int argc,char **argv) {
    if (QFileInfo(QString::fromLocal8Bit(argv[0])).fileName()=="bundle") return simulate(argc,argv);
    QApplication app(argc,argv);
    try {
        const auto a = app.arguments();
        if (a.value(1)=="synthetic") { validators(); simulatedUi(); }
        else if (a.value(1)=="warmup") { Ui ui; }
        else if (a.value(1)=="missing-cli") { Ui ui; ui.click("inventory"); ui.wait(); ui.expect("Не удалось"); }
        else actualUi(a);
        return 0;
    } catch (const std::exception &e) { std::fprintf(stderr,"operations-test: %s\n",e.what()); return 1; }
}
