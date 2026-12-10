#include "AdvancedDialog.h"
#include "HelpDialog.h"
#include "BatchWindow.h"
#include "EngineClient.h"
#include "ExternalLinks.h"
#include "MainWindow.h"
#include "ResultWidget.h"

#include <QAction>
#include <QAbstractItemView>
#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QItemSelection>
#include <QItemSelectionModel>
#include <QKeySequence>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QHeaderView>
#include <QPushButton>
#include <QPointer>
#include <QProcessEnvironment>
#include <QScopeGuard>
#include <QSettings>
#include <QStatusBar>
#include <QTableWidget>
#include <QTabWidget>
#include <QTextBrowser>
#include <QTemporaryDir>
#include <QTimer>
#include <QTreeWidget>
#include <QtTest>

#include <iostream>

namespace {
class TestEngine
{
public:
    explicit TestEngine(const QByteArray &mode = "echo")
        : m_previousEngine(qgetenv("WHODIS_GUI_ENGINE"))
    {
        const QString path = QDir::current().relativeFilePath(QCoreApplication::applicationFilePath());
        qputenv("WHODIS_GUI_ENGINE", QFile::encodeName(path));
        qputenv("WHODIS_TEST_ENGINE_MODE", mode);
    }

    ~TestEngine()
    {
        if (m_previousEngine.isNull())
            qunsetenv("WHODIS_GUI_ENGINE");
        else
            qputenv("WHODIS_GUI_ENGINE", m_previousEngine);
        qunsetenv("WHODIS_TEST_ENGINE_MODE");
    }

private:
    QByteArray m_previousEngine;
};

int runTestEngine(const QByteArray &mode)
{
    std::string line;
    while (std::getline(std::cin, line)) {
        const QJsonObject request = QJsonDocument::fromJson(QByteArray::fromStdString(line)).object();
        const QJsonValue method = request.value(QStringLiteral("method"));
        QJsonObject reply{{QStringLiteral("jsonrpc"), QStringLiteral("2.0")}};
        if (method == QStringLiteral("hello")) {
            if (mode == "silent")
                continue;
            reply.insert(QStringLiteral("id"), request.value(QStringLiteral("id")));
            reply.insert(QStringLiteral("result"), QJsonObject{{QStringLiteral("protocol_version"), 5}});
        } else if (method == QStringLiteral("invalid")) {
            if (mode == "oversized") {
                const QByteArray chunk(64 * 1024, 'x');
                for (int i = 0; i <= 1024; ++i)
                    std::cout.write(chunk.constData(), chunk.size());
                std::cout.flush();
            } else {
                std::cout << "{invalid json}\n" << std::flush;
            }
            continue;
        } else {
            reply.insert(QStringLiteral("method"), QStringLiteral("progress"));
            reply.insert(QStringLiteral("params"), request);
        }
        std::cout << QJsonDocument(reply).toJson(QJsonDocument::Compact).constData() << '\n' << std::flush;
    }
    return 0;
}

QString requestId(const QSignalSpy &requests, qsizetype index)
{
    return requests.at(index).at(0).toJsonObject().value(QStringLiteral("id")).toString();
}

QJsonObject requestParams(const QSignalSpy &requests, qsizetype index)
{
    return requests.at(index).at(0).toJsonObject().value(QStringLiteral("params")).toObject();
}

QJsonObject parsedTarget(const QString &input, const QString &kind)
{
    return {{QStringLiteral("input"), input}, {QStringLiteral("normalized"), input},
            {QStringLiteral("subject"), QJsonObject{{QStringLiteral("kind"), kind}}}};
}

QJsonObject batchItem(const QString &input, const QString &error = {})
{
    QJsonObject report{{QStringLiteral("target"), input}};
    if (!error.isEmpty())
        report.insert(QStringLiteral("errors"), QJsonArray{QJsonObject{{QStringLiteral("message"), error}}});
    return {{QStringLiteral("input"), input}, {QStringLiteral("report"), report}};
}

void finishRun(EngineClient *engine, const QString &id, const QJsonArray &items, const QString &token)
{
    emit engine->responseReceived(id, QStringLiteral("run"),
                                  QJsonObject{{QStringLiteral("token"), token}, {QStringLiteral("items"), items}});
}

void selectExportPath(QWidget *window, const char *slot, const QString &path)
{
    const bool disabled = QCoreApplication::testAttribute(Qt::AA_DontUseNativeDialogs);
    QCoreApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
    const auto restore = qScopeGuard([disabled] {
        QCoreApplication::setAttribute(Qt::AA_DontUseNativeDialogs, disabled);
    });
    QTimer::singleShot(0, window, [window, path] {
        auto *dialog = window->findChild<QFileDialog *>();
        QVERIFY(dialog);
        dialog->selectFile(path);
        QVERIFY(QMetaObject::invokeMethod(dialog, "accept", Qt::DirectConnection));
    });
    QVERIFY(QMetaObject::invokeMethod(window, slot, Qt::DirectConnection));
}

void completeExportsOutOfOrder(QWidget *window, const char *slot, EngineClient *engine)
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString firstPath = dir.filePath(QStringLiteral("first.json"));
    const QString secondPath = dir.filePath(QStringLiteral("second.json"));
    QSignalSpy requests(engine, &EngineClient::progressReceived);
    selectExportPath(window, slot, firstPath);
    selectExportPath(window, slot, secondPath);
    QTRY_COMPARE(requests.size(), 2);

    emit engine->responseReceived(requestId(requests, 1), QStringLiteral("export"),
                                  QJsonObject{{QStringLiteral("content"), QStringLiteral("second")}});
    emit engine->responseReceived(requestId(requests, 0), QStringLiteral("export"),
                                  QJsonObject{{QStringLiteral("content"), QStringLiteral("first")}});
    QFile first(firstPath);
    QFile second(secondPath);
    QVERIFY(first.open(QIODevice::ReadOnly));
    QVERIFY(second.open(QIODevice::ReadOnly));
    QCOMPARE(first.readAll(), QByteArray("first"));
    QCOMPARE(second.readAll(), QByteArray("second"));
}
}

class ResultWidgetTest final : public QObject
{
    Q_OBJECT

private slots:
    void displaysTargetAndDNS();
    void exposesNativeCopyActions();
    void displaysSchemaV5WorkbenchTabs();
    void displaysInvestigationStackAndRelatedTabs();
    void serializesResearchLinkSelection();
    void wrapsAndRemembersAdjustableColumns();
    void deduplicatesEquivalentTimelineAndDNSRows();
    void showsResolverAgreementAndRawSource();
    void loadsAndSearchesOfflineHelp();
    void closingBatchLeavesMainWindowAlive();
    void stripsAppImagePathsFromExternalLinkEnvironment();
    void linkFailureClosesWithItsParent();
    void mainWindowRejectsStaleValidationAndBusyRelatedLookup();
    void batchUsesCurrentOptionsAndRefreshesSelectedReport();
    void batchFailureSettlesQueuedRows();
    void engineRejectsInvalidFrames_data();
    void engineRejectsInvalidFrames();
    void engineHandshakeTimesOut();
};

void ResultWidgetTest::exposesNativeCopyActions()
{
    MainWindow window;
    window.show();
    QAction *copySelection = window.findChild<QAction *>(QStringLiteral("copySelectionAction"));
    QAction *copyFullResult = window.findChild<QAction *>(QStringLiteral("copyFullResultAction"));
    QVERIFY(copySelection);
    QVERIFY(copyFullResult);
    QCOMPARE(copySelection->text(), QStringLiteral("&Copy Selection"));
    QCOMPARE(copySelection->shortcut(), QKeySequence(QKeySequence::Copy));
    QCOMPARE(copyFullResult->text(), QStringLiteral("Copy &Full Result"));
    QVERIFY(copyFullResult->shortcut().isEmpty());

    ResultWidget *result = window.findChild<ResultWidget *>();
    QVERIFY(result);
    const QJsonObject record{{QStringLiteral("type"), QStringLiteral("A")},
                             {QStringLiteral("name"), QStringLiteral("example.com")},
                             {QStringLiteral("ttl"), 300},
                             {QStringLiteral("value"), QStringLiteral("192.0.2.1")}};
    result->setItem({{QStringLiteral("input"), QStringLiteral("example.com")},
                     {QStringLiteral("result"), QJsonObject{
                          {QStringLiteral("query"), QJsonObject{{QStringLiteral("canonical"), QStringLiteral("example.com")}}},
                          {QStringLiteral("dns"), QJsonObject{{QStringLiteral("records"), QJsonArray{record}}}},
                      }}});
    result->showDNSTab();
    QTableWidget *dns = result->findChild<QTableWidget *>(QStringLiteral("dnsTable"));
    QVERIFY(dns);
    dns->selectionModel()->select(dns->model()->index(0, 3), QItemSelectionModel::ClearAndSelect);
    dns->setFocus();
    QCoreApplication::processEvents();
    QVERIFY(copySelection->isEnabled());
    QVERIFY(copyFullResult->isEnabled());
    copySelection->trigger();
    QCOMPARE(QApplication::clipboard()->text(), QStringLiteral("192.0.2.1"));

    bool contextCopyFound = false;
    QTimer::singleShot(0, this, [&contextCopyFound] {
        if (auto *menu = qobject_cast<QMenu *>(QApplication::activePopupWidget())) {
            for (QAction *action : menu->actions()) {
                if (action->text() == QStringLiteral("Copy")) {
                    contextCopyFound = true;
                    QTest::mouseClick(menu, Qt::LeftButton, Qt::NoModifier,
                                      menu->actionGeometry(action).center());
                    break;
                }
            }
        }
    });
    QApplication::clipboard()->clear();
    emit dns->customContextMenuRequested(dns->visualRect(dns->model()->index(0, 3)).center());
    QTRY_VERIFY(contextCopyFound);
    QCOMPARE(QApplication::clipboard()->text(), QStringLiteral("192.0.2.1"));
}

void ResultWidgetTest::stripsAppImagePathsFromExternalLinkEnvironment()
{
    QProcessEnvironment environment;
    environment.insert(QStringLiteral("APPDIR"), QStringLiteral("/tmp/Whodis.AppDir"));
    environment.insert(QStringLiteral("APPIMAGE"), QStringLiteral("/tmp/Whodis.AppImage"));
    environment.insert(QStringLiteral("ARGV0"), QStringLiteral("whodis-gui"));
    environment.insert(QStringLiteral("PATH"), QStringLiteral("/tmp/Whodis.AppDir/usr/bin:/opt/tools:/usr/bin"));
    environment.insert(QStringLiteral("LD_LIBRARY_PATH"),
                       QStringLiteral("/tmp/Whodis.AppDir/usr/lib:/opt/vendor/lib"));
    environment.insert(QStringLiteral("QT_PLUGIN_PATH"),
                       QStringLiteral("/tmp/Whodis.AppDir/usr/plugins"));
    environment.insert(QStringLiteral("XDG_DATA_DIRS"),
                       QStringLiteral("/tmp/Whodis.AppDir/usr/share:/usr/share"));
    environment.insert(QStringLiteral("GDK_PIXBUF_MODULE_FILE"),
                       QStringLiteral("/tmp/Whodis.AppDir/usr/lib/gdk-pixbuf/loaders.cache"));

    const QProcessEnvironment sanitized = ExternalLinks::sanitizedHostEnvironment(
        environment, QStringLiteral("/tmp/Whodis.AppDir"));
    QVERIFY(!sanitized.contains(QStringLiteral("APPDIR")));
    QVERIFY(!sanitized.contains(QStringLiteral("APPIMAGE")));
    QVERIFY(!sanitized.contains(QStringLiteral("ARGV0")));
    QCOMPARE(sanitized.value(QStringLiteral("PATH")), QStringLiteral("/opt/tools:/usr/bin"));
    QCOMPARE(sanitized.value(QStringLiteral("LD_LIBRARY_PATH")), QStringLiteral("/opt/vendor/lib"));
    QVERIFY(!sanitized.contains(QStringLiteral("QT_PLUGIN_PATH")));
    QCOMPARE(sanitized.value(QStringLiteral("XDG_DATA_DIRS")), QStringLiteral("/usr/share"));
    QVERIFY(!sanitized.contains(QStringLiteral("GDK_PIXBUF_MODULE_FILE")));
}

void ResultWidgetTest::loadsAndSearchesOfflineHelp()
{
    QSettings settings;
    settings.remove(QStringLiteral("help/topic"));
    HelpDialog dialog;
    QCOMPARE(dialog.topicCount(), 9);
    QCOMPARE(dialog.currentTitle(), QStringLiteral("Getting started"));
    dialog.setSearchText(QStringLiteral("telemetry"));
    QCoreApplication::processEvents();
    QCOMPARE(dialog.currentTitle(), QStringLiteral("Privacy and network safety"));
    const QTextBrowser *content = dialog.findChild<QTextBrowser *>(QStringLiteral("helpContent"));
    QVERIFY(content);
    QVERIFY(content->toPlainText().contains(QStringLiteral("no account system"), Qt::CaseInsensitive));
    dialog.setSearchText(QStringLiteral("no matching help topic 12345"));
    QVERIFY(content->toPlainText().contains(QStringLiteral("No help topics match")));
    dialog.setSearchText({});
    QCOMPARE(dialog.currentTitle(), QStringLiteral("Privacy and network safety"));
    QVERIFY(content->toPlainText().contains(QStringLiteral("no account system"), Qt::CaseInsensitive));
}

void ResultWidgetTest::closingBatchLeavesMainWindowAlive()
{
    MainWindow window;
    window.show();
    QVERIFY(QMetaObject::invokeMethod(&window, "openBatch", Qt::DirectConnection));
    QCoreApplication::processEvents();
    QPointer<BatchWindow> batch = window.findChild<BatchWindow *>();
    QVERIFY(batch);
    batch->close();
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    QCoreApplication::processEvents();
    QVERIFY(batch.isNull());
    QVERIFY(window.isVisible());
}

void ResultWidgetTest::linkFailureClosesWithItsParent()
{
    auto *parent = new QWidget;
    QVERIFY(!ExternalLinks::open(QUrl(QStringLiteral("http://example.com")), parent));
    QPointer<QMessageBox> warning = parent->findChild<QMessageBox *>();
    QVERIFY(warning);
    QCOMPARE(warning->textFormat(), Qt::PlainText);
    delete parent;
    QVERIFY(warning.isNull());
}

void ResultWidgetTest::mainWindowRejectsStaleValidationAndBusyRelatedLookup()
{
    const TestEngine fixture;
    MainWindow window;
    window.show();
    auto *engine = window.findChild<EngineClient *>();
    auto *target = window.centralWidget()->findChild<QLineEdit *>();
    auto *result = window.findChild<ResultWidget *>();
    QVERIFY(engine && target && result);
    QSignalSpy requests(engine, &EngineClient::progressReceived);
    QTRY_VERIFY(engine->isReady());

    const QString first = QStringLiteral("first.example");
    const QString dnsName = QStringLiteral("_service.example.com");
    const QString domain = QStringLiteral("example.com");
    const QString registrable = QStringLiteral("registrable_domain");
    target->setText(first);
    QTRY_COMPARE(requests.size(), 1);
    target->clear();
    emit engine->responseReceived(requestId(requests, 0), QStringLiteral("parse"), parsedTarget(first, registrable));
    QVERIFY(target->toolTip().isEmpty());
    QTest::keyClick(target, Qt::Key_Return);
    QVERIFY(!target->isReadOnly());

    target->setText(dnsName);
    QTRY_COMPARE(requests.size(), 2);
    emit engine->responseReceived(requestId(requests, 1), QStringLiteral("parse"),
                                  parsedTarget(dnsName, QStringLiteral("dns_name")));
    QTest::keyClick(target, Qt::Key_Return);
    QVERIFY(!target->isReadOnly());

    target->setText(domain);
    QTRY_COMPARE(requests.size(), 3);
    emit engine->responseReceived(requestId(requests, 2), QStringLiteral("parse"), parsedTarget(first, registrable));
    QTest::keyClick(target, Qt::Key_Return);
    QVERIFY(!target->isReadOnly());

    target->setText(first);
    QTRY_COMPARE(requests.size(), 4);
    emit engine->responseReceived(requestId(requests, 3), QStringLiteral("parse"), parsedTarget(first, registrable));
    QTest::keyClick(target, Qt::Key_Return);
    QVERIFY(target->isReadOnly());
    emit result->investigateRequested(domain);
    QCOMPARE(target->text(), first);
    QTRY_COMPARE(requests.size(), 5);
    QCOMPARE(requestParams(requests, 4).value(QStringLiteral("operation")).toString(), QStringLiteral("registration"));

    finishRun(engine, requestId(requests, 4), QJsonArray{batchItem(first)}, QStringLiteral("result-1"));
    completeExportsOutOfOrder(&window, "saveCurrent", engine);
}

void ResultWidgetTest::batchUsesCurrentOptionsAndRefreshesSelectedReport()
{
    const TestEngine fixture;
    MainWindow window;
    auto *engine = window.findChild<EngineClient *>();
    auto *advanced = window.findChild<AdvancedDialog *>();
    QVERIFY(engine && advanced);
    QTRY_VERIFY(engine->isReady());
    advanced->setOptions({});
    QVERIFY(QMetaObject::invokeMethod(&window, "openBatch", Qt::DirectConnection));
    auto *batch = window.findChild<BatchWindow *>();
    QVERIFY(batch);
    auto *targets = batch->findChild<QPlainTextEdit *>(QStringLiteral("batchTargets"));
    auto *mode = batch->findChild<QComboBox *>();
    auto *table = batch->findChild<QTableWidget *>(QStringLiteral("batchResultsTable"));
    auto *result = batch->findChild<ResultWidget *>();
    QVERIFY(targets && mode && table && result);
    mode->setCurrentIndex(mode->findData(QStringLiteral("investigate")));
    const QString failed = QStringLiteral("first.example");
    const QString empty = QStringLiteral("no-report.example");
    targets->setPlainText(failed + QLatin1Char('\n') + empty);
    advanced->setOptions({{QStringLiteral("dns"), QJsonObject{{QStringLiteral("globalping"), true}}},
                          {QStringLiteral("investigation"), QJsonObject{
                               {QStringLiteral("enrichments"), QJsonArray{QStringLiteral("otx")}}}}});

    QSignalSpy requests(engine, &EngineClient::progressReceived);
    QVERIFY(QMetaObject::invokeMethod(batch, "startLookup", Qt::DirectConnection));
    QTRY_COMPARE(requests.size(), 1);
    const QJsonObject initial = requestParams(requests, 0);
    QVERIFY(initial.value(QStringLiteral("dns")).toObject().value(QStringLiteral("globalping")).toBool());
    QCOMPARE(initial.value(QStringLiteral("investigation")).toObject().value(QStringLiteral("enrichments")).toArray(),
             QJsonArray{QStringLiteral("otx")});
    table->selectRow(0);
    const QJsonObject withoutReport{{QStringLiteral("input"), empty}};
    finishRun(engine, requestId(requests, 0), {batchItem(failed, QStringLiteral("Try again")), withoutReport},
              QStringLiteral("result-1"));
    QCOMPARE(result->currentTarget(), failed);
    QVERIFY(result->fullResultText().contains(QStringLiteral("Try again")));

    advanced->setOptions({});
    QVERIFY(QMetaObject::invokeMethod(batch, "retryFailed", Qt::DirectConnection));
    QTRY_COMPARE(requests.size(), 2);
    const QJsonObject retry = requestParams(requests, 1);
    QCOMPARE(retry.value(QStringLiteral("base_token")).toString(), QStringLiteral("result-1"));
    QVERIFY(!retry.value(QStringLiteral("dns")).toObject().value(QStringLiteral("globalping")).toBool());
    QVERIFY(retry.value(QStringLiteral("investigation")).toObject().value(QStringLiteral("enrichments")).toArray().isEmpty());
    finishRun(engine, requestId(requests, 1), {batchItem(failed), withoutReport}, QStringLiteral("result-2"));
    QCOMPARE(result->currentTarget(), failed);
    QVERIFY(!result->fullResultText().contains(QStringLiteral("Try again")));
    const auto emptyRows = table->findItems(empty, Qt::MatchExactly);
    QCOMPARE(emptyRows.size(), 1);
    table->selectRow(emptyRows.first()->row());
    QVERIFY(result->currentTarget().isEmpty());
    completeExportsOutOfOrder(batch, "exportResults", engine);
}

void ResultWidgetTest::batchFailureSettlesQueuedRows()
{
    const TestEngine fixture;
    EngineClient engine;
    engine.start();
    QTRY_VERIFY(engine.isReady());
    BatchWindow batch(&engine);
    auto *targets = batch.findChild<QPlainTextEdit *>(QStringLiteral("batchTargets"));
    auto *table = batch.findChild<QTableWidget *>(QStringLiteral("batchResultsTable"));
    QPushButton *retry = nullptr;
    for (auto *button : batch.findChildren<QPushButton *>()) {
        if (button->text() == QStringLiteral("Retry Failed"))
            retry = button;
    }
    QVERIFY(targets && table && retry);
    targets->setPlainText(QStringLiteral("first.example\nsecond.example"));
    QSignalSpy requests(&engine, &EngineClient::progressReceived);
    QVERIFY(QMetaObject::invokeMethod(&batch, "startLookup", Qt::DirectConnection));
    QTRY_COMPARE(requests.size(), 1);
    const QString message = QStringLiteral("Batch fixture failed");
    emit engine.requestFailed(requestId(requests, 0), QStringLiteral("run"), message);
    QCOMPARE(batch.statusBar()->currentMessage(), message);
    for (int row = 0; row < table->rowCount(); ++row) {
        QCOMPARE(table->item(row, 1)->text(), QStringLiteral("Failed"));
        QCOMPARE(table->item(row, 7)->text(), message);
    }
    QVERIFY(!retry->isEnabled());

    QVERIFY(QMetaObject::invokeMethod(&batch, "startLookup", Qt::DirectConnection));
    QTRY_COMPARE(requests.size(), 2);
    finishRun(&engine, requestId(requests, 1), {batchItem(QStringLiteral("first.example"), message)}, {});
    QVERIFY(!retry->isEnabled());
}

void ResultWidgetTest::engineRejectsInvalidFrames_data()
{
    QTest::addColumn<QByteArray>("mode");
    QTest::newRow("malformed JSON") << QByteArray("malformed");
    QTest::newRow("oversized unterminated frame") << QByteArray("oversized");
}

void ResultWidgetTest::engineRejectsInvalidFrames()
{
    QFETCH(QByteArray, mode);
    const TestEngine fixture(mode);
    EngineClient engine;
    engine.start();
    QTRY_VERIFY(engine.isReady());
    QSignalSpy failures(&engine, &EngineClient::requestFailed);
    QSignalSpy unavailable(&engine, &EngineClient::engineUnavailable);
    const QString first = engine.request(QStringLiteral("parse"));
    const QString second = engine.request(QStringLiteral("invalid"));
    QTRY_COMPARE(failures.size(), 2);
    QCOMPARE(unavailable.size(), 1);
    QVERIFY(!engine.isReady());
    QStringList ids;
    for (const auto &failure : failures)
        ids.append(failure.first().toString());
    QVERIFY(ids.contains(first) && ids.contains(second));
}

void ResultWidgetTest::engineHandshakeTimesOut()
{
    const TestEngine fixture("silent");
    EngineClient engine;
    QSignalSpy failures(&engine, &EngineClient::requestFailed);
    QSignalSpy unavailable(&engine, &EngineClient::engineUnavailable);
    engine.start();
    QTRY_COMPARE_WITH_TIMEOUT(unavailable.size(), 1, 20000);
    QCOMPARE(failures.size(), 1);
    QCOMPARE(failures.first().at(1).toString(), QStringLiteral("hello"));
    QVERIFY(!engine.isReady());
}

void ResultWidgetTest::serializesResearchLinkSelection()
{
    AdvancedDialog dialog;
    dialog.setInvestigationLinkProviders(QJsonArray{
        QJsonObject{{QStringLiteral("id"), QStringLiteral("otx")},
                    {QStringLiteral("label"), QStringLiteral("AlienVault OTX")},
                    {QStringLiteral("purpose"), QStringLiteral("Threat context")},
                    {QStringLiteral("tier"), QStringLiteral("core")},
                    {QStringLiteral("targets"), QJsonArray{QStringLiteral("domain"), QStringLiteral("ipv4")}}},
    });
    dialog.setOptions(QJsonObject{{QStringLiteral("investigation"), QJsonObject{
        {QStringLiteral("link_providers"), QJsonArray{QStringLiteral("all")}},
    }}});
    QCOMPARE(dialog.options().value(QStringLiteral("investigation")).toObject()
                 .value(QStringLiteral("link_providers")).toArray().first().toString(), QStringLiteral("all"));

    dialog.setOptions(QJsonObject{{QStringLiteral("investigation"), QJsonObject{
        {QStringLiteral("external_link_template"), QStringLiteral("off")},
    }}});
    const QJsonObject disabled = dialog.options().value(QStringLiteral("investigation")).toObject();
    QCOMPARE(disabled.value(QStringLiteral("external_link_template")).toString(), QStringLiteral("off"));
    QVERIFY(!disabled.contains(QStringLiteral("link_providers")));
}

void ResultWidgetTest::displaysTargetAndDNS()
{
    ResultWidget widget;
    const QJsonObject record{{QStringLiteral("type"), QStringLiteral("A")},
                             {QStringLiteral("name"), QStringLiteral("example.com")},
                             {QStringLiteral("ttl"), 300},
                             {QStringLiteral("value"), QStringLiteral("192.0.2.1")}};
    const QJsonObject result{{QStringLiteral("query"), QJsonObject{{QStringLiteral("canonical"), QStringLiteral("example.com")}}},
                             {QStringLiteral("route"), QJsonObject{{QStringLiteral("protocol"), QStringLiteral("rdap")}}},
                             {QStringLiteral("object"), QJsonObject{{QStringLiteral("name"), QStringLiteral("example.com")}}},
                             {QStringLiteral("dns"), QJsonObject{{QStringLiteral("records"), QJsonArray{record}}}}};
    const QJsonObject item{{QStringLiteral("input"), QStringLiteral("example.com")},
                           {QStringLiteral("result"), result}};
    widget.setItem(item);
    QCOMPARE(widget.currentTarget(), QStringLiteral("example.com"));
    QCOMPARE(widget.dnsRowCount(), 1);
    widget.showDNSTab();
    const QTabWidget *tabs = widget.findChild<QTabWidget *>();
    QVERIFY(tabs);
    QCOMPARE(tabs->tabText(tabs->currentIndex()), QStringLiteral("DNS"));
    QVERIFY(widget.fullResultText().contains(QStringLiteral("example.com")));

    QTableWidget *dns = widget.findChild<QTableWidget *>(QStringLiteral("dnsTable"));
    QVERIFY(dns);
    QCOMPARE(dns->selectionBehavior(), QAbstractItemView::SelectItems);
    QCOMPARE(dns->selectionMode(), QAbstractItemView::ExtendedSelection);
    QCOMPARE(dns->contextMenuPolicy(), Qt::CustomContextMenu);
    dns->selectionModel()->select(
        QItemSelection(dns->model()->index(0, 0), dns->model()->index(0, 3)),
        QItemSelectionModel::ClearAndSelect);
    QCOMPARE(widget.selectionText(), QStringLiteral("A\texample.com\t300\t192.0.2.1"));
    QVERIFY(widget.hasSelection());

    const QPlainTextEdit *raw = widget.findChild<QPlainTextEdit *>();
    QVERIFY(raw);
    QCOMPARE(raw->lineWrapMode(), QPlainTextEdit::WidgetWidth);
    QCOMPARE(raw->horizontalScrollBarPolicy(), Qt::ScrollBarAlwaysOff);
}

void ResultWidgetTest::displaysSchemaV5WorkbenchTabs()
{
    ResultWidget widget;
    const QJsonObject record{{QStringLiteral("type"), QStringLiteral("MX")},
                             {QStringLiteral("name"), QStringLiteral("example.com")},
                             {QStringLiteral("ttl"), 300},
                             {QStringLiteral("value"), QStringLiteral("10 mail.example.com")}};
    const QJsonObject difference{{QStringLiteral("resolver"), QStringLiteral("udp://1.1.1.1")},
                                 {QStringLiteral("missing"), QJsonArray{QStringLiteral("A 192.0.2.1")}}};
    const QJsonObject hop{{QStringLiteral("zone"), QStringLiteral("com")},
                          {QStringLiteral("server"), QStringLiteral("192.0.2.53")},
                          {QStringLiteral("rcode"), QStringLiteral("NOERROR")}};
    const QJsonObject finding{{QStringLiteral("severity"), QStringLiteral("pass")},
                              {QStringLiteral("title"), QStringLiteral("DNS inventory")},
                              {QStringLiteral("summary"), QStringLiteral("Collected public DNS records.")}};
    const QJsonObject report{
        {QStringLiteral("schema_version"), 5},
        {QStringLiteral("operation"), QStringLiteral("diagnose")},
        {QStringLiteral("subject"), QJsonObject{{QStringLiteral("canonical"), QStringLiteral("example.com")},
                                                  {QStringLiteral("kind"), QStringLiteral("registrable_domain")}}},
        {QStringLiteral("dns"), QJsonObject{{QStringLiteral("messages"), QJsonArray{QJsonObject{{QStringLiteral("answer"), QJsonArray{record}}}}},
                                             {QStringLiteral("differences"), QJsonArray{difference}}}},
        {QStringLiteral("diagnosis"), QJsonObject{{QStringLiteral("delegation"), QJsonObject{{QStringLiteral("trace"), QJsonArray{hop}}}},
                                                   {QStringLiteral("findings"), QJsonArray{finding}},
                                                   {QStringLiteral("http"), QJsonArray{QJsonObject{{QStringLiteral("url"), QStringLiteral("https://example.com")},
                                                                                                  {QStringLiteral("status"), 200}}}}}}};
    widget.setReportItem(QJsonObject{{QStringLiteral("input"), QStringLiteral("example.com")},
                                     {QStringLiteral("report"), report}});
    QCOMPARE(widget.currentTarget(), QStringLiteral("example.com"));
    QCOMPARE(widget.dnsRowCount(), 1);
    const QTabWidget *tabs = widget.findChild<QTabWidget *>();
    QVERIFY(tabs);
    for (const QString &name : {QStringLiteral("DNS"), QStringLiteral("Compare"), QStringLiteral("Delegation"), QStringLiteral("Services"), QStringLiteral("Findings")}) {
        int index = -1;
        for (int candidate = 0; candidate < tabs->count(); ++candidate) {
            if (tabs->tabText(candidate) == name) {
                index = candidate;
                break;
            }
        }
        QVERIFY2(index >= 0 && tabs->isTabVisible(index), qPrintable(name));
    }
}

void ResultWidgetTest::displaysInvestigationStackAndRelatedTabs()
{
    ResultWidget widget;
    widget.resize(1100, 800);
    widget.show();
    widget.setInvestigationLinkProviders(QJsonArray{
        QJsonObject{{QStringLiteral("label"), QStringLiteral("BuiltWith")},
                    {QStringLiteral("purpose"), QStringLiteral("Technology profile")}},
        QJsonObject{{QStringLiteral("label"), QStringLiteral("Shodan")},
                    {QStringLiteral("purpose"), QStringLiteral("Observed services")}},
    });
    const QJsonObject evidence{{QStringLiteral("source"), QStringLiteral("http")},
                               {QStringLiteral("field"), QStringLiteral("homepage markup")},
                               {QStringLiteral("value"), QStringLiteral("WordPress asset paths")}};
    const QJsonObject component{{QStringLiteral("category"), QStringLiteral("web_application")},
                                {QStringLiteral("name"), QStringLiteral("WordPress")},
                                {QStringLiteral("role"), QStringLiteral("CMS")},
                                {QStringLiteral("version"), QStringLiteral("6.8")},
                                {QStringLiteral("traits"), QJsonArray{QStringLiteral("CMS")}},
                                {QStringLiteral("basis"), QJsonArray{QStringLiteral("asset_path"), QStringLiteral("meta")}},
                                {QStringLiteral("confidence"), QStringLiteral("high")},
                                {QStringLiteral("summary"), QStringLiteral("WordPress was identified from public homepage markup.")},
                                {QStringLiteral("evidence_total"), 3},
                                {QStringLiteral("evidence"), QJsonArray{evidence}}};
    const QJsonObject related{{QStringLiteral("provider"), QStringLiteral("otx")},
                              {QStringLiteral("hostname"), QStringLiteral("neighbor.example")},
                              {QStringLiteral("address"), QStringLiteral("192.0.2.1")},
                              {QStringLiteral("current"), QStringLiteral("stale")}};
    const QJsonObject domainLink{{QStringLiteral("label"), QStringLiteral("BuiltWith")},
                                 {QStringLiteral("type"), QStringLiteral("domain")},
                                 {QStringLiteral("value"), QStringLiteral("example.com")},
                                 {QStringLiteral("url"), QStringLiteral("https://builtwith.com/example.com")}};
    const QJsonObject ipLink{{QStringLiteral("label"), QStringLiteral("Shodan")},
                             {QStringLiteral("type"), QStringLiteral("ip")},
                             {QStringLiteral("value"), QStringLiteral("192.0.2.1")},
                             {QStringLiteral("url"), QStringLiteral("https://www.shodan.io/host/192.0.2.1")}};
    const QJsonObject network{{QStringLiteral("address"), QStringLiteral("192.0.2.1")},
                              {QStringLiteral("provider"), QStringLiteral("Example Network")},
                              {QStringLiteral("links"), QJsonArray{ipLink}}};
    const QJsonObject homepage{
        {QStringLiteral("url"), QStringLiteral("https://example.com/")},
        {QStringLiteral("status"), 200},
        {QStringLiteral("http_version"), QStringLiteral("HTTP/2.0")},
        {QStringLiteral("content_encoding"), QStringLiteral("br")},
        {QStringLiteral("decoded_bytes"), 16384},
        {QStringLiteral("markup_analyzed"), true},
        {QStringLiteral("html_minification"), QStringLiteral("likely")},
        {QStringLiteral("assets"), QJsonObject{{QStringLiteral("scripts"), 4},
                                                  {QStringLiteral("potentially_blocking_scripts"), 1},
                                                  {QStringLiteral("stylesheets"), 2},
                                                  {QStringLiteral("images"), 3},
                                                  {QStringLiteral("third_party_origin_total"), 2}}},
        {QStringLiteral("metadata"), QJsonObject{{QStringLiteral("title"), true},
                                                    {QStringLiteral("meta_description"), true},
                                                    {QStringLiteral("canonical_url"), QStringLiteral("https://example.com/")},
                                                    {QStringLiteral("viewport"), true},
                                                    {QStringLiteral("h1_count"), 1},
                                                    {QStringLiteral("structured_data"), 1}}},
        {QStringLiteral("security"), QJsonObject{{QStringLiteral("https"), true},
                                                    {QStringLiteral("hsts"), true},
                                                    {QStringLiteral("csp"), true},
                                                    {QStringLiteral("frame_protection"), true},
                                                    {QStringLiteral("no_sniff"), true}}},
        {QStringLiteral("accessibility"), QJsonObject{{QStringLiteral("language"), true},
                                                         {QStringLiteral("images_missing_alt"), 1},
                                                         {QStringLiteral("form_controls"), 2},
                                                         {QStringLiteral("form_controls_missing_label"), 1}}},
    };
    const QJsonObject homepageFinding{{QStringLiteral("severity"), QStringLiteral("pass")},
                                       {QStringLiteral("title"), QStringLiteral("Homepage response")},
                                       {QStringLiteral("summary"), QStringLiteral("The homepage returned successfully.")}};
    const QJsonObject investigation{{QStringLiteral("domain"), QStringLiteral("example.com")},
                                    {QStringLiteral("summary"), QStringLiteral("Web: WordPress")},
                                    {QStringLiteral("components"), QJsonArray{component}},
                                    {QStringLiteral("homepage"), homepage},
                                    {QStringLiteral("networks"), QJsonArray{network}},
                                    {QStringLiteral("links"), QJsonArray{domainLink}},
                                    {QStringLiteral("related"), QJsonArray{related}},
                                    {QStringLiteral("related_total"), 7}};
    const QJsonObject report{{QStringLiteral("schema_version"), 5},
                             {QStringLiteral("operation"), QStringLiteral("investigate")},
                             {QStringLiteral("subject"), QJsonObject{{QStringLiteral("canonical"), QStringLiteral("example.com")}}},
                             {QStringLiteral("findings"), QJsonArray{homepageFinding}},
                             {QStringLiteral("investigation"), investigation}};
    widget.setReportItem(QJsonObject{{QStringLiteral("input"), QStringLiteral("example.com")},
                                     {QStringLiteral("report"), report}});

    QCOMPARE(widget.relatedRowCount(), 1);
    QTreeWidget *stack = widget.findChild<QTreeWidget *>(QStringLiteral("stackTree"));
    QVERIFY(stack);
    QCOMPARE(stack->columnCount(), 4);
    QCOMPARE(stack->selectionBehavior(), QAbstractItemView::SelectItems);
    QCOMPARE(stack->selectionMode(), QAbstractItemView::ExtendedSelection);
    QCOMPARE(stack->contextMenuPolicy(), Qt::CustomContextMenu);
    QVERIFY(stack->topLevelItemCount() >= 1);
    QTreeWidgetItem *technology = nullptr;
    for (int group = 0; group < stack->topLevelItemCount(); ++group) {
        for (int row = 0; row < stack->topLevelItem(group)->childCount(); ++row) {
            QTreeWidgetItem *candidate = stack->topLevelItem(group)->child(row);
            if (candidate->text(1) == QStringLiteral("WordPress 6.8"))
                technology = candidate;
        }
    }
    QVERIFY(technology);
    QCOMPARE(technology->childCount(), 0);
    stack->setCurrentItem(technology);
    QCoreApplication::processEvents();
    const QTableWidget *evidenceTable = widget.findChild<QTableWidget *>(QStringLiteral("stackEvidenceTable"));
    QVERIFY(evidenceTable);
    QCOMPARE(evidenceTable->selectionBehavior(), QAbstractItemView::SelectItems);
    QCOMPARE(evidenceTable->selectionMode(), QAbstractItemView::ExtendedSelection);
    QCOMPARE(evidenceTable->contextMenuPolicy(), Qt::CustomContextMenu);
    QCOMPARE(evidenceTable->rowCount(), 1);
    QCOMPARE(evidenceTable->item(0, 3)->text(), QStringLiteral("WordPress asset paths"));
    const QLabel *detailTitle = widget.findChild<QLabel *>(QStringLiteral("stackDetailTitle"));
    const QLabel *detailSummary = widget.findChild<QLabel *>(QStringLiteral("stackDetailSummary"));
    QVERIFY(detailTitle && detailSummary);
    QCOMPARE(detailTitle->textFormat(), Qt::PlainText);
    QCOMPARE(detailSummary->textFormat(), Qt::PlainText);
    QVERIFY(detailTitle->textInteractionFlags().testFlag(Qt::TextSelectableByKeyboard));
    QVERIFY(detailSummary->textInteractionFlags().testFlag(Qt::TextSelectableByKeyboard));
    QCOMPARE(detailTitle->contextMenuPolicy(), Qt::CustomContextMenu);
    QCOMPARE(detailSummary->contextMenuPolicy(), Qt::CustomContextMenu);
    QCOMPARE(detailTitle->text(), QStringLiteral("WordPress 6.8"));
    QVERIFY(detailSummary->text().contains(QStringLiteral("Basis: asset_path, meta")));
    QVERIFY(detailSummary->text().contains(QStringLiteral("Showing 1 of 3 evidence signals")));
    for (int group = 0; group < stack->topLevelItemCount(); ++group)
        QVERIFY(stack->topLevelItem(group)->text(0) != QStringLiteral("Investigation links"));

    QTreeWidget *research = widget.findChild<QTreeWidget *>(QStringLiteral("researchTree"));
    QVERIFY(research);
    QCOMPARE(research->selectionBehavior(), QAbstractItemView::SelectItems);
    QCOMPARE(research->selectionMode(), QAbstractItemView::ExtendedSelection);
    QCOMPARE(research->contextMenuPolicy(), Qt::CustomContextMenu);
    QCOMPARE(research->topLevelItemCount(), 2);
    QCOMPARE(research->topLevelItem(0)->text(0), QStringLiteral("Domain — example.com"));
    QCOMPARE(research->topLevelItem(0)->child(0)->text(0), QStringLiteral("BuiltWith"));
    QCOMPARE(research->topLevelItem(0)->child(0)->text(1), QStringLiteral("Technology profile"));
    research->setCurrentItem(research->topLevelItem(1)->child(0));
    QCoreApplication::processEvents();
    const QPushButton *openResearch = widget.findChild<QPushButton *>(QStringLiteral("openResearchButton"));
    const QPushButton *copyResearch = widget.findChild<QPushButton *>(QStringLiteral("copyResearchButton"));
    QVERIFY(openResearch && openResearch->isEnabled());
    QVERIFY(copyResearch && copyResearch->isEnabled());

    const QTreeWidget *overview = widget.findChild<QTreeWidget *>(QStringLiteral("overviewTree"));
    QVERIFY(overview);
    QVERIFY(overview->topLevelItemCount() >= 3);
    QCOMPARE(overview->topLevelItem(1)->text(0), QStringLiteral("Technology & infrastructure"));
    QCOMPARE(overview->topLevelItem(1)->child(0)->text(0), QStringLiteral("Web platform"));
    QCOMPARE(overview->topLevelItem(1)->child(0)->text(1), QStringLiteral("WordPress"));
    QCOMPARE(overview->topLevelItem(2)->text(0), QStringLiteral("Homepage observations"));
    QCOMPARE(overview->topLevelItem(2)->child(0)->text(0), QStringLiteral("Response"));
    QVERIFY(overview->topLevelItem(2)->child(1)->text(1).contains(QStringLiteral("4 scripts")));
    const QTableWidget *findings = widget.findChild<QTableWidget *>(QStringLiteral("findingsTable"));
    QVERIFY(findings);
    QCOMPARE(findings->rowCount(), 1);
    QCOMPARE(findings->item(0, 1)->text(), QStringLiteral("Homepage response"));
    QTabWidget *tabs = widget.findChild<QTabWidget *>();
    QVERIFY(tabs);
    int stackTab = -1;
    int researchTab = -1;
    for (const QString &name : {QStringLiteral("Stack"), QStringLiteral("Research"), QStringLiteral("Related")}) {
        int index = -1;
        for (int candidate = 0; candidate < tabs->count(); ++candidate) {
            if (tabs->tabText(candidate) == name)
                index = candidate;
        }
        QVERIFY(index >= 0);
        QVERIFY(tabs->isTabVisible(index));
        if (name == QStringLiteral("Stack"))
            stackTab = index;
        else if (name == QStringLiteral("Research"))
            researchTab = index;
    }
    QCOMPARE(tabs->tabText(tabs->currentIndex()), QStringLiteral("Overview"));

    tabs->setCurrentIndex(stackTab);
    stack->selectionModel()->select(
        QItemSelection(stack->indexFromItem(technology, 1), stack->indexFromItem(technology, 2)),
        QItemSelectionModel::ClearAndSelect);
    QCOMPARE(widget.selectionText(), QStringLiteral("WordPress 6.8\tCMS"));
    QVERIFY(widget.hasSelection());

    tabs->setCurrentIndex(researchTab);
    QTreeWidgetItem *builtWith = research->topLevelItem(0)->child(0);
    research->scrollToItem(builtWith);
    QCoreApplication::processEvents();
    research->selectionModel()->select(
        QItemSelection(research->indexFromItem(builtWith, 0), research->indexFromItem(builtWith, 1)),
        QItemSelectionModel::ClearAndSelect);
    QCOMPARE(widget.selectionText(), QStringLiteral("BuiltWith\tTechnology profile"));

    const QRect builtWithRect = research->visualRect(research->indexFromItem(builtWith, 0));
    QVERIFY(!builtWithRect.isEmpty());
    QVERIFY(research->viewport()->rect().contains(builtWithRect.center()));

    bool openLinkFound = false;
    bool copyLinkFound = false;
    QTimer::singleShot(0, this, [&openLinkFound, &copyLinkFound] {
        if (auto *menu = qobject_cast<QMenu *>(QApplication::activePopupWidget())) {
            QAction *copyLink = nullptr;
            for (QAction *action : menu->actions()) {
                if (action->text() == QStringLiteral("Open in Browser"))
                    openLinkFound = true;
                if (action->text() == QStringLiteral("Copy Link")) {
                    copyLinkFound = true;
                    copyLink = action;
                }
            }
            if (copyLink)
                QTest::mouseClick(menu, Qt::LeftButton, Qt::NoModifier,
                                  menu->actionGeometry(copyLink).center());
            else
                menu->close();
        }
    });
    QApplication::clipboard()->clear();
    emit research->customContextMenuRequested(builtWithRect.center());
    QTRY_VERIFY(copyLinkFound);
    QVERIFY(openLinkFound);
    QCOMPARE(QApplication::clipboard()->text(), QStringLiteral("https://builtwith.com/example.com"));

    auto *relatedTable = widget.findChild<QTableWidget *>(QStringLiteral("relatedTable"));
    QVERIFY(relatedTable);
    tabs->setCurrentWidget(relatedTable);
    QSignalSpy investigations(&widget, &ResultWidget::investigateRequested);
    QTimer::singleShot(0, this, [&] {
        auto *menu = qobject_cast<QMenu *>(QApplication::activePopupWidget());
        QVERIFY(menu);
        relatedTable->item(0, 0)->setText(QStringLiteral("changed.example"));
        QTest::mouseClick(menu, Qt::LeftButton, Qt::NoModifier,
                          menu->actionGeometry(menu->actions().first()).center());
    });
    emit relatedTable->customContextMenuRequested(relatedTable->visualItemRect(relatedTable->item(0, 0)).center());
    QTRY_COMPARE(investigations.size(), 1);
    QCOMPARE(investigations.first().first().toString(), QStringLiteral("neighbor.example"));
}

void ResultWidgetTest::wrapsAndRemembersAdjustableColumns()
{
    QSettings settings;
    settings.remove(QStringLiteral("result/layout-v1/dns"));
    {
        ResultWidget widget;
        QCoreApplication::processEvents();
        const QTreeWidget *overview = widget.findChild<QTreeWidget *>(QStringLiteral("overviewTree"));
        const QTableWidget *dns = widget.findChild<QTableWidget *>(QStringLiteral("dnsTable"));
        QVERIFY(overview);
        QVERIFY(dns);
        QVERIFY(overview->wordWrap());
        QCOMPARE(overview->textElideMode(), Qt::ElideNone);
        QCOMPARE(overview->header()->sectionResizeMode(0), QHeaderView::Interactive);
        QVERIFY(dns->wordWrap());
        QCOMPARE(dns->textElideMode(), Qt::ElideNone);
        QCOMPARE(dns->horizontalHeader()->sectionResizeMode(3), QHeaderView::Interactive);
        dns->horizontalHeader()->resizeSection(3, 137);
        QCOMPARE(dns->horizontalHeader()->sectionSize(3), 137);
        const QByteArray expectedState = dns->horizontalHeader()->saveState();
        QTRY_COMPARE_WITH_TIMEOUT(
            QSettings().value(QStringLiteral("result/layout-v1/dns/state")).toByteArray(),
            expectedState, 1000);
    }
    settings.sync();
    {
        ResultWidget widget;
        const QTableWidget *dns = widget.findChild<QTableWidget *>(QStringLiteral("dnsTable"));
        QVERIFY(dns);
        QTRY_COMPARE_WITH_TIMEOUT(dns->horizontalHeader()->sectionSize(3), 137, 1000);
    }
    settings.remove(QStringLiteral("result/layout-v1/dns"));
}

void ResultWidgetTest::deduplicatesEquivalentTimelineAndDNSRows()
{
    ResultWidget widget;
    const QJsonObject firstRecord{{QStringLiteral("type"), QStringLiteral("CNAME")},
                                  {QStringLiteral("name"), QStringLiteral("webmail.example.com")},
                                  {QStringLiteral("ttl"), 154},
                                  {QStringLiteral("value"), QStringLiteral("mail.example.com")}};
    QJsonObject agedRecord = firstRecord;
    agedRecord.insert(QStringLiteral("ttl"), 155);
    QJsonObject distinctRecord = firstRecord;
    distinctRecord.insert(QStringLiteral("value"), QStringLiteral("backup.example.com"));

    const QJsonArray events{
        QJsonObject{{QStringLiteral("action"), QStringLiteral("registration")}, {QStringLiteral("date"), QStringLiteral("2026-02-21T05:13:38Z")}},
        QJsonObject{{QStringLiteral("action"), QStringLiteral("Registration")}, {QStringLiteral("date"), QStringLiteral("2026-02-21T05:13:38+00:00")}},
        QJsonObject{{QStringLiteral("action"), QStringLiteral("expiration")}, {QStringLiteral("date"), QStringLiteral("2027-02-21T05:13:38Z")}},
        QJsonObject{{QStringLiteral("action"), QStringLiteral("registrar expiration")}, {QStringLiteral("date"), QStringLiteral("2027-02-21T05:13:38+00:00")}},
        QJsonObject{{QStringLiteral("action"), QStringLiteral("registrar expiration")}, {QStringLiteral("date"), QStringLiteral("2028-02-21T05:13:38Z")}},
        QJsonObject{{QStringLiteral("action"), QStringLiteral("last changed")}, {QStringLiteral("date"), QStringLiteral("2026-02-21T05:15:48Z")}},
        QJsonObject{{QStringLiteral("action"), QStringLiteral("changed")}, {QStringLiteral("date"), QStringLiteral("2026-02-21T05:15:48+00:00")}},
        QJsonObject{{QStringLiteral("action"), QStringLiteral("last update of RDAP database")}, {QStringLiteral("date"), QStringLiteral("2026-08-11T03:19:33Z")}},
        QJsonObject{{QStringLiteral("action"), QStringLiteral("last update of RDAP database")}, {QStringLiteral("date"), QStringLiteral("2026-02-21T05:13:38+00:00")}},
        QJsonObject{{QStringLiteral("action"), QStringLiteral("transfer")}, {QStringLiteral("date"), QStringLiteral("2026-02-21T05:13:38.123400Z")}},
        QJsonObject{{QStringLiteral("action"), QStringLiteral("transfer")}, {QStringLiteral("date"), QStringLiteral("2026-02-21T05:13:38.123499Z")}},
    };
    const QJsonObject result{
        {QStringLiteral("query"), QJsonObject{{QStringLiteral("canonical"), QStringLiteral("example.com")}}},
        {QStringLiteral("route"), QJsonObject{{QStringLiteral("protocol"), QStringLiteral("rdap")}}},
        {QStringLiteral("object"), QJsonObject{{QStringLiteral("name"), QStringLiteral("example.com")}, {QStringLiteral("events"), events}}},
        {QStringLiteral("dns"), QJsonObject{{QStringLiteral("records"), QJsonArray{firstRecord, agedRecord, distinctRecord}}}},
    };
    widget.setItem(QJsonObject{{QStringLiteral("input"), QStringLiteral("example.com")}, {QStringLiteral("result"), result}});
    QCOMPARE(widget.dnsRowCount(), 2);

    const QTreeWidget *overview = widget.findChild<QTreeWidget *>(QStringLiteral("overviewTree"));
    QVERIFY(overview);
    QTreeWidgetItem *timeline = nullptr;
    for (int row = 0; row < overview->topLevelItemCount(); ++row) {
        if (overview->topLevelItem(row)->text(0) == QStringLiteral("Timeline")) {
            timeline = overview->topLevelItem(row);
            break;
        }
    }
    QVERIFY(timeline);
    QCOMPARE(timeline->childCount(), 5);
    int databaseRows = 0;
    int transferRows = 0;
    for (int row = 0; row < timeline->childCount(); ++row) {
        const QTreeWidgetItem *event = timeline->child(row);
        if (event->text(0) == QStringLiteral("RDAP database updated")) {
            ++databaseRows;
            QCOMPARE(event->text(1), QStringLiteral("2026-08-11T03:19:33Z"));
        }
        if (event->text(0) == QStringLiteral("transfer")) {
            ++transferRows;
            QVERIFY(event->text(1).contains(QStringLiteral(".123499Z")));
        }
    }
    QCOMPARE(databaseRows, 1);
    QCOMPARE(transferRows, 1);
}

void ResultWidgetTest::showsResolverAgreementAndRawSource()
{
    ResultWidget widget;
    const QJsonArray messages{
        QJsonObject{{QStringLiteral("name"), QStringLiteral("example.com")},
                    {QStringLiteral("type"), QStringLiteral("A")},
                    {QStringLiteral("class"), QStringLiteral("IN")},
                    {QStringLiteral("resolver"), QStringLiteral("system")},
                    {QStringLiteral("rcode"), QStringLiteral("NOERROR")},
                    {QStringLiteral("transport"), QStringLiteral("udp")}},
        QJsonObject{{QStringLiteral("name"), QStringLiteral("example.com")},
                    {QStringLiteral("type"), QStringLiteral("A")},
                    {QStringLiteral("class"), QStringLiteral("IN")},
                    {QStringLiteral("resolver"), QStringLiteral("authoritative://192.0.2.53:53")},
                    {QStringLiteral("rcode"), QStringLiteral("NOERROR")},
                    {QStringLiteral("transport"), QStringLiteral("udp")}},
    };
    const QJsonObject report{
        {QStringLiteral("schema_version"), 5},
        {QStringLiteral("operation"), QStringLiteral("dns.compare")},
        {QStringLiteral("subject"), QJsonObject{{QStringLiteral("canonical"), QStringLiteral("example.com")}}},
        {QStringLiteral("dns"), QJsonObject{{QStringLiteral("mode"), QStringLiteral("compare")},
                                             {QStringLiteral("messages"), messages}}},
    };
    const QString raw = QStringLiteral("Domain Name: EXAMPLE.COM\n");
    const QJsonArray rawSources{QJsonObject{{QStringLiteral("protocol"), QStringLiteral("whois")},
                                            {QStringLiteral("endpoint"), QStringLiteral("whois.example")},
                                            {QStringLiteral("content"), raw}}};
    widget.setReportItem(QJsonObject{{QStringLiteral("input"), QStringLiteral("example.com")},
                                     {QStringLiteral("report"), report},
                                     {QStringLiteral("raw_sources"), rawSources}});

    const QTabWidget *tabs = widget.findChild<QTabWidget *>();
    QVERIFY(tabs);
    int compareIndex = -1;
    for (int index = 0; index < tabs->count(); ++index) {
        if (tabs->tabText(index) == QStringLiteral("Compare")) {
            compareIndex = index;
            break;
        }
    }
    QVERIFY(compareIndex >= 0);
    QVERIFY(tabs->isTabVisible(compareIndex));
    auto *comparison = qobject_cast<QTableWidget *>(tabs->widget(compareIndex));
    QVERIFY(comparison);
    QCOMPARE(comparison->rowCount(), 2);
    QCOMPARE(comparison->item(0, 2)->text(), QStringLiteral("Agrees"));
    QCOMPARE(comparison->item(1, 2)->text(), QStringLiteral("Agrees"));
    QVERIFY(widget.hasRawSource());
    QCOMPARE(widget.currentRawSource(), raw);
}

int main(int argc, char **argv)
{
    const QByteArray mode = qgetenv("WHODIS_TEST_ENGINE_MODE");
    if (!mode.isEmpty())
        return runTestEngine(mode);
    QApplication app(argc, argv);
    app.setOrganizationName(QStringLiteral("Cyberbrand"));
    app.setApplicationName(QStringLiteral("WhodisGuiTests"));
    QTemporaryDir settingsDir;
    if (!settingsDir.isValid()) {
        qCritical() << "Could not create temporary settings directory:" << settingsDir.errorString();
        return 1;
    }
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settingsDir.path());
    ResultWidgetTest tests;
    return QTest::qExec(&tests, argc, argv);
}

#include "ResultWidgetTest.moc"
