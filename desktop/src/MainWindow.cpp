#include "MainWindow.h"

#include "AdvancedDialog.h"
#include "BatchWindow.h"
#include "EngineClient.h"
#include "ExternalLinks.h"
#include "HelpDialog.h"
#include "ResultWidget.h"

#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QCloseEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMenuBar>
#include <QMessageBox>
#include <QPointer>
#include <QProgressBar>
#include <QPushButton>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSettings>
#include <QStatusBar>
#include <QTimer>
#include <QToolBar>
#include <QUrl>
#include <QVBoxLayout>

#include <utility>

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , m_engine(new EngineClient(this))
    , m_advanced(new AdvancedDialog(this))
    , m_help(new HelpDialog(this))
    , m_target(new QLineEdit(this))
    , m_lookup(new QPushButton(tr("Lookup"), this))
    , m_scan(new QPushButton(tr("Inspect"), this))
    , m_dns(new QPushButton(tr("DNS Query"), this))
    , m_diagnose(new QPushButton(tr("Diagnose"), this))
    , m_investigate(new QPushButton(tr("Investigate"), this))
    , m_batch(new QPushButton(tr("Batch…"), this))
    , m_cancel(new QPushButton(tr("Cancel"), this))
    , m_progress(new QProgressBar(this))
    , m_result(new ResultWidget(this))
    , m_validationTimer(new QTimer(this))
{
    setWindowTitle(tr("Whodis"));
    setWindowIcon(QIcon(QStringLiteral(":/icons/whodis.png")));
    resize(900, 640);
    m_target->setPlaceholderText(tr("Domain, IP, ASN, or URL"));
    m_target->setClearButtonEnabled(true);
    m_target->setAccessibleName(tr("Domain, IP, ASN, or URL"));
    m_lookup->setAccessibleName(tr("Registration lookup"));
    m_scan->setAccessibleName(tr("Registration and DNS inspection"));
    m_dns->setAccessibleName(tr("DNS query"));
    m_diagnose->setAccessibleName(tr("Domain diagnosis"));
    m_investigate->setAccessibleName(tr("Technology investigation"));
    m_batch->setAccessibleName(tr("Batch lookup"));
    m_cancel->setAccessibleName(tr("Cancel current operation"));
    m_progress->setAccessibleName(tr("Operation progress"));
    m_lookup->setDefault(true);
    m_progress->setRange(0, 0);
    m_progress->setMaximumWidth(150);
    m_progress->setVisible(false);
    m_cancel->setVisible(false);
    m_validationTimer->setSingleShot(true);
    m_validationTimer->setInterval(250);

    auto *queryLayout = new QHBoxLayout;
    queryLayout->addWidget(m_target, 1);
    queryLayout->addWidget(m_lookup);
    queryLayout->addWidget(m_scan);
    queryLayout->addWidget(m_dns);
    queryLayout->addWidget(m_diagnose);
    queryLayout->addWidget(m_investigate);
    queryLayout->addWidget(m_batch);
    queryLayout->addWidget(m_cancel);
    queryLayout->addWidget(m_progress);
    auto *central = new QWidget(this);
    auto *centralLayout = new QVBoxLayout(central);
    centralLayout->addLayout(queryLayout);
    centralLayout->addWidget(m_result, 1);
    setCentralWidget(central);

    auto *fileMenu = menuBar()->addMenu(tr("&File"));
    auto *batchAction = fileMenu->addAction(tr("&Batch Lookup…"));
    batchAction->setShortcut(QKeySequence(QStringLiteral("Ctrl+B")));
    connect(batchAction, &QAction::triggered, this, &MainWindow::openBatch);
    m_saveAction = fileMenu->addAction(tr("&Save Result…"));
    m_saveAction->setShortcut(QKeySequence::Save);
    connect(m_saveAction, &QAction::triggered, this, &MainWindow::saveCurrent);
    fileMenu->addSeparator();
    auto *exitAction = fileMenu->addAction(tr("E&xit"));
    exitAction->setShortcut(QKeySequence::Quit);
    connect(exitAction, &QAction::triggered, this, &QWidget::close);
    auto *editMenu = menuBar()->addMenu(tr("&Edit"));
    m_copySelectionAction = editMenu->addAction(tr("&Copy Selection"));
    m_copySelectionAction->setObjectName(QStringLiteral("copySelectionAction"));
    m_copySelectionAction->setShortcut(QKeySequence::Copy);
    connect(m_copySelectionAction, &QAction::triggered, this, &MainWindow::copySelection);
    m_copyResultAction = editMenu->addAction(tr("Copy &Full Result"));
    m_copyResultAction->setObjectName(QStringLiteral("copyFullResultAction"));
    connect(m_copyResultAction, &QAction::triggered, this, &MainWindow::copyFullResult);
    auto *toolsMenu = menuBar()->addMenu(tr("&Tools"));
    m_compareAction = toolsMenu->addAction(tr("Compare DNS Resolvers"), this, &MainWindow::runDNSCompare);
    m_traceAction = toolsMenu->addAction(tr("Trace DNS Delegation"), this, &MainWindow::runDNSTrace);
    toolsMenu->addSeparator();
    m_axfrAction = toolsMenu->addAction(tr("Authoritative Zone Transfer…"), this, &MainWindow::runAXFR);
    toolsMenu->addAction(tr("Advanced Lookup Options…"), this, &MainWindow::openAdvanced);
    auto *helpMenu = menuBar()->addMenu(tr("&Help"));
    auto *helpAction = helpMenu->addAction(tr("&Whodis Help"), this, &MainWindow::openHelp);
    helpAction->setShortcut(QKeySequence::HelpContents);
    helpMenu->addSeparator();
    helpMenu->addAction(tr("Whodis &Homepage"), this, [this] {
        ExternalLinks::open(QUrl(QStringLiteral("https://cyberbrand.net/whodis/")), this);
    });
    helpMenu->addAction(tr("&Online Documentation"), this, [this] {
        ExternalLinks::open(QUrl(QStringLiteral("https://github.com/Alex9001/whodis#readme")), this);
    });
    helpMenu->addAction(tr("Report an &Issue…"), this, [this] {
        ExternalLinks::open(QUrl(QStringLiteral("https://github.com/Alex9001/whodis/issues/new/choose")), this);
    });
    helpMenu->addSeparator();
    helpMenu->addAction(tr("About Whodis"), this, [this] {
        QMessageBox::about(this, tr("About Whodis"),
                           tr("Whodis %1\nWeb Host Observatory Domain Investigation Suite\n\nA full, evidence-backed domain investigation suite for registration, DNS, infrastructure, diagnostics, technology detection, research, and change monitoring.\n\nHomepage: https://cyberbrand.net/whodis/\nSource and releases: https://github.com/Alex9001/whodis\n\nMIT © 2026 Aleksandr Oreshkin")
                               .arg(QStringLiteral(WHODIS_GUI_VERSION)));
    });

    auto *toolbar = addToolBar(tr("Actions"));
    toolbar->setMovable(false);
    toolbar->addAction(m_saveAction);
    toolbar->addAction(m_copyResultAction);
    toolbar->addAction(m_copySelectionAction);
    toolbar->addSeparator();
    toolbar->addAction(tr("Advanced…"), this, &MainWindow::openAdvanced);

    connect(m_target, &QLineEdit::textChanged, this, &MainWindow::scheduleValidation);
    connect(m_target, &QLineEdit::selectionChanged, this, &MainWindow::updateActionState);
    connect(m_target, &QLineEdit::returnPressed, this, &MainWindow::runLookup);
    connect(m_validationTimer, &QTimer::timeout, this, &MainWindow::validateTarget);
    connect(m_lookup, &QPushButton::clicked, this, &MainWindow::runLookup);
    connect(m_scan, &QPushButton::clicked, this, &MainWindow::runDNSScan);
    connect(m_dns, &QPushButton::clicked, this, &MainWindow::runDNSQuery);
    connect(m_diagnose, &QPushButton::clicked, this, &MainWindow::runDiagnose);
    connect(m_investigate, &QPushButton::clicked, this, &MainWindow::runInvestigate);
    connect(m_batch, &QPushButton::clicked, this, &MainWindow::openBatch);
    connect(m_cancel, &QPushButton::clicked, this, &MainWindow::cancelLookup);
    connect(m_result, &ResultWidget::investigateRequested, this, [this](const QString &target) {
        if (!target.trimmed().isEmpty())
            startOperation(QStringLiteral("investigate"), target);
    });
    connect(m_result, &ResultWidget::selectionAvailabilityChanged, this, &MainWindow::updateActionState);
    connect(qApp, &QApplication::focusChanged, this, [this] { updateActionState(); });
    connect(m_engine, &EngineClient::engineReady, this, [this](const QString &version, int, const QJsonArray &linkProviders) {
        m_advanced->setInvestigationLinkProviders(linkProviders);
        m_result->setInvestigationLinkProviders(linkProviders);
        statusBar()->showMessage(tr("Engine %1 ready").arg(version), 3000);
        scheduleValidation();
        updateActionState();
    });
    connect(m_engine, &EngineClient::engineUnavailable, this, [this](const QString &message) {
        m_resultToken.clear();
        statusBar()->showMessage(message);
        updateActionState();
    });
    connect(m_engine, &EngineClient::responseReceived, this, &MainWindow::handleResponse);
    connect(m_engine, &EngineClient::requestFailed, this, &MainWindow::handleFailure);
    connect(m_engine, &EngineClient::progressReceived, this, &MainWindow::handleProgress);

    QSettings settings;
    restoreGeometry(settings.value(QStringLiteral("main/geometry")).toByteArray());
    const QJsonDocument advanced = QJsonDocument::fromJson(settings.value(QStringLiteral("advanced/options")).toByteArray());
    if (advanced.isObject()) {
        QJsonObject saved = advanced.object();
        QJsonObject investigation = saved.value(QStringLiteral("investigation")).toObject();
        investigation.remove(QStringLiteral("enrichments"));
        saved.insert(QStringLiteral("investigation"), investigation);
        m_advanced->setOptions(saved);
    }
    m_engine->start();
    updateActionState();
}

MainWindow::~MainWindow()
{
    disconnect(qApp, nullptr, this, nullptr);
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    if (!m_lookupRequest.isEmpty())
        m_engine->cancel(m_lookupRequest);
    QSettings settings;
    settings.setValue(QStringLiteral("main/geometry"), saveGeometry());
    QMainWindow::closeEvent(event);
}

void MainWindow::scheduleValidation()
{
    m_parseRequest.clear();
    m_parseInput.clear();
    m_validKind.clear();
    m_target->setToolTip({});
    if (m_target->text().trimmed().isEmpty())
        m_validationTimer->stop();
    else
        m_validationTimer->start();
    updateActionState();
}

void MainWindow::validateTarget()
{
    const QString input = m_target->text().trimmed();
    if (!m_engine->isReady() || input.isEmpty())
        return;
    m_parseInput = input;
    m_parseRequest = m_engine->request(QStringLiteral("parse"), {{QStringLiteral("input"), input}});
}

void MainWindow::runLookup()
{
    if (m_lookup->isEnabled())
        startOperation(QStringLiteral("registration"));
}

void MainWindow::runDNSScan()
{
    startOperation(QStringLiteral("inspect"));
}

void MainWindow::runDNSQuery()
{
    bool accepted = false;
    const QString current = m_dnsTypes.isEmpty() ? QStringLiteral("A AAAA") : m_dnsTypes.join(QLatin1Char(' '));
    const QString value = QInputDialog::getText(this, tr("DNS record types"),
                                                tr("Record types (space or comma separated):"),
                                                QLineEdit::Normal, current, &accepted).trimmed();
    if (!accepted || value.isEmpty())
        return;
    m_dnsTypes = value.split(QRegularExpression(QStringLiteral("[,\\s]+")), Qt::SkipEmptyParts);
    startOperation(QStringLiteral("dns.query"));
}

void MainWindow::runDNSCompare()
{
    startOperation(QStringLiteral("dns.compare"));
}

void MainWindow::runDNSTrace()
{
    startOperation(QStringLiteral("dns.trace"));
}

void MainWindow::runDiagnose()
{
    startOperation(QStringLiteral("diagnose"));
}

void MainWindow::runInvestigate()
{
    startOperation(QStringLiteral("investigate"));
}

void MainWindow::runAXFR()
{
    if (m_validKind != QStringLiteral("registrable_domain"))
        return;
    if (QMessageBox::question(this, tr("Attempt zone transfer"),
                              tr("Whodis will ask the authoritative nameservers for a complete zone transfer. Most public zones correctly refuse this. Continue?")) == QMessageBox::Yes)
        startOperation(QStringLiteral("dns.transfer"));
}

void MainWindow::startOperation(const QString &operation, const QString &relatedTarget)
{
    const QString target = (relatedTarget.isEmpty() ? m_target->text() : relatedTarget).trimmed();
    if (!m_engine->isReady() || target.isEmpty() || !m_lookupRequest.isEmpty())
        return;
    QJsonObject params = m_advanced->options();
    if (operation != QStringLiteral("investigate"))
        params.remove(QStringLiteral("investigation"));
    else if (params.value(QStringLiteral("timeout_ms")).toInt() == 15000)
        params.insert(QStringLiteral("timeout_ms"), 30000);
    const QString resolver = params.take(QStringLiteral("resolver")).toString();
    QJsonObject dns = params.value(QStringLiteral("dns")).toObject();
    if (!resolver.isEmpty())
        dns.insert(QStringLiteral("resolvers"), QJsonArray{resolver});
    if (operation == QStringLiteral("dns.query")) {
        QJsonArray types;
        for (const QString &type : std::as_const(m_dnsTypes))
            types.append(type.toUpper());
        dns.insert(QStringLiteral("types"), types);
    }
    if (!dns.isEmpty())
        params.insert(QStringLiteral("dns"), dns);
    params.insert(QStringLiteral("targets"), QJsonArray{target});
    params.insert(QStringLiteral("operation"), operation);
    m_lookupRequest = m_engine->request(QStringLiteral("run"), params);
    m_resultToken.clear();
    if (!relatedTarget.isEmpty())
        m_target->setText(target);
    setBusy(true);
    if (operation == QStringLiteral("investigate"))
        statusBar()->showMessage(tr("Profiling the public web stack and infrastructure…"));
    else if (operation == QStringLiteral("diagnose"))
        statusBar()->showMessage(tr("Diagnosing DNS, web, TLS, mail, and services…"));
    else if (operation.startsWith(QStringLiteral("dns.")))
        statusBar()->showMessage(tr("Running DNS operation…"));
    else
        statusBar()->showMessage(tr("Looking up registration…"));
}

void MainWindow::cancelLookup()
{
    if (!m_lookupRequest.isEmpty())
        m_engine->cancel(m_lookupRequest);
}

void MainWindow::openBatch()
{
    auto *window = new BatchWindow(m_engine, [this] { return m_advanced->options(); }, this);
    window->setAttribute(Qt::WA_DeleteOnClose);
    window->show();
    window->raise();
}

void MainWindow::openAdvanced()
{
    const QJsonObject previous = m_advanced->options();
    if (m_advanced->exec() != QDialog::Accepted) {
        m_advanced->setOptions(previous);
    } else {
        QSettings settings;
        settings.setValue(QStringLiteral("advanced/options"), QJsonDocument(m_advanced->persistentOptions()).toJson(QJsonDocument::Compact));
    }
}

void MainWindow::openHelp()
{
    m_help->show();
    m_help->raise();
    m_help->activateWindow();
}

void MainWindow::copyFullResult()
{
    const QString text = m_result->fullResultText();
    if (!text.isEmpty()) {
        QApplication::clipboard()->setText(text);
        statusBar()->showMessage(tr("Copied full result."), 3000);
    }
}

void MainWindow::copySelection()
{
    QString text;
    if (auto *lineEdit = qobject_cast<QLineEdit *>(QApplication::focusWidget()); lineEdit && lineEdit->hasSelectedText())
        text = lineEdit->selectedText();
    else
        text = m_result->selectionText();
    if (!text.isEmpty()) {
        QApplication::clipboard()->setText(text);
        statusBar()->showMessage(tr("Copied selection."), 3000);
    }
}

void MainWindow::saveCurrent()
{
    if (m_resultToken.isEmpty())
        return;
    const QString token = m_resultToken;
    const QString raw = m_result->currentRawSource();
    QString filters = tr("JSON (*.json);;NDJSON (*.ndjson);;CSV (*.csv);;YAML (*.yaml);;Markdown (*.md);;Plain text (*.txt)");
    if (!raw.isEmpty())
        filters += tr(";;Raw response (*.raw.txt)");
    QString selectedFilter;
    const QPointer<MainWindow> guard(this);
    const QString path = QFileDialog::getSaveFileName(this, tr("Save Whodis result"), m_result->currentTarget() + QStringLiteral(".json"), filters, &selectedFilter);
    if (!guard || path.isEmpty())
        return;
    QString format = QStringLiteral("json");
    if (selectedFilter.contains(QStringLiteral("YAML"), Qt::CaseInsensitive) || path.endsWith(QStringLiteral(".yaml"), Qt::CaseInsensitive) || path.endsWith(QStringLiteral(".yml"), Qt::CaseInsensitive))
        format = QStringLiteral("yaml");
    else if (selectedFilter.contains(QStringLiteral("NDJSON"), Qt::CaseInsensitive) || path.endsWith(QStringLiteral(".ndjson"), Qt::CaseInsensitive))
        format = QStringLiteral("ndjson");
    else if (selectedFilter.contains(QStringLiteral("CSV"), Qt::CaseInsensitive) || path.endsWith(QStringLiteral(".csv"), Qt::CaseInsensitive))
        format = QStringLiteral("csv");
    else if (selectedFilter.contains(QStringLiteral("Markdown"), Qt::CaseInsensitive) || path.endsWith(QStringLiteral(".md"), Qt::CaseInsensitive))
        format = QStringLiteral("markdown");
    else if (selectedFilter.contains(QStringLiteral("Plain"), Qt::CaseInsensitive) || path.endsWith(QStringLiteral(".txt"), Qt::CaseInsensitive))
        format = QStringLiteral("plain");
    if (selectedFilter.contains(QStringLiteral("Raw"), Qt::CaseInsensitive) || path.endsWith(QStringLiteral(".raw.txt"), Qt::CaseInsensitive)) {
        QSaveFile file(path);
        const QByteArray content = raw.toUtf8();
        if (content.isEmpty() || !file.open(QIODevice::WriteOnly) || file.write(content) != content.size() || !file.commit())
            showSaveError(file.errorString());
        else
            statusBar()->showMessage(tr("Saved %1").arg(QFileInfo(path).fileName()), 5000);
        return;
    }
    const QString id = m_engine->request(QStringLiteral("export"), {{QStringLiteral("token"), token}, {QStringLiteral("format"), format}});
    m_pendingExports.insert(id, path);
}

void MainWindow::handleResponse(const QString &id, const QString &method, const QJsonValue &result)
{
    if (method == QStringLiteral("parse") && id == m_parseRequest) {
        const QJsonObject parsed = result.toObject();
        const QString input = std::exchange(m_parseInput, {});
        m_parseRequest.clear();
        if (input != m_target->text().trimmed() || input != parsed.value(QStringLiteral("input")).toString())
            return;
        m_validKind = parsed.value(QStringLiteral("subject")).toObject().value(QStringLiteral("kind")).toString();
        const QString normalized = parsed.value(QStringLiteral("normalized")).toString();
        m_target->setToolTip(normalized == input ? QString() : tr("Will look up %1").arg(normalized));
        if (m_lookupRequest.isEmpty())
            statusBar()->clearMessage();
        updateActionState();
        return;
    }
    if (method == QStringLiteral("run") && id == m_lookupRequest) {
        const QJsonObject lookup = result.toObject();
        m_resultToken = lookup.value(QStringLiteral("token")).toString();
        const QJsonArray items = lookup.value(QStringLiteral("items")).toArray();
        if (items.isEmpty()) {
            m_lookupRequest.clear();
            setBusy(false);
            statusBar()->showMessage(tr("The engine returned no result."));
            return;
        }
        const QJsonObject item = items.at(0).toObject();
        m_result->setReportItem(item);
        const QJsonArray errors = item.value(QStringLiteral("report")).toObject().value(QStringLiteral("errors")).toArray();
        statusBar()->showMessage(errors.isEmpty() ? tr("Operation complete.") : tr("Operation complete with %1 partial error(s).").arg(errors.size()), 5000);
        m_lookupRequest.clear();
        setBusy(false);
        return;
    }
    const QString path = method == QStringLiteral("export") ? m_pendingExports.take(id) : QString();
    if (!path.isEmpty()) {
        QSaveFile file(path);
        const QByteArray content = result.toObject().value(QStringLiteral("content")).toString().toUtf8();
        if (!file.open(QIODevice::WriteOnly) || file.write(content) != content.size() || !file.commit())
            showSaveError(file.errorString());
        else
            statusBar()->showMessage(tr("Saved %1").arg(QFileInfo(path).fileName()), 5000);
    }
}

void MainWindow::handleFailure(const QString &id, const QString &method, const QString &message)
{
    if (method == QStringLiteral("parse") && id == m_parseRequest) {
        m_parseRequest.clear();
        m_parseInput.clear();
        m_validKind.clear();
        m_target->setToolTip(message);
        if (m_lookupRequest.isEmpty())
            statusBar()->showMessage(message);
        updateActionState();
        return;
    }
    if (id == m_lookupRequest) {
        m_lookupRequest.clear();
        setBusy(false);
        statusBar()->showMessage(message);
    } else if (method == QStringLiteral("export") && m_pendingExports.remove(id)) {
        showSaveError(message);
    }
}

void MainWindow::showSaveError(const QString &message)
{
    auto *dialog = new QMessageBox(QMessageBox::Warning, tr("Could not save"), message, QMessageBox::Ok, this);
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setTextFormat(Qt::PlainText);
    dialog->open();
}

void MainWindow::handleProgress(const QJsonObject &progress)
{
    if (progress.value(QStringLiteral("request_id")).toString() == m_lookupRequest)
        statusBar()->showMessage(tr("Lookup complete; preparing result…"));
}

void MainWindow::setBusy(bool busy)
{
    m_target->setReadOnly(busy);
    m_lookup->setVisible(!busy);
    m_scan->setVisible(!busy);
    m_dns->setVisible(!busy);
    m_diagnose->setVisible(!busy);
    m_investigate->setVisible(!busy);
    m_batch->setEnabled(!busy);
    m_cancel->setVisible(busy);
    m_progress->setVisible(busy);
    updateActionState();
}

void MainWindow::updateActionState()
{
    const bool idle = m_lookupRequest.isEmpty();
    const bool valid = !m_validKind.isEmpty();
    const bool domain = m_validKind == QStringLiteral("registrable_domain");
    const bool dnsName = domain || m_validKind == QStringLiteral("dns_name");
    m_lookup->setEnabled(m_engine->isReady() && idle && valid && m_validKind != QStringLiteral("dns_name"));
    m_scan->setEnabled(m_engine->isReady() && idle && domain);
    m_dns->setEnabled(m_engine->isReady() && idle && (dnsName || m_validKind == QStringLiteral("ip")));
    m_diagnose->setEnabled(m_engine->isReady() && idle && domain);
    m_investigate->setEnabled(m_engine->isReady() && idle && domain);
    m_axfrAction->setEnabled(m_engine->isReady() && idle && domain);
    m_compareAction->setEnabled(m_engine->isReady() && idle && dnsName);
    m_traceAction->setEnabled(m_engine->isReady() && idle && dnsName);
    m_saveAction->setEnabled(!m_resultToken.isEmpty());
    m_copyResultAction->setEnabled(!m_result->currentTarget().isEmpty());
    const auto *lineEdit = qobject_cast<QLineEdit *>(QApplication::focusWidget());
    const bool lineEditSelection = lineEdit && lineEdit->hasSelectedText();
    m_copySelectionAction->setEnabled(lineEdit ? lineEditSelection : m_result->hasSelection());
}
