#include "EngineClient.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QPointer>
#include <QStandardPaths>

#include <utility>

namespace {
constexpr int supportedProtocolVersion = 5;
constexpr int helloTimeoutMs = 15000;
constexpr qsizetype maximumFrameBytes = 64 * 1024 * 1024;

QString executablePath(const QString &candidate)
{
    const QFileInfo info(candidate);
    if (candidate.isEmpty() || !info.isFile() || !info.isExecutable())
        return {};
    return info.canonicalFilePath();
}
}

EngineClient::EngineClient(QObject *parent)
    : QObject(parent)
{
    m_process.setProcessChannelMode(QProcess::SeparateChannels);
    m_helloTimer.setSingleShot(true);
    m_helloTimer.setInterval(helloTimeoutMs);
    connect(&m_helloTimer, &QTimer::timeout, this, [this] {
        stopEngine(tr("The Whodis engine did not complete its handshake."));
    });
    connect(&m_process, &QProcess::started, this, [this] {
        if (!m_stopping)
            request(QStringLiteral("hello"));
    });
    connect(&m_process, &QProcess::readyReadStandardOutput, this, &EngineClient::readOutput);
    connect(&m_process, &QProcess::readyReadStandardError, this, &EngineClient::readError);
    connect(&m_process, qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
            this, &EngineClient::processFinished);
    connect(&m_process, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart)
            stopEngine(tr("Could not start the Whodis engine: %1").arg(m_process.errorString()));
        else if (error == QProcess::WriteError || error == QProcess::ReadError)
            stopEngine(tr("Could not communicate with the Whodis engine: %1").arg(m_process.errorString()));
    });
}

EngineClient::~EngineClient()
{
    if (m_process.state() == QProcess::NotRunning)
        return;
    disconnect(&m_process, nullptr, this, nullptr);
    m_process.closeWriteChannel();
    if (!m_process.waitForFinished(1000)) {
        m_process.terminate();
        if (!m_process.waitForFinished(500)) {
            m_process.kill();
            m_process.waitForFinished(500);
        }
    }
}

void EngineClient::start()
{
    if (m_process.state() != QProcess::NotRunning)
        return;
    m_stopping = false;
    const QString engine = locateEngine();
    if (engine.isEmpty()) {
        stopEngine(tr("The private whodis-gui-engine executable could not be found."));
        return;
    }
    m_helloTimer.start();
    m_process.start(engine, {});
}

bool EngineClient::isReady() const
{
    return m_ready;
}

QString EngineClient::request(const QString &method, const QJsonObject &params)
{
    const QString id = QString::number(++m_nextId);
    m_methods.insert(id, method);
    QJsonObject message{{QStringLiteral("jsonrpc"), QStringLiteral("2.0")},
                        {QStringLiteral("id"), id},
                        {QStringLiteral("method"), method}};
    if (!params.isEmpty())
        message.insert(QStringLiteral("params"), params);
    QByteArray frame = QJsonDocument(message).toJson(QJsonDocument::Compact);
    frame.append('\n');
    QTimer::singleShot(0, this, [this, id, frame = std::move(frame)] {
        if (!m_methods.contains(id))
            return;
        if (m_stopping || m_process.state() != QProcess::Running) {
            const QString method = m_methods.take(id);
            emit requestFailed(id, method, tr("The Whodis engine is not running."));
            return;
        }
        if (m_process.write(frame) != frame.size())
            stopEngine(tr("Could not write to the Whodis engine."));
    });
    return id;
}

void EngineClient::cancel(const QString &requestId)
{
    request(QStringLiteral("cancel"), {{QStringLiteral("request_id"), requestId}});
}

QString EngineClient::locateEngine() const
{
    const QString configured = executablePath(qEnvironmentVariable("WHODIS_GUI_ENGINE"));
    if (!configured.isEmpty())
        return configured;

    const QDir appDirectory(QCoreApplication::applicationDirPath());
#ifdef Q_OS_WIN
    const QString executableName = QStringLiteral("whodis-gui-engine.exe");
#else
    const QString executableName = QStringLiteral("whodis-gui-engine");
#endif
    const QStringList candidates{
        appDirectory.filePath(executableName),
        appDirectory.filePath(QStringLiteral("../Helpers/") + executableName),
        appDirectory.filePath(QStringLiteral("../lib/whodis/") + executableName),
        appDirectory.filePath(QStringLiteral("../libexec/whodis/") + executableName),
#if defined(Q_OS_LINUX) && defined(WHODIS_ENGINE_LIBEXEC_DIR)
        QDir(QStringLiteral(WHODIS_ENGINE_LIBEXEC_DIR)).filePath(executableName),
#endif
        QStringLiteral("/usr/lib/whodis/") + executableName,
        QStringLiteral("/usr/libexec/whodis/") + executableName,
    };
    for (const QString &candidate : candidates) {
        const QString path = executablePath(candidate);
        if (!path.isEmpty())
            return path;
    }
    return executablePath(QStandardPaths::findExecutable(executableName));
}

void EngineClient::readOutput()
{
    const QPointer<EngineClient> guard(this);
    while (!m_stopping && m_process.bytesAvailable() > 0) {
        const QByteArray chunk = m_process.read(64 * 1024);
        if (chunk.isEmpty())
            return;
        qsizetype offset = 0;
        while (offset < chunk.size()) {
            const qsizetype newline = chunk.indexOf('\n', offset);
            const qsizetype end = newline < 0 ? chunk.size() : newline;
            if (end - offset > maximumFrameBytes - m_outputBuffer.size()) {
                stopEngine(tr("The Whodis engine returned a response that was too large."));
                return;
            }
            m_outputBuffer.append(chunk.constData() + offset, end - offset);
            if (newline < 0)
                break;
            offset = newline + 1;
            const QByteArray line = std::exchange(m_outputBuffer, {}).trimmed();
            if (!line.isEmpty())
                processLine(line);
            if (!guard || m_stopping)
                return;
        }
    }
}

void EngineClient::readError()
{
    const QByteArray diagnostics = m_process.readAllStandardError().trimmed();
    if (!diagnostics.isEmpty())
        qWarning("whodis-gui-engine: %s", diagnostics.constData());
}

void EngineClient::processFinished(int exitCode, QProcess::ExitStatus status)
{
    if (m_stopping)
        return;
    const QString message = status == QProcess::CrashExit
        ? tr("The Whodis engine crashed.")
        : tr("The Whodis engine exited with code %1.").arg(exitCode);
    const bool restart = !std::exchange(m_restarted, true);
    const QPointer<EngineClient> guard(this);
    stopEngine(message);
    if (guard && restart)
        start();
}

void EngineClient::processLine(const QByteArray &line)
{
    const QJsonObject message = QJsonDocument::fromJson(line).object();
    const QString invalidData = tr("The Whodis engine returned invalid data.");
    if (message.value(QStringLiteral("jsonrpc")).toString() != QStringLiteral("2.0")) {
        stopEngine(invalidData);
        return;
    }
    const QJsonValue params = message.value(QStringLiteral("params"));
    if (message.value(QStringLiteral("method")).toString() == QStringLiteral("progress") && params.isObject()) {
        emit progressReceived(params.toObject());
        return;
    }
    const QString id = message.value(QStringLiteral("id")).toString();
    const QJsonValue result = message.value(QStringLiteral("result"));
    const QJsonValue error = message.value(QStringLiteral("error"));
    const QJsonValue errorMessage = error.toObject().value(QStringLiteral("message"));
    if (!m_methods.contains(id) || (error.isUndefined() ? !result.isObject()
                                                       : !result.isUndefined() || !errorMessage.isString())) {
        stopEngine(invalidData);
        return;
    }
    const QString method = m_methods.value(id);
    const QPointer<EngineClient> guard(this);
    if (method == QStringLiteral("hello")) {
        if (!error.isUndefined()) {
            stopEngine(errorMessage.toString());
            return;
        }
        const QJsonObject hello = result.toObject();
        const int protocolVersion = hello.value(QStringLiteral("protocol_version")).toInt();
        if (protocolVersion != supportedProtocolVersion) {
            stopEngine(tr("GUI protocol %1 is incompatible with engine protocol %2.")
                           .arg(supportedProtocolVersion).arg(protocolVersion));
            return;
        }
        m_helloTimer.stop();
        m_ready = true;
        m_methods.remove(id);
        emit engineReady(hello.value(QStringLiteral("engine_version")).toString(), protocolVersion,
                         hello.value(QStringLiteral("investigation_link_providers")).toArray());
    } else {
        m_methods.remove(id);
    }
    if (!guard)
        return;
    if (error.isUndefined())
        emit responseReceived(id, method, result);
    else
        emit requestFailed(id, method, errorMessage.toString());
}

void EngineClient::stopEngine(const QString &message)
{
    if (m_stopping)
        return;
    m_stopping = true;
    m_ready = false;
    m_helloTimer.stop();
    const auto pending = std::exchange(m_methods, {});
    m_outputBuffer.clear();
    if (m_process.state() != QProcess::NotRunning)
        m_process.kill();
    const QPointer<EngineClient> guard(this);
    for (auto iterator = pending.constBegin(); iterator != pending.constEnd(); ++iterator) {
        emit requestFailed(iterator.key(), iterator.value(), message);
        if (!guard)
            return;
    }
    emit engineUnavailable(message);
}
