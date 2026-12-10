#pragma once

#include <QHash>
#include <QJsonObject>
#include <QMainWindow>
#include <QPointer>
#include <QVector>

#include <functional>

class EngineClient;
class QComboBox;
class QPlainTextEdit;
class QProgressBar;
class QPushButton;
class QSpinBox;
class QTableWidget;
class ResultWidget;

class BatchWindow final : public QMainWindow
{
    Q_OBJECT

public:
    explicit BatchWindow(EngineClient *engine, std::function<QJsonObject()> currentOptions = {},
                         QWidget *parent = nullptr);

protected:
    void closeEvent(QCloseEvent *event) override;

private slots:
    void importTargets();
    void startLookup();
    void cancelLookup();
    void retryFailed();
    void exportResults();
    void handleResponse(const QString &id, const QString &method, const QJsonValue &result);
    void handleFailure(const QString &id, const QString &method, const QString &message);
    void handleProgress(const QJsonObject &progress);
    void showSelectedResult();

private:
    QStringList targetsFromEditor() const;
    QJsonObject lookupOptions() const;
    void beginLookup(const QStringList &targets);
    void beginRetry(const QStringList &targets, const QVector<int> &indexes);
    void updateRow(int index, const QJsonObject &item);
    int rowForIndex(int index) const;
    void finishLookup(bool canceled, const QString &error = {});
    void setBusy(bool busy);
    void showExportError(const QString &message);

    QPointer<EngineClient> m_engine;
    QPlainTextEdit *m_targets;
    QComboBox *m_mode;
    QSpinBox *m_workers;
    QPushButton *m_start;
    QPushButton *m_cancel;
    QPushButton *m_retry;
    QPushButton *m_export;
    QProgressBar *m_progress;
    QTableWidget *m_table;
    ResultWidget *m_result;
    QVector<QJsonObject> m_items;
    QString m_activeRequest;
    QString m_token;
    QHash<QString, QString> m_pendingExports;
    QString m_resultMode;
    std::function<QJsonObject()> m_currentOptions;
    bool m_cancelRequested = false;
};
