#ifndef NETWORKWFPWIDGET_H
#define NETWORKWFPWIDGET_H

#include <QWidget>
#include <functional>

class QTableWidget;
class QLineEdit;
class QSpinBox;
class QPlainTextEdit;
class QLabel;

/**
 * 独立「网络拦截」模块：维护 WFP 阻断规则表、与 ChangmenWfp 驱动同步，
 * 并从 findings.jsonl 中提取 WFP 流量（sensor=wfp）便于选 IP/端口。
 */
class NetworkWfpWidget : public QWidget
{
    Q_OBJECT
public:
    explicit NetworkWfpWidget(QWidget* parent = nullptr);

    void setAgentExePath(const QString& path);
    void setFindingsPath(const QString& path);

private slots:
    void onSyncFromDriver();
    void onAddRule();
    void onRemoveSelected();
    void onClearAllDriver();
    void onScanFindingsForWfp();
    void onImportFlowToForm();

private:
    bool runAgent(const QStringList& args, QString* out = nullptr);
    void loadLocalTable();
    void saveLocalTable();
    void fillRulesTableFromDriverOutput(const QString& stdoutStderr);
    static QString defaultRulesJsonPath();

    QString agentExe_;
    QString findingsPath_;

    QTableWidget* tableRules_ = nullptr;
    QLineEdit* editIp_ = nullptr;
    QSpinBox* spinPort_ = nullptr;
    QPlainTextEdit* textFlows_ = nullptr;
    QLabel* lblStatus_ = nullptr;
};

#endif
