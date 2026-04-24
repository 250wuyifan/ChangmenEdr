#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QProcess>
#include <QTimer>
#include <QJsonObject>
#include <QFile>
#include <QVector>
#include <QHash>
#include <QPoint>

class QCheckBox;
class QLabel;
class QPushButton;
class NetworkWfpWidget;
class ProcessManagerWidget;

QT_BEGIN_NAMESPACE
namespace Ui {
class MainWindow;
}
QT_END_NAMESPACE

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    Ui::MainWindow *ui;

    QProcess* agentProc_ = nullptr;
    QTimer* tailTimer_ = nullptr;
    QFile* findingsFile_ = nullptr;
    qint64 findingsPos_ = 0;
    QString findingsPath_;
    bool tailFirstOpen_ = true;
    bool agentLogEnabled_ = false;

    struct FindingRow {
        QJsonObject obj;
        QString alertId;
        QString parentId;
        bool isChild = false;
        bool isCorrelated = false;
        bool isActionable = false;
        bool isBackground = false;
        int chainScore = 0;
        int priorityTier = 0; // 1=red,2=orange,3=gray
    };
    QVector<FindingRow> findings_;
    QCheckBox* chkShowBackground_ = nullptr;
    QCheckBox* chkFocusChain_ = nullptr;
    QCheckBox* chkGroupByRule_ = nullptr;
    QCheckBox* chkAgentLog_ = nullptr;
    QLabel* lblSummary_ = nullptr;
    QPushButton* btnKillProcess_ = nullptr;
    NetworkWfpWidget* networkWfp_ = nullptr;
    ProcessManagerWidget* processManager_ = nullptr;
    QWidget* titleBar_ = nullptr;
    QPoint dragOffset_;
    bool draggingWindow_ = false;
    QString focusedParentId_;
    QHash<QString, QVector<int>> groupedRuleMembers_;

    void setupFramelessWindow();
    void applyWindowButtonStyle(QPushButton* btn, const QString& hoverColor);
    void loadSettings();
    void saveSettings();
    QString defaultAgentExePath() const;
    QString defaultFindingsPath() const;
    QString defaultPolicyPath() const;
    QString defaultWhitelistPath() const;
    void logAgent(const QString& line);

    void startAgent();
    void stopAgent();
    void restartAgent();
    void updateAgentState();

    void openPolicyFolder();
    void openPolicyFile();
    void writeExamplePolicy();
    void refreshPolicyPreview();

    void setupFindingsTable();
    void addFindingFromJsonLine(const QByteArray& line);
    bool passFilters(const FindingRow& row) const;
    void rebuildRelationshipsAndClassification();
    void rebuildFindingsTable();
    int currentFindingIndex() const;
    bool runAgentControlCommand(const QStringList& args, QString* output = nullptr);
    void killSelectedProcess();
    void refreshOverviewStatus(int actionableCount, int backgroundCount);
    void refreshDriverStatus();

    void startTail();
    void stopTail();
    void pollTail();
};
#endif // MAINWINDOW_H
