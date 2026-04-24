#ifndef PROCESSMANAGERWIDGET_H
#define PROCESSMANAGERWIDGET_H

#include <QWidget>

class QLineEdit;
class QTableWidget;
class QLabel;

class ProcessManagerWidget : public QWidget
{
    Q_OBJECT
public:
    explicit ProcessManagerWidget(QWidget* parent = nullptr);
    void setAgentExePath(const QString& path);

private slots:
    void reloadProcesses();
    void onKillSelected();
    void onFilterChanged(const QString& text);

private:
    struct ProcEntry {
        qint64 pid = 0;
        QString name;
        QString path;
    };

    bool runAgentKillPid(qint64 pid, QString* output);
    void rebuildTable();

    QString agentExe_;
    QLineEdit* editFilter_ = nullptr;
    QTableWidget* table_ = nullptr;
    QLabel* lblStatus_ = nullptr;
    QVector<ProcEntry> allProcesses_;
};

#endif
