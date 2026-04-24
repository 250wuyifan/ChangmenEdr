#include "mainwindow.h"
#include "ui_mainwindow.h"
#include "modules/networkwfpwidget.h"
#include "modules/processmanagerwidget.h"

#include <QFileDialog>
#include <QHeaderView>
#include <QJsonDocument>
#include <QJsonArray>
#include <QJsonValue>
#include <QMessageBox>
#include <QStandardPaths>
#include <QDesktopServices>
#include <QUrl>
#include <QDateTime>
#include <QSettings>
#include <QDir>
#include <QCheckBox>
#include <QLabel>
#include <QHBoxLayout>
#include <QColor>
#include <QPushButton>
#include <QRegularExpression>
#include <QSet>
#include <QApplication>
#include <QCoreApplication>
#include <QStyleFactory>
#include <QFont>
#include <QMenuBar>
#include <QStatusBar>
#include <QWidget>
#include <QMouseEvent>
#include <algorithm>

namespace {
void ApplyModernUiStyle() {
    // Prefer a modern built-in style; do not fail if unavailable.
    if (QStyleFactory::keys().contains("Fusion", Qt::CaseInsensitive)) {
        QApplication::setStyle(QStyleFactory::create("Fusion"));
    }

    // Consistent UI font on Windows.
    {
        QFont f(QStringLiteral("Segoe UI"));
        f.setPointSize(9);
        QApplication::setFont(f);
    }

    // Lightweight theme via QSS (no custom painting; stable).
    const char* qss = R"QSS(
QMainWindow, QWidget {
  background: #f5f6f8;
  color: #1f1f1f;
  font-size: 13px;
}

QGroupBox {
  background: #ffffff;
  border: 1px solid #e3e6ea;
  border-radius: 8px;
  margin-top: 10px;
  padding: 10px;
}
QGroupBox::title {
  subcontrol-origin: margin;
  subcontrol-position: top left;
  padding: 0 8px;
  left: 10px;
  color: #4a4f57;
}

QLabel { color: #1f1f1f; }
QLabel#label_policyHelp { color: #5f6773; }

QLineEdit, QComboBox {
  background: #ffffff;
  border: 1px solid #d0d6df;
  border-radius: 6px;
  padding: 8px 10px;
}
QLineEdit:focus, QComboBox:focus {
  border: 1px solid #2564cf;
}
QComboBox::drop-down {
  border: none;
  width: 24px;
}

QPlainTextEdit {
  background: #ffffff;
  border: 1px solid #d9dde4;
  border-radius: 6px;
  padding: 10px;
  selection-background-color: rgba(98,158,255,0.35);
}

QPushButton {
  background: #ffffff;
  border: 1px solid #c9d0da;
  border-radius: 6px;
  padding: 8px 12px;
}
QPushButton:hover { background: #f2f4f7; }
QPushButton:pressed { background: #e9edf2; }
QPushButton:disabled { color: #9aa3af; background: #f6f7f9; }

QPushButton#btn_startAgent {
  background: #2564cf;
  border: 1px solid #2564cf;
  font-weight: 600;
  color: #ffffff;
}
QPushButton#btn_startAgent:hover { background: #2d6dda; }
QPushButton#btn_stopAgent { background: #fff7f5; border: 1px solid #e8c6bf; }
QPushButton#btn_restartAgent { background: #f5f8ff; border: 1px solid #bed0f2; }

QCheckBox { spacing: 8px; }
QCheckBox::indicator {
  width: 18px; height: 18px;
  border-radius: 4px;
  border: 1px solid #c2c8d2;
  background: #ffffff;
}
QCheckBox::indicator:checked {
  background: #2564cf;
  border: 1px solid #2564cf;
}

QTabWidget::pane {
  border: 1px solid #d8dce3;
  border-radius: 8px;
  top: -1px;
  background: #ffffff;
}
QTabBar::tab {
  background: #eceff3;
  border: 1px solid #d2d8e1;
  padding: 8px 14px;
  margin-right: 6px;
  border-top-left-radius: 8px;
  border-top-right-radius: 8px;
  color: #4f5866;
}
QTabBar::tab:selected {
  background: #ffffff;
  color: #1f1f1f;
  border-bottom-color: #ffffff;
}

QSplitter::handle {
  background: transparent;
}
QSplitter::handle:horizontal {
  width: 10px;
}

QTableWidget {
  background: #ffffff;
  border: 1px solid #d8dde5;
  border-radius: 6px;
  gridline-color: #edf0f4;
  alternate-background-color: #f8fafc;
  selection-background-color: #dce9ff;
  selection-color: #1f1f1f;
}
QHeaderView::section {
  background: #f1f4f8;
  color: #4e5766;
  padding: 8px 10px;
  border: none;
  border-bottom: 1px solid #d8dde5;
}
QScrollBar:vertical {
  background: transparent;
  width: 10px;
  margin: 8px 2px 8px 2px;
}
QScrollBar::handle:vertical {
  background: #c4ccda;
  border-radius: 5px;
  min-height: 28px;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0px; }
QScrollBar:horizontal {
  background: transparent;
  height: 10px;
  margin: 2px 8px 2px 8px;
}
QScrollBar::handle:horizontal {
  background: #c4ccda;
  border-radius: 5px;
  min-width: 28px;
}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0px; }
)QSS";

    if (auto* app = qApp) {
        app->setStyleSheet(QString::fromUtf8(qss));
    }
}

QString jsonToPretty(const QJsonObject& o) {
    QJsonDocument d(o);
    return QString::fromUtf8(d.toJson(QJsonDocument::Indented));
}

QString findingStableKey(const QJsonObject& o) {
    // Prefer a stable identity across refreshes so selection can be restored.
    return o.value("ts").toString() + "|" +
           o.value("rule").toString() + "|" +
           QString::number(o.value("pid").toVariant().toLongLong()) + "|" +
           o.value("summary").toString();
}

QString alertIdFromJson(const QJsonObject& o) {
    const auto ctx = o.value("context").toObject();
    const QString id = ctx.value("alertId").toString();
    if (!id.isEmpty()) return id;
    return findingStableKey(o);
}

int chainScoreOf(const QJsonObject& o) {
    const auto ctx = o.value("context").toObject();
    const auto dec = ctx.value("decision").toObject();
    return dec.value("chainScore").toInt(0);
}

QStringList decisionReasons(const QJsonObject& o) {
    QStringList out;
    const auto ctx = o.value("context").toObject();
    const auto dec = ctx.value("decision").toObject();
    const auto arr = dec.value("reasons").toArray();
    for (const auto& v : arr) out.push_back(v.toString());
    return out;
}

bool hasReasonPrefix(const QStringList& reasons, const QString& pfx) {
    for (const auto& r : reasons) {
        if (r.startsWith(pfx, Qt::CaseInsensitive)) return true;
    }
    return false;
}

bool hasReason(const QStringList& reasons, const QString& value) {
    for (const auto& r : reasons) {
        if (r.compare(value, Qt::CaseInsensitive) == 0) return true;
    }
    return false;
}

bool isUnsignedByReasons(const QStringList& reasons) {
    for (const auto& r : reasons) {
        if (r.contains("publisher:unsigned", Qt::CaseInsensitive)) return true;
    }
    return false;
}

bool RunCmdCapture(const QString& program, const QStringList& args, QString* output, int timeoutMs = 8000) {
    QProcess p;
    p.setProgram(program);
    p.setArguments(args);
    p.start();
    if (!p.waitForFinished(timeoutMs)) {
        p.kill();
        if (output) *output = QStringLiteral("timeout");
        return false;
    }
    if (output) {
        *output = QString::fromLocal8Bit(p.readAllStandardOutput() + p.readAllStandardError());
    }
    return p.exitCode() == 0;
}

QDateTime parseTs(const QJsonObject& o) {
    return QDateTime::fromString(o.value("ts").toString(), Qt::ISODateWithMs);
}

QString localAppDataChangmenDir() {
    // Prefer Windows LOCALAPPDATA for stable customer paths.
    const QString la = qEnvironmentVariable("LOCALAPPDATA");
    QString d;
    if (!la.isEmpty()) {
        d = la + "\\CHANGMEN";
    } else {
        // Fallback: use Qt-managed app-local data path.
        d = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation) + "\\CHANGMEN";
    }
    QDir().mkpath(d);
    return d;
}

QString zhSeverity(const QString& s) {
    const QString k = s.trimmed().toLower();
    if (k == "critical") return "严重";
    if (k == "high") return "高";
    if (k == "medium") return "中";
    if (k == "low") return "低";
    if (k == "debug") return "调试";
    return s;
}

QString zhRule(const QString& rule) {
    QString r = rule;
    r.replace("Correlated hollowing chain", "关联空心化攻击链", Qt::CaseInsensitive);
    r.replace("Direct syscall source anomaly", "直接系统调用源异常", Qt::CaseInsensitive);
    r.replace("Syscall stack return anomaly", "系统调用栈返回异常", Qt::CaseInsensitive);
    r.replace("RET-gadget syscall origin anomaly", "RET-gadget 系统调用来源异常", Qt::CaseInsensitive);
    r.replace("Remote process VM write primitive", "远程进程内存写入原语", Qt::CaseInsensitive);
    r.replace("Remote thread create", "远程线程创建", Qt::CaseInsensitive);
    r.replace("Remote thread context manipulation", "远程线程上下文篡改", Qt::CaseInsensitive);
    r.replace("VAD tree image base mismatch", "VAD 树镜像基址不一致", Qt::CaseInsensitive);
    r.replace("VAD/PEB image base mismatch", "VAD/PEB 镜像基址不一致", Qt::CaseInsensitive);
    r.replace("WFP blocked flow", "WFP 阻断流量", Qt::CaseInsensitive);
    r.replace("WFP flow telemetry", "WFP 流量遥测", Qt::CaseInsensitive);
    return r;
}

QString zhSummary(const QString& summary) {
    QString s = summary;
    s.replace("network flow blocked by policy", "网络流量被策略阻断", Qt::CaseInsensitive);
    s.replace("possible injection", "疑似注入", Qt::CaseInsensitive);
    s.replace("possible stack spoofing", "疑似栈伪造", Qt::CaseInsensitive);
    return s;
}

QString makeRuleGroupKey(const QJsonObject& o) {
    return o.value("sensor").toString() + "|" + o.value("rule").toString();
}

int severityRank(const QString& sev) {
    const QString s = sev.trimmed().toLower();
    if (s == "critical") return 4;
    if (s == "high") return 3;
    if (s == "medium") return 2;
    if (s == "low") return 1;
    return 0;
}

QStringList ruleDesignLines(const QString& rule) {
    if (rule.contains("DLL hijack", Qt::CaseInsensitive)) {
        return {
            "logic: (路径异常 && 系统同名) || (路径异常 && 低信任签名)",
            "c1: 受信任/系统进程加载 DLL",
            "c2: DLL 不在白名单目录",
            "c3: DLL 与系统已知名称冲突",
            "c4: 签名无效或低信任"
        };
    }
    if (rule.contains("Correlated hollowing chain", Qt::CaseInsensitive)) {
        return {
            "logic: process_create + vad_mismatch + behavior_signal",
            "c1: 在时间窗口内出现多信号",
            "c2: chainScore 达到策略阈值"
        };
    }
    return {
        "logic: 参考本地规则实现（LocalFindings）",
        "tip: 看下方 matched_evidence 和 raw context"
    };
}

QStringList matchedEvidenceLines(const QJsonObject& o) {
    QStringList out;
    const QString c = QString::fromUtf8(QJsonDocument(o.value("context").toObject()).toJson(QJsonDocument::Compact));
    auto has = [&](const char* key) { return c.contains(QString::fromLatin1(key), Qt::CaseInsensitive); };
    if (has("\"decision\"")) out << "decision: present";
    if (has("\"chainScore\"")) out << "chainScore: present";
    if (has("\"signals\"")) out << "signals: present";
    if (has("\"reasonBits\"")) out << "reasonBits: present";
    if (has("\"confidenceScore\"")) out << "confidenceScore: present";
    if (has("\"detectionScore\"")) out << "detectionScore: present";
    if (has("\"detectionReason\"")) out << "detectionReason: present";
    if (has("\"relatedAlertIds\"")) out << "relatedAlertIds: present";
    if (out.isEmpty()) out << "no structured key parsed; inspect raw context";
    return out;
}
} // namespace

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , ui(new Ui::MainWindow)
{
    ui->setupUi(this);
    ApplyModernUiStyle();
    setupFramelessWindow();

    // Layout polish (no .ui changes required).
    if (ui->verticalLayout_root) ui->verticalLayout_root->setContentsMargins(14, 14, 14, 14);
    if (ui->verticalLayout_root) ui->verticalLayout_root->setSpacing(12);
    if (ui->verticalLayout_overview) ui->verticalLayout_overview->setSpacing(12);
    if (ui->verticalLayout_findings) ui->verticalLayout_findings->setSpacing(10);
    if (ui->horizontalLayout_filters) ui->horizontalLayout_filters->setSpacing(10);
    if (ui->gridLayout_agent) ui->gridLayout_agent->setHorizontalSpacing(10);
    if (ui->gridLayout_agent) ui->gridLayout_agent->setVerticalSpacing(10);
    if (ui->tabWidget && ui->tab_policy) {
        const int policyTab = ui->tabWidget->indexOf(ui->tab_policy);
        if (policyTab >= 0) {
            ui->tabWidget->removeTab(policyTab);
        }
    }

    setWindowTitle("CHANGMEN Console - UI R2");
    chkShowBackground_ = new QCheckBox("显示背景噪音");
    chkFocusChain_ = new QCheckBox("聚焦选中链路");
    chkGroupByRule_ = new QCheckBox("按规则聚合");
    chkAgentLog_ = new QCheckBox("显示 Agent 日志");
    chkGroupByRule_->setChecked(true);
    btnKillProcess_ = new QPushButton("结束选中进程");
    lblSummary_ = new QLabel("需处置 0 条 | 背景噪音 0 条");
    ui->horizontalLayout_filters->insertWidget(0, lblSummary_);
    ui->horizontalLayout_filters->addWidget(chkShowBackground_);
    ui->horizontalLayout_filters->addWidget(chkFocusChain_);
    ui->horizontalLayout_filters->addWidget(chkGroupByRule_);
    ui->horizontalLayout_filters->addWidget(btnKillProcess_);
    if (ui->gridLayout_agent) {
        ui->gridLayout_agent->addWidget(chkAgentLog_, 3, 1, 1, 2);
    }
    // Keep config minimal for end users: hide findings/policy path controls.
    if (ui->label_findingsPath) ui->label_findingsPath->hide();
    if (ui->edit_findingsPath) ui->edit_findingsPath->hide();
    if (ui->btn_browseFindings) ui->btn_browseFindings->hide();
    if (ui->label_policyPath) ui->label_policyPath->hide();
    if (ui->edit_policyPath) ui->edit_policyPath->hide();
    if (ui->btn_openPolicyFolder) ui->btn_openPolicyFolder->hide();
    if (ui->btn_openPolicy) ui->btn_openPolicy->hide();
    if (ui->btn_writeExamplePolicy) ui->btn_writeExamplePolicy->hide();
    if (ui->text_policyPreview) ui->text_policyPreview->hide();
    if (ui->label_policyHelp) ui->label_policyHelp->hide();

    networkWfp_ = new NetworkWfpWidget(this);
    ui->tabWidget->addTab(networkWfp_, QStringLiteral("网络拦截"));
    processManager_ = new ProcessManagerWidget(this);
    if (ui->verticalLayout_process) {
        ui->verticalLayout_process->addWidget(processManager_);
        if (ui->label_processHint) {
            ui->label_processHint->hide();
        }
    }
    connect(ui->edit_agentExePath, &QLineEdit::textChanged, this, [this](const QString& t) {
        if (networkWfp_) networkWfp_->setAgentExePath(t);
        if (processManager_) processManager_->setAgentExePath(t);
    });
    connect(ui->edit_findingsPath, &QLineEdit::textChanged, this, [this](const QString& t) {
        if (networkWfp_) networkWfp_->setFindingsPath(t);
        startTail();
    });


    agentProc_ = new QProcess(this);
    tailTimer_ = new QTimer(this);
    tailTimer_->setInterval(300);
    connect(tailTimer_, &QTimer::timeout, this, &MainWindow::pollTail);

    connect(ui->btn_browseAgentExe, &QPushButton::clicked, this, [this] {
        const QString p = QFileDialog::getOpenFileName(this, "选择 ChangmenAgent.exe", QString(), "Executable (*.exe)");
        if (!p.isEmpty()) ui->edit_agentExePath->setText(p);
        saveSettings();
    });
    connect(ui->btn_browseFindings, &QPushButton::clicked, this, [this] {
        const QString p = QFileDialog::getOpenFileName(this, "选择 changmen_findings.jsonl", QString(), "JSONL (*.jsonl);;All (*.*)");
        if (!p.isEmpty()) ui->edit_findingsPath->setText(p);
        saveSettings();
        startTail();
    });
    connect(ui->btn_openPolicyFolder, &QPushButton::clicked, this, &MainWindow::openPolicyFolder);
    connect(ui->btn_openPolicy, &QPushButton::clicked, this, &MainWindow::openPolicyFile);
    connect(ui->btn_writeExamplePolicy, &QPushButton::clicked, this, &MainWindow::writeExamplePolicy);

    connect(ui->btn_startAgent, &QPushButton::clicked, this, &MainWindow::startAgent);
    connect(ui->btn_stopAgent, &QPushButton::clicked, this, &MainWindow::stopAgent);
    connect(ui->btn_restartAgent, &QPushButton::clicked, this, &MainWindow::restartAgent);

    connect(ui->btn_clearFindings, &QPushButton::clicked, this, [this] {
        findings_.clear();
        ui->table_findings->setRowCount(0);
        ui->text_findingDetail->clear();
    });

    auto refilter = [this] { rebuildFindingsTable(); };
    connect(ui->combo_severity, &QComboBox::currentTextChanged, this, refilter);
    connect(ui->edit_pidFilter, &QLineEdit::textChanged, this, refilter);
    connect(ui->edit_textFilter, &QLineEdit::textChanged, this, refilter);
    connect(chkShowBackground_, &QCheckBox::toggled, this, refilter);
    connect(chkFocusChain_, &QCheckBox::toggled, this, refilter);
    connect(chkGroupByRule_, &QCheckBox::toggled, this, refilter);
    connect(chkAgentLog_, &QCheckBox::toggled, this, [this](bool enabled) {
        agentLogEnabled_ = enabled;
        if (!agentLogEnabled_) {
            ui->text_agentLog->setPlainText("Agent 输出已默认静默（防刷屏）。可随时勾选“显示 Agent 日志”查看实时输出。");
        }
        saveSettings();
    });
    connect(btnKillProcess_, &QPushButton::clicked, this, &MainWindow::killSelectedProcess);

    connect(ui->table_findings, &QTableWidget::currentCellChanged, this, [this](int currentRow, int, int, int) {
        if (currentRow < 0 || currentRow >= ui->table_findings->rowCount()) {
            ui->text_findingDetail->clear();
            return;
        }
        const int idx = ui->table_findings->item(currentRow, 0)->data(Qt::UserRole).toInt();
        const QString groupKey = ui->table_findings->item(currentRow, 0)->data(Qt::UserRole + 1).toString();
        if (!groupKey.isEmpty() && groupedRuleMembers_.contains(groupKey)) {
            const auto members = groupedRuleMembers_.value(groupKey);
            if (members.isEmpty()) {
                ui->text_findingDetail->clear();
                return;
            }
            QVector<int> sortedMembers = members;
            std::sort(sortedMembers.begin(), sortedMembers.end(), [this](int a, int b) {
                const auto ta = parseTs(findings_[a].obj);
                const auto tb = parseTs(findings_[b].obj);
                if (ta.isValid() && tb.isValid()) return ta > tb;
                return a > b;
            });
            const int repIdx = sortedMembers.first();
            const auto& rep = findings_[repIdx];
            QString detail = jsonToPretty(rep.obj);
            const QStringList design = ruleDesignLines(rep.obj.value("rule").toString());
            const QStringList evidence = matchedEvidenceLines(rep.obj);
            detail += "\n\n=== 规则设计（Rule Design）===\n";
            for (const auto& l : design) detail += "- " + l + "\n";
            detail += "\n=== 命中证据（Matched Evidence）===\n";
            for (const auto& l : evidence) detail += "- " + l + "\n";
            detail += QString("\n=== 聚合统计 ===\n- 规则: %1\n- 命中次数: %2\n- 关联进程数: %3\n")
                          .arg(rep.obj.value("rule").toString())
                          .arg(members.size())
                          .arg([&] {
                              QSet<qint64> pids;
                              for (int m : members) pids.insert(findings_[m].obj.value("pid").toVariant().toLongLong());
                              return pids.size();
                          }());
            detail += "\n=== 该规则下原始事件（最近20条）===\n";
            const int showN = std::min(20, static_cast<int>(sortedMembers.size()));
            for (int k = 0; k < showN; ++k) {
                const auto& ev = findings_[sortedMembers[k]].obj;
                detail += QString("- [%1] pid=%2 | %3\n")
                              .arg(ev.value("ts").toString(),
                                   QString::number(ev.value("pid").toVariant().toLongLong()),
                                   zhSummary(ev.value("summary").toString()));
            }
            ui->text_findingDetail->setPlainText(detail);
            return;
        }
        if (idx >= 0 && idx < findings_.size()) {
            const QString oldFocusedParent = focusedParentId_;
            const auto& cur = findings_[idx];
            if (cur.isCorrelated) {
                focusedParentId_ = cur.alertId;
            } else if (cur.isChild && !cur.parentId.isEmpty()) {
                focusedParentId_ = cur.parentId;
            } else if (!chkFocusChain_->isChecked()) {
                focusedParentId_.clear();
            }

            QString detail = jsonToPretty(cur.obj);
            if (!focusedParentId_.isEmpty()) {
                QStringList childLines;
                for (int i = 0; i < findings_.size(); ++i) {
                    const auto& r = findings_[i];
                    if (r.parentId == focusedParentId_) {
                        childLines << QString("- [%1] %2 | pid=%3 | %4")
                                          .arg(zhSeverity(r.obj.value("severity").toString()),
                                               zhRule(r.obj.value("rule").toString()),
                                               QString::number(r.obj.value("pid").toVariant().toLongLong()),
                                               zhSummary(r.obj.value("summary").toString()));
                    }
                }
                if (!childLines.isEmpty()) {
                    detail += "\n\n=== 子告警列表（当前链路）===\n";
                    detail += childLines.join("\n");
                }
            }
            ui->text_findingDetail->setPlainText(detail);
            if (chkFocusChain_->isChecked() && oldFocusedParent != focusedParentId_) {
                rebuildFindingsTable();
            }
        }
    });

    connect(agentProc_, &QProcess::readyReadStandardOutput, this, [this] {
        if (!agentLogEnabled_) {
            agentProc_->readAllStandardOutput();
            return;
        }
        logAgent(QString::fromLocal8Bit(agentProc_->readAllStandardOutput()));
    });
    connect(agentProc_, &QProcess::readyReadStandardError, this, [this] {
        if (!agentLogEnabled_) {
            agentProc_->readAllStandardError();
            return;
        }
        logAgent(QString::fromLocal8Bit(agentProc_->readAllStandardError()));
    });
    connect(agentProc_, &QProcess::stateChanged, this, [this](QProcess::ProcessState) {
        updateAgentState();
    });

    setupFindingsTable();
    loadSettings();
    if (networkWfp_) {
        networkWfp_->setAgentExePath(ui->edit_agentExePath->text());
        networkWfp_->setFindingsPath(ui->edit_findingsPath->text());
    }
    updateAgentState();
    refreshPolicyPreview();
    startTail();
}

MainWindow::~MainWindow()
{
    stopTail();
    stopAgent();
    delete ui;
}

void MainWindow::loadSettings() {
    QSettings s(localAppDataChangmenDir() + "\\gui.ini", QSettings::IniFormat);
    QString agentPath = s.value("agentExePath", "").toString().trimmed();
    if (agentPath.isEmpty() || !QFile::exists(agentPath)) {
        agentPath = defaultAgentExePath();
    }
    ui->edit_agentExePath->setText(agentPath);
    ui->edit_findingsPath->setText(defaultFindingsPath());
    ui->edit_policyPath->setText(defaultPolicyPath());
    ui->chk_localOnly->setChecked(s.value("localOnly", true).toBool());
    agentLogEnabled_ = s.value("agentLogEnabled", false).toBool();
    if (chkAgentLog_) chkAgentLog_->setChecked(agentLogEnabled_);
}

void MainWindow::saveSettings() {
    QSettings s(localAppDataChangmenDir() + "\\gui.ini", QSettings::IniFormat);
    s.setValue("agentExePath", ui->edit_agentExePath->text());
    s.setValue("localOnly", ui->chk_localOnly->isChecked());
    s.setValue("agentLogEnabled", agentLogEnabled_);
}

QString MainWindow::defaultAgentExePath() const {
    QString baseDir = QCoreApplication::applicationDirPath();
    if (baseDir.isEmpty()) {
        baseDir = QFileInfo(QCoreApplication::applicationFilePath()).absolutePath();
    }
    return QDir(baseDir).filePath("agent\\ChangmenAgent.exe");
}

QString MainWindow::defaultFindingsPath() const {
    QString baseDir = QCoreApplication::applicationDirPath();
    if (baseDir.isEmpty()) {
        baseDir = localAppDataChangmenDir();
    }
    return QDir(baseDir).filePath("changmen_findings.jsonl");
}

QString MainWindow::defaultPolicyPath() const {
    QString baseDir = QCoreApplication::applicationDirPath();
    if (baseDir.isEmpty()) {
        baseDir = localAppDataChangmenDir();
    }
    const QString policyDir = QDir(baseDir).filePath("config");
    QDir().mkpath(policyDir);
    return QDir(policyDir).filePath("local_policy.json");
}

QString MainWindow::defaultWhitelistPath() const {
    return localAppDataChangmenDir() + "\\local_whitelist.jsonl";
}

void MainWindow::logAgent(const QString& line) {
    const QString t = QDateTime::currentDateTime().toString("yyyy-MM-dd HH:mm:ss");
    ui->text_agentLog->appendPlainText("[" + t + "] " + line.trimmed());
}

void MainWindow::startAgent() {
    if (agentProc_->state() != QProcess::NotRunning) return;
    const QString exe = ui->edit_agentExePath->text().trimmed();
    if (exe.isEmpty() || !QFile::exists(exe)) {
        QMessageBox::warning(this, "CHANGMEN", "请先选择有效的 ChangmenAgent.exe 路径。");
        return;
    }
    saveSettings();

    QStringList args;
    if (ui->chk_localOnly->isChecked()) args << "--local-only";

    // Environment variables for policy/findings paths.
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    const QString findingsPath = defaultFindingsPath();
    ui->edit_findingsPath->setText(findingsPath);
    env.insert("CHANGMEN_FINDINGS_PATH", findingsPath);
    const QString policyPath = defaultPolicyPath();
    ui->edit_policyPath->setText(policyPath);
    env.insert("CHANGMEN_LOCAL_POLICY_PATH", policyPath);
    env.insert("CHANGMEN_LOCAL_DETECT", "1");
    env.insert("CHANGMEN_LOCAL_WHITELIST_PATH", defaultWhitelistPath());

    agentProc_->setProcessEnvironment(env);
    agentProc_->setProgram(exe);
    agentProc_->setArguments(args);
    agentProc_->setWorkingDirectory(QFileInfo(exe).absolutePath());
    agentProc_->start();
    startTail();
    updateAgentState();
}

void MainWindow::stopAgent() {
    if (agentProc_->state() == QProcess::NotRunning) return;
    agentProc_->terminate();
    if (!agentProc_->waitForFinished(1500)) {
        agentProc_->kill();
    }
    updateAgentState();
}

void MainWindow::restartAgent() {
    stopAgent();
    startAgent();
}

void MainWindow::updateAgentState() {
    const bool running = agentProc_->state() != QProcess::NotRunning;
    ui->label_agentState->setText(running ? "Agent: 运行中" : "Agent: 未运行");
    ui->btn_startAgent->setEnabled(!running);
    ui->btn_stopAgent->setEnabled(running);
    ui->btn_restartAgent->setEnabled(true);
    if (!agentLogEnabled_) {
        ui->text_agentLog->setPlainText("Agent 输出已默认静默（防刷屏）。可随时勾选“显示 Agent 日志”查看实时输出。");
    }
    refreshDriverStatus();
}

void MainWindow::setupFramelessWindow() {
    // Frameless shell: modern look and custom title bar.
    setWindowFlags(Qt::Window | Qt::FramelessWindowHint);
    setAttribute(Qt::WA_TranslucentBackground, false);
    if (menuBar()) menuBar()->hide();
    if (statusBar()) statusBar()->hide();

    if (!ui->verticalLayout_root) return;
    titleBar_ = new QWidget(this);
    titleBar_->setObjectName("title_bar");
    titleBar_->setFixedHeight(42);
    titleBar_->setStyleSheet(
        "QWidget#title_bar { background:#ffffff; border:1px solid #d8dde5; border-radius:8px; }");

    auto* titleLayout = new QHBoxLayout(titleBar_);
    titleLayout->setContentsMargins(10, 4, 8, 4);
    titleLayout->setSpacing(8);

    auto* titleLabel = new QLabel("CHANGMEN Console - UI R2", titleBar_);
    titleLabel->setStyleSheet("QLabel { color:#1f1f1f; font-weight:600; }");
    titleLayout->addWidget(titleLabel);
    titleLayout->addStretch();

    auto* btnMin = new QPushButton("-", titleBar_);
    auto* btnMax = new QPushButton("+", titleBar_);
    auto* btnClose = new QPushButton("x", titleBar_);
    btnMin->setFixedSize(28, 24);
    btnMax->setFixedSize(28, 24);
    btnClose->setFixedSize(28, 24);
    applyWindowButtonStyle(btnMin, "#edf1f6");
    applyWindowButtonStyle(btnMax, "#edf1f6");
    applyWindowButtonStyle(btnClose, "#fbe9e6");
    connect(btnMin, &QPushButton::clicked, this, &QWidget::showMinimized);
    connect(btnMax, &QPushButton::clicked, this, [this] {
        isMaximized() ? showNormal() : showMaximized();
    });
    connect(btnClose, &QPushButton::clicked, this, &QWidget::close);
    titleLayout->addWidget(btnMin);
    titleLayout->addWidget(btnMax);
    titleLayout->addWidget(btnClose);

    ui->verticalLayout_root->insertWidget(0, titleBar_);
    titleBar_->installEventFilter(this);
    titleLabel->installEventFilter(this);
}

void MainWindow::applyWindowButtonStyle(QPushButton* btn, const QString& hoverColor) {
    if (!btn) return;
    btn->setStyleSheet(QString(
        "QPushButton { background:#ffffff; border:1px solid #cfd6e0; border-radius:5px; color:#1f1f1f; }"
        "QPushButton:hover { background:%1; }"
        "QPushButton:pressed { background:#e4e9f1; }").arg(hoverColor));
}

bool MainWindow::eventFilter(QObject* watched, QEvent* event) {
    if (watched == titleBar_ && event->type() == QEvent::MouseButtonDblClick) {
        isMaximized() ? showNormal() : showMaximized();
        return true;
    }
    if ((watched == titleBar_ || watched->parent() == titleBar_)) {
        if (event->type() == QEvent::MouseButtonPress) {
            auto* e = static_cast<QMouseEvent*>(event);
            if (e->button() == Qt::LeftButton) {
                draggingWindow_ = true;
                dragOffset_ = e->globalPosition().toPoint() - frameGeometry().topLeft();
                return true;
            }
        } else if (event->type() == QEvent::MouseMove && draggingWindow_) {
            auto* e = static_cast<QMouseEvent*>(event);
            if (!isMaximized()) {
                move(e->globalPosition().toPoint() - dragOffset_);
            }
            return true;
        } else if (event->type() == QEvent::MouseButtonRelease) {
            auto* e = static_cast<QMouseEvent*>(event);
            if (e->button() == Qt::LeftButton) {
                draggingWindow_ = false;
                return true;
            }
        }
    }
    return QMainWindow::eventFilter(watched, event);
}

void MainWindow::openPolicyFolder() {
    const QString p = ui->edit_policyPath->text().trimmed();
    const QString dir = p.isEmpty() ? QFileInfo(defaultPolicyPath()).absolutePath() : QFileInfo(p).absolutePath();
    QDesktopServices::openUrl(QUrl::fromLocalFile(dir));
}

void MainWindow::openPolicyFile() {
    const QString p = ui->edit_policyPath->text().trimmed();
    const QString file = p.isEmpty() ? defaultPolicyPath() : p;
    QDesktopServices::openUrl(QUrl::fromLocalFile(file));
}

void MainWindow::writeExamplePolicy() {
    const QString file = ui->edit_policyPath->text().trimmed().isEmpty() ? defaultPolicyPath() : ui->edit_policyPath->text().trimmed();
    QDir().mkpath(QFileInfo(file).absolutePath());
    const QByteArray example =
        "{\n"
        "  \"version\": 1,\n"
        "  \"policyReloadIntervalMs\": 2000,\n"
        "  \"findingDedupeWindowSec\": 8,\n"
        "  \"chainWindowSec\": 20,\n"
        "  \"chainCriticalScore\": 85,\n"
        "  \"chainHighScore\": 60,\n"
        "  \"w_remoteVmWrite\": 30,\n"
        "  \"w_protectWx\": 25,\n"
        "  \"w_remoteThread\": 30,\n"
        "  \"w_apcQueue\": 20,\n"
        "  \"w_setContext\": 30,\n"
        "  \"w_vadMismatch\": 25,\n"
        "  \"trustedPublishers\": [\"Microsoft Windows\", \"Microsoft Corporation\"],\n"
        "  \"allow\": [\n"
        "    {\"id\":\"downrank_microsoft_system32\",\"action\":\"downrank\",\"imagePathRegex\":\"\\\\\\\\Windows\\\\\\\\System32\\\\\\\\.*\\\\\\\\.exe$\",\"isMicrosoft\":\"true\"}\n"
        "  ],\n"
        "  \"deny\": []\n"
        "}\n";
    QFile f(file);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        QMessageBox::warning(this, "CHANGMEN", "写入策略失败：" + file);
        return;
    }
    f.write(example);
    f.close();
    ui->edit_policyPath->setText(file);
    saveSettings();
    refreshPolicyPreview();
    QMessageBox::information(this, "CHANGMEN", "已写入示例策略到：\n" + file + "\n保存后约 2 秒内生效。");
}

void MainWindow::refreshPolicyPreview() {
    const QString file = ui->edit_policyPath->text().trimmed().isEmpty() ? defaultPolicyPath() : ui->edit_policyPath->text().trimmed();
    QFile f(file);
    if (!f.open(QIODevice::ReadOnly)) {
        ui->text_policyPreview->setPlainText("策略文件不存在：\n" + file + "\n\n点击“写入示例策略到默认路径”可生成。");
        return;
    }
    ui->text_policyPreview->setPlainText(QString::fromUtf8(f.readAll()));
}

void MainWindow::setupFindingsTable() {
    ui->table_findings->setColumnCount(6);
    ui->table_findings->setHorizontalHeaderLabels(QStringList() << "优先级" << "时间" << "严重级别" << "进程ID" << "规则" << "摘要");
    ui->table_findings->horizontalHeader()->setStretchLastSection(true);
    ui->table_findings->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    ui->table_findings->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    ui->table_findings->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    ui->table_findings->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    ui->table_findings->horizontalHeader()->setSectionResizeMode(4, QHeaderView::Interactive);
    ui->table_findings->horizontalHeader()->setSectionResizeMode(5, QHeaderView::Stretch);
    ui->table_findings->setSortingEnabled(false);

    ui->table_findings->setAlternatingRowColors(true);
    ui->table_findings->setShowGrid(false);
    ui->table_findings->verticalHeader()->setVisible(false);
    ui->table_findings->setWordWrap(false);
    ui->table_findings->setCornerButtonEnabled(false);
    ui->table_findings->setFrameShape(QFrame::NoFrame);
    ui->table_findings->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
    ui->table_findings->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
    ui->table_findings->horizontalHeader()->setHighlightSections(false);
    ui->table_findings->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    ui->table_findings->horizontalHeader()->setMinimumHeight(34);
    ui->table_findings->verticalHeader()->setDefaultSectionSize(32);

    if (ui->splitter_findings) {
        ui->splitter_findings->setStretchFactor(0, 3);
        ui->splitter_findings->setStretchFactor(1, 2);
        ui->splitter_findings->setHandleWidth(10);
    }
}

void MainWindow::rebuildRelationshipsAndClassification() {
    QHash<QString, int> idToIdx;
    for (int i = 0; i < findings_.size(); ++i) {
        auto& r = findings_[i];
        r.alertId = alertIdFromJson(r.obj);
        r.parentId.clear();
        r.isChild = false;
        r.isCorrelated = r.obj.value("rule").toString().contains("Correlated ", Qt::CaseInsensitive);
        r.chainScore = chainScoreOf(r.obj);
        r.isActionable = false;
        r.isBackground = false;
        r.priorityTier = 0;
        idToIdx[r.alertId] = i;
    }

    // 1) explicit parent mapping from context.relatedAlertIds / context.parentCorrelatedId
    for (int i = 0; i < findings_.size(); ++i) {
        auto& parent = findings_[i];
        const auto ctx = parent.obj.value("context").toObject();
        const auto explicitParent = ctx.value("parentCorrelatedId").toString();
        if (!explicitParent.isEmpty()) {
            parent.parentId = explicitParent;
            parent.isChild = true;
            continue;
        }
        if (!parent.isCorrelated) continue;
        const auto arr = ctx.value("relatedAlertIds").toArray();
        for (const auto& v : arr) {
            const QString cid = v.toString();
            if (!idToIdx.contains(cid)) continue;
            auto& child = findings_[idToIdx[cid]];
            child.parentId = parent.alertId;
            child.isChild = true;
        }
    }

    // 2) heuristic parenting (same pid, near timestamp, known child rule)
    static const QStringList childRules = {
        "VAD tree image base mismatch",
        "VAD/PEB image base mismatch",
        "Remote process VM write primitive",
        "Remote thread create",
        "Remote thread context manipulation",
        "Direct syscall source anomaly",
        "Syscall stack return anomaly",
        "RET-gadget syscall origin anomaly"
    };
    for (int i = 0; i < findings_.size(); ++i) {
        auto& child = findings_[i];
        if (child.isCorrelated || child.isChild) continue;
        const QString rule = child.obj.value("rule").toString();
        bool maybeChild = false;
        for (const auto& rr : childRules) {
            if (rule.contains(rr, Qt::CaseInsensitive)) { maybeChild = true; break; }
        }
        if (!maybeChild) continue;
        const qint64 pid = child.obj.value("pid").toVariant().toLongLong();
        const auto ts = parseTs(child.obj);
        int chosen = -1;
        qint64 bestDelta = LLONG_MAX;
        for (int j = 0; j < findings_.size(); ++j) {
            if (!findings_[j].isCorrelated) continue;
            if (findings_[j].obj.value("pid").toVariant().toLongLong() != pid) continue;
            const auto pts = parseTs(findings_[j].obj);
            if (!pts.isValid() || !ts.isValid()) continue;
            const qint64 d = qAbs(pts.msecsTo(ts));
            if (d <= 10000 && d < bestDelta) { bestDelta = d; chosen = j; }
        }
        if (chosen >= 0) {
            child.parentId = findings_[chosen].alertId;
            child.isChild = true;
        }
    }

    // 3) classify actionable/background
    for (auto& r : findings_) {
        const auto reasons = decisionReasons(r.obj);
        const bool baselineOrAllow = hasReasonPrefix(reasons, "policy:allow:") || hasReasonPrefix(reasons, "baseline:");
        const bool microsoftSigned = hasReason(reasons, "publisher:Microsoft");
        const bool downranked = hasReasonPrefix(reasons, "policy:downrank:") || hasReason(reasons, "precondition:chainScore_too_low_downrank");
        const bool highUnsignedSingle = (!r.isCorrelated && !r.isChild && r.chainScore >= 70 && isUnsignedByReasons(reasons));

        // Priority 1 (red): Correlated chain with chainScore >= 70.
        if (r.isCorrelated && r.chainScore >= 70) {
            r.priorityTier = 1;
            r.isActionable = true;
            r.isBackground = false;
            continue;
        }
        // Priority 2 (orange): unsigned + chainScore >= 70 + not absorbed by correlated.
        if (highUnsignedSingle) {
            r.priorityTier = 2;
            r.isActionable = true;
            r.isBackground = false;
            continue;
        }
        // Priority 3 (gray): Microsoft signed / baseline / policy downrank (+ children).
        if (r.isChild || microsoftSigned || baselineOrAllow || downranked) {
            r.priorityTier = 3;
            r.isActionable = false;
            r.isBackground = true;
            continue;
        }
        // Remaining singles are treated as background by default.
        r.priorityTier = 3;
        r.isActionable = false;
        r.isBackground = true;
    }
}

bool MainWindow::passFilters(const FindingRow& row) const {
    const QJsonObject& o = row.obj;
    const QString sev = o.value("severity").toString();
    const QString rule = o.value("rule").toString();
    const QString summary = o.value("summary").toString();
    const QString pid = QString::number(o.value("pid").toVariant().toLongLong());

    const QString wantSev = ui->combo_severity->currentText();
    if (wantSev != "all" && sev != wantSev) return false;

    const QString wantPid = ui->edit_pidFilter->text().trimmed();
    if (!wantPid.isEmpty() && pid != wantPid) return false;

    const QString q = ui->edit_textFilter->text().trimmed();
    if (!q.isEmpty()) {
        const QString ctx = QString::fromUtf8(QJsonDocument(o.value("context").toObject()).toJson(QJsonDocument::Compact));
        const QString all = (rule + " " + summary + " " + ctx).toLower();
        if (!all.contains(q.toLower())) return false;
    }
    if (!chkShowBackground_->isChecked() && row.isBackground && !row.isActionable) {
        return false;
    }
    if (chkFocusChain_->isChecked() && !focusedParentId_.isEmpty()) {
        if (!(row.alertId == focusedParentId_ || row.parentId == focusedParentId_)) {
            return false;
        }
    }
    return true;
}

void MainWindow::rebuildFindingsTable() {
    rebuildRelationshipsAndClassification();
    groupedRuleMembers_.clear();

    QString selectedKey;
    const int oldRow = ui->table_findings->currentRow();
    if (oldRow >= 0 && oldRow < ui->table_findings->rowCount()) {
        QTableWidgetItem* it = ui->table_findings->item(oldRow, 0);
        if (it) {
            const int idx = it->data(Qt::UserRole).toInt();
            if (idx >= 0 && idx < findings_.size()) {
                selectedKey = findingStableKey(findings_[idx].obj);
            }
        }
    }

    ui->table_findings->setUpdatesEnabled(false);
    ui->table_findings->setRowCount(0);
    int row = 0;
    int selectedRowAfter = -1;
    int actionableCount = 0;
    int backgroundCount = 0;
    for (const auto& rr : findings_) {
        if (rr.isActionable) actionableCount++;
        else backgroundCount++;
    }
    lblSummary_->setText(QString("需处置 %1 条 | 背景噪音 %2 条").arg(actionableCount).arg(backgroundCount));
    refreshOverviewStatus(actionableCount, backgroundCount);

    const bool groupByRule = chkGroupByRule_ && chkGroupByRule_->isChecked();
    QHash<QString, int> groupRowByKey;

    for (int i = 0; i < findings_.size(); ++i) {
        const auto& fr = findings_[i];
        const QJsonObject o = fr.obj;
        if (!passFilters(fr)) continue;
        if (groupByRule) {
            const QString gk = makeRuleGroupKey(o);
            groupedRuleMembers_[gk].push_back(i);
            if (groupRowByKey.contains(gk)) {
                const int existingRow = groupRowByKey.value(gk);
                auto* cnt = ui->table_findings->item(existingRow, 0);
                const int oldCount = cnt->data(Qt::UserRole + 2).toInt();
                cnt->setData(Qt::UserRole + 2, oldCount + 1);
                cnt->setText(QString("聚合(%1)").arg(oldCount + 1));
                cnt->setData(Qt::UserRole, i); // representative: latest ingested

                // Update lastSeen if current record is newer.
                auto* timeIt = ui->table_findings->item(existingRow, 1);
                const auto oldTs = QDateTime::fromString(timeIt->text(), Qt::ISODateWithMs);
                const auto newTs = parseTs(o);
                const bool newer = (!oldTs.isValid() && newTs.isValid()) || (oldTs.isValid() && newTs.isValid() && newTs > oldTs);
                if (newer) {
                    timeIt->setText(o.value("ts").toString());
                    auto* sumIt = ui->table_findings->item(existingRow, 5);
                    if (sumIt) sumIt->setText(zhSummary(o.value("summary").toString()));
                }

                // Promote severity to highest seen.
                auto* sevIt = ui->table_findings->item(existingRow, 2);
                const int oldRank = sevIt ? sevIt->data(Qt::UserRole + 10).toInt() : 0;
                const int newRank = severityRank(o.value("severity").toString());
                if (sevIt && newRank > oldRank) {
                    sevIt->setData(Qt::UserRole + 10, newRank);
                    sevIt->setText(zhSeverity(o.value("severity").toString()));
                }

                // Show unique pid count for grouped row.
                QSet<qint64> pids;
                for (int idx : groupedRuleMembers_.value(gk)) {
                    pids.insert(findings_[idx].obj.value("pid").toVariant().toLongLong());
                }
                auto* pidIt = ui->table_findings->item(existingRow, 3);
                if (pidIt) pidIt->setText(QString("%1个PID").arg(pids.size()));
                continue;
            }
            groupRowByKey[gk] = row;
        }

        ui->table_findings->insertRow(row);
        auto mk = [&](int col, const QString& text) {
            auto* it = new QTableWidgetItem(text);
            if (col == 0) it->setData(Qt::UserRole, i); // store index
            ui->table_findings->setItem(row, col, it);
        };
        QString level = "优先级3(灰)";
        QColor rowColor(130, 130, 130);
        if (fr.priorityTier == 1) {
            level = "优先级1(红)";
            rowColor = QColor(220, 60, 60);
        } else if (fr.priorityTier == 2) {
            level = "优先级2(橙)";
            rowColor = QColor(230, 140, 40);
        } else if (fr.isChild) {
            level = "子信号";
        }
        mk(0, level);
        mk(1, o.value("ts").toString());
        mk(2, zhSeverity(o.value("severity").toString()));
        mk(3, QString::number(o.value("pid").toVariant().toLongLong()));
        mk(4, zhRule(o.value("rule").toString()));
        mk(5, zhSummary(o.value("summary").toString()));
        for (int c = 0; c < ui->table_findings->columnCount(); ++c) {
            auto* it = ui->table_findings->item(row, c);
            if (it) it->setForeground(rowColor);
        }
        if (groupByRule) {
            auto* it0 = ui->table_findings->item(row, 0);
            if (it0) {
                const QString gk = makeRuleGroupKey(o);
                it0->setData(Qt::UserRole + 1, gk);
                it0->setData(Qt::UserRole + 2, 1);
                it0->setText("聚合(1)");
            }
            auto* sevIt = ui->table_findings->item(row, 2);
            if (sevIt) sevIt->setData(Qt::UserRole + 10, severityRank(o.value("severity").toString()));
        }
        if (!selectedKey.isEmpty() && findingStableKey(o) == selectedKey) {
            selectedRowAfter = row;
        }
        row++;
    }
    ui->table_findings->setUpdatesEnabled(true);

    // Restore focus to previous selected finding if it still exists after refresh/filter.
    if (selectedRowAfter >= 0) {
        ui->table_findings->setCurrentCell(selectedRowAfter, 0);
        return;
    }
    // Keep previous behavior only when there was no prior selection.
    if (oldRow < 0 && ui->table_findings->rowCount() > 0) {
        ui->table_findings->setCurrentCell(0, 0);
    }
}

void MainWindow::refreshOverviewStatus(int actionableCount, int backgroundCount) {
    if (!ui->label_overviewSafetyTitle || !ui->label_overviewPendingCount || !ui->label_overviewSafetyIcon) {
        return;
    }
    if (actionableCount <= 0) {
        ui->label_overviewSafetyIcon->setText(QStringLiteral("✓"));
        ui->label_overviewSafetyTitle->setText(QStringLiteral("当前十分安全"));
        ui->label_overviewPendingCount->setText(QStringLiteral("无待处置事件（背景噪音 %1 条）").arg(backgroundCount));
        ui->label_overviewSafetyTitle->setStyleSheet("font-size:22px; font-weight:700; color:#107c10;");
        ui->label_overviewSafetyIcon->setStyleSheet("font-size:56px; font-weight:700; color:#107c10;");
    } else {
        ui->label_overviewSafetyIcon->setText(QStringLiteral("!"));
        ui->label_overviewSafetyTitle->setText(QStringLiteral("需要关注安全事件"));
        ui->label_overviewPendingCount->setText(QStringLiteral("待处置 %1 条（背景噪音 %2 条）").arg(actionableCount).arg(backgroundCount));
        ui->label_overviewSafetyTitle->setStyleSheet("font-size:22px; font-weight:700; color:#d83b01;");
        ui->label_overviewSafetyIcon->setStyleSheet("font-size:56px; font-weight:700; color:#d83b01;");
    }
}

void MainWindow::refreshDriverStatus() {
    if (!ui->label_driverStatusMain || !ui->label_driverStatusDetail) {
        return;
    }
    const QString exe = ui->edit_agentExePath->text().trimmed();
    if (exe.isEmpty() || !QFile::exists(exe)) {
        ui->label_driverStatusMain->setText(QStringLiteral("Agent 未配置"));
        ui->label_driverStatusDetail->setText(QStringLiteral("请在“配置”页设置有效的 ChangmenAgent.exe 路径"));
        return;
    }
    QString edrOut;
    const bool edrProbe = runAgentControlCommand(QStringList() << "--kill-pid" << "0", &edrOut);
    const bool edrOk = edrProbe || edrOut.contains(QStringLiteral("拒绝关闭关键PID"));

    QString fltOut;
    const bool fltProbe = RunCmdCapture(QStringLiteral("fltmc"), QStringList() << "filters", &fltOut, 5000);
    const bool fltOk = fltProbe && fltOut.contains(QStringLiteral("ChangmenFilter"), Qt::CaseInsensitive);

    QString wfpOut;
    const bool wfpProbe = runAgentControlCommand(QStringList() << "--wfp-list-block", &wfpOut);
    const bool wfpOk = wfpProbe;

    const int okCount = (edrOk ? 1 : 0) + (fltOk ? 1 : 0) + (wfpOk ? 1 : 0);
    ui->label_driverStatusMain->setText(QStringLiteral("驱动加载状态：%1/3 可用").arg(okCount));

    QStringList lines;
    lines << QStringLiteral("%1 回调驱动(EDR): %2")
                 .arg(edrOk ? QStringLiteral("✓") : QStringLiteral("✗"),
                      edrOk ? QStringLiteral("已加载") : QStringLiteral("未加载/不可达"));
    lines << QStringLiteral("%1 文件驱动(Minifilter): %2")
                 .arg(fltOk ? QStringLiteral("✓") : QStringLiteral("✗"),
                      fltOk ? QStringLiteral("已加载") : QStringLiteral("未加载/未注册"));
    lines << QStringLiteral("%1 网络过滤驱动(WFP): %2")
                 .arg(wfpOk ? QStringLiteral("✓") : QStringLiteral("✗"),
                      wfpOk ? QStringLiteral("已加载") : QStringLiteral("未加载/不可达"));
    if (!wfpOk && !wfpOut.trimmed().isEmpty()) {
        lines << QStringLiteral("WFP探测输出: %1").arg(wfpOut.left(120).trimmed());
    }
    ui->label_driverStatusDetail->setText(lines.join("\n"));
    ui->label_driverStatusDetail->setWordWrap(true);
}

void MainWindow::addFindingFromJsonLine(const QByteArray& line) {
    QJsonParseError pe{};
    const QJsonDocument doc = QJsonDocument::fromJson(line, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject()) return;
    FindingRow r;
    r.obj = doc.object();
    findings_.push_back(r);
    // Keep bounded to avoid memory blowup.
    const int kMax = 5000;
    if (findings_.size() > kMax) {
        findings_.remove(0, findings_.size() - kMax);
    }
}

void MainWindow::startTail() {
    const QString p = ui->edit_findingsPath->text().trimmed();
    if (p.isEmpty()) return;
    const bool pathChanged = (findingsPath_ != p);
    findingsPath_ = p;
    if (pathChanged) {
        findingsPos_ = 0;
        tailFirstOpen_ = true;
    }
    if (!findingsFile_) findingsFile_ = new QFile(this);
    if (findingsFile_->isOpen()) findingsFile_->close();
    findingsFile_->setFileName(findingsPath_);
    // Start timer even if file not created yet; pollTail will attach when it appears.
    if (findingsFile_->exists() && findingsFile_->open(QIODevice::ReadOnly)) {
        if (tailFirstOpen_) {
            findingsPos_ = 0;
            tailFirstOpen_ = false;
        }
    }
    tailTimer_->start();
}

void MainWindow::stopTail() {
    if (tailTimer_) tailTimer_->stop();
    if (findingsFile_ && findingsFile_->isOpen()) findingsFile_->close();
}

void MainWindow::pollTail() {
    if (!findingsFile_) return;
    if (!findingsFile_->isOpen()) {
        if (!findingsFile_->exists()) return;
        if (!findingsFile_->open(QIODevice::ReadOnly)) return;
        if (tailFirstOpen_) {
            findingsPos_ = 0;
            tailFirstOpen_ = false;
        }
    }
    if (findingsPos_ > findingsFile_->size()) {
        // file rotated/truncated
        findingsPos_ = 0;
    }
    if (!findingsFile_->seek(findingsPos_)) return;
    bool changed = false;
    while (!findingsFile_->atEnd()) {
        const QByteArray line = findingsFile_->readLine();
        findingsPos_ = findingsFile_->pos();
        const QByteArray trimmed = line.trimmed();
        if (trimmed.isEmpty()) continue;
        addFindingFromJsonLine(trimmed);
        changed = true;
    }
    if (changed) {
        rebuildFindingsTable();
    }
}

int MainWindow::currentFindingIndex() const {
    const int r = ui->table_findings->currentRow();
    if (r < 0 || r >= ui->table_findings->rowCount()) return -1;
    auto* it = ui->table_findings->item(r, 0);
    if (!it) return -1;
    const int idx = it->data(Qt::UserRole).toInt();
    if (idx < 0 || idx >= findings_.size()) return -1;
    return idx;
}

bool MainWindow::runAgentControlCommand(const QStringList& args, QString* output) {
    const QString exe = ui->edit_agentExePath->text().trimmed();
    if (exe.isEmpty() || !QFile::exists(exe)) {
        QMessageBox::warning(this, "CHANGMEN", "请先在配置页设置有效的 ChangmenAgent.exe 路径。");
        return false;
    }
    QProcess p;
    p.setProgram(exe);
    p.setArguments(args);
    p.setWorkingDirectory(QFileInfo(exe).absolutePath());
    p.start();
    if (!p.waitForFinished(15000)) {
        p.kill();
        if (output) *output = "timeout";
        return false;
    }
    const QString out = QString::fromLocal8Bit(p.readAllStandardOutput() + p.readAllStandardError());
    if (output) *output = out;
    return p.exitCode() == 0;
}

void MainWindow::killSelectedProcess() {
    const int idx = currentFindingIndex();
    if (idx < 0) {
        QMessageBox::information(this, "CHANGMEN", "请先在告警表中选中一条记录。");
        return;
    }
    const qint64 pid = findings_[idx].obj.value("pid").toVariant().toLongLong();
    if (pid <= 0) {
        QMessageBox::warning(this, "CHANGMEN", "该记录没有有效 PID。");
        return;
    }
    const auto ret = QMessageBox::question(
        this, "CHANGMEN",
        QString("确认结束进程 PID=%1 ?\n这会执行 taskkill /F /T。").arg(pid));
    if (ret != QMessageBox::Yes) return;

    QString out;
    const bool ok = runAgentControlCommand(QStringList() << "--kill-pid" << QString::number(pid), &out);
    logAgent(QString("[ACTION] agent --kill-pid %1 -> exit=%2, output=%3")
                 .arg(pid)
                 .arg(ok ? 0 : 1)
                 .arg(out.trimmed()));
    if (ok) {
        QMessageBox::information(this, "CHANGMEN", QString("已尝试结束 PID=%1。").arg(pid));
    } else {
        QMessageBox::warning(this, "CHANGMEN", "结束进程失败（驱动/权限/设备路径异常）：\n" + out);
    }
}

