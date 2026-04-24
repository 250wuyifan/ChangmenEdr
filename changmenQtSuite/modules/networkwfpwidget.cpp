#include "networkwfpwidget.h"

#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGroupBox>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QHeaderView>
#include <QAbstractItemView>
#include <QPushButton>
#include <QLineEdit>
#include <QSpinBox>
#include <QPlainTextEdit>
#include <QTextBlock>
#include <QLabel>
#include <QMessageBox>
#include <QProcess>
#include <QFile>
#include <QJsonDocument>
#include <QJsonArray>
#include <QJsonObject>
#include <QFileInfo>
#include <QDir>
#include <QStandardPaths>
#include <QRegularExpression>

namespace {

QString localChangmenDir() {
    const QString la = qEnvironmentVariable("LOCALAPPDATA");
    QString d = la.isEmpty()
        ? QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation) + "\\CHANGMEN"
        : la + "\\CHANGMEN";
    QDir().mkpath(d);
    return d;
}

bool parseIpv4(const QString& s, QString* outIp) {
    static const QRegularExpression re(
        R"(^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$)");
    auto m = re.match(s.trimmed());
    if (!m.hasMatch()) return false;
    for (int i = 1; i <= 4; ++i) {
        bool ok = false;
        int v = m.captured(i).toInt(&ok);
        if (!ok || v > 255) return false;
    }
    if (outIp) *outIp = s.trimmed();
    return true;
}

} // namespace

QString NetworkWfpWidget::defaultRulesJsonPath() {
    return localChangmenDir() + "\\wfp_rules_local.json";
}

NetworkWfpWidget::NetworkWfpWidget(QWidget* parent) : QWidget(parent) {
    auto* root = new QVBoxLayout(this);

    lblStatus_ = new QLabel("配置总览中的 ChangmenAgent.exe 后，可同步驱动规则或添加拦截。");
    lblStatus_->setWordWrap(true);
    root->addWidget(lblStatus_);

    auto* grpRules = new QGroupBox("WFP 阻断规则（驱动侧）");
    auto* layRules = new QVBoxLayout(grpRules);
    tableRules_ = new QTableWidget(0, 3);
    tableRules_->setHorizontalHeaderLabels(QStringList() << "远端 IPv4" << "远端端口" << "说明");
    tableRules_->horizontalHeader()->setStretchLastSection(true);
    tableRules_->setSelectionBehavior(QAbstractItemView::SelectRows);
    tableRules_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    layRules->addWidget(tableRules_);

    auto* rowBtns = new QHBoxLayout;
    auto* btnSync = new QPushButton("从驱动同步");
    auto* btnAdd = new QPushButton("添加并下发");
    auto* btnDel = new QPushButton("删除选中（驱动）");
    auto* btnClear = new QPushButton("清空全部（驱动）");
    rowBtns->addWidget(btnSync);
    rowBtns->addWidget(btnAdd);
    rowBtns->addWidget(btnDel);
    rowBtns->addWidget(btnClear);
    rowBtns->addStretch();
    layRules->addLayout(rowBtns);

    auto* form = new QHBoxLayout;
    form->addWidget(new QLabel("IP"));
    editIp_ = new QLineEdit;
    editIp_->setPlaceholderText("例如 203.0.113.1，或 0.0.0.0 表示任意远端");
    form->addWidget(editIp_);
    form->addWidget(new QLabel("端口"));
    spinPort_ = new QSpinBox;
    spinPort_->setRange(0, 65535);
    spinPort_->setToolTip(QStringLiteral("0 表示任意远端端口（与驱动约定一致）"));
    spinPort_->setValue(0);
    form->addWidget(spinPort_);
    form->addStretch();
    layRules->addLayout(form);
    root->addWidget(grpRules);

    auto* grpFlow = new QGroupBox("从 findings 提取 WFP 流量（无需在告警里翻找）");
    auto* layFlow = new QVBoxLayout(grpFlow);
    layFlow->addWidget(new QLabel("使用总览中配置的 findings.jsonl 路径，扫描含 \"sensor\":\"wfp\" 的行，列出远端地址供下方选用。"));
    auto* flowBtns = new QHBoxLayout;
    auto* btnScan = new QPushButton("扫描 findings 中的 WFP");
    auto* btnUse = new QPushButton("将选中行填入 IP/端口");
    flowBtns->addWidget(btnScan);
    flowBtns->addWidget(btnUse);
    flowBtns->addStretch();
    layFlow->addLayout(flowBtns);
    textFlows_ = new QPlainTextEdit;
    textFlows_->setReadOnly(true);
    textFlows_->setMaximumBlockCount(5000);
    textFlows_->setPlaceholderText("点击「扫描」后在此显示最近的 WFP 流量摘要…");
    layFlow->addWidget(textFlows_);
    root->addWidget(grpFlow);

    connect(btnSync, &QPushButton::clicked, this, &NetworkWfpWidget::onSyncFromDriver);
    connect(btnAdd, &QPushButton::clicked, this, &NetworkWfpWidget::onAddRule);
    connect(btnDel, &QPushButton::clicked, this, &NetworkWfpWidget::onRemoveSelected);
    connect(btnClear, &QPushButton::clicked, this, &NetworkWfpWidget::onClearAllDriver);
    connect(btnScan, &QPushButton::clicked, this, &NetworkWfpWidget::onScanFindingsForWfp);
    connect(btnUse, &QPushButton::clicked, this, &NetworkWfpWidget::onImportFlowToForm);

    loadLocalTable();
}

void NetworkWfpWidget::setAgentExePath(const QString& path) {
    agentExe_ = path.trimmed();
}

void NetworkWfpWidget::setFindingsPath(const QString& path) {
    findingsPath_ = path.trimmed();
}

bool NetworkWfpWidget::runAgent(const QStringList& args, QString* out) {
    if (agentExe_.isEmpty() || !QFile::exists(agentExe_)) {
        QMessageBox::warning(this, "CHANGMEN", "请先在「总览」配置有效的 ChangmenAgent.exe。");
        return false;
    }
    QProcess p;
    p.setProgram(agentExe_);
    p.setArguments(args);
    p.setWorkingDirectory(QFileInfo(agentExe_).absolutePath());
    p.start();
    if (!p.waitForFinished(20000)) {
        p.kill();
        if (out) *out = QStringLiteral("timeout");
        return false;
    }
    const QString s = QString::fromLocal8Bit(p.readAllStandardOutput() + p.readAllStandardError());
    if (out) *out = s;
    return p.exitCode() == 0;
}

void NetworkWfpWidget::fillRulesTableFromDriverOutput(const QString& stdoutStderr) {
    tableRules_->setRowCount(0);
    const QStringList lines = stdoutStderr.split('\n', Qt::SkipEmptyParts);
    static const QRegularExpression lineRe(R"(^\s*-\s*(\d{1,3}(?:\.\d{1,3}){3}):(\d+)\s*$)");
    for (const QString& line : lines) {
        auto m = lineRe.match(line);
        if (!m.hasMatch()) continue;
        const int r = tableRules_->rowCount();
        tableRules_->insertRow(r);
        tableRules_->setItem(r, 0, new QTableWidgetItem(m.captured(1)));
        tableRules_->setItem(r, 1, new QTableWidgetItem(m.captured(2)));
        tableRules_->setItem(r, 2, new QTableWidgetItem(QStringLiteral("驱动")));
    }
}

void NetworkWfpWidget::onSyncFromDriver() {
    QString out;
    if (!runAgent(QStringList() << "--wfp-list-block", &out)) {
        QMessageBox::warning(this, "CHANGMEN", "同步失败：\n" + out);
        lblStatus_->setText("同步失败。");
        return;
    }
    fillRulesTableFromDriverOutput(out);
    lblStatus_->setText(QStringLiteral("已同步驱动规则 %1 条。").arg(tableRules_->rowCount()));
}

void NetworkWfpWidget::onAddRule() {
    QString ip = editIp_->text().trimmed();
    if (ip.isEmpty()) {
        QMessageBox::information(this, "CHANGMEN", "请输入 IP。");
        return;
    }
    QString normIp;
    if (!parseIpv4(ip, &normIp)) {
        QMessageBox::warning(this, "CHANGMEN", "IPv4 格式不正确。");
        return;
    }
    const int port = spinPort_->value();
    QString out;
    const bool ok = runAgent(QStringList() << "--wfp-block" << normIp << QString::number(port), &out);
    if (!ok) {
        QMessageBox::warning(this, "CHANGMEN", "下发失败：\n" + out);
        return;
    }
    onSyncFromDriver();
    QJsonArray arr;
    for (int i = 0; i < tableRules_->rowCount(); ++i) {
        QJsonObject o;
        o["ip"] = tableRules_->item(i, 0)->text();
        o["port"] = tableRules_->item(i, 1)->text().toInt();
        arr.append(o);
    }
    QFile f(defaultRulesJsonPath());
    if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        f.write(QJsonDocument(arr).toJson(QJsonDocument::Indented));
        f.close();
    }
    lblStatus_->setText("已添加并同步列表。");
}

void NetworkWfpWidget::onRemoveSelected() {
    const auto rows = tableRules_->selectionModel()->selectedRows();
    if (rows.isEmpty()) {
        QMessageBox::information(this, "CHANGMEN", "请先选中一行。");
        return;
    }
    const int row = rows.first().row();
    auto* ipItem = tableRules_->item(row, 0);
    auto* portItem = tableRules_->item(row, 1);
    if (!ipItem || !portItem) return;
    QString out;
    const bool ok =
        runAgent(QStringList() << "--wfp-unblock" << ipItem->text() << portItem->text(), &out);
    if (!ok) {
        QMessageBox::warning(this, "CHANGMEN", "删除失败：\n" + out);
        return;
    }
    onSyncFromDriver();
    lblStatus_->setText("已删除选中规则。");
}

void NetworkWfpWidget::onClearAllDriver() {
    if (QMessageBox::question(this, "CHANGMEN", "确定清空驱动侧全部 WFP 阻断规则？") != QMessageBox::Yes) {
        return;
    }
    QString out;
    if (!runAgent(QStringList() << "--wfp-unblock-all", &out)) {
        QMessageBox::warning(this, "CHANGMEN", "清空失败：\n" + out);
        return;
    }
    tableRules_->setRowCount(0);
    QFile f(defaultRulesJsonPath());
    if (f.exists()) f.remove();
    lblStatus_->setText("已清空驱动规则。");
}

void NetworkWfpWidget::onScanFindingsForWfp() {
    if (findingsPath_.isEmpty() || !QFile::exists(findingsPath_)) {
        QMessageBox::warning(this, "CHANGMEN", "请先在总览配置有效的 findings.jsonl 路径。");
        return;
    }
    QFile file(findingsPath_);
    if (!file.open(QIODevice::ReadOnly)) {
        QMessageBox::warning(this, "CHANGMEN", "无法读取 findings 文件。");
        return;
    }
    const qint64 sz = file.size();
    constexpr qint64 kMaxChunk = 5 * 1024 * 1024;
    QByteArray data;
    if (sz <= kMaxChunk) {
        data = file.readAll();
    } else {
        if (!file.seek(sz - kMaxChunk)) {
            file.close();
            QMessageBox::warning(this, "CHANGMEN", "无法定位文件尾部。");
            return;
        }
        data = file.readAll();
        const int nl = data.indexOf('\n');
        if (nl >= 0) data = data.mid(nl + 1);
    }
    file.close();

    QStringList outLines;
    const QList<QByteArray> lines = data.split('\n');
    int n = 0;
    for (const QByteArray& raw : lines) {
        if (raw.size() < 20) continue;
        QJsonParseError pe{};
        const auto doc = QJsonDocument::fromJson(raw, &pe);
        if (pe.error != QJsonParseError::NoError || !doc.isObject()) continue;
        const QJsonObject o = doc.object();
        const QString sensor = o.value("sensor").toString();
        const QString rule = o.value("rule").toString();
        const bool wfpSensor = (sensor.compare(QStringLiteral("wfp"), Qt::CaseInsensitive) == 0);
        const bool wfpRule = rule.contains(QStringLiteral("WFP"), Qt::CaseInsensitive);
        if (!wfpSensor && !wfpRule) continue;

        QString ra;
        int rp = 0;
        QString la;
        int lp = 0;
        if (wfpRule || wfpSensor) {
            const QJsonObject ctx = o.value("context").toObject();
            ra = ctx.value("remoteAddr").toString();
            rp = ctx.value("remotePort").toInt();
            la = ctx.value("localAddr").toString();
            lp = ctx.value("localPort").toInt();
        }
        if (ra.isEmpty()) {
            ra = o.value("remoteAddr").toString();
            rp = o.value("remotePort").toInt();
            la = o.value("localAddr").toString();
            lp = o.value("localPort").toInt();
        }
        const qint64 pid = o.value("pid").toVariant().toLongLong();
        const QString dir = o.value("direction").toString();
        const bool blocked = o.value("blocked").toBool();
        outLines << QString("%1 | 远端 %2:%3 本地 %4:%5 进程 %6 方向:%7 状态:%8")
                      .arg(o.value("ts").toString(), ra, QString::number(rp), la, QString::number(lp),
                           QString::number(pid), dir, blocked ? "已阻断" : "放行");
        if (++n >= 200) break;
    }
    textFlows_->setPlainText(outLines.isEmpty()
                                  ? QStringLiteral(
                                        "未扫描到 WFP 相关行。\n"
                                        "说明：本地 findings 里「WFP blocked flow」仅在连接被策略阻断时出现；"
                                        "完整五元组流量在上报云端 JSON 中。可在此模块直接按 IP/端口添加规则。")
                                  : outLines.join("\n"));
    lblStatus_->setText(QStringLiteral("扫描完成，共 %1 条 WFP 相关行（最多显示 200 条）。").arg(n));
}

void NetworkWfpWidget::onImportFlowToForm() {
    const QString line = textFlows_->textCursor().selectedText().isEmpty()
        ? textFlows_->textCursor().block().text()
        : textFlows_->textCursor().selectedText();
    if (line.isEmpty()) return;
    static const QRegularExpression re(R"((?:远端|remote)\s+(\d{1,3}(?:\.\d{1,3}){3}):(\d+))");
    auto m = re.match(line);
    if (!m.hasMatch()) {
        QMessageBox::information(this, "CHANGMEN", "无法从当前行解析远端 IP:端口，请选中一行含“远端 a.b.c.d:port”的摘要。");
        return;
    }
    editIp_->setText(m.captured(1));
    spinPort_->setValue(m.captured(2).toInt());
    lblStatus_->setText("已填入 IP/端口，可点「添加并下发」。");
}

void NetworkWfpWidget::loadLocalTable() {
    QFile f(defaultRulesJsonPath());
    if (!f.open(QIODevice::ReadOnly)) return;
    const auto doc = QJsonDocument::fromJson(f.readAll());
    f.close();
    if (!doc.isArray()) return;
    tableRules_->setRowCount(0);
    for (const auto& v : doc.array()) {
        const QJsonObject o = v.toObject();
        const QString ip = o["ip"].toString();
        const int port = o["port"].toInt();
        if (ip.isEmpty()) continue;
        const int r = tableRules_->rowCount();
        tableRules_->insertRow(r);
        tableRules_->setItem(r, 0, new QTableWidgetItem(ip));
        tableRules_->setItem(r, 1, new QTableWidgetItem(QString::number(port)));
        tableRules_->setItem(r, 2, new QTableWidgetItem(QStringLiteral("本地缓存")));
    }
}
