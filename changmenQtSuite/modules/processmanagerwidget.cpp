#include "processmanagerwidget.h"

#include <QAbstractItemView>
#include <QFile>
#include <QFileInfo>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QProcess>
#include <QPushButton>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>

#include <windows.h>
#include <tlhelp32.h>

ProcessManagerWidget::ProcessManagerWidget(QWidget* parent) : QWidget(parent) {
    auto* root = new QVBoxLayout(this);

    auto* toolbar = new QHBoxLayout();
    toolbar->addWidget(new QLabel(QStringLiteral("搜索")));
    editFilter_ = new QLineEdit(this);
    editFilter_->setPlaceholderText(QStringLiteral("按 PID / 进程名 / 路径过滤"));
    toolbar->addWidget(editFilter_, 1);

    auto* btnRefresh = new QPushButton(QStringLiteral("刷新进程"), this);
    auto* btnKill = new QPushButton(QStringLiteral("结束选中进程"), this);
    toolbar->addWidget(btnRefresh);
    toolbar->addWidget(btnKill);
    root->addLayout(toolbar);

    table_ = new QTableWidget(0, 3, this);
    table_->setHorizontalHeaderLabels({QStringLiteral("PID"), QStringLiteral("进程名"), QStringLiteral("路径")});
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    table_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    root->addWidget(table_, 1);

    lblStatus_ = new QLabel(QStringLiteral("等待加载进程列表..."), this);
    root->addWidget(lblStatus_);

    connect(btnRefresh, &QPushButton::clicked, this, &ProcessManagerWidget::reloadProcesses);
    connect(btnKill, &QPushButton::clicked, this, &ProcessManagerWidget::onKillSelected);
    connect(editFilter_, &QLineEdit::textChanged, this, &ProcessManagerWidget::onFilterChanged);

    reloadProcesses();
}

void ProcessManagerWidget::setAgentExePath(const QString& path) {
    agentExe_ = path.trimmed();
}

void ProcessManagerWidget::reloadProcesses() {
    allProcesses_.clear();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        lblStatus_->setText(QStringLiteral("进程快照失败。"));
        return;
    }

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            ProcEntry e;
            e.pid = pe.th32ProcessID;
            e.name = QString::fromWCharArray(pe.szExeFile);

            HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(e.pid));
            if (hp) {
                WCHAR pathBuf[MAX_PATH] = {};
                DWORD size = MAX_PATH;
                if (QueryFullProcessImageNameW(hp, 0, pathBuf, &size)) {
                    e.path = QString::fromWCharArray(pathBuf);
                }
                CloseHandle(hp);
            }
            allProcesses_.push_back(e);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    rebuildTable();
    lblStatus_->setText(QStringLiteral("已加载 %1 个进程。").arg(allProcesses_.size()));
}

void ProcessManagerWidget::onFilterChanged(const QString&) {
    rebuildTable();
}

void ProcessManagerWidget::rebuildTable() {
    const QString q = editFilter_ ? editFilter_->text().trimmed().toLower() : QString();
    table_->setRowCount(0);
    for (const auto& e : allProcesses_) {
        const QString pidText = QString::number(e.pid);
        const QString all = (pidText + " " + e.name + " " + e.path).toLower();
        if (!q.isEmpty() && !all.contains(q)) {
            continue;
        }
        const int row = table_->rowCount();
        table_->insertRow(row);
        auto* pidItem = new QTableWidgetItem(pidText);
        pidItem->setData(Qt::UserRole, static_cast<qlonglong>(e.pid));
        table_->setItem(row, 0, pidItem);
        table_->setItem(row, 1, new QTableWidgetItem(e.name));
        table_->setItem(row, 2, new QTableWidgetItem(e.path));
    }
}

bool ProcessManagerWidget::runAgentKillPid(qint64 pid, QString* output) {
    if (agentExe_.isEmpty() || !QFile::exists(agentExe_)) {
        if (output) *output = QStringLiteral("未配置有效的 ChangmenAgent.exe");
        return false;
    }
    QProcess p;
    p.setProgram(agentExe_);
    p.setArguments(QStringList() << "--kill-pid" << QString::number(pid));
    p.setWorkingDirectory(QFileInfo(agentExe_).absolutePath());
    p.start();
    if (!p.waitForFinished(15000)) {
        p.kill();
        if (output) *output = QStringLiteral("timeout");
        return false;
    }
    if (output) {
        *output = QString::fromLocal8Bit(p.readAllStandardOutput() + p.readAllStandardError());
    }
    return p.exitCode() == 0;
}

void ProcessManagerWidget::onKillSelected() {
    const int row = table_->currentRow();
    if (row < 0) {
        QMessageBox::information(this, QStringLiteral("CHANGMEN"), QStringLiteral("请先选择一个进程。"));
        return;
    }
    const qint64 pid = table_->item(row, 0)->data(Qt::UserRole).toLongLong();
    const QString name = table_->item(row, 1) ? table_->item(row, 1)->text() : QStringLiteral("unknown");

    const QString confirmText = QStringLiteral("再次确认：是否结束该进程？\n\nPID=%1\n进程名=%2\n\n该操作不可撤销。")
                                    .arg(pid)
                                    .arg(name);
    if (QMessageBox::question(this, QStringLiteral("二次确认"), confirmText, QMessageBox::Yes | QMessageBox::No, QMessageBox::No)
        != QMessageBox::Yes) {
        return;
    }

    QString out;
    const bool ok = runAgentKillPid(pid, &out);
    if (!ok) {
        QMessageBox::warning(this, QStringLiteral("CHANGMEN"), QStringLiteral("结束失败：\n%1").arg(out.trimmed()));
        return;
    }
    QMessageBox::information(this, QStringLiteral("CHANGMEN"), QStringLiteral("已执行结束进程：PID=%1").arg(pid));
    reloadProcesses();
}
