/********************************************************************************
** Form generated from reading UI file 'mainwindow.ui'
**
** Created by: Qt User Interface Compiler version 6.11.0
**
** WARNING! All changes made in this file will be lost when recompiling UI file!
********************************************************************************/

#ifndef UI_MAINWINDOW_H
#define UI_MAINWINDOW_H

#include <QtCore/QVariant>
#include <QtWidgets/QApplication>
#include <QtWidgets/QCheckBox>
#include <QtWidgets/QComboBox>
#include <QtWidgets/QGridLayout>
#include <QtWidgets/QGroupBox>
#include <QtWidgets/QHBoxLayout>
#include <QtWidgets/QHeaderView>
#include <QtWidgets/QLabel>
#include <QtWidgets/QLineEdit>
#include <QtWidgets/QMainWindow>
#include <QtWidgets/QMenuBar>
#include <QtWidgets/QPlainTextEdit>
#include <QtWidgets/QPushButton>
#include <QtWidgets/QSplitter>
#include <QtWidgets/QStatusBar>
#include <QtWidgets/QTabWidget>
#include <QtWidgets/QTableWidget>
#include <QtWidgets/QVBoxLayout>
#include <QtWidgets/QWidget>

QT_BEGIN_NAMESPACE

class Ui_MainWindow
{
public:
    QWidget *centralwidget;
    QVBoxLayout *verticalLayout_root;
    QTabWidget *tabWidget;
    QWidget *tab_dashboard;
    QVBoxLayout *verticalLayout_dashboard;
    QGroupBox *group_overviewSafety;
    QVBoxLayout *verticalLayout_overviewSafety;
    QLabel *label_overviewSafetyIcon;
    QLabel *label_overviewSafetyTitle;
    QLabel *label_overviewPendingCount;
    QGroupBox *group_driverStatus;
    QVBoxLayout *verticalLayout_driverStatus;
    QLabel *label_driverStatusMain;
    QLabel *label_driverStatusDetail;
    QWidget *tab_overview;
    QVBoxLayout *verticalLayout_overview;
    QGroupBox *group_agent;
    QGridLayout *gridLayout_agent;
    QLabel *label_agentPath;
    QLineEdit *edit_agentExePath;
    QPushButton *btn_browseAgentExe;
    QLabel *label_findingsPath;
    QLineEdit *edit_findingsPath;
    QPushButton *btn_browseFindings;
    QLabel *label_policyPath;
    QLineEdit *edit_policyPath;
    QPushButton *btn_openPolicyFolder;
    QCheckBox *chk_localOnly;
    QPushButton *btn_startAgent;
    QPushButton *btn_stopAgent;
    QPushButton *btn_restartAgent;
    QGroupBox *group_status;
    QVBoxLayout *verticalLayout_status;
    QLabel *label_agentState;
    QPlainTextEdit *text_agentLog;
    QWidget *tab_findings;
    QVBoxLayout *verticalLayout_findings;
    QHBoxLayout *horizontalLayout_filters;
    QLabel *label_filterSev;
    QComboBox *combo_severity;
    QLabel *label_filterPid;
    QLineEdit *edit_pidFilter;
    QLineEdit *edit_textFilter;
    QPushButton *btn_clearFindings;
    QSplitter *splitter_findings;
    QTableWidget *table_findings;
    QPlainTextEdit *text_findingDetail;
    QWidget *tab_policy;
    QVBoxLayout *verticalLayout_policy;
    QLabel *label_policyHelp;
    QHBoxLayout *horizontalLayout_policyBtns;
    QPushButton *btn_writeExamplePolicy;
    QPushButton *btn_openPolicy;
    QPlainTextEdit *text_policyPreview;
    QWidget *tab_process;
    QVBoxLayout *verticalLayout_process;
    QLabel *label_processHint;
    QMenuBar *menubar;
    QStatusBar *statusbar;

    void setupUi(QMainWindow *MainWindow)
    {
        if (MainWindow->objectName().isEmpty())
            MainWindow->setObjectName("MainWindow");
        MainWindow->resize(1120, 760);
        centralwidget = new QWidget(MainWindow);
        centralwidget->setObjectName("centralwidget");
        verticalLayout_root = new QVBoxLayout(centralwidget);
        verticalLayout_root->setObjectName("verticalLayout_root");
        tabWidget = new QTabWidget(centralwidget);
        tabWidget->setObjectName("tabWidget");
        tab_dashboard = new QWidget();
        tab_dashboard->setObjectName("tab_dashboard");
        verticalLayout_dashboard = new QVBoxLayout(tab_dashboard);
        verticalLayout_dashboard->setObjectName("verticalLayout_dashboard");
        group_overviewSafety = new QGroupBox(tab_dashboard);
        group_overviewSafety->setObjectName("group_overviewSafety");
        verticalLayout_overviewSafety = new QVBoxLayout(group_overviewSafety);
        verticalLayout_overviewSafety->setObjectName("verticalLayout_overviewSafety");
        label_overviewSafetyIcon = new QLabel(group_overviewSafety);
        label_overviewSafetyIcon->setObjectName("label_overviewSafetyIcon");
        label_overviewSafetyIcon->setAlignment(Qt::AlignCenter);

        verticalLayout_overviewSafety->addWidget(label_overviewSafetyIcon);

        label_overviewSafetyTitle = new QLabel(group_overviewSafety);
        label_overviewSafetyTitle->setObjectName("label_overviewSafetyTitle");
        label_overviewSafetyTitle->setAlignment(Qt::AlignCenter);

        verticalLayout_overviewSafety->addWidget(label_overviewSafetyTitle);

        label_overviewPendingCount = new QLabel(group_overviewSafety);
        label_overviewPendingCount->setObjectName("label_overviewPendingCount");
        label_overviewPendingCount->setAlignment(Qt::AlignCenter);

        verticalLayout_overviewSafety->addWidget(label_overviewPendingCount);


        verticalLayout_dashboard->addWidget(group_overviewSafety);

        group_driverStatus = new QGroupBox(tab_dashboard);
        group_driverStatus->setObjectName("group_driverStatus");
        verticalLayout_driverStatus = new QVBoxLayout(group_driverStatus);
        verticalLayout_driverStatus->setObjectName("verticalLayout_driverStatus");
        label_driverStatusMain = new QLabel(group_driverStatus);
        label_driverStatusMain->setObjectName("label_driverStatusMain");

        verticalLayout_driverStatus->addWidget(label_driverStatusMain);

        label_driverStatusDetail = new QLabel(group_driverStatus);
        label_driverStatusDetail->setObjectName("label_driverStatusDetail");

        verticalLayout_driverStatus->addWidget(label_driverStatusDetail);


        verticalLayout_dashboard->addWidget(group_driverStatus);

        tabWidget->addTab(tab_dashboard, QString());
        tab_overview = new QWidget();
        tab_overview->setObjectName("tab_overview");
        verticalLayout_overview = new QVBoxLayout(tab_overview);
        verticalLayout_overview->setObjectName("verticalLayout_overview");
        group_agent = new QGroupBox(tab_overview);
        group_agent->setObjectName("group_agent");
        gridLayout_agent = new QGridLayout(group_agent);
        gridLayout_agent->setObjectName("gridLayout_agent");
        label_agentPath = new QLabel(group_agent);
        label_agentPath->setObjectName("label_agentPath");

        gridLayout_agent->addWidget(label_agentPath, 0, 0, 1, 1);

        edit_agentExePath = new QLineEdit(group_agent);
        edit_agentExePath->setObjectName("edit_agentExePath");

        gridLayout_agent->addWidget(edit_agentExePath, 0, 1, 1, 1);

        btn_browseAgentExe = new QPushButton(group_agent);
        btn_browseAgentExe->setObjectName("btn_browseAgentExe");

        gridLayout_agent->addWidget(btn_browseAgentExe, 0, 2, 1, 1);

        label_findingsPath = new QLabel(group_agent);
        label_findingsPath->setObjectName("label_findingsPath");

        gridLayout_agent->addWidget(label_findingsPath, 1, 0, 1, 1);

        edit_findingsPath = new QLineEdit(group_agent);
        edit_findingsPath->setObjectName("edit_findingsPath");

        gridLayout_agent->addWidget(edit_findingsPath, 1, 1, 1, 1);

        btn_browseFindings = new QPushButton(group_agent);
        btn_browseFindings->setObjectName("btn_browseFindings");

        gridLayout_agent->addWidget(btn_browseFindings, 1, 2, 1, 1);

        label_policyPath = new QLabel(group_agent);
        label_policyPath->setObjectName("label_policyPath");

        gridLayout_agent->addWidget(label_policyPath, 2, 0, 1, 1);

        edit_policyPath = new QLineEdit(group_agent);
        edit_policyPath->setObjectName("edit_policyPath");

        gridLayout_agent->addWidget(edit_policyPath, 2, 1, 1, 1);

        btn_openPolicyFolder = new QPushButton(group_agent);
        btn_openPolicyFolder->setObjectName("btn_openPolicyFolder");

        gridLayout_agent->addWidget(btn_openPolicyFolder, 2, 2, 1, 1);

        chk_localOnly = new QCheckBox(group_agent);
        chk_localOnly->setObjectName("chk_localOnly");

        gridLayout_agent->addWidget(chk_localOnly, 3, 0, 1, 1);

        btn_startAgent = new QPushButton(group_agent);
        btn_startAgent->setObjectName("btn_startAgent");

        gridLayout_agent->addWidget(btn_startAgent, 4, 0, 1, 1);

        btn_stopAgent = new QPushButton(group_agent);
        btn_stopAgent->setObjectName("btn_stopAgent");

        gridLayout_agent->addWidget(btn_stopAgent, 4, 1, 1, 1);

        btn_restartAgent = new QPushButton(group_agent);
        btn_restartAgent->setObjectName("btn_restartAgent");

        gridLayout_agent->addWidget(btn_restartAgent, 4, 2, 1, 1);


        verticalLayout_overview->addWidget(group_agent);

        group_status = new QGroupBox(tab_overview);
        group_status->setObjectName("group_status");
        verticalLayout_status = new QVBoxLayout(group_status);
        verticalLayout_status->setObjectName("verticalLayout_status");
        label_agentState = new QLabel(group_status);
        label_agentState->setObjectName("label_agentState");

        verticalLayout_status->addWidget(label_agentState);

        text_agentLog = new QPlainTextEdit(group_status);
        text_agentLog->setObjectName("text_agentLog");
        text_agentLog->setReadOnly(true);

        verticalLayout_status->addWidget(text_agentLog);


        verticalLayout_overview->addWidget(group_status);

        tabWidget->addTab(tab_overview, QString());
        tab_findings = new QWidget();
        tab_findings->setObjectName("tab_findings");
        verticalLayout_findings = new QVBoxLayout(tab_findings);
        verticalLayout_findings->setObjectName("verticalLayout_findings");
        horizontalLayout_filters = new QHBoxLayout();
        horizontalLayout_filters->setObjectName("horizontalLayout_filters");
        label_filterSev = new QLabel(tab_findings);
        label_filterSev->setObjectName("label_filterSev");

        horizontalLayout_filters->addWidget(label_filterSev);

        combo_severity = new QComboBox(tab_findings);
        combo_severity->addItem(QString());
        combo_severity->addItem(QString());
        combo_severity->addItem(QString());
        combo_severity->addItem(QString());
        combo_severity->addItem(QString());
        combo_severity->setObjectName("combo_severity");

        horizontalLayout_filters->addWidget(combo_severity);

        label_filterPid = new QLabel(tab_findings);
        label_filterPid->setObjectName("label_filterPid");

        horizontalLayout_filters->addWidget(label_filterPid);

        edit_pidFilter = new QLineEdit(tab_findings);
        edit_pidFilter->setObjectName("edit_pidFilter");

        horizontalLayout_filters->addWidget(edit_pidFilter);

        edit_textFilter = new QLineEdit(tab_findings);
        edit_textFilter->setObjectName("edit_textFilter");

        horizontalLayout_filters->addWidget(edit_textFilter);

        btn_clearFindings = new QPushButton(tab_findings);
        btn_clearFindings->setObjectName("btn_clearFindings");

        horizontalLayout_filters->addWidget(btn_clearFindings);


        verticalLayout_findings->addLayout(horizontalLayout_filters);

        splitter_findings = new QSplitter(tab_findings);
        splitter_findings->setObjectName("splitter_findings");
        splitter_findings->setOrientation(Qt::Horizontal);
        table_findings = new QTableWidget(splitter_findings);
        table_findings->setObjectName("table_findings");
        table_findings->setSelectionBehavior(QAbstractItemView::SelectRows);
        table_findings->setSelectionMode(QAbstractItemView::SingleSelection);
        table_findings->setEditTriggers(QAbstractItemView::NoEditTriggers);
        splitter_findings->addWidget(table_findings);
        text_findingDetail = new QPlainTextEdit(splitter_findings);
        text_findingDetail->setObjectName("text_findingDetail");
        text_findingDetail->setReadOnly(true);
        splitter_findings->addWidget(text_findingDetail);

        verticalLayout_findings->addWidget(splitter_findings);

        tabWidget->addTab(tab_findings, QString());
        tab_policy = new QWidget();
        tab_policy->setObjectName("tab_policy");
        verticalLayout_policy = new QVBoxLayout(tab_policy);
        verticalLayout_policy->setObjectName("verticalLayout_policy");
        label_policyHelp = new QLabel(tab_policy);
        label_policyHelp->setObjectName("label_policyHelp");
        label_policyHelp->setWordWrap(true);

        verticalLayout_policy->addWidget(label_policyHelp);

        horizontalLayout_policyBtns = new QHBoxLayout();
        horizontalLayout_policyBtns->setObjectName("horizontalLayout_policyBtns");
        btn_writeExamplePolicy = new QPushButton(tab_policy);
        btn_writeExamplePolicy->setObjectName("btn_writeExamplePolicy");

        horizontalLayout_policyBtns->addWidget(btn_writeExamplePolicy);

        btn_openPolicy = new QPushButton(tab_policy);
        btn_openPolicy->setObjectName("btn_openPolicy");

        horizontalLayout_policyBtns->addWidget(btn_openPolicy);


        verticalLayout_policy->addLayout(horizontalLayout_policyBtns);

        text_policyPreview = new QPlainTextEdit(tab_policy);
        text_policyPreview->setObjectName("text_policyPreview");
        text_policyPreview->setReadOnly(true);

        verticalLayout_policy->addWidget(text_policyPreview);

        tabWidget->addTab(tab_policy, QString());
        tab_process = new QWidget();
        tab_process->setObjectName("tab_process");
        verticalLayout_process = new QVBoxLayout(tab_process);
        verticalLayout_process->setObjectName("verticalLayout_process");
        label_processHint = new QLabel(tab_process);
        label_processHint->setObjectName("label_processHint");

        verticalLayout_process->addWidget(label_processHint);

        tabWidget->addTab(tab_process, QString());

        verticalLayout_root->addWidget(tabWidget);

        MainWindow->setCentralWidget(centralwidget);
        menubar = new QMenuBar(MainWindow);
        menubar->setObjectName("menubar");
        menubar->setGeometry(QRect(0, 0, 800, 18));
        MainWindow->setMenuBar(menubar);
        statusbar = new QStatusBar(MainWindow);
        statusbar->setObjectName("statusbar");
        MainWindow->setStatusBar(statusbar);

        retranslateUi(MainWindow);

        tabWidget->setCurrentIndex(0);


        QMetaObject::connectSlotsByName(MainWindow);
    } // setupUi

    void retranslateUi(QMainWindow *MainWindow)
    {
        MainWindow->setWindowTitle(QCoreApplication::translate("MainWindow", "CHANGMEN Console", nullptr));
        group_overviewSafety->setTitle(QCoreApplication::translate("MainWindow", "\345\256\211\345\205\250\347\212\266\346\200\201", nullptr));
        label_overviewSafetyIcon->setText(QCoreApplication::translate("MainWindow", "\342\234\223", nullptr));
        label_overviewSafetyTitle->setText(QCoreApplication::translate("MainWindow", "\345\275\223\345\211\215\345\215\201\345\210\206\345\256\211\345\205\250", nullptr));
        label_overviewPendingCount->setText(QCoreApplication::translate("MainWindow", "\346\227\240\345\276\205\345\244\204\347\275\256\344\272\213\344\273\266", nullptr));
        group_driverStatus->setTitle(QCoreApplication::translate("MainWindow", "\351\251\261\345\212\250\345\212\240\350\275\275\347\212\266\346\200\201", nullptr));
        label_driverStatusMain->setText(QCoreApplication::translate("MainWindow", "\347\255\211\345\276\205\346\243\200\346\265\213\342\200\246", nullptr));
        label_driverStatusDetail->setText(QCoreApplication::translate("MainWindow", "\350\257\267\345\205\210\351\205\215\347\275\256\345\271\266\345\220\257\345\212\250 Agent", nullptr));
        tabWidget->setTabText(tabWidget->indexOf(tab_dashboard), QCoreApplication::translate("MainWindow", "\346\200\273\350\247\210", nullptr));
        group_agent->setTitle(QCoreApplication::translate("MainWindow", "Agent \346\216\247\345\210\266", nullptr));
        label_agentPath->setText(QCoreApplication::translate("MainWindow", "ChangmenAgent.exe", nullptr));
        btn_browseAgentExe->setText(QCoreApplication::translate("MainWindow", "\346\265\217\350\247\210\342\200\246", nullptr));
        label_findingsPath->setText(QCoreApplication::translate("MainWindow", "findings.jsonl", nullptr));
        btn_browseFindings->setText(QCoreApplication::translate("MainWindow", "\346\265\217\350\247\210\342\200\246", nullptr));
        label_policyPath->setText(QCoreApplication::translate("MainWindow", "local_policy.json", nullptr));
        btn_openPolicyFolder->setText(QCoreApplication::translate("MainWindow", "\346\211\223\345\274\200\347\233\256\345\275\225", nullptr));
        chk_localOnly->setText(QCoreApplication::translate("MainWindow", "\344\273\205\346\234\254\345\234\260\357\274\210--local-only\357\274\211", nullptr));
        btn_startAgent->setText(QCoreApplication::translate("MainWindow", "\345\220\257\345\212\250", nullptr));
        btn_stopAgent->setText(QCoreApplication::translate("MainWindow", "\345\201\234\346\255\242", nullptr));
        btn_restartAgent->setText(QCoreApplication::translate("MainWindow", "\351\207\215\345\220\257", nullptr));
        group_status->setTitle(QCoreApplication::translate("MainWindow", "\347\212\266\346\200\201", nullptr));
        label_agentState->setText(QCoreApplication::translate("MainWindow", "Agent: \346\234\252\350\277\220\350\241\214", nullptr));
        tabWidget->setTabText(tabWidget->indexOf(tab_overview), QCoreApplication::translate("MainWindow", "\351\205\215\347\275\256", nullptr));
        label_filterSev->setText(QCoreApplication::translate("MainWindow", "Severity", nullptr));
        combo_severity->setItemText(0, QCoreApplication::translate("MainWindow", "all", nullptr));
        combo_severity->setItemText(1, QCoreApplication::translate("MainWindow", "critical", nullptr));
        combo_severity->setItemText(2, QCoreApplication::translate("MainWindow", "high", nullptr));
        combo_severity->setItemText(3, QCoreApplication::translate("MainWindow", "medium", nullptr));
        combo_severity->setItemText(4, QCoreApplication::translate("MainWindow", "low", nullptr));

        label_filterPid->setText(QCoreApplication::translate("MainWindow", "PID", nullptr));
        edit_pidFilter->setPlaceholderText(QCoreApplication::translate("MainWindow", "\344\276\213\345\246\202 4528", nullptr));
        edit_textFilter->setPlaceholderText(QCoreApplication::translate("MainWindow", "\346\220\234\347\264\242 rule/summary/reasons\342\200\246", nullptr));
        btn_clearFindings->setText(QCoreApplication::translate("MainWindow", "\346\270\205\347\251\272\345\210\227\350\241\250", nullptr));
        tabWidget->setTabText(tabWidget->indexOf(tab_findings), QCoreApplication::translate("MainWindow", "\345\221\212\350\255\246", nullptr));
        label_policyHelp->setText(QCoreApplication::translate("MainWindow", "\347\255\226\347\225\245\346\226\207\344\273\266 local_policy.json \346\224\257\346\214\201\347\203\255\346\233\264\346\226\260\357\274\210\351\273\230\350\256\244 2 \347\247\222\357\274\211\343\200\202\345\273\272\350\256\256\345\205\210\344\273\216 downrank \345\274\200\345\247\213\357\274\214\345\206\215\351\200\220\346\255\245\345\212\240 suppress\343\200\202", nullptr));
        btn_writeExamplePolicy->setText(QCoreApplication::translate("MainWindow", "\345\206\231\345\205\245\347\244\272\344\276\213\347\255\226\347\225\245\345\210\260\351\273\230\350\256\244\350\267\257\345\276\204", nullptr));
        btn_openPolicy->setText(QCoreApplication::translate("MainWindow", "\346\211\223\345\274\200\347\255\226\347\225\245\346\226\207\344\273\266", nullptr));
        tabWidget->setTabText(tabWidget->indexOf(tab_policy), QCoreApplication::translate("MainWindow", "\347\255\226\347\225\245", nullptr));
        label_processHint->setText(QCoreApplication::translate("MainWindow", "\350\277\233\347\250\213\347\256\241\347\220\206\346\250\241\345\235\227\345\212\240\350\275\275\344\270\255\342\200\246", nullptr));
        tabWidget->setTabText(tabWidget->indexOf(tab_process), QCoreApplication::translate("MainWindow", "\350\277\233\347\250\213\347\256\241\347\220\206", nullptr));
    } // retranslateUi

};

namespace Ui {
    class MainWindow: public Ui_MainWindow {};
} // namespace Ui

QT_END_NAMESPACE

#endif // UI_MAINWINDOW_H
