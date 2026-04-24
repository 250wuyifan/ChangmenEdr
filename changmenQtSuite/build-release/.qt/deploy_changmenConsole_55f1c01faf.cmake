include("C:/Users/20174/Documents/changmenAgent/build-release/.qt/QtDeploySupport.cmake")
include("${CMAKE_CURRENT_LIST_DIR}/changmenConsole-plugins.cmake" OPTIONAL)
set(__QT_DEPLOY_I18N_CATALOGS "qtbase")

qt6_deploy_runtime_dependencies(
    EXECUTABLE "C:/Users/20174/Documents/changmenAgent/build-release/changmenConsole.exe"
    GENERATE_QT_CONF
)
