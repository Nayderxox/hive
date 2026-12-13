@echo off
setlocal
set "REPO_ROOT=%~dp0"
set "JAR_PATH=%REPO_ROOT%target\hive.jar"

if not exist "%JAR_PATH%" (
    mvn -f "%REPO_ROOT%pom.xml" -q package -DskipTests || exit /b 1
)

java -jar "%JAR_PATH%" %*
