@echo off
setlocal EnableExtensions
set "REPO_ROOT=%~dp0"
set "JAR_PATH=%REPO_ROOT%target\hive.jar"

set "JAVA_EXE=java"
if not defined JAVA_HOME goto :check_java
set "JAVA_HOME_CLEAN=%JAVA_HOME:"=%"
if not defined JAVA_HOME_CLEAN goto :check_java
if "%JAVA_HOME_CLEAN:~-1%"=="\" set "JAVA_HOME_CLEAN=%JAVA_HOME_CLEAN:~0,-1%"
if exist "%JAVA_HOME_CLEAN%\bin\java.exe" (
    set "JAVA_EXE=%JAVA_HOME_CLEAN%\bin\java.exe"
    set "JAVA_HOME=%JAVA_HOME_CLEAN%"
)
:check_java

"%JAVA_EXE%" -version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Java 21+ runtime not found. Install Eclipse Temurin JDK 21 and ensure java.exe is on PATH. >&2
    exit /b 1
)

set "JAVA_MAJOR=0"
rem Place redirection before JAVA_EXE so cmd /c does not strip quotes around paths with spaces or parens.
for /f "tokens=1-3" %%a in ('2^>^&1 "%JAVA_EXE%" -version') do (
    if /i "%%~b"=="version" (
        for /f "tokens=1 delims=.-_+" %%m in ("%%~c") do set "JAVA_MAJOR=%%m"
        goto :got_java_version
    )
)
:got_java_version

set "JAVA_MAJOR_NUM=0"
set /a "JAVA_MAJOR_NUM=%JAVA_MAJOR%" 2>nul
if %JAVA_MAJOR_NUM% LSS 21 (
    echo ERROR: Hive requires Java 21 or newer ^(found major version %JAVA_MAJOR%^). Install Eclipse Temurin JDK 21. >&2
    exit /b 1
)

if not exist "%JAR_PATH%" (
    where mvn >nul 2>&1
    if errorlevel 1 (
        echo ERROR: "%JAR_PATH%" not found and Maven ^(mvn^) is not on PATH. >&2
        exit /b 1
    )
    call mvn -f "%REPO_ROOT%pom.xml" -q package -DskipTests || exit /b 1
)

"%JAVA_EXE%" -jar "%JAR_PATH%" %*
exit /b %ERRORLEVEL%
