@echo off
setlocal EnableExtensions
set "REPO_ROOT=%~dp0"
set "JAR_PATH=%REPO_ROOT%target\hive.jar"

set "JAVA_EXE=java"
if defined JAVA_HOME (
    if exist "%JAVA_HOME%\bin\java.exe" set "JAVA_EXE=%JAVA_HOME%\bin\java.exe"
)

"%JAVA_EXE%" -version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Java 21+ runtime not found. Install Eclipse Temurin JDK 21 and ensure java.exe is on PATH. >&2
    exit /b 1
)

set "JAVA_MAJOR=0"
for /f "tokens=3" %%v in ('""%JAVA_EXE%" -version 2^>^&1 | findstr /i version"') do (
    for /f "delims=.-_+ tokens=1" %%m in ("%%~v") do set "JAVA_MAJOR=%%m"
    goto :got_java_version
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
