@echo off
setlocal EnableExtensions
set "REPO_ROOT=%~dp0"
set "JAR_PATH=%REPO_ROOT%target\hive.jar"

set "JAVA_EXE="
if not defined JAVA_HOME goto :find_java_path
set "JAVA_HOME_CLEAN=%JAVA_HOME:"=%"
if not defined JAVA_HOME_CLEAN (
    set "JAVA_HOME="
    goto :find_java_path
)
:strip_java_home_slash
if "%JAVA_HOME_CLEAN:~-1%"=="\" (
    set "JAVA_HOME_CLEAN=%JAVA_HOME_CLEAN:~0,-1%"
    if defined JAVA_HOME_CLEAN goto :strip_java_home_slash
)
if defined JAVA_HOME_CLEAN if exist "%JAVA_HOME_CLEAN%\bin\java.exe" (
    set "JAVA_EXE=%JAVA_HOME_CLEAN%\bin\java.exe"
    set "JAVA_HOME=%JAVA_HOME_CLEAN%"
    goto :check_java_version
)
rem JAVA_HOME did not contain bin\java.exe; clear it in this local scope so mvn falls back cleanly to PATH.
set "JAVA_HOME="

:find_java_path
for /f "delims=" %%j in ('where java 2^>nul') do (
    if not defined JAVA_EXE (
        if /i "%%~xj"==".exe" set "JAVA_EXE=%%~fj"
        if /i "%%~xj"==".cmd" set "JAVA_EXE=%%~fj"
        if /i "%%~xj"==".bat" set "JAVA_EXE=%%~fj"
        if /i "%%~xj"==".com" set "JAVA_EXE=%%~fj"
    )
)
if not defined JAVA_EXE (
    echo ERROR: Java 21+ runtime not found. Install Eclipse Temurin JDK 21 and ensure java.exe is on PATH. >&2
    exit /b 1
)

:check_java_version
set "JAVA_MAJOR="
rem Place redirection before JAVA_EXE so cmd /c does not strip quotes around paths with spaces, parens, or ampersands.
rem Splitting on double-quotes guarantees %%a/%%b contain no quotes and works for both java.exe and .cmd/.bat shims.
for /f tokens^=1^,2^ delims^=^" %%a in ('2^>^&1 "%JAVA_EXE%" -version') do (
    if not defined JAVA_MAJOR if not "%%b"=="" (
        set "VER_PREFIX=%%a"
        set "VER_RAW=%%b"
        call :try_parse_java_version
    )
)
if not defined JAVA_MAJOR (
    echo ERROR: Java 21+ runtime not found or failed to report version. Install Eclipse Temurin JDK 21 and ensure java.exe is on PATH. >&2
    exit /b 1
)

:strip_leading_zeros
if "%JAVA_MAJOR:~0,1%"=="0" if not "%JAVA_MAJOR%"=="0" (
    set "JAVA_MAJOR=%JAVA_MAJOR:~1%"
    goto :strip_leading_zeros
)

set /a "JAVA_MAJOR_NUM=%JAVA_MAJOR%"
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

for %%e in ("%JAVA_EXE%") do set "JAVA_EXE_EXT=%%~xe"
if /i "%JAVA_EXE_EXT%"==".cmd" (
    call "%JAVA_EXE%" -jar "%JAR_PATH%" %*
) else if /i "%JAVA_EXE_EXT%"==".bat" (
    call "%JAVA_EXE%" -jar "%JAR_PATH%" %*
) else (
    "%JAVA_EXE%" -jar "%JAR_PATH%" %*
)
exit /b %ERRORLEVEL%

:try_parse_java_version
set "VER_T1="
set "VER_T2="
set "VER_T3="
for /f "tokens=1,2,3" %%x in ("%VER_PREFIX%") do (
    set "VER_T1=%%x"
    set "VER_T2=%%y"
    set "VER_T3=%%z"
)
if /i "%VER_T1%"=="Picked" exit /b 0
if /i not "%VER_T2%"=="version" exit /b 0
if defined VER_T3 exit /b 0
set "VER_CAND="
for /f "tokens=1 delims=.-_+" %%m in ("%VER_RAW%") do set "VER_CAND=%%m"
if not defined VER_CAND exit /b 0
set "VER_NON_DIGITS="
for /f "delims=0123456789" %%d in ("%VER_CAND%") do set "VER_NON_DIGITS=%%d"
if not defined VER_NON_DIGITS set "JAVA_MAJOR=%VER_CAND%"
exit /b 0
