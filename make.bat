@ECHO OFF
REM Universal MS-DOS (1.25/2.00/4.00/7.x) and Windows NT (3.1..11) Build & Test Entrypoint
REM Usage: make [all|lint|lower|build|verify|package|test|fuzz|coverage|bento-dos|bento-win|bento-test|ci|hooks|clean|nasm|fasm|jwasm] [KEY=VALUE...]
IF "%OS%"=="Windows_NT" GOTO :WIN_NT
CALL BUILD.BAT %1 %2 %3
GOTO :EOF

:WIN_NT
SETLOCAL
SET "WINCMD_GOAL="

:PARSE_ARGS
IF "%~1"=="" GOTO :RUN_NT
ECHO %~1 | FIND "=" >NUL
IF NOT ERRORLEVEL 1 (
    SET "%~1"
    SHIFT
    GOTO :PARSE_ARGS
)
IF "%WINCMD_GOAL%"=="" SET "WINCMD_GOAL=%~1"
SHIFT
GOTO :PARSE_ARGS

:RUN_NT
IF "%WINCMD_GOAL%"=="" SET "WINCMD_GOAL=all"
CALL BUILD.CMD "%WINCMD_GOAL%"
SET "WINCMD_RC=%ERRORLEVEL%"
ENDLOCAL & EXIT /B %WINCMD_RC%

:EOF
