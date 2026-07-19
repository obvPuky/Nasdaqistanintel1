@echo off
setlocal
cd /d "%~dp0"

set "NODE_EXE=node"
where node >nul 2>nul
if errorlevel 1 set "NODE_EXE=%USERPROFILE%\.cache\codex-runtimes\codex-primary-runtime\dependencies\node\bin\node.exe"

if not exist "%NODE_EXE%" if "%NODE_EXE%"=="%USERPROFILE%\.cache\codex-runtimes\codex-primary-runtime\dependencies\node\bin\node.exe" goto missing_node

echo Starting NasdaqistanIntel at http://localhost:4173
echo Keep this window open while using the app.
start "" "http://localhost:4173"
"%NODE_EXE%" server.mjs
goto end

:missing_node
echo Node.js 24 or newer was not found.
echo Install Node.js, then double-click this launcher again.
pause

:end
endlocal
