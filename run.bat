@echo off
chcp 65001 >nul
cd /d "%~dp0"

set "PY="
call :findpy

if not defined PY (
  echo [LogAlyzer] No Python with tkinter found via PATH/known paths.
  echo [LogAlyzer] Falling back to app.py file association...
  app.py 2> logalyzer_error.log
  goto :check
)

echo [LogAlyzer] Using: %PY%
%PY% app.py 2> logalyzer_error.log
goto :check

:findpy
  for %%C in ("py -3" "python" "python3") do (
    if not defined PY (
      %%C -c "import tkinter" >nul 2>&1
      if not errorlevel 1 set "PY=%%C"
    )
  )
  for %%P in (
    "%LOCALAPPDATA%\Programs\Python\Python313\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python310\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python39\python.exe"
    "C:\Python313\python.exe"
    "C:\Python312\python.exe"
    "C:\Python311\python.exe"
    "C:\Python310\python.exe"
    "C:\Python39\python.exe"
  ) do (
    if not defined PY (
      if exist %%P (
        %%P -c "import tkinter" >nul 2>&1
        if not errorlevel 1 set "PY=%%P"
      )
    )
  )
goto :eof

:check
if errorlevel 1 (
  echo.
  echo [LogAlyzer] Launch failed. Error log (logalyzer_error.log):
  echo ==================================================
  type logalyzer_error.log
  echo ==================================================
  echo Send the error text above to me, or open logalyzer_error.log.
  echo.
  pause
)
