@echo off
chcp 65001 >nul
cd /d "%~dp0"
(
echo === LogAlyzer Diagnostic ===
echo TIME: %DATE% %TIME%
echo FOLDER: %CD%
echo.
echo [where py]
where py 2>&1
echo [where python]
where python 2>&1
echo [where python3]
where python3 2>&1
echo.
echo [python --version]
python --version 2>&1
echo [python3 --version]
python3 --version 2>&1
echo [py -3 --version]
py -3 --version 2>&1
echo.
echo [tkinter check: python]
python -c "import tkinter,sys; print('tkinter OK', tkinter.TkVersion, '|', sys.executable)" 2>&1
echo [tkinter check: py -3]
py -3 -c "import tkinter,sys; print('tkinter OK', tkinter.TkVersion, '|', sys.executable)" 2>&1
echo.
echo [app.py import test: python -c "import app"]
python -c "import app; print('app import OK')" 2>&1
echo.
echo [local python candidates]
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
) do ( if exist %%P ( echo FOUND %%P ) )
echo [done]
) > diag.txt 2>&1
echo Diagnostic saved to diag.txt. Showing now:
echo ==================================================
type diag.txt
echo ==================================================
echo Paste the text above to me (or open diag.txt).
pause
