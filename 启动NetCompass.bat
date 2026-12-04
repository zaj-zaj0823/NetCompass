@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

set "PY_CMD="
where python >nul 2>&1 && set "PY_CMD=python"
if not defined PY_CMD (
  where py >nul 2>&1 && set "PY_CMD=py -3"
)

if not defined PY_CMD goto :no_python

%PY_CMD% -c "import httpx, yaml" >nul 2>&1
if errorlevel 1 goto :install_deps
goto :run_app

:no_python
echo [NetCompass] 未检测到 Python 3.10+，请先安装并勾选 "Add Python to PATH"。
pause
exit /b 1

:install_deps
echo [NetCompass] 检测到缺少必需依赖 httpx / PyYAML，正在自动安装 requirements.txt ...
%PY_CMD% -m pip install -r requirements.txt
if errorlevel 1 (
  echo [NetCompass] 依赖安装失败，请检查网络连接或手动执行: pip install -r requirements.txt
  pause
  exit /b 1
)

:run_app
%PY_CMD% app.py %*
set "EXIT_CODE=%ERRORLEVEL%"
if not "%EXIT_CODE%"=="0" (
  echo [NetCompass] 程序异常退出，退出码: %EXIT_CODE%
  pause
  exit /b %EXIT_CODE%
)
endlocal
