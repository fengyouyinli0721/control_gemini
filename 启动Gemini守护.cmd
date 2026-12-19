@echo off
chcp 65001 >nul
setlocal
where py >nul 2>nul
if errorlevel 1 (
  echo 找不到 Python 启动器 py，请安装 Python 3.10 或更新版本后重试。
  pause
  exit /b 1
)
py -3 "%~dp0gemini_ip_guard.py"
if errorlevel 1 pause
