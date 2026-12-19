@echo off
chcp 65001 >nul
setlocal
if not exist "%~dp0.runtime" mkdir "%~dp0.runtime"
>"%~dp0.runtime\STOP_REQUESTED" echo stop
echo 已通知守护脚本停止。它会关闭 Gemini，并保留 Gemini 防火墙拦截。
