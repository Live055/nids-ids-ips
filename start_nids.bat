@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo 正在启动 NIDS 系统（后端 + 界面同一端口）...
start "" "http://127.0.0.1:8000/"
python -m uvicorn nids.api.app:create_app --factory --app-dir src --host 127.0.0.1 --port 8000
pause
