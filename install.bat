@echo off
chcp 65001 >nul
title HedyScan API Scanner 安装程序
echo ==========================================
echo    HedyScan API Scanner 安装程序
echo    作者：by_皓月
echo ==========================================
echo.

REM 检查 Python
echo [1/4] 检查 Python 环境...
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [错误] 未检测到 Python，请先安装 Python 3.8+
    echo 下载地址: https://www.python.org/downloads/
    echo 安装时请勾选 "Add Python to PATH"
    pause
    exit /b 1
)
python --version
echo [成功] Python 环境正常
echo.

REM 检查 Node.js
echo [2/4] 检查 Node.js 环境...
node --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [错误] 未检测到 Node.js，请先安装 Node.js 16+
    echo 下载地址: https://nodejs.org/
    pause
    exit /b 1
)
node --version
echo [成功] Node.js 环境正常
echo.

REM 获取脚本所在目录
set SCRIPT_DIR=%~dp0

REM 安装 Python 依赖
echo [3/4] 安装 Python 依赖...
cd /d "%SCRIPT_DIR%"
python -m pip install -r requirements.txt
if %errorlevel% neq 0 (
    echo [错误] Python 依赖安装失败
    echo 请检查网络连接，或尝试使用国内镜像:
    echo python -m pip config set global.index-url https://pypi.tuna.tsinghua.edu.cn/simple
    pause
    exit /b 1
)
echo [成功] Python 依赖安装完成
echo.

REM 安装 Node.js 依赖
echo [4/4] 安装 Node.js 依赖（包含 Puppeteer 和 Chromium）...
echo 提示: Chromium 下载体积较大（约 100-200MB），请耐心等待...
cd /d "%SCRIPT_DIR%js"
npm install
if %errorlevel% neq 0 (
    echo [错误] Node.js 依赖安装失败
    echo 请检查网络连接，或尝试使用国内镜像:
    echo npm config set registry https://registry.npmmirror.com
    echo set PUPPETEER_DOWNLOAD_BASE_URL=https://registry.npmmirror.com/-/binary/chromium-browser-snapshots
    pause
    exit /b 1
)
echo [成功] Node.js 依赖安装完成
echo.

echo ==========================================
echo    安装完成！
echo ==========================================
echo.
echo 使用方法:
echo   1. 编辑 targets.txt，添加目标 URL
echo   2. 运行: python scanner.py
echo   3. 查看 output 目录下的结果
echo.
echo 详细使用说明请参考 README.md
echo.
pause
