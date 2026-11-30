#!/bin/zsh
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then
  echo '请先按 README 安装 Python 与前端依赖。'
  read -r '?按回车退出'
  exit 1
fi
if [ ! -f frontend/dist/index.html ]; then
  echo '请先在 frontend 目录运行 npm ci 和 npm run build。'
  read -r '?按回车退出'
  exit 1
fi
echo '请在浏览器打开 http://127.0.0.1:8000；关闭本窗口可停止服务。'
.venv/bin/python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
