#!/bin/bash
# 用法: curl -sL <脚本Raw链接> | bash

set -euo pipefail

DIR="$HOME/mac-proxy"

echo ">>> 1. 正在准备目录并下载 gost..."
mkdir -p "$DIR" && cd "$DIR"
ARCH=$(uname -m | sed 's/x86_64/amd64/')
URL=$(curl -fsSL https://api.github.com/repos/go-gost/gost/releases/latest \
    | grep -E "browser_download_url.*darwin_${ARCH}\.tar\.gz\"" \
    | head -n 1 \
    | cut -d '"' -f 4 || true)

if [ -z "$URL" ]; then
    echo "❌ 获取下载链接失败，请检查网络能否访问 GitHub。"
    exit 1
fi

if ! curl -fSL "$URL" -o gost.tar.gz || ! tar -xzf gost.tar.gz; then
    rm -f gost.tar.gz
    echo "❌ 下载或解压 gost 失败，请检查网络后重试。"
    exit 1
fi
rm -f gost.tar.gz

if [ ! -f "$DIR/gost" ]; then
    echo "❌ 未找到 gost 可执行文件，安装中止。"
    exit 1
fi

chmod +x "$DIR/gost"
xattr -c "$DIR/gost" 2>/dev/null || true

echo ">>> 2. 正在桌面生成「开启」与「关闭」双击脚本..."

# 生成开启脚本（每次运行自动生成随机端口、用户名和密码）
cat << EOF > "$HOME/Desktop/开启代理.command"
#!/bin/bash
pkill -f "$DIR/gost" 2>/dev/null
pkill -f "caffeinate -is" 2>/dev/null

# 每次启动生成随机端口(10000-60000)、随机用户名、12位随机密码
PORT=\$(jot -r 1 10000 60000)
PROXY_USER="u\$(openssl rand -hex 3)"
PROXY_PASS=\$(openssl rand -base64 16 | tr -dc 'a-zA-Z0-9' | head -c 12)

nohup "$DIR/gost" -L="socks5://\${PROXY_USER}:\${PROXY_PASS}@:\${PORT}" > "$DIR/gost.log" 2>&1 &
GOST_PID=\$!
nohup caffeinate -is -w "\$GOST_PID" > /dev/null 2>&1 &
sleep 1

if kill -0 "\$GOST_PID" 2>/dev/null; then
    LOCAL_IP=\$(ipconfig getifaddr en0 2>/dev/null || ipconfig getifaddr en1 2>/dev/null || echo "127.0.0.1")
    echo "✅ 代理服务已开启（本次随机连接信息）："
    echo "==================================="
    echo "协议: SOCKS5"
    echo "地址: \${LOCAL_IP}"
    echo "端口: \${PORT}"
    echo "账号: \${PROXY_USER}"
    echo "密码: \${PROXY_PASS}"
    echo "==================================="
    echo "用完请双击桌面的「关闭代理.command」。"
else
    echo "❌ 启动失败，请查看日志: $DIR/gost.log"
fi
EOF

# 生成关闭脚本
cat << EOF > "$HOME/Desktop/关闭代理.command"
#!/bin/bash
pkill -f "$DIR/gost" 2>/dev/null
pkill -f "caffeinate -is" 2>/dev/null
echo "🛑 代理服务已关闭，防休眠已停止。"
EOF

chmod +x "$HOME/Desktop/开启代理.command" "$HOME/Desktop/关闭代理.command"

echo "🎉 安装完成！请直接双击桌面上的「开启代理.command」启动服务。"
