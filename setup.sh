#!/bin/bash
# 用法: curl -sL <脚本Raw链接> | bash

set -euo pipefail

DIR="$HOME/mac-proxy"

echo ">>> 1. 正在检测可用的 Python3 环境..."
PYTHON_BIN=""
for candidate in \
    "$HOME/venv/bin/python3" \
    "/opt/homebrew/bin/python3" \
    "/usr/local/bin/python3" \
    /Library/Frameworks/Python.framework/Versions/*/bin/python3 \
    "$HOME/.pyenv/shims/python3" \
    "$HOME/miniconda3/bin/python3" \
    "$HOME/anaconda3/bin/python3" \
    "$(command -v python3 2>/dev/null || true)"; do
    if [ -n "$candidate" ] && [ -x "$candidate" ]; then
        if "$candidate" -c "import asyncio, hmac, socket, struct" >/dev/null 2>&1; then
            PYTHON_BIN="$candidate"
            break
        fi
    fi
done

if [ -z "$PYTHON_BIN" ]; then
    echo "❌ 未找到可用的 Python3 环境，请先安装 Python3 后重试。"
    exit 1
fi
echo "    使用 Python3: $PYTHON_BIN"

echo ">>> 2. 正在清理旧版本并写入纯 Python3 SOCKS5 代理服务..."
pkill -f "$DIR/proxy.py" 2>/dev/null || true
pkill -f "$DIR/gost" 2>/dev/null || true
pkill -f "caffeinate -is" 2>/dev/null || true
rm -rf "$DIR"
mkdir -p "$DIR"

cat << 'PYEOF' > "$DIR/proxy.py"
#!/usr/bin/env python3
"""Minimal zero-dependency SOCKS5 proxy server (RFC 1928 + RFC 1929)."""

import asyncio
import hmac
import os
import signal
import socket
import struct
import sys

SOCKS_VERSION = 0x05
AUTH_METHOD_USERPASS = 0x02
AUTH_METHOD_NO_ACCEPTABLE = 0xFF
AUTH_VERSION = 0x01
CMD_CONNECT = 0x01
ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04
BUFFER_SIZE = 65536


async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await reader.read(BUFFER_SIZE)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError, OSError):
        pass
    finally:
        try:
            if writer.can_write_eof():
                writer.write_eof()
        except (ConnectionError, OSError):
            pass


async def handle_client(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    expected_user: bytes,
    expected_pass: bytes,
) -> None:
    remote_writer = None
    try:
        # 1. Greeting
        header = await asyncio.wait_for(client_reader.readexactly(2), timeout=10)
        ver, nmethods = header[0], header[1]
        if ver != SOCKS_VERSION or nmethods == 0:
            return
        methods = await asyncio.wait_for(client_reader.readexactly(nmethods), timeout=10)

        if AUTH_METHOD_USERPASS not in methods:
            client_writer.write(bytes([SOCKS_VERSION, AUTH_METHOD_NO_ACCEPTABLE]))
            await client_writer.drain()
            return

        client_writer.write(bytes([SOCKS_VERSION, AUTH_METHOD_USERPASS]))
        await client_writer.drain()

        # 2. Username/Password authentication (RFC 1929)
        auth_hdr = await asyncio.wait_for(client_reader.readexactly(2), timeout=10)
        auth_ver, ulen = auth_hdr[0], auth_hdr[1]
        if auth_ver != AUTH_VERSION:
            client_writer.write(bytes([AUTH_VERSION, 0x01]))
            await client_writer.drain()
            return
        uname = await asyncio.wait_for(client_reader.readexactly(ulen), timeout=10)
        plen_b = await asyncio.wait_for(client_reader.readexactly(1), timeout=10)
        passwd = await asyncio.wait_for(client_reader.readexactly(plen_b[0]), timeout=10)

        if not (
            hmac.compare_digest(uname, expected_user)
            and hmac.compare_digest(passwd, expected_pass)
        ):
            client_writer.write(bytes([AUTH_VERSION, 0x01]))
            await client_writer.drain()
            return

        client_writer.write(bytes([AUTH_VERSION, 0x00]))
        await client_writer.drain()

        # 3. SOCKS5 request
        req_hdr = await asyncio.wait_for(client_reader.readexactly(4), timeout=10)
        ver, cmd, _rsv, atyp = req_hdr
        if ver != SOCKS_VERSION:
            return
        if cmd != CMD_CONNECT:
            client_writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            await client_writer.drain()
            return

        if atyp == ATYP_IPV4:
            raw_addr = await asyncio.wait_for(client_reader.readexactly(4), timeout=10)
            dst_host = socket.inet_ntop(socket.AF_INET, raw_addr)
        elif atyp == ATYP_DOMAIN:
            dlen_b = await asyncio.wait_for(client_reader.readexactly(1), timeout=10)
            raw_domain = await asyncio.wait_for(client_reader.readexactly(dlen_b[0]), timeout=10)
            dst_host = raw_domain.decode("utf-8", errors="replace")
        elif atyp == ATYP_IPV6:
            raw_addr = await asyncio.wait_for(client_reader.readexactly(16), timeout=10)
            dst_host = socket.inet_ntop(socket.AF_INET6, raw_addr)
        else:
            client_writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            await client_writer.drain()
            return

        raw_port = await asyncio.wait_for(client_reader.readexactly(2), timeout=10)
        dst_port = struct.unpack("!H", raw_port)[0]

        # 4. Connect to target
        try:
            remote_reader, remote_writer = await asyncio.wait_for(
                asyncio.open_connection(dst_host, dst_port), timeout=15
            )
        except Exception:
            client_writer.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            await client_writer.drain()
            return

        client_writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        await client_writer.drain()

        # 5. Relay data bidirectionally
        t1 = asyncio.create_task(pipe(client_reader, remote_writer))
        t2 = asyncio.create_task(pipe(remote_reader, client_writer))
        await asyncio.gather(t1, t2, return_exceptions=True)
    except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, OSError):
        pass
    finally:
        for w in (remote_writer, client_writer):
            if w is not None:
                try:
                    w.close()
                    await w.wait_closed()
                except Exception:
                    pass


async def main() -> None:
    port = int(os.environ.get("PROXY_PORT", "1080"))
    user = os.environ.get("PROXY_USER", "").encode("utf-8")
    passwd = os.environ.get("PROXY_PASS", "").encode("utf-8")
    if not user or not passwd:
        print("PROXY_USER and PROXY_PASS must be set", file=sys.stderr)
        sys.exit(1)

    server = await asyncio.start_server(
        lambda r, w: handle_client(r, w, user, passwd),
        host="0.0.0.0",
        port=port,
    )
    print(f"SOCKS5 proxy listening on 0.0.0.0:{port}", flush=True)

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    async with server:
        await stop_event.wait()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
PYEOF

chmod +x "$DIR/proxy.py"

echo ">>> 3. 正在桌面生成「开启」与「关闭」双击脚本..."

# 生成开启脚本（每次运行自动生成随机端口、用户名和密码）
cat << EOF > "$HOME/Desktop/开启代理.command"
#!/bin/bash
pkill -f "$DIR/proxy.py" 2>/dev/null
pkill -f "caffeinate -is" 2>/dev/null

# 每次启动生成随机端口(10000-60000)、随机用户名、12位随机密码
PORT=\$(jot -r 1 10000 60000)
PROXY_USER="u\$(openssl rand -hex 3)"
PROXY_PASS=\$(openssl rand -base64 16 | tr -dc 'a-zA-Z0-9' | head -c 12)

PROXY_PORT="\${PORT}" PROXY_USER="\${PROXY_USER}" PROXY_PASS="\${PROXY_PASS}" \\
    nohup "$PYTHON_BIN" "$DIR/proxy.py" > "$DIR/proxy.log" 2>&1 &
PROXY_PID=\$!
nohup caffeinate -is -w "\$PROXY_PID" > /dev/null 2>&1 &
sleep 1

if kill -0 "\$PROXY_PID" 2>/dev/null; then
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
    echo "❌ 启动失败，请查看日志: $DIR/proxy.log"
fi
EOF

# 生成关闭脚本
cat << EOF > "$HOME/Desktop/关闭代理.command"
#!/bin/bash
pkill -f "$DIR/proxy.py" 2>/dev/null
pkill -f "$DIR/gost" 2>/dev/null
pkill -f "caffeinate -is" 2>/dev/null
echo "🛑 代理服务已关闭，防休眠已停止。"
EOF

chmod +x "$HOME/Desktop/开启代理.command" "$HOME/Desktop/关闭代理.command"

echo "🎉 安装完成！请直接双击桌面上的「开启代理.command」启动服务。"
