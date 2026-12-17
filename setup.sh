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
        if "$candidate" -c "import asyncio, hashlib, hmac, socket, ssl, struct" >/dev/null 2>&1; then
            PYTHON_BIN="$candidate"
            break
        fi
    fi
done

if [ -z "$PYTHON_BIN" ]; then
    echo "❌ 未找到可用的 Python3 (需支持 ssl) 环境，请先安装 Python3 后重试。"
    exit 1
fi
echo "    使用 Python3: $PYTHON_BIN"

echo ">>> 2. 正在清理旧版本并生成 TLS 自签名证书..."
pkill -f "$DIR/proxy.py" 2>/dev/null || true
pkill -f "$DIR/gost" 2>/dev/null || true
pkill -f "caffeinate -is" 2>/dev/null || true
rm -rf "$DIR"
mkdir -p "$DIR"

# 使用 macOS 自带 openssl 生成自签名 TLS 证书（无需管理员权限）
if ! openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$DIR/key.pem" -out "$DIR/cert.pem" \
    -days 3650 -subj "/CN=www.apple.com" >/dev/null 2>&1; then
    echo "❌ 生成 TLS 证书失败，请检查 openssl 是否可用。"
    exit 1
fi
chmod 600 "$DIR/key.pem"

# 固定端口 8443（常见 HTTPS 备用端口，更易通过中转节点）；密码持久化到本地（剔除 0/O/1/l/I）
FIXED_PORT="8443"
FIXED_PASS=$(openssl rand -base64 32 | tr -dc '23456789abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ' | head -c 10)

cat << CFGEOF > "$DIR/config.env"
PROXY_PORT=${FIXED_PORT}
PROXY_PASS=${FIXED_PASS}
CFGEOF
chmod 600 "$DIR/config.env"

echo ">>> 3. 正在写入纯 Python3 Trojan (TLS 加密 + 高延迟链路优化) 代理服务..."
cat << 'PYEOF' > "$DIR/proxy.py"
#!/usr/bin/env python3
"""Minimal zero-dependency Trojan (TLS) proxy server tuned for high-latency links."""

import asyncio
import datetime
import hashlib
import hmac
import os
import signal
import socket
import ssl
import struct
import sys

CMD_CONNECT = 0x01
CMD_UDP_ASSOCIATE = 0x03
ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04
BUFFER_SIZE = 131072       # 128 KB read chunks
WRITE_HIGH_WATER = 262144  # 256 KB write buffer before backpressure
WRITE_LOW_WATER = 65536


def log(msg: str) -> None:
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    print(f"[{ts}] {msg}", flush=True)


def fmt_bytes(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n / (1024 * 1024):.2f} MB"


def tune_writer(writer: asyncio.StreamWriter) -> None:
    transport = writer.transport
    if transport is not None:
        transport.set_write_buffer_limits(high=WRITE_HIGH_WATER, low=WRITE_LOW_WATER)
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        except OSError:
            pass


async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> int:
    total = 0
    try:
        while True:
            data = await reader.read(BUFFER_SIZE)
            if not data:
                break
            total += len(data)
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
    return total


async def handle_client(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    expected_hash: bytes,
) -> None:
    tune_writer(client_writer)
    peer = client_writer.get_extra_info("peername")
    client_addr = f"{peer[0]}:{peer[1]}" if peer else "unknown"
    log(f"🔌 [接入] 收到来自 {client_addr} 的 TLS 连接")

    remote_writer = None
    target_desc = ""
    try:
        # 1. Trojan password hash (56-byte lowercase hex of SHA224) + CRLF
        recv_hash = await asyncio.wait_for(client_reader.readexactly(56), timeout=10)
        crlf1 = await asyncio.wait_for(client_reader.readexactly(2), timeout=10)
        if crlf1 != b"\r\n":
            log(f"⚠️  [协议错误] {client_addr} 非标准 Trojan 协议请求")
            return

        if not hmac.compare_digest(recv_hash.lower(), expected_hash):
            log(f"❌ [认证失败] {client_addr} Trojan 密码不匹配")
            return

        # 2. Trojan request: CMD (1) + ATYP (1) + DST.ADDR (var) + DST.PORT (2) + CRLF (2)
        req_hdr = await asyncio.wait_for(client_reader.readexactly(2), timeout=10)
        cmd, atyp = req_hdr[0], req_hdr[1]
        if cmd == CMD_UDP_ASSOCIATE:
            log(f"⚠️  [忽略UDP] {client_addr} 发起 UDP 转发请求（当前仅支持 TCP，建议在客户端关闭 UDP 转发）")
            return
        if cmd != CMD_CONNECT:
            log(f"⚠️  [命令不支持] {client_addr} 未知命令 cmd=0x{cmd:02x}")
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
            log(f"⚠️  [协议错误] {client_addr} 未知地址类型 atyp=0x{atyp:02x}")
            return

        raw_port = await asyncio.wait_for(client_reader.readexactly(2), timeout=10)
        dst_port = struct.unpack("!H", raw_port)[0]
        crlf2 = await asyncio.wait_for(client_reader.readexactly(2), timeout=10)
        if crlf2 != b"\r\n":
            log(f"⚠️  [协议错误] {client_addr} 请求结尾缺少 CRLF")
            return

        target_desc = f"{dst_host}:{dst_port}"

        # 3. Connect to target
        try:
            remote_reader, remote_writer = await asyncio.wait_for(
                asyncio.open_connection(dst_host, dst_port, limit=WRITE_HIGH_WATER),
                timeout=15,
            )
            tune_writer(remote_writer)
        except Exception as exc:
            err_msg = str(exc) or type(exc).__name__
            log(f"❌ [上游失败] {client_addr} -> {target_desc} 连接失败: {err_msg}")
            return

        log(f"➡️  [转发中] {client_addr} -> {target_desc}")

        # 4. Relay data bidirectionally (Trojan has no server handshake reply)
        t1 = asyncio.create_task(pipe(client_reader, remote_writer))
        t2 = asyncio.create_task(pipe(remote_reader, client_writer))
        results = await asyncio.gather(t1, t2, return_exceptions=True)
        up_bytes = results[0] if isinstance(results[0], int) else 0
        down_bytes = results[1] if isinstance(results[1], int) else 0
        log(f"✅ [完成] {client_addr} -> {target_desc} (上传 {fmt_bytes(up_bytes)} / 下载 {fmt_bytes(down_bytes)})")
    except asyncio.TimeoutError:
        log(f"⏱️  [超时] {client_addr} 握手超时")
    except (asyncio.IncompleteReadError, ConnectionError, OSError):
        if not target_desc:
            log(f"🔌 [断开] {client_addr} 在握手阶段断开了连接")
    finally:
        for w in (remote_writer, client_writer):
            if w is not None:
                try:
                    w.close()
                    await w.wait_closed()
                except Exception:
                    pass


async def main() -> None:
    port = int(os.environ.get("PROXY_PORT", "8443"))
    passwd = os.environ.get("PROXY_PASS", "")
    cert_path = os.environ.get("TLS_CERT", "")
    key_path = os.environ.get("TLS_KEY", "")

    if not passwd:
        print("PROXY_PASS must be set", file=sys.stderr)
        sys.exit(1)
    if not (cert_path and key_path and os.path.isfile(cert_path) and os.path.isfile(key_path)):
        print("TLS_CERT and TLS_KEY must point to valid PEM files", file=sys.stderr)
        sys.exit(1)

    expected_hash = hashlib.sha224(passwd.encode("utf-8")).hexdigest().encode("ascii")

    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)

    server = await asyncio.start_server(
        lambda r, w: handle_client(r, w, expected_hash),
        host="0.0.0.0",
        port=port,
        ssl=ssl_ctx,
        limit=WRITE_HIGH_WATER,
    )
    log(f"🚀 Trojan (TLS 加密) 服务正在监听 0.0.0.0:{port}，等待客户端接入...")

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

echo ">>> 4. 正在桌面生成「开启」与「关闭」双击脚本..."

# 生成开启脚本（读取固定配置，前台常驻显示接入与流量日志）
cat << EOF > "$HOME/Desktop/开启代理.command"
#!/bin/bash
pkill -f "$DIR/proxy.py" 2>/dev/null
pkill -f "caffeinate -is" 2>/dev/null

# 读取本地固定配置（如需自定义，直接修改 $DIR/config.env）
if [ ! -f "$DIR/config.env" ]; then
    echo "❌ 未找到配置文件 $DIR/config.env，请重新运行安装脚本。"
    exit 1
fi
source "$DIR/config.env"

# 收集本机所有可用的局域网 IPv4 地址
LAN_IPS=""
for iface in en0 en1 en2 en3 en4 en5 en6 en7 en8 en9; do
    ip=\$(ipconfig getifaddr "\$iface" 2>/dev/null || true)
    if [ -n "\$ip" ]; then
        LAN_IPS="\${LAN_IPS}  - \${iface}: \${ip}\n"
    fi
done
if [ -z "\$LAN_IPS" ]; then
    LAN_IPS="  - 127.0.0.1 (未检测到局域网 IP)\n"
fi

# 检查 macOS 防火墙状态（只读，无需管理员权限）
FW_STATE=\$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null || echo "未知")

echo "========================================="
echo "✅ Trojan (TLS 加密) 代理准备启动："
echo "类型: Trojan"
echo -e "本机网卡地址:\n\${LAN_IPS}端口: \${PROXY_PORT}"
echo "密码: \${PROXY_PASS}"
echo "允许不安全: 开启（必须打开，因使用自签证书）"
echo "-----------------------------------------"
echo "配置文件: $DIR/config.env"
echo "系统防火墙状态: \${FW_STATE}"
echo "========================================="
echo "📌 手机在小火箭里新建节点：类型选 Trojan，填入公网/局域网地址、端口、密码，并在 TLS 里开启「允许不安全」。"
echo "🛑 按 Ctrl+C 或直接关闭窗口，或双击「关闭代理.command」即可停止。"
echo ""

caffeinate -is -w \$\$ > /dev/null 2>&1 &
CAFF_PID=\$!

cleanup() {
    kill "\$CAFF_PID" 2>/dev/null
    pkill -f "$DIR/proxy.py" 2>/dev/null
    echo ""
    echo "🛑 代理服务已关闭，防休眠已停止。"
}
trap cleanup EXIT INT TERM

PROXY_PORT="\${PROXY_PORT}" PROXY_PASS="\${PROXY_PASS}" \\
    TLS_CERT="$DIR/cert.pem" TLS_KEY="$DIR/key.pem" \\
    "$PYTHON_BIN" "$DIR/proxy.py"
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

echo "🎉 安装完成！"
echo "   协议: Trojan (TLS 加密) | 固定端口: $FIXED_PORT | 本机密码: $FIXED_PASS"
echo "   请直接双击桌面上的「开启代理.command」启动服务。"
