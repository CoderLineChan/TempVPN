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

# 固定端口与用户名；密码在安装时生成一次并持久化到本地（剔除易混淆字符 0/O/1/l/I）
FIXED_PORT="28080"
FIXED_USER="macproxy"
FIXED_PASS=$(openssl rand -base64 32 | tr -dc '23456789abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ' | head -c 10)

cat << CFGEOF > "$DIR/config.env"
PROXY_PORT=${FIXED_PORT}
PROXY_USER=${FIXED_USER}
PROXY_PASS=${FIXED_PASS}
CFGEOF
chmod 600 "$DIR/config.env"

cat << 'PYEOF' > "$DIR/proxy.py"
#!/usr/bin/env python3
"""Minimal zero-dependency SOCKS5 proxy server (RFC 1928 + RFC 1929) with live connection logs."""

import asyncio
import datetime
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


def log(msg: str) -> None:
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    print(f"[{ts}] {msg}", flush=True)


def fmt_bytes(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n / (1024 * 1024):.2f} MB"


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
    expected_user: bytes,
    expected_pass: bytes,
) -> None:
    peer = client_writer.get_extra_info("peername")
    client_addr = f"{peer[0]}:{peer[1]}" if peer else "unknown"
    log(f"🔌 [接入] 收到来自 {client_addr} 的 TCP 连接")

    remote_writer = None
    target_desc = ""
    try:
        # 1. Greeting
        header = await asyncio.wait_for(client_reader.readexactly(2), timeout=10)
        ver, nmethods = header[0], header[1]
        if ver != SOCKS_VERSION or nmethods == 0:
            log(f"⚠️  [协议错误] {client_addr} 不是 SOCKS5 协议 (首字节=0x{ver:02x})，请检查客户端类型是否选为 SOCKS5")
            return
        methods = await asyncio.wait_for(client_reader.readexactly(nmethods), timeout=10)

        if AUTH_METHOD_USERPASS not in methods:
            log(f"⚠️  [认证失败] {client_addr} 未启用账号密码认证 (客户端支持方法={[hex(m) for m in methods]})")
            client_writer.write(bytes([SOCKS_VERSION, AUTH_METHOD_NO_ACCEPTABLE]))
            await client_writer.drain()
            return

        client_writer.write(bytes([SOCKS_VERSION, AUTH_METHOD_USERPASS]))
        await client_writer.drain()

        # 2. Username/Password authentication (RFC 1929)
        auth_hdr = await asyncio.wait_for(client_reader.readexactly(2), timeout=10)
        auth_ver, ulen = auth_hdr[0], auth_hdr[1]
        if auth_ver != AUTH_VERSION:
            log(f"⚠️  [认证失败] {client_addr} 认证版本不支持 (0x{auth_ver:02x})")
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
            log(
                f"❌ [认证失败] {client_addr} 账号或密码错误 "
                f"(收到账号: {uname.decode('utf-8', errors='replace')}, 密码长度: {len(passwd)}/{len(expected_pass)})"
            )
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
            log(f"⚠️  [命令不支持] {client_addr} 请求了非 CONNECT 命令 (cmd=0x{cmd:02x})")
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
        target_desc = f"{dst_host}:{dst_port}"

        # 4. Connect to target
        try:
            remote_reader, remote_writer = await asyncio.wait_for(
                asyncio.open_connection(dst_host, dst_port), timeout=15
            )
        except Exception as exc:
            log(f"❌ [上游失败] {client_addr} -> {target_desc} 连接失败: {exc}")
            client_writer.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            await client_writer.drain()
            return

        log(f"➡️  [转发中] {client_addr} -> {target_desc}")
        client_writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        await client_writer.drain()

        # 5. Relay data bidirectionally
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
    port = int(os.environ.get("PROXY_PORT", "28080"))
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
    log(f"🚀 SOCKS5 服务正在监听 0.0.0.0:{port}，等待客户端接入...")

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
echo "✅ 代理服务准备启动（固定连接信息）："
echo "协议: SOCKS5"
echo -e "本机地址:\n\${LAN_IPS}端口: \${PROXY_PORT}"
echo "账号: \${PROXY_USER}"
echo "密码: \${PROXY_PASS}"
echo "-----------------------------------------"
echo "配置文件: $DIR/config.env"
echo "系统防火墙状态: \${FW_STATE}"
echo "========================================="
echo "📌 保持此窗口打开即可实时查看接入与流量日志。"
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

PROXY_PORT="\${PROXY_PORT}" PROXY_USER="\${PROXY_USER}" PROXY_PASS="\${PROXY_PASS}" \\
    "$PYTHON_BIN" "$DIR/proxy.py" 2>&1 | tee "$DIR/proxy.log"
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
echo "   固定端口: $FIXED_PORT | 固定账号: $FIXED_USER | 本机密码: $FIXED_PASS"
echo "   请直接双击桌面上的「开启代理.command」启动服务。"
