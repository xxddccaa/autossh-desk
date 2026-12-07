from __future__ import annotations

import argparse
import asyncio
import errno
import hashlib
import json
import os
import socket
import stat
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path

from .config import PROJECT_ROOT, Settings, env_setting
from .instance import InstanceBusy, InstanceLock


LOOPBACK = "127.0.0.1"
PORT_ATTEMPTS = 20
START_TIMEOUT = 30
STOP_TIMEOUT = 15
IPC_TIMEOUT = 1
IPC_LIMIT = 1024
BUSY_CHILD = 3
PORT_BUSY_CHILD = 4


class CliError(RuntimeError):
    pass


class PortUnavailable(CliError):
    pass


def parse_port(value: str) -> int:
    if value.startswith(f"{LOOPBACK}:"):
        value = value.removeprefix(f"{LOOPBACK}:")
    if not value.isascii() or not value.isdecimal() or len(value) > 5:
        raise argparse.ArgumentTypeError("监听地址须为 127.0.0.1:<端口> 或端口号")
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("端口须在 1 至 65535 之间")
    return port


def control_path(config: Settings) -> Path:
    path = config.data_dir / "daemon.sock"
    if len(os.fsencode(path)) < 104:
        return path
    suffix = hashlib.sha256(os.fsencode(config.data_dir)).hexdigest()[:32]
    return Path(f"/tmp/autossh-desk-{os.getuid()}") / f"{suffix}.sock"


def prepare_control_path(path: Path) -> None:
    path.parent.mkdir(mode=0o700, exist_ok=True)
    directory = path.parent.lstat()
    if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.getuid() or directory.st_mode & 0o077:
        raise CliError("Unix socket 目录权限或所有者不符")
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(mode):
        raise CliError("Unix socket 路径被其他文件占用")
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(IPC_TIMEOUT)
        try:
            client.connect(os.fspath(path))
        except (ConnectionRefusedError, FileNotFoundError):
            path.unlink(missing_ok=True)
            return
    raise CliError("Unix socket 仍由运行中的服务占用")


def request(path: Path, command: str) -> dict | None:
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(IPC_TIMEOUT)
        try:
            client.connect(os.fspath(path))
        except (FileNotFoundError, ConnectionRefusedError):
            return None
        client.sendall(command.encode() + b"\n")
        with client.makefile("rb") as response:
            payload = response.readline(IPC_LIMIT)
    if not payload.endswith(b"\n"):
        raise CliError("管理服务未返回完整的 IPC 响应")
    data = json.loads(payload)
    if (
        not isinstance(data, dict)
        or data.get("state") not in ("starting", "running", "stopping")
        or type(data.get("pid")) is not int
        or type(data.get("port")) is not int
        or not 1 <= data["port"] <= 65535
    ):
        raise CliError("管理服务返回了不可识别的 IPC 响应")
    return data


def bind_listener(port: int, *, exact: bool) -> socket.socket:
    stop = min(65536, port + (1 if exact else PORT_ATTEMPTS))
    for candidate in range(port, stop):
        listener = socket.socket(socket.AF_INET)
        try:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((LOOPBACK, candidate))
            listener.listen(socket.SOMAXCONN)
        except OSError as exc:
            listener.close()
            if exc.errno != errno.EADDRINUSE:
                raise
        else:
            return listener
    ports = str(port) if exact else f"{port}–{stop - 1}"
    raise PortUnavailable(f"监听端口已被占用（{ports}）")


def show_url(port: int, no_browser: bool) -> None:
    url = f"http://{LOOPBACK}:{port}"
    print(url, flush=True)
    if no_browser:
        return
    try:
        subprocess.run(
            ["/usr/bin/open", url],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        print("无法打开浏览器，请手动访问上面的 URL", file=sys.stderr)


async def serve(config: Settings, listener: socket.socket, path: Path, no_browser: bool) -> int:
    import uvicorn

    from .main import create_app

    app = create_app(replace(config, instance_lock=False))
    server = uvicorn.Server(
        uvicorn.Config(
            app, host=LOOPBACK, port=config.port, access_log=False,
            lifespan="on", timeout_graceful_shutdown=8,
        )
    )

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            command = await asyncio.wait_for(reader.readline(), timeout=IPC_TIMEOUT)
            if command not in {b"status\n", b"stop\n"}:
                return
            if command == b"stop\n" and server.started:
                server.should_exit = True
            if server.should_exit:
                state = "stopping"
            else:
                state = "running" if server.started else "starting"
            response = {"state": state, "pid": os.getpid(), "port": config.port}
            writer.write(json.dumps(response).encode() + b"\n")
            await writer.drain()
        except (OSError, TimeoutError, ValueError):
            return
        finally:
            writer.close()

    control = await asyncio.start_unix_server(handle, path, limit=IPC_LIMIT)
    try:
        async with control:
            path.chmod(0o600)
            serving = asyncio.create_task(server.serve(sockets=[listener]))
            while not server.started and not serving.done():
                await asyncio.sleep(0.05)
            if server.started:
                await asyncio.to_thread(show_url, config.port, no_browser)
            await serving
    finally:
        path.unlink(missing_ok=True)
    return 0 if server.started else 2


def run_server(config: Settings, exact: bool, no_browser: bool, child: bool) -> int:
    lock = InstanceLock(config.instance_lock_path)
    path = control_path(config)
    for attempt in range(5):
        try:
            lock.acquire()
        except InstanceBusy as exc:
            instance = request(path, "status")
            if instance is None and attempt < 4:
                time.sleep(0.05)
                continue
            if child:
                return BUSY_CHILD
            if instance is not None:
                raise CliError(f"已有实例运行，地址为 http://{LOOPBACK}:{instance['port']}") from exc
            raise
        break
    try:
        if not (config.frontend_dist / "index.html").is_file():
            raise CliError("缺少前端资源，源码运行前请执行 ./setup.sh")
        prepare_control_path(path)
        with bind_listener(config.port, exact=exact) as listener:
            config = replace(config, port=listener.getsockname()[1])
            return asyncio.run(serve(config, listener, path, no_browser))
    finally:
        lock.release()


def spawn_daemon(config: Settings, exact: bool, log_path: Path) -> subprocess.Popen:
    config.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    config.data_dir.chmod(0o700)
    entry = [sys.executable]
    environment = {**os.environ, "AUTOSSH_DESK_DATA_DIR": str(config.data_dir)}
    if getattr(sys, "frozen", False):
        environment["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    else:
        entry.append(str(PROJECT_ROOT / "app.py"))
    entry.append("--_daemon-child")
    if exact:
        entry.extend(["--listen", str(config.port)])
    descriptor = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(descriptor, 0o600)
        return subprocess.Popen(
            entry,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=descriptor,
            stderr=descriptor,
            start_new_session=True,
        )
    finally:
        os.close(descriptor)


def launch_daemon(config: Settings, exact: bool, no_browser: bool) -> int:
    path = control_path(config)
    lock = InstanceLock(config.instance_lock_path)
    log_path = config.data_dir / "daemon.log"
    child = None
    deadline = time.monotonic() + START_TIMEOUT
    while time.monotonic() < deadline:
        try:
            instance = request(path, "status")
        except TimeoutError:
            time.sleep(0.1)
            continue
        if instance is not None and instance["state"] == "running":
            port = instance["port"]
            if exact and port != config.port:
                raise CliError(f"已有实例监听 http://{LOOPBACK}:{port}，切换端口前请先执行 stop")
            show_url(port, no_browser)
            return 0
        if instance is None and not lock.held():
            if child is None or child.poll() == BUSY_CHILD:
                child = spawn_daemon(config, exact, log_path)
            elif child.poll() == PORT_BUSY_CHILD:
                raise CliError(f"监听端口已被占用，请查看 {log_path} 或使用 --listen 指定端口")
            elif child.poll() is not None:
                raise CliError(f"管理服务启动失败，请查看 {log_path}")
        time.sleep(0.1)
    if lock.held() and not path.exists():
        raise CliError("实例锁已被占用，管理服务尚未提供 IPC。请检查正在启动的服务或旧启动项")
    raise CliError(f"等待管理服务就绪超时，请查看 {log_path}")


def status(config: Settings) -> int:
    instance = request(control_path(config), "status")
    if instance is None:
        if InstanceLock(config.instance_lock_path).held():
            raise CliError("实例锁已被占用，管理服务尚未提供 IPC")
        print("已停止")
        return 1
    if instance["state"] != "running":
        print("正在启动" if instance["state"] == "starting" else "正在停止")
        return 2
    print(f"运行中 http://{LOOPBACK}:{instance['port']} (PID {instance['pid']})")
    return 0


def stop_service(config: Settings) -> int:
    lock = InstanceLock(config.instance_lock_path)
    path = control_path(config)
    deadline = time.monotonic() + STOP_TIMEOUT
    stopping_pid = None
    while time.monotonic() < deadline:
        if not lock.held():
            print("已停止")
            return 0
        try:
            instance = request(path, "stop" if stopping_pid is None else "status")
        except TimeoutError:
            time.sleep(0.1)
            continue
        if instance is not None:
            if stopping_pid is not None and instance["pid"] != stopping_pid:
                print("已停止")
                return 0
            if instance["state"] == "stopping":
                stopping_pid = instance["pid"]
        time.sleep(0.1)
    raise CliError("未能确认管理服务已停止。请检查服务日志或旧启动项")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="autossh-desk", description="本机 AutoSSH 隧道管理服务")
    parser.add_argument("command", nargs="?", choices=("status", "stop"))
    parser.add_argument("--foreground", action="store_true", help="在当前终端运行")
    parser.add_argument("--no-browser", action="store_true", help="只输出访问 URL")
    parser.add_argument("--listen", type=parse_port, metavar="127.0.0.1:PORT", help="指定本机监听端口")
    parser.add_argument("--_daemon-child", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.command and (args.foreground or args.no_browser or args.listen is not None or args._daemon_child):
        parser.error("启动参数仅用于启动管理服务")

    try:
        config = Settings.from_env()
        config = replace(config, data_dir=config.data_dir.resolve(), strict_security=True)
        if args.command == "status":
            return status(config)
        if args.command == "stop":
            return stop_service(config)
        if config.host != LOOPBACK:
            raise CliError("管理服务仅支持监听 127.0.0.1")
        configured_port = env_setting("PORT", "")
        port = args.listen or parse_port(configured_port or str(config.port))
        config = replace(config, port=port)
        exact = args.listen is not None or bool(configured_port)
        no_browser = args.no_browser or env_setting("NO_BROWSER", "").lower() in {"1", "true", "yes"}
        if args.foreground or args._daemon_child:
            return run_server(config, exact, no_browser or args._daemon_child, args._daemon_child)
        return launch_daemon(config, exact, no_browser)
    except (CliError, InstanceBusy, OSError, ValueError, argparse.ArgumentTypeError) as exc:
        print(f"AutoSSH Desk: {exc}", file=sys.stderr)
        if args._daemon_child and isinstance(exc, PortUnavailable):
            return PORT_BUSY_CHILD
        return 2
    except KeyboardInterrupt:
        return 130
