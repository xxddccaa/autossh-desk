from __future__ import annotations

import concurrent.futures
import os
import signal
import socket
import stat
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

from backend.app import cli as daemon_cli


@pytest.fixture
def cli(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    frontend = tmp_path / "frontend"
    frontend.mkdir()
    (frontend / "index.html").write_text("<title>CLI fixture</title>", encoding="utf-8")
    monkeypatch.setenv("AUTOSSH_DESK_DATA_DIR", str(data_dir))
    monkeypatch.setenv("AUTOSSH_DESK_FRONTEND_DIST", str(frontend))
    monkeypatch.setenv("AUTOSSH_DESK_NO_BROWSER", "1")
    monkeypatch.setenv("AUTOSSH_DESK_MONITOR_INTERVAL", "3600")
    for prefix in ("AUTOSSH_DESK", "WIKITUNNEL"):
        for key in ("PORT", "HOST"):
            monkeypatch.delenv(f"{prefix}_{key}", raising=False)
    command = [sys.executable, str(Path(__file__).resolve().parents[1] / "app.py")]

    def run(*args):
        return subprocess.run([*command, *args], capture_output=True, text=True, timeout=35)

    yield run, command, data_dir
    run("stop")


def test_concurrent_launches_reuse_daemon_and_serve_ui(cli):
    run, _command, data_dir = cli
    assert run("status").returncode == 1

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as workers:
        launches = list(workers.map(lambda _: run("--no-browser"), range(2)))
    assert all(result.returncode == 0 for result in launches), [result.stderr for result in launches]
    url = launches[0].stdout.strip()
    assert launches[1].stdout.strip() == url
    running = run("status")
    assert running.returncode == 0
    assert url in running.stdout
    assert run().stdout.strip() == url
    assert run("status").stdout == running.stdout
    assert run("--foreground").returncode == 2
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(url, timeout=2) as page:
        assert page.read() == b"<title>CLI fixture</title>"
    assert stat.S_IMODE((data_dir / "daemon.log").stat().st_mode) == 0o600
    assert run("stop").returncode == 0
    assert run("status").returncode == 1
    assert run("stop").returncode == 0


def test_explicit_port_conflict_and_foreground_control(cli):
    run, command, _data_dir = cli
    with socket.socket() as occupied:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen()
        port = occupied.getsockname()[1]
        option = f"127.0.0.1:{port}"
        assert run("--foreground", "--listen", option).returncode == 2
        detached = run("--listen", option)
        assert detached.returncode == 2 and "端口已被占用" in detached.stderr
        assert run("--listen", "0.0.0.0:9000").returncode == 2

    with subprocess.Popen(
        [*command, "--foreground", "--no-browser", "--listen", option],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    ) as foreground:
        try:
            deadline = time.monotonic() + 10
            while run("status").returncode != 0:
                if foreground.poll() is not None:
                    pytest.fail(f"Foreground server exited: {foreground.communicate()[1]}")
                assert time.monotonic() < deadline
                time.sleep(0.1)
            assert option in run("status").stdout
            other_port = port + 1 if port < 65535 else port - 1
            assert run("--listen", str(other_port)).returncode == 2
            assert run("stop").returncode == 0
            assert foreground.wait(timeout=5) == 0
        finally:
            if foreground.poll() is None:
                foreground.terminate()
                foreground.wait(timeout=5)


def test_stale_socket_after_crash_is_replaced(cli):
    run, _command, data_dir = cli
    assert run("--no-browser").returncode == 0
    pid = int((data_dir / "instance.lock").read_text().removeprefix("pid="))
    os.kill(pid, signal.SIGKILL)
    deadline = time.monotonic() + 5
    while run("status").returncode != 1:
        assert time.monotonic() < deadline
        time.sleep(0.1)

    restarted = run("--no-browser")
    assert restarted.returncode == 0, restarted.stderr
    assert run("status").returncode == 0


def test_port_selection_advances_past_busy_listener():
    with socket.socket() as occupied:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen()
        port = occupied.getsockname()[1]
        with daemon_cli.bind_listener(port, exact=False) as selected:
            assert port < selected.getsockname()[1] < port + daemon_cli.PORT_ATTEMPTS


def test_browser_opens_only_when_service_is_ready(cli, monkeypatch):
    run, _command, _data_dir = cli
    opened = []
    monkeypatch.setenv("AUTOSSH_DESK_NO_BROWSER", "0")
    request = daemon_cli.request
    delayed = False

    def slow_startup(path, command):
        nonlocal delayed
        if not delayed:
            delayed = True
            raise TimeoutError("startup IPC timeout")
        return request(path, command)

    def open_browser(command, **_kwargs):
        executable, url = command
        assert executable == "/usr/bin/open"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"{url}/api/health", timeout=2) as health:
            assert health.status == 200
        opened.append(url)

    with monkeypatch.context() as patch:
        patch.setattr(daemon_cli.subprocess, "run", open_browser)
        patch.setattr(daemon_cli, "request", slow_startup)
        assert daemon_cli.main([]) == 0
        assert daemon_cli.main([]) == 0
        assert daemon_cli.main(["--no-browser"]) == 0
    assert len(opened) == 2 and opened[0] == opened[1]
    assert run("status").returncode == 0
