from __future__ import annotations

import subprocess
from dataclasses import replace
from threading import Event

import pytest
from fastapi.testclient import TestClient

from backend.app.config import Settings
from backend.app.database import Database
from backend.app.diagnostics import CommandResult, DiagnosticSnapshot
from backend.app.main import create_app
from backend.app.models import Tunnel
from backend.app.processes import (
    ProcessRecord,
    build_autossh_args,
    load_record,
    marker_for,
    process_signature,
    save_record,
    stop_record,
)
from backend.app.schemas import CheckResult, RemoteListener


def tunnel_payload(**overrides):
    payload = {
        "name": "测试隧道",
        "ssh_target": "root@remote.example.com",
        "ssh_port": None,
        "remote_bind_host": "127.0.0.1",
        "remote_port": 16001,
        "target_host": "postgres.example.com.example",
        "target_port": 5432,
        "identity_file": None,
        "server_alive_interval": 30,
        "server_alive_count_max": 3,
        "connect_timeout": 10,
        "auto_reconnect": True,
        "auto_start": False,
    }
    payload.update(overrides)
    return payload


def checks(*, dns="ok", target="ok", ssh="ok", auth="ok", listener="ok", e2e="unknown"):
    return [
        CheckResult(key="autossh", label="autossh", state="ok", detail="/opt/homebrew/bin/autossh"),
        CheckResult(key="dns", label="DNS", state=dns, detail="192.0.2.22"),
        CheckResult(key="target_tcp", label="目标端口", state=target, detail="target"),
        CheckResult(key="ssh_tcp", label="SSH 端口", state=ssh, detail="ssh"),
        CheckResult(
            key="ssh_auth",
            label="SSH 认证",
            state=auth,
            detail="Permission denied (publickey)",
        ),
        CheckResult(key="remote_listener", label="远端监听", state=listener, detail="listener"),
        CheckResult(key="end_to_end", label="端到端", state=e2e, detail="e2e"),
    ]


def test_tunnel_crud_duplicate_and_uniqueness(client: TestClient):
    initial = client.get("/api/tunnels")
    assert initial.status_code == 200
    assert len(initial.json()) == 1

    created = client.post("/api/tunnels", json=tunnel_payload())
    assert created.status_code == 201, created.text
    created_body = created.json()
    tunnel_id = created_body["tunnel"]["id"]
    assert created_body["runtime"]["state"] == "stopped"

    conflicting = client.post("/api/tunnels", json=tunnel_payload(name="重复端口"))
    assert conflicting.status_code == 409

    patched = client.patch(
        f"/api/tunnels/{tunnel_id}",
        json={"name": "已编辑隧道", "server_alive_interval": 45},
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["tunnel"]["name"] == "已编辑隧道"
    assert patched.json()["tunnel"]["server_alive_interval"] == 45

    duplicated = client.post(f"/api/tunnels/{tunnel_id}/duplicate")
    assert duplicated.status_code == 201, duplicated.text
    duplicate_body = duplicated.json()["tunnel"]
    assert duplicate_body["id"] != tunnel_id
    assert duplicate_body["remote_port"] != 16001
    assert duplicate_body["auto_start"] is False
    with client.app.state.database.session() as session:
        assert session.get(Tunnel, duplicate_body["id"]).manually_stopped is True

    deleted = client.delete(f"/api/tunnels/{tunnel_id}")
    assert deleted.status_code == 204
    assert client.get(f"/api/tunnels/{tunnel_id}").status_code == 404


def test_invalid_tunnel_input_is_rejected(client: TestClient):
    response = client.post("/api/tunnels", json=tunnel_payload(remote_port=70000))
    assert response.status_code == 422
    response = client.post("/api/tunnels", json=tunnel_payload(ssh_target="-oProxyCommand=bad"))
    assert response.status_code == 422
    response = client.post(
        "/api/tunnels",
        json=tunnel_payload(password="must-not-be-stored"),
    )
    assert response.status_code == 422


def listed_tunnel_ids(client: TestClient) -> list[str]:
    return [item["tunnel"]["id"] for item in client.get("/api/tunnels").json()]


def test_tunnel_order_persists_and_new_tunnels_append(test_settings: Settings):
    with TestClient(create_app(test_settings)) as client:
        (original_id,) = listed_tunnel_ids(client)
        created = client.post("/api/tunnels", json=tunnel_payload()).json()["tunnel"]["id"]
        ordered_ids = [created, original_id]
        response = client.put("/api/tunnels/order", json={"ids": ordered_ids})
        assert response.status_code == 200, response.text
        assert [item["tunnel"]["id"] for item in response.json()] == ordered_ids
        for invalid_ids in ([original_id], [original_id, original_id], [original_id, "missing"]):
            assert client.put("/api/tunnels/order", json={"ids": invalid_ids}).status_code == 409
            assert listed_tunnel_ids(client) == ordered_ids
        duplicate = client.post(f"/api/tunnels/{created}/duplicate").json()["tunnel"]["id"]
        added = client.post("/api/tunnels", json=tunnel_payload(remote_port=16010))
        assert added.status_code == 201
        ordered_ids.extend([duplicate, added.json()["tunnel"]["id"]])

    with TestClient(create_app(test_settings)) as restarted:
        assert listed_tunnel_ids(restarted) == ordered_ids
        with restarted.websocket_connect("/api/ws") as events:
            snapshot = events.receive_json()
        assert [item["tunnel"]["id"] for item in snapshot["statuses"]] == ordered_ids


def test_last_tunnel_stays_deleted_after_restart(test_settings: Settings):
    with TestClient(create_app(test_settings)) as client:
        (tunnel_id,) = listed_tunnel_ids(client)
        assert client.delete(f"/api/tunnels/{tunnel_id}").status_code == 204
        assert client.delete(f"/api/tunnels/{tunnel_id}").status_code == 404

    with TestClient(create_app(test_settings)) as restarted:
        assert listed_tunnel_ids(restarted) == []


def test_managed_tunnel_must_stop_before_delete(client: TestClient):
    (tunnel_id,) = listed_tunnel_ids(client)
    client.app.state.supervisor._runtime(tunnel_id).managed = True

    assert client.delete(f"/api/tunnels/{tunnel_id}").status_code == 409
    assert listed_tunnel_ids(client) == [tunnel_id]


def test_rename_running_tunnel_preserves_runtime_and_validates_name(client: TestClient):
    (tunnel_id,) = listed_tunnel_ids(client)
    runtime = client.app.state.supervisor._runtime(tunnel_id)
    runtime.managed = True
    runtime.state = "connected"
    runtime.autossh_pid = 12345
    path = f"/api/tunnels/{tunnel_id}"

    renamed = client.patch(path, json={"name": "  Example Gateway  "})
    assert renamed.status_code == 200
    assert renamed.json()["tunnel"]["name"] == "Example Gateway"
    assert renamed.json()["runtime"]["autossh_pid"] == 12345
    assert renamed.json()["runtime"]["state"] == "connected"
    assert client.get(path).json()["tunnel"]["name"] == "Example Gateway"
    for name in (" ", None, "a" * 81):
        assert client.patch(path, json={"name": name}).status_code == 422
    assert client.patch(path, json={"name": "Other", "remote_port": 15555}).status_code == 409


def test_process_scan_timeout_blocks_tunnel_start(client, monkeypatch):
    (tunnel_id,) = listed_tunnel_ids(client)
    supervisor = client.app.state.supervisor

    run = subprocess.run
    diagnostic_calls = []

    def unavailable(command, **kwargs):
        if command[0] == "/bin/ps":
            raise subprocess.TimeoutExpired(command, 3)
        return run(command, **kwargs)

    async def unexpected_diagnostics(tunnel):
        diagnostic_calls.append(tunnel)
        raise OSError("unexpected startup diagnostic")

    monkeypatch.setattr(supervisor.diagnostics, "run", unexpected_diagnostics)
    monkeypatch.setattr("backend.app.processes.subprocess.run", unavailable)
    response = client.post(f"/api/tunnels/{tunnel_id}/start")

    assert response.status_code == 200
    assert response.json()["started"] is False
    assert response.json()["runtime"]["next_retry_at"] is not None
    assert diagnostic_calls == []
    assert client.delete(f"/api/tunnels/{tunnel_id}").status_code == 409


@pytest.mark.parametrize("scan_times_out", [True, False])
def test_stop_record_waits_for_confirmed_exit(client, monkeypatch, scan_times_out):
    from backend.app import processes

    record = ProcessRecord("fixture", 12345, 12345, "", "fixture", "", "autossh", marker_for("fixture"))
    command = f"autossh -o SetEnv={record.marker}"
    signals = []
    run = subprocess.run

    def read_processes(arguments, **kwargs):
        if arguments[0] != "/bin/ps":
            return run(arguments, **kwargs)
        if signals and scan_times_out:
            raise subprocess.TimeoutExpired(arguments, 3)
        return subprocess.CompletedProcess(arguments, 0, f"12345 1 12345 {command}\n")

    monkeypatch.setattr(processes, "verify_record", lambda _record: True)
    monkeypatch.setattr(processes.subprocess, "run", read_processes)
    monkeypatch.setattr(processes.os, "killpg", lambda _group, sent: signals.append(sent))

    stopped, _message = client.portal.call(lambda: stop_record(record, timeout=0))

    assert not stopped
    assert len(signals) == (1 if scan_times_out else 2)


def test_temporary_process_check_failure_keeps_live_record(test_settings: Settings, monkeypatch):
    app = create_app(test_settings)
    supervisor = app.state.supervisor
    (tunnel,) = supervisor.list_tunnels()
    executable = test_settings.data_dir / "autossh"
    executable.symlink_to("/bin/sh")
    marker = marker_for(tunnel.id)
    with subprocess.Popen([str(executable), "-c", "read ignored", marker], stdin=subprocess.PIPE, start_new_session=True) as process:
        try:
            signature = process_signature(process.pid)
            assert signature
            record = ProcessRecord(tunnel.id, process.pid, process.pid, "2026-11-02T00:00:00+00:00", signature, "fixture", str(executable), marker)
            save_record(test_settings.records_dir, record)
            with TestClient(app) as client:
                monkeypatch.setattr("backend.app.processes.process_signature", lambda pid: None)
                client.portal.call(lambda: supervisor._monitor_tunnel(tunnel.id, force=True))
                assert load_record(test_settings.records_dir, tunnel.id) == record
                assert supervisor.status(tunnel.id).runtime.autossh_pid == process.pid
                assert process.poll() is None
        finally:
            assert process.stdin is not None
            process.stdin.close()


@pytest.mark.parametrize("matching_command", [True, False])
def test_adopts_only_matching_process_when_record_is_missing(test_settings: Settings, monkeypatch, matching_command):
    app = create_app(test_settings)
    supervisor = app.state.supervisor
    (tunnel,) = supervisor.list_tunnels()
    executable = "/opt/homebrew/bin/autossh"
    arguments = build_autossh_args(tunnel, executable)
    if not matching_command:
        arguments[-1] = "other.example.com"
    signature = "Mon Nov  2 00:00:00 2026"
    rows = [{"pid": 12345, "ppid": 1, "pgid": 12345, "command": " ".join(arguments)}]
    monkeypatch.setattr(supervisor.diagnostics, "find_autossh", lambda: executable)
    monkeypatch.setattr("backend.app.processes.process_table", lambda: rows)
    monkeypatch.setattr("backend.app.processes.process_signature", lambda pid: signature)
    monkeypatch.setattr("backend.app.processes.process_command", lambda pid: rows[0]["command"])

    with TestClient(app) as client:
        runtime = client.get(f"/api/tunnels/{tunnel.id}").json()["runtime"]
        record = load_record(test_settings.records_dir, tunnel.id)
        assert runtime["managed"] is matching_command
        if matching_command:
            assert record is not None and record.autossh_pid == 12345
        else:
            assert record is None

            async def unexpected_diagnostics(_tunnel):
                pytest.fail("A conflicting local candidate must block startup and cleanup")

            monkeypatch.setattr(supervisor.diagnostics, "run", unexpected_diagnostics)
            started = client.post(f"/api/tunnels/{tunnel.id}/start").json()
            assert started["started"] is False


def test_mutating_api_requires_local_session_token(test_settings: Settings):
    secure_settings = Settings(
        data_dir=test_settings.data_dir,
        frontend_dist=test_settings.frontend_dist,
        instance_lock=False,
        strict_security=True,
        monitor_interval=3600,
    )
    app = create_app(secure_settings)
    with TestClient(app, base_url="http://127.0.0.1:8765") as secure_client:
        session = secure_client.get("/api/session")
        assert session.status_code == 200
        token = session.json()["token"]
        rejected = secure_client.post(
            "/api/tunnels",
            json=tunnel_payload(remote_port=16010),
        )
        assert rejected.status_code == 403
        accepted = secure_client.post(
            "/api/tunnels",
            json=tunnel_payload(remote_port=16010),
            headers={"X-AutoSSH-Desk-Token": token},
        )
        assert accepted.status_code == 201, accepted.text
        legacy = secure_client.post(
            "/api/tunnels",
            json=tunnel_payload(remote_port=16011),
            headers={"X-WikiTunnel-Token": token},
        )
        assert legacy.status_code == 201, legacy.text
        foreign_origin = secure_client.get(
            "/api/tunnels",
            headers={"Origin": "https://evil.example"},
        )
        assert foreign_origin.status_code == 403


@pytest.mark.parametrize(
    "scenario", ["healthy", "dns", "target", "auth", "conflict", "unknown_probe"]
)
def test_start_preflight_states(client: TestClient, monkeypatch, scenario: str):
    app = client.app
    supervisor = app.state.supervisor
    tunnel_id = client.get("/api/tunnels").json()[0]["tunnel"]["id"]

    async def fake_run(_tunnel):
        if scenario == "healthy":
            listener = RemoteListener(
                found=True,
                address="127.0.0.1",
                port=15432,
                pids=[123],
                processes=[],
                raw="LISTEN 127.0.0.1:15432 users:((\"sshd\",pid=123,fd=3))",
            )
            return DiagnosticSnapshot(
                checks=checks(listener="warn", e2e="ok"),
                remote_listener=listener,
                end_to_end_ok=True,
                end_to_end_known=True,
                autossh_path="/opt/homebrew/bin/autossh",
                network_ok=True,
                ssh_auth_ok=True,
            )
        if scenario == "target":
            return DiagnosticSnapshot(
                checks=checks(target="fail", ssh="unknown", auth="unknown", listener="unknown", e2e="unknown"),
                autossh_path="/opt/homebrew/bin/autossh",
                network_ok=False,
                error="目标不可达",
            )
        if scenario == "dns":
            return DiagnosticSnapshot(
                checks=checks(
                    dns="fail",
                    target="unknown",
                    ssh="unknown",
                    auth="unknown",
                    listener="unknown",
                    e2e="unknown",
                ),
                autossh_path="/opt/homebrew/bin/autossh",
                network_ok=False,
                error="DNS 解析失败",
            )
        if scenario == "auth":
            return DiagnosticSnapshot(
                checks=checks(auth="fail", listener="unknown", e2e="unknown"),
                autossh_path="/opt/homebrew/bin/autossh",
                network_ok=True,
                ssh_auth_ok=False,
                error="SSH 认证失败",
            )
        if scenario == "unknown_probe":
            listener = RemoteListener(
                found=True,
                address="127.0.0.1",
                port=15432,
                pids=[456],
                processes=[],
                raw="LISTEN 127.0.0.1:15432 users:((\"sshd\",pid=456,fd=3))",
            )
            return DiagnosticSnapshot(
                checks=checks(listener="warn", e2e="unknown"),
                remote_listener=listener,
                end_to_end_ok=False,
                end_to_end_known=False,
                autossh_path="/opt/homebrew/bin/autossh",
                network_ok=True,
                ssh_auth_ok=True,
                error="无法执行端到端探测",
            )
        listener = RemoteListener(
            found=True,
            address="127.0.0.1",
            port=15432,
            pids=[456],
            processes=[
                {
                    "pid": 456,
                    "ppid": 1,
                    "user": "root",
                    "comm": "sshd",
                    "args": "sshd: root@notty",
                    "is_sshd": True,
                }
            ],
            raw="LISTEN 127.0.0.1:15432 users:((\"sshd\",pid=456,fd=3))",
        )
        return DiagnosticSnapshot(
            checks=checks(listener="warn", e2e="fail"),
            remote_listener=listener,
            end_to_end_ok=False,
            end_to_end_known=True,
            autossh_path="/opt/homebrew/bin/autossh",
            network_ok=True,
            ssh_auth_ok=True,
            error="远端端口冲突",
        )

    monkeypatch.setattr(supervisor.diagnostics, "run", fake_run)
    response = client.post(f"/api/tunnels/{tunnel_id}/start")
    assert response.status_code == 200, response.text
    body = response.json()
    runtime = body["runtime"]
    if scenario == "healthy":
        assert body["started"] is False
        assert runtime["state"] == "port_conflict"
        assert runtime["external_tunnel"] is False
        assert runtime["managed"] is False
        assert runtime["next_retry_at"] is not None
    elif scenario in {"dns", "target"}:
        assert runtime["state"] == "target_unreachable"
        assert runtime["next_retry_at"] is not None
        assert "数据库" not in runtime["last_error"]
        assert "数据库" not in body["message"]
    elif scenario == "auth":
        assert runtime["state"] == "error"
        assert "Permission denied" in runtime["last_error"]
    elif scenario == "conflict":
        assert runtime["state"] == "port_conflict"
        assert runtime["next_retry_at"] is not None
        assert tunnel_id in supervisor._active
        assert body["started"] is False
    else:
        assert runtime["state"] == "error"
        assert "无法执行 TCP 监听探测" in runtime["last_error"]


def test_conflict_preview_and_clean_require_exact_confirmation(
    client: TestClient, monkeypatch
):
    app = client.app
    supervisor = app.state.supervisor
    tunnel_id = client.get("/api/tunnels").json()[0]["tunnel"]["id"]
    listener = RemoteListener(
        found=True,
        address="127.0.0.1",
        port=15432,
        pids=[987],
        processes=[
            {
                "pid": 987,
                "ppid": 1,
                "user": "root",
                "comm": "sshd",
                "args": "sshd: root@notty",
                "is_sshd": True,
            }
        ],
        raw="LISTEN 127.0.0.1:15432 users:((\"sshd\",pid=987,fd=3))",
    )

    async def fake_listener(_tunnel):
        return listener, None

    async def fake_e2e(_tunnel):
        return False, "nc timeout"

    captured_commands: list[str] = []

    async def fake_remote(_tunnel, command, timeout=12):
        captured_commands.append(command)
        return CommandResult(0, "", "")

    monkeypatch.setattr(supervisor.diagnostics, "remote_listener", fake_listener)
    monkeypatch.setattr(supervisor.diagnostics, "end_to_end", fake_e2e)
    monkeypatch.setattr(supervisor.diagnostics, "run_remote", fake_remote)

    preview_response = client.post(f"/api/tunnels/{tunnel_id}/conflict/preview")
    assert preview_response.status_code == 200, preview_response.text
    preview = preview_response.json()
    assert preview["can_clean"] is True
    assert preview["remote_listener"]["pids"] == [987]
    assert "kill -TERM 987" in preview["manual_command"]

    rejected = client.post(
        f"/api/tunnels/{tunnel_id}/conflict/clean",
        json={"fingerprint": preview["fingerprint"], "confirm": False},
    )
    assert rejected.status_code == 409
    assert captured_commands == []

    cleaned = client.post(
        f"/api/tunnels/{tunnel_id}/conflict/clean",
        json={"fingerprint": preview["fingerprint"], "confirm": True},
    )
    assert cleaned.status_code == 200, cleaned.text
    assert captured_commands
    command = captured_commands[0]
    assert 'pid=987' in command
    assert 'port=15432' in command
    assert 'kill -TERM "$pid"' in command
    assert "pkill" not in command
    assert "killall" not in command


@pytest.mark.parametrize("legacy_marker", [False, True])
def test_existing_managed_process_is_adopted_after_app_restart(
    test_settings: Settings, legacy_marker: bool
):
    app = create_app(test_settings)
    with app.state.database.session() as session:
        tunnel_id = session.query(Tunnel).first().id
    executable = test_settings.data_dir / "autossh"
    executable.symlink_to("/bin/sh")
    marker = f"WIKITUNNEL_PROFILE={tunnel_id}" if legacy_marker else marker_for(tunnel_id)
    process = subprocess.Popen(
        [str(executable), "-c", "read ignored", marker],
        stdin=subprocess.PIPE,
        start_new_session=True,
    )
    signature = process_signature(process.pid)
    assert signature
    save_record(
        test_settings.records_dir,
        ProcessRecord(
            tunnel_id=tunnel_id,
            autossh_pid=process.pid,
            pgid=process.pid,
            started_at="2026-11-02T00:00:00+00:00",
            process_signature=signature,
            args_hash="adopted",
            autossh_path=str(executable),
            marker=marker,
            log_offset=0,
        ),
    )
    try:
        with TestClient(app) as restart_client:
            status = restart_client.get("/api/tunnels").json()[0]
            assert status["runtime"]["managed"] is True
            assert status["runtime"]["autossh_pid"] == process.pid
            duplicate = restart_client.post(f"/api/tunnels/{tunnel_id}/start")
            assert duplicate.status_code == 200
            assert duplicate.json()["started"] is False
            assert duplicate.json()["runtime"]["autossh_pid"] == process.pid
    finally:
        if process.stdin is not None:
            process.stdin.close()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)


def test_shared_autossh_record_is_adopted_for_every_group_member(test_settings: Settings):
    app = create_app(test_settings)
    with app.state.database.session() as session:
        first = session.query(Tunnel).first()
        second = Tunnel(**tunnel_payload(name="第二隧道", remote_port=16002))
        session.add(second)
        session.commit()
        first_id, second_id = first.id, second.id

    executable = test_settings.data_dir / "autossh"
    executable.symlink_to("/bin/sh")
    marker = marker_for(first_id)
    process = subprocess.Popen(
        [str(executable), "-c", "read ignored", marker],
        stdin=subprocess.PIPE,
        start_new_session=True,
    )
    signature = process_signature(process.pid)
    assert signature
    record = ProcessRecord(
        tunnel_id=first_id,
        autossh_pid=process.pid,
        pgid=process.pid,
        started_at="2026-11-02T00:00:00+00:00",
        process_signature=signature,
        args_hash="shared",
        autossh_path=str(executable),
        marker=marker,
        log_offset=0,
    )
    save_record(test_settings.records_dir, record)
    save_record(test_settings.records_dir, record, tunnel_id=second_id)
    try:
        with TestClient(app) as client:
            runtimes = {
                item["tunnel"]["id"]: item["runtime"]
                for item in client.get("/api/tunnels").json()
            }
            assert runtimes[first_id]["managed"] is True
            assert runtimes[second_id]["managed"] is True
            assert runtimes[first_id]["autossh_pid"] == process.pid
            assert runtimes[second_id]["autossh_pid"] == process.pid
            assert app.state.supervisor._records[first_id] == record
            assert app.state.supervisor._records[second_id] == record
    finally:
        if process.stdin is not None:
            process.stdin.close()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)


@pytest.mark.parametrize("diagnosed_offline", [False, True])
def test_idle_tunnel_starts_autossh_when_vpn_recovers(
    client: TestClient, monkeypatch, diagnosed_offline: bool
):
    supervisor = client.app.state.supervisor
    tunnel_id = client.get("/api/tunnels").json()[0]["tunnel"]["id"]
    network_available = False
    spawned: list[str] = []

    async def fake_network(_tunnel):
        return network_available

    async def fake_run(_tunnel):
        if not network_available:
            return DiagnosticSnapshot(
                checks=checks(target="fail"),
                autossh_path="/opt/homebrew/bin/autossh",
                error="目标数据库不可达",
            )
        return DiagnosticSnapshot(
            checks=checks(),
            autossh_path="/opt/homebrew/bin/autossh",
            network_ok=True,
            ssh_auth_ok=True,
        )

    async def fake_spawn(tunnel, _autossh_path):
        spawned.append(tunnel.id)
        return ProcessRecord(
            tunnel_id=tunnel.id,
            autossh_pid=12345,
            pgid=12345,
            started_at="2026-11-04T00:00:00+00:00",
            process_signature="test",
            args_hash="test",
            autossh_path="/opt/homebrew/bin/autossh",
            marker=marker_for(tunnel.id),
        )

    monkeypatch.setattr(supervisor.diagnostics, "quick_network_ok", fake_network)
    monkeypatch.setattr(supervisor.diagnostics, "run", fake_run)
    monkeypatch.setattr(supervisor, "_spawn_autossh", fake_spawn)
    monkeypatch.setattr("backend.app.supervisor.find_ssh_pid", lambda _record: None)

    if diagnosed_offline:
        assert client.post(f"/api/tunnels/{tunnel_id}/test").json()["runtime"]["state"] == "target_unreachable"
    else:
        assert client.get(f"/api/tunnels/{tunnel_id}").json()["runtime"]["state"] == "stopped"
    client.portal.call(supervisor._monitor_idle, tunnel_id)
    assert spawned == []

    network_available = True
    client.portal.call(supervisor._monitor_idle, tunnel_id)
    runtime = client.get(f"/api/tunnels/{tunnel_id}").json()["runtime"]
    assert spawned == [tunnel_id]
    assert runtime["managed"] is True
    assert runtime["state"] == "starting"

    client.portal.call(supervisor._monitor_idle, tunnel_id)
    assert spawned == [tunnel_id]


def test_background_monitor_auto_connects_without_click(test_settings: Settings, monkeypatch):
    settings = replace(test_settings, monitor_interval=0.02)
    app = create_app(settings)
    network_available = Event()
    connected = Event()
    supervisor = app.state.supervisor

    async def fake_network(_tunnel):
        return network_available.is_set()

    async def fake_run(_tunnel):
        managed = _tunnel.id in supervisor._records
        return DiagnosticSnapshot(
            checks=checks(listener="warn" if managed else "ok", e2e="ok" if managed else "unknown"),
            remote_listener=RemoteListener(found=managed),
            autossh_path="/opt/homebrew/bin/autossh",
            network_ok=True,
            ssh_auth_ok=True,
            end_to_end_known=managed,
            end_to_end_ok=managed,
        )

    async def fake_spawn(tunnel, _autossh_path):
        record = ProcessRecord(
            tunnel_id=tunnel.id,
            autossh_pid=12345,
            pgid=12345,
            started_at="2026-11-04T00:00:00+00:00",
            process_signature="test",
            args_hash="test",
            autossh_path="/opt/homebrew/bin/autossh",
            marker=marker_for(tunnel.id),
        )
        supervisor._records[tunnel.id] = record
        return record

    original_publish = app.state.broker.publish

    def publish(event):
        original_publish(event)
        if event.get("runtime", {}).get("state") == "connected":
            connected.set()

    monkeypatch.setattr(app.state.diagnostics, "quick_network_ok", fake_network)
    monkeypatch.setattr(app.state.diagnostics, "run", fake_run)
    monkeypatch.setattr(app.state.broker, "publish", publish)
    monkeypatch.setattr(supervisor, "_spawn_autossh", fake_spawn)
    monkeypatch.setattr("backend.app.supervisor.find_ssh_pid", lambda record: record.autossh_pid + 1)
    monkeypatch.setattr("backend.app.supervisor.verify_record", lambda record: supervisor._records.get(record.tunnel_id) == record)

    with TestClient(app) as client:
        tunnel_id = client.get("/api/tunnels").json()[0]["tunnel"]["id"]
        assert client.get(f"/api/tunnels/{tunnel_id}").json()["runtime"]["state"] == "stopped"
        network_available.set()
        assert connected.wait(2), "VPN 可达后后台监控未自动连接隧道"
        assert client.get(f"/api/tunnels/{tunnel_id}").json()["runtime"]["state"] == "connected"


def test_manual_stop_prevents_auto_connection_after_app_restart(test_settings: Settings, monkeypatch):
    app = create_app(test_settings)
    with TestClient(app) as client:
        tunnel_id = client.get("/api/tunnels").json()[0]["tunnel"]["id"]
        response = client.post(f"/api/tunnels/{tunnel_id}/stop")
        assert response.json()["state"] == "stopped"

    restarted = create_app(test_settings)

    async def unexpected_network_check(_tunnel):
        raise AssertionError("手动停止后不应探测网络")

    monkeypatch.setattr(restarted.state.diagnostics, "quick_network_ok", unexpected_network_check)
    with TestClient(restarted) as client:
        client.portal.call(restarted.state.supervisor._monitor_idle, tunnel_id)
        assert client.get(f"/api/tunnels/{tunnel_id}").json()["runtime"]["state"] == "stopped"

        async def healthy_external(_tunnel):
            return DiagnosticSnapshot(
                checks=checks(listener="warn", e2e="ok"),
                remote_listener=RemoteListener(found=True),
                autossh_path="/opt/homebrew/bin/autossh",
                network_ok=True,
                ssh_auth_ok=True,
                end_to_end_known=True,
                end_to_end_ok=True,
            )

        monkeypatch.setattr(restarted.state.diagnostics, "run", healthy_external)
        started = client.post(f"/api/tunnels/{tunnel_id}/start")
        assert started.json()["runtime"]["state"] == "port_conflict"
        assert started.json()["runtime"]["external_tunnel"] is False
        with restarted.state.database.session() as session:
            assert session.get(Tunnel, tunnel_id).manually_stopped is False


def test_disabled_auto_reconnect_does_not_start_idle_tunnel(client: TestClient, monkeypatch):
    tunnel_id = client.get("/api/tunnels").json()[0]["tunnel"]["id"]
    response = client.patch(f"/api/tunnels/{tunnel_id}", json={"auto_reconnect": False})
    assert response.status_code == 200

    async def unexpected_network_check(_tunnel):
        raise AssertionError("关闭自动重连后不应探测网络")

    supervisor = client.app.state.supervisor
    monkeypatch.setattr(supervisor.diagnostics, "quick_network_ok", unexpected_network_check)
    client.portal.call(supervisor._monitor_idle, tunnel_id)
    assert client.get(f"/api/tunnels/{tunnel_id}").json()["runtime"]["state"] == "stopped"


def test_existing_database_adds_manual_stop_state(test_settings: Settings):
    existing = Database(test_settings.database_path)
    with existing.session() as session:
        existing_id = session.query(Tunnel).first().id
        later = Tunnel(**tunnel_payload())
        session.add(later)
        session.commit()
        later_id = later.id
    with existing.engine.begin() as connection:
        connection.exec_driver_sql("ALTER TABLE tunnels DROP COLUMN manually_stopped")
        connection.exec_driver_sql("ALTER TABLE tunnels DROP COLUMN auto_clean_conflict")
        connection.exec_driver_sql("ALTER TABLE tunnels DROP COLUMN display_order")
    existing.engine.dispose()

    migrated = Database(test_settings.database_path)
    with migrated.session() as session:
        tunnel = session.query(Tunnel).first()
        assert tunnel is not None
        assert tunnel.id == existing_id
        assert tunnel.manually_stopped is False
        assert tunnel.auto_clean_conflict is False
        assert [item.id for item in session.query(Tunnel).order_by(Tunnel.display_order)] == [
            existing_id,
            later_id,
        ]
    migrated.engine.dispose()


def test_automatic_cleanup_requires_opt_in_and_is_not_copied(client: TestClient):
    existing = client.get("/api/tunnels").json()[0]["tunnel"]
    assert existing["auto_clean_conflict"] is False
    created = client.post("/api/tunnels", json=tunnel_payload()).json()["tunnel"]
    assert created["auto_clean_conflict"] is False
    enabled = client.patch(
        f"/api/tunnels/{created['id']}", json={"auto_clean_conflict": True}
    )
    assert enabled.status_code == 200
    assert enabled.json()["tunnel"]["auto_clean_conflict"] is True
    duplicate = client.post(f"/api/tunnels/{created['id']}/duplicate")
    assert duplicate.status_code == 201
    assert duplicate.json()["tunnel"]["auto_clean_conflict"] is False
    disabled = client.patch(
        f"/api/tunnels/{created['id']}", json={"auto_clean_conflict": False}
    )
    assert disabled.status_code == 200
    assert disabled.json()["tunnel"]["auto_clean_conflict"] is False


def test_changing_cleanup_endpoint_requires_new_authorization(client: TestClient):
    created = client.post(
        "/api/tunnels", json=tunnel_payload(auto_clean_conflict=True)
    ).json()["tunnel"]
    assert created["auto_clean_conflict"] is True
    renamed = client.patch(
        f"/api/tunnels/{created['id']}", json={"name": "重新命名"}
    ).json()["tunnel"]
    assert renamed["auto_clean_conflict"] is True
    changed = client.patch(
        f"/api/tunnels/{created['id']}", json={"remote_port": 16002}
    ).json()["tunnel"]
    assert changed["auto_clean_conflict"] is False
    authorized = client.patch(
        f"/api/tunnels/{created['id']}",
        json={"remote_port": 16003, "auto_clean_conflict": True},
    ).json()["tunnel"]
    assert authorized["auto_clean_conflict"] is True


def test_data_dir_and_environment_preserve_existing_installation(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    for name in (
        "AUTOSSH_DESK_DATA_DIR", "WIKITUNNEL_DATA_DIR",
        "AUTOSSH_DESK_PORT", "WIKITUNNEL_PORT",
    ):
        monkeypatch.delenv(name, raising=False)

    support = tmp_path / "Library" / "Application Support"
    new_data_dir = support / "AutoSSH Desk"
    old_data_dir = support / "WikiTunnel"
    settings = Settings.from_env()
    assert settings.data_dir == new_data_dir
    assert settings.database_path == new_data_dir / "autossh-desk.sqlite3"

    old_data_dir.mkdir(parents=True)
    (old_data_dir / "wikitunnel.sqlite3").touch()
    settings = Settings.from_env()
    assert settings.data_dir == old_data_dir
    assert settings.database_path == old_data_dir / "wikitunnel.sqlite3"

    monkeypatch.setenv("WIKITUNNEL_PORT", "8766")
    assert Settings.from_env().port == 8766
    monkeypatch.setenv("AUTOSSH_DESK_PORT", "8767")
    assert Settings.from_env().port == 8767

    new_data_dir.mkdir(parents=True)
    (new_data_dir / "autossh-desk.sqlite3").touch()
    assert Settings.from_env().data_dir == new_data_dir

