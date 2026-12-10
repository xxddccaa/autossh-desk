from __future__ import annotations

import asyncio
import os
import subprocess
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select

from .config import Settings
from .conflict import ConflictError, ConflictService
from .database import Database
from .diagnostics import DiagnosticSnapshot, Diagnostics
from .events import EventBroker
from .models import Tunnel
from .processes import (
    ProcessRecord,
    args_hash,
    auth_error_in_log,
    build_autossh_args,
    clear_log,
    conflict_in_log,
    delete_record,
    find_profile_processes,
    find_ssh_pid,
    load_record,
    marker_for,
    now_iso,
    open_log,
    process_signature,
    read_log,
    record_may_be_running,
    recover_record,
    rotate_log,
    save_record,
    stop_record,
    verify_record,
)
from .redaction import redact_text
from .schemas import (
    ConflictCleanRequest,
    ConflictPreview,
    RemoteListener,
    RuntimeView,
    StartResponse,
    TunnelRead,
    TunnelStatus,
)


BACKOFF_SECONDS = (1, 2, 5, 10, 20, 30, 60)
NETWORK_WAIT_STATES = {"target_unreachable", "ssh_unreachable"}
TRANSIENT_STATES = NETWORK_WAIT_STATES | {"reconnecting", "port_conflict"}


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class SupervisorError(RuntimeError):
    pass


class TunnelBusyError(SupervisorError):
    pass


class TunnelSupervisor:
    def __init__(
        self,
        database: Database,
        settings: Settings,
        diagnostics: Diagnostics,
        broker: EventBroker,
    ) -> None:
        self.database = database
        self.settings = settings
        self.diagnostics = diagnostics
        self.broker = broker
        self.conflicts = ConflictService(diagnostics)
        self._runtimes: dict[str, RuntimeView] = {}
        self._records: dict[str, ProcessRecord] = {}
        self._handles: dict[str, asyncio.subprocess.Process] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._active: set[str] = set()
        self._stopping: set[str] = set()
        self._retry_attempts: dict[str, int] = {}
        self._auto_cleanup_attempts: dict[str, str] = {}
        self._tail_tasks: dict[str, asyncio.Task[None]] = {}
        self._watch_tasks: dict[str, asyncio.Task[None]] = {}
        self._post_start_tasks: set[asyncio.Task[None]] = set()
        self._monitor_task: asyncio.Task[None] | None = None
        self._shutdown = False
        self._last_wall_time = time.time()
        self._network_fingerprint = ""
        self._started = False
        self._last_remote_check: dict[str, datetime] = {}
        self._diagnostic_failures: dict[str, int] = {}

    @staticmethod
    def _group_key(tunnel: Tunnel) -> tuple[str, int | None, str]:
        return (tunnel.ssh_target, tunnel.ssh_port, tunnel.identity_file or "")

    def _group_tunnels(self, tunnel: Tunnel) -> list[Tunnel]:
        key = self._group_key(tunnel)
        tunnels = [
            item for item in self.list_tunnels() if self._group_key(item) == key
        ]
        return sorted(tunnels, key=lambda item: (item.display_order, item.created_at, item.id))

    def _tunnels_for_record(self, record: ProcessRecord) -> list[str]:
        return [tid for tid, rec in list(self._records.items()) if rec == record]

    def _log_tunnel_id(self, tunnel_id: str) -> str:
        record = self._records.get(tunnel_id)
        return record.tunnel_id if record is not None else tunnel_id

    def _lock(self, tunnel_id: str) -> asyncio.Lock:
        return self._locks.setdefault(tunnel_id, asyncio.Lock())

    def _runtime(self, tunnel_id: str) -> RuntimeView:
        runtime = self._runtimes.get(tunnel_id)
        if runtime is None:
            runtime = RuntimeView(tunnel_id=tunnel_id, updated_at=utc_now())
            self._runtimes[tunnel_id] = runtime
        return runtime

    def _get_tunnel(self, tunnel_id: str) -> Tunnel:
        with self.database.session() as session:
            tunnel = session.get(Tunnel, tunnel_id)
            if tunnel is None:
                raise SupervisorError("隧道不存在")
            session.expunge(tunnel)
            return tunnel

    def list_tunnels(self) -> list[Tunnel]:
        with self.database.session() as session:
            tunnels = list(session.scalars(select(Tunnel).order_by(Tunnel.created_at)).all())
            for tunnel in tunnels:
                session.expunge(tunnel)
            return tunnels

    def _set_manually_stopped(self, tunnel_id: str, stopped: bool) -> None:
        with self.database.session() as session:
            tunnel = session.get(Tunnel, tunnel_id)
            if tunnel is None:
                raise SupervisorError("隧道不存在")
            if tunnel.manually_stopped != stopped:
                tunnel.manually_stopped = stopped
                session.commit()

    def _status(self, tunnel: Tunnel) -> TunnelStatus:
        return TunnelStatus(
            tunnel=TunnelRead.model_validate(tunnel),
            runtime=self._runtime(tunnel.id).model_copy(deep=True),
        )

    def statuses(self) -> list[TunnelStatus]:
        tunnels = sorted(
            self.list_tunnels(),
            key=lambda tunnel: (tunnel.display_order, tunnel.created_at, tunnel.id),
        )
        return [self._status(tunnel) for tunnel in tunnels]

    def status(self, tunnel_id: str) -> TunnelStatus:
        return self._status(self._get_tunnel(tunnel_id))

    def _publish_runtime(self, tunnel_id: str) -> None:
        runtime = self._runtime(tunnel_id)
        runtime.updated_at = utc_now()
        self.broker.publish(
            {
                "type": "runtime",
                "tunnel_id": tunnel_id,
                "runtime": runtime.model_dump(mode="json"),
            }
        )

    def _transition(
        self,
        runtime: RuntimeView,
        state: str,
        *,
        error: str | None = None,
        activity: str | None = None,
    ) -> None:
        previous = runtime.state
        previous_ssh_pid = runtime.ssh_pid
        runtime.state = state  # type: ignore[assignment]
        if state == "connected":
            if previous in TRANSIENT_STATES and previous_ssh_pid != runtime.ssh_pid:
                runtime.reconnect_count += 1
            if previous != "connected" or runtime.stable_since is None:
                runtime.stable_since = utc_now()
            if runtime.managed and runtime.ssh_pid is not None and runtime.remote_listener.found:
                listener_pids = ", ".join(map(str, runtime.remote_listener.pids)) or "未知"
                runtime.checks = [
                    check.model_copy(update={
                        "state": "ok",
                        "detail": f"受管 SSH 运行中，远端监听已建立；PID {listener_pids}",
                    })
                    if check.key == "remote_listener" and check.state == "warn"
                    else check
                    for check in runtime.checks
                ]
        else:
            runtime.stable_since = None
        if error is not None:
            runtime.last_error = redact_text(error, 1000)
        if activity is not None:
            runtime.activity = activity
        self._publish_runtime(runtime.tunnel_id)

    def _apply_snapshot(self, runtime: RuntimeView, snapshot: DiagnosticSnapshot) -> None:
        runtime.checks = snapshot.checks
        runtime.remote_listener = snapshot.remote_listener
        if snapshot.error:
            runtime.last_error = redact_text(snapshot.error, 1000)

    @staticmethod
    def _snapshot_healthy(snapshot: DiagnosticSnapshot) -> bool:
        target = snapshot.check("target_tcp")
        ssh = snapshot.check("ssh_tcp")
        return bool(
            target is not None
            and target.state == "ok"
            and ssh is not None
            and ssh.state == "ok"
            and snapshot.ssh_auth_ok
            and snapshot.remote_listener.found
            and snapshot.end_to_end_known
            and snapshot.end_to_end_ok
        )

    @staticmethod
    def _target_unreachable(snapshot: DiagnosticSnapshot) -> bool:
        dns = snapshot.check("dns")
        target = snapshot.check("target_tcp")
        return bool(
            (dns is not None and dns.state == "fail")
            or (target is not None and target.state == "fail")
        )

    def _process_fields(self, runtime: RuntimeView, record: ProcessRecord | None) -> None:
        if record is None:
            runtime.managed = False
            runtime.autossh_pid = None
            runtime.ssh_pid = None
            return
        runtime.managed = True
        runtime.autossh_pid = record.autossh_pid
        runtime.ssh_pid = find_ssh_pid(record)

    async def start_background(self) -> None:
        if self._started:
            return
        self._started = True
        for tunnel in self.list_tunnels():
            runtime = self._runtime(tunnel.id)
            runtime.updated_at = utc_now()
            record = load_record(self.settings.records_dir, tunnel.id)
            if record is not None and not self._record_is_live(record):
                delete_record(self.settings.records_dir, tunnel.id)
                runtime.activity = "发现失效的 PID 记录，已清除"
                record = None
            if record is None:
                try:
                    record = self._recover_local_record(tunnel)
                except (OSError, ValueError) as exc:
                    if not tunnel.manually_stopped and tunnel.auto_reconnect:
                        self._active.add(tunnel.id)
                    reason = str(exc) if isinstance(exc, ValueError) else "无法恢复本机 autossh 进程记录"
                    self._wait_for_local_process(runtime, reason)
                    continue
                if record is not None:
                    continue
            else:
                self._adopt_record(runtime, record, tunnel_id=tunnel.id)
            if tunnel.manually_stopped and not tunnel.auto_start:
                runtime.activity = "自动连接已暂停，点击启动恢复"
            self._publish_runtime(tunnel.id)
        self._network_fingerprint = await asyncio.to_thread(self._read_network_path)
        self._monitor_task = asyncio.create_task(self._monitor_loop())
        for tunnel in self.list_tunnels():
            if tunnel.auto_start:
                self._set_manually_stopped(tunnel.id, False)
                if tunnel.id not in self._records:
                    asyncio.create_task(self._auto_start(tunnel.id))

    def _record_is_live(self, record: ProcessRecord) -> bool:
        return verify_record(record) or record_may_be_running(record)

    def _may_have_local_process(self, tunnel_id: str) -> bool:
        record = self._records.get(tunnel_id)
        if record is not None and self._record_is_live(record):
            return True
        try:
            return bool(find_profile_processes(tunnel_id))
        except OSError:
            return True

    def _adopt_record(
        self, runtime: RuntimeView, record: ProcessRecord, *, tunnel_id: str | None = None
    ) -> None:
        target_id = tunnel_id or record.tunnel_id
        self._records[target_id] = record
        self._active.add(target_id)
        self._process_fields(runtime, record)
        try:
            started_at = datetime.fromisoformat(record.started_at)
            runtime.started_at = started_at if started_at.tzinfo else started_at.replace(tzinfo=timezone.utc)
        except ValueError:
            runtime.started_at = utc_now()
        runtime.next_retry_at = None
        self._start_tail(record.tunnel_id)
        self._transition(runtime, "reconnecting", activity="已接管上次运行的 autossh，正在重新诊断")

    def _recover_local_record(self, tunnel: Tunnel) -> ProcessRecord | None:
        record = recover_record(
            tunnel, self.diagnostics.find_autossh(), self.settings.logs_dir / f"{tunnel.id}.log"
        )
        if record is not None:
            save_record(self.settings.records_dir, record)
            self._adopt_record(self._runtime(tunnel.id), record, tunnel_id=tunnel.id)
        return record

    def _wait_for_local_process(self, runtime: RuntimeView, reason: str) -> None:
        runtime.next_retry_at = utc_now() + timedelta(seconds=self.settings.monitor_interval)
        self._transition(runtime, "reconnecting", error=reason, activity="等待重新核对本机 autossh")

    async def _auto_start(self, tunnel_id: str) -> None:
        try:
            await self.start_tunnel(tunnel_id, manual=False)
        except (SupervisorError, OSError):
            pass

    async def shutdown(self) -> None:
        self._shutdown = True
        if self._monitor_task is not None:
            self._monitor_task.cancel()
            try:
                await self._monitor_task
            except asyncio.CancelledError:
                pass
        tasks = list(self._tail_tasks.values()) + list(self._post_start_tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def start_tunnel(self, tunnel_id: str, manual: bool = True) -> StartResponse:
        async with self._lock(tunnel_id):
            tunnel = self._get_tunnel(tunnel_id)
            runtime = self._runtime(tunnel_id)
            if not manual and tunnel.manually_stopped:
                return StartResponse(
                    started=False,
                    message="隧道已手动停止，请点击启动恢复自动连接",
                    runtime=runtime.model_copy(deep=True),
                )
            if manual:
                self._set_manually_stopped(tunnel_id, False)
                tunnel.manually_stopped = False
            record = self._records.get(tunnel_id)
            if record is not None and verify_record(record):
                self._process_fields(runtime, record)
                return StartResponse(
                    started=False,
                    message="该隧道已由 AutoSSH Desk 管理并正在运行",
                    runtime=runtime.model_copy(deep=True),
                )
            if record is not None:
                if record_may_be_running(record):
                    self._active.add(tunnel_id)
                    self._wait_for_local_process(runtime, "暂时无法核对 autossh 进程")
                    return StartResponse(started=False, message=runtime.activity, runtime=runtime.model_copy(deep=True))
                self._clear_record(tunnel_id)
            if manual:
                self._retry_attempts[tunnel_id] = 0
                self._auto_cleanup_attempts.pop(tunnel_id, None)
            siblings = [
                item for item in self._group_tunnels(tunnel)
                if item.id != tunnel_id and item.id in self._records
            ]
            if siblings:
                await self.start_server(tunnel.ssh_target, include_ids={tunnel_id, *(s.id for s in siblings)})
                return StartResponse(
                    started=tunnel_id in self._records,
                    message=runtime.activity or "已合并到服务器主隧道",
                    runtime=runtime.model_copy(deep=True),
                )
            return await self._attempt_start(tunnel)

    async def _attempt_start(self, tunnel: Tunnel) -> StartResponse:
        tunnel_id = tunnel.id
        runtime = self._runtime(tunnel_id)
        self._active.add(tunnel_id)
        runtime.external_tunnel = False
        runtime.next_retry_at = None
        siblings = [
            item for item in self._group_tunnels(tunnel)
            if item.id != tunnel_id and item.id in self._records
        ]
        if siblings:
            await self.start_server(tunnel.ssh_target, include_ids={tunnel_id, *(s.id for s in siblings)})
            return StartResponse(
                started=tunnel_id in self._records,
                message=runtime.activity or "已合并到服务器主隧道",
                runtime=runtime.model_copy(deep=True),
            )
        try:
            if self._recover_local_record(tunnel) is not None:
                return StartResponse(started=False, message=runtime.activity, runtime=runtime.model_copy(deep=True))
        except (OSError, ValueError) as exc:
            reason = str(exc) if isinstance(exc, ValueError) else "无法恢复本机 autossh 进程记录"
            self._wait_for_local_process(runtime, reason)
            return StartResponse(started=False, message=reason, runtime=runtime.model_copy(deep=True))
        self._transition(runtime, "starting", activity="正在执行启动前检查")
        try:
            snapshot = await self.diagnostics.run(tunnel)
        except OSError as exc:
            self._transition(runtime, "error", error=str(exc), activity="启动检查失败，等待重试")
            self._schedule_retry(tunnel, str(exc))
            return StartResponse(
                started=False,
                message=f"启动检查失败：{redact_text(str(exc))}",
                runtime=runtime.model_copy(deep=True),
            )
        self._apply_snapshot(runtime, snapshot)

        autossh_check = snapshot.check("autossh")
        if autossh_check is not None and autossh_check.state == "fail":
            self._active.discard(tunnel_id)
            runtime.next_retry_at = None
            self._transition(runtime, "error", error=autossh_check.detail, activity="缺少 autossh")
            return StartResponse(started=False, message=autossh_check.detail, runtime=runtime.model_copy(deep=True))

        forwarding_check = snapshot.check("ssh_forwarding")
        if forwarding_check is not None and forwarding_check.state == "fail":
            self._active.discard(tunnel_id)
            self._transition(
                runtime, "error", error=forwarding_check.detail, activity="请修正 SSH 别名配置后重新启动"
            )
            return StartResponse(
                started=False, message=forwarding_check.detail, runtime=runtime.model_copy(deep=True)
            )

        if self._target_unreachable(snapshot):
            self._transition(
                runtime,
                "target_unreachable",
                error="VPN 或目标服务网络不可达",
                activity="正在等待目标网络恢复",
            )
            self._schedule_retry(tunnel, "目标网络不可达")
            return StartResponse(
                started=False,
                message="目标服务不可达，隧道未启动",
                runtime=runtime.model_copy(deep=True),
            )

        ssh_check = snapshot.check("ssh_tcp")
        if ssh_check is not None and ssh_check.state == "fail":
            self._transition(
                runtime,
                "ssh_unreachable",
                error="远端 SSH 端口不可达",
                activity="正在等待 SSH 网络恢复",
            )
            self._schedule_retry(tunnel, "远端 SSH 不可达")
            return StartResponse(
                started=False,
                message="远端 SSH 不可达，隧道未启动",
                runtime=runtime.model_copy(deep=True),
            )

        auth_check = snapshot.check("ssh_auth")
        if auth_check is not None and auth_check.state == "fail":
            if snapshot.ssh_failure_retryable:
                self._retry_ssh_failure(tunnel, auth_check.detail)
                return StartResponse(
                    started=False,
                    message=runtime.last_error or "SSH 连接暂时失败，等待重试",
                    runtime=runtime.model_copy(deep=True),
                )
            self._active.discard(tunnel_id)
            runtime.next_retry_at = None
            self._transition(runtime, "error", error=auth_check.detail, activity="SSH 认证失败")
            return StartResponse(
                started=False,
                message=f"SSH 认证失败：{auth_check.detail}",
                runtime=runtime.model_copy(deep=True),
            )

        listener_check = snapshot.check("remote_listener")
        if listener_check is not None and listener_check.state == "fail":
            self._transition(runtime, "error", error=listener_check.detail, activity="无法检查远端端口")
            self._schedule_retry(tunnel, listener_check.detail)
            return StartResponse(
                started=False,
                message=listener_check.detail,
                runtime=runtime.model_copy(deep=True),
            )

        if snapshot.remote_listener.found:
            self._unmanaged_listener(tunnel, snapshot)
            await self._auto_clean_conflict(tunnel, snapshot)
            return StartResponse(
                started=False,
                message=runtime.last_error or runtime.activity or "远端端口已被非受管会话占用",
                runtime=runtime.model_copy(deep=True),
            )

        try:
            record = await self._spawn_autossh(tunnel, snapshot.autossh_path or "")
        except (OSError, SupervisorError) as exc:
            self._transition(runtime, "error", error=str(exc), activity="autossh 启动失败")
            self._schedule_retry(tunnel, str(exc))
            return StartResponse(
                started=False,
                message=f"autossh 启动失败：{exc}",
                runtime=runtime.model_copy(deep=True),
            )

        runtime.external_tunnel = False
        runtime.conflict = None
        runtime.next_retry_at = None
        runtime.started_at = utc_now()
        runtime.stable_since = None
        self._process_fields(runtime, record)
        self._transition(runtime, "starting", activity="autossh 已启动，正在等待 SSH 转发")
        task = asyncio.create_task(self._post_start_check(tunnel_id, 1.2))
        self._post_start_tasks.add(task)
        task.add_done_callback(self._post_start_tasks.discard)
        return StartResponse(
            started=True,
            message="autossh 已启动，正在建立隧道",
            runtime=runtime.model_copy(deep=True),
        )

    async def _auto_clean_conflict(self, tunnel: Tunnel, snapshot: DiagnosticSnapshot) -> None:
        runtime = self._runtime(tunnel.id)
        if (
            not tunnel.auto_clean_conflict
            or not tunnel.auto_reconnect
            or tunnel.manually_stopped
            or self._shutdown
            or runtime.state != "port_conflict"
            or tunnel.id in self._records
            or self._may_have_local_process(tunnel.id)
        ):
            return
        previous = self._auto_cleanup_attempts.get(tunnel.id)
        if previous is not None:
            self._transition(
                runtime, "port_conflict", error=previous,
                activity="本轮已尝试自动清理，等待端口释放；核对后可点击启动重新授权一次",
            )
            return
        self._auto_cleanup_attempts[tunnel.id] = (
            "本轮自动清理已尝试，端口仍被占用；请检查其他自动重连客户端或手工处理"
        )
        self._transition(runtime, "port_conflict", activity="已授权自动清理，正在通过 SSH 核对远端会话")
        try:
            await self.conflicts.auto_clean(tunnel, snapshot.remote_listener)
        except (ConflictError, OSError) as exc:
            message = f"自动清理未完成：{redact_text(str(exc), 800)}"
            self._auto_cleanup_attempts[tunnel.id] = message
            self._transition(
                runtime, "port_conflict", error=message,
                activity="未确认端口释放，将继续退避检查，不重复终止会话",
            )
            return
        runtime.last_error = None
        runtime.conflict = None
        runtime.next_retry_at = utc_now()
        self._transition(runtime, "reconnecting", activity="已安全发送 SIGTERM，等待端口释放后自动重连")

    def _unmanaged_listener(self, tunnel: Tunnel, snapshot: DiagnosticSnapshot) -> None:
        runtime = self._runtime(tunnel.id)
        runtime.external_tunnel = False
        self._process_fields(runtime, None)
        runtime.conflict = self._conflict_payload(snapshot, "远端端口已被非受管会话占用")
        if not snapshot.end_to_end_known:
            error = "远端端口已有非受管监听，但无法执行 TCP 监听探测"
            self._transition(runtime, "error", error=error, activity="未复用未知监听，等待重新检查")
            self._schedule_retry(tunnel, error)
            return
        error = (
            "远端端口已被非受管会话占用；TCP 可达不能确认转发目标，未复用该监听"
            if snapshot.end_to_end_ok
            else "远端端口已被非受管会话占用，TCP 监听探测失败"
        )
        self._enter_port_conflict(tunnel, error)

    def _enter_port_conflict(self, tunnel: Tunnel, error: str) -> None:
        runtime = self._runtime(tunnel.id)
        runtime.external_tunnel = False
        runtime.conflict = runtime.conflict or {"message": error}
        if tunnel.manually_stopped:
            activity = "已手动停止，自动连接已暂停"
        elif not tunnel.auto_reconnect:
            activity = "自动重连已关闭，请检查远端端口"
        else:
            activity = "等待远端端口释放，将自动重试"
        self._transition(runtime, "port_conflict", error=error, activity=activity)
        self._schedule_retry(tunnel, error)

    def _retry_ssh_failure(self, tunnel: Tunnel, detail: str) -> None:
        runtime = self._runtime(tunnel.id)
        managed = tunnel.id in self._records
        retry_enabled = tunnel.auto_reconnect and not tunnel.manually_stopped
        self._transition(
            runtime,
            "reconnecting",
            error=f"SSH 连接暂时失败：{detail}",
            activity=(
                "SSH 诊断暂时失败，保留受管 autossh 并重新检查"
                if managed
                else "等待退避后自动重试 SSH 连接" if retry_enabled else "自动连接已暂停"
            ),
        )
        if managed and not tunnel.auto_reconnect and not tunnel.manually_stopped:
            runtime.next_retry_at = utc_now() + timedelta(seconds=self.settings.monitor_interval)
            self._publish_runtime(tunnel.id)
        else:
            self._schedule_retry(tunnel, runtime.last_error or detail)

    def _schedule_retry(self, tunnel: Tunnel, reason: str) -> None:
        runtime = self._runtime(tunnel.id)
        if not tunnel.auto_reconnect or tunnel.manually_stopped:
            self._active.discard(tunnel.id)
            runtime.next_retry_at = None
            self._publish_runtime(tunnel.id)
            return
        attempt = self._retry_attempts.get(tunnel.id, 0)
        delay = BACKOFF_SECONDS[min(attempt, len(BACKOFF_SECONDS) - 1)]
        self._retry_attempts[tunnel.id] = attempt + 1
        runtime.next_retry_at = utc_now() + timedelta(seconds=delay)
        runtime.last_error = redact_text(reason, 1000)
        self._active.add(tunnel.id)
        self._publish_runtime(tunnel.id)

    async def _spawn_autossh(
        self,
        tunnel: Tunnel,
        autossh_path: str,
        extra_tunnels: list[Tunnel] | None = None,
    ) -> ProcessRecord:
        if not autossh_path:
            raise SupervisorError("autossh 路径不存在")
        self.settings.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.settings.data_dir, 0o700)
        log_path = self.settings.logs_dir / f"{tunnel.id}.log"
        rotate_log(log_path)
        descriptor = open_log(log_path)
        os.write(
            descriptor,
            f"\n--- AutoSSH Desk autossh session {now_iso()} ---\n".encode("utf-8"),
        )
        os.fsync(descriptor)
        log_offset = log_path.stat().st_size
        args = build_autossh_args(tunnel, autossh_path, extra_tunnels=extra_tunnels)
        environment = os.environ.copy()
        environment.update(
            {
                "AUTOSSH_GATETIME": "0",
                "AUTOSSH_POLL": "30",
                "AUTOSSH_PATH": self.settings.ssh_executable,
                "SSH_ASKPASS_REQUIRE": "never",
                "LANG": "C",
                "LC_ALL": "C",
            }
        )
        try:
            process = await asyncio.create_subprocess_exec(
                *args,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=descriptor,
                stderr=asyncio.subprocess.STDOUT,
                cwd=str(self.settings.data_dir),
                env=environment,
                start_new_session=True,
            )
        except OSError as exc:
            os.close(descriptor)
            raise SupervisorError(redact_text(str(exc))) from exc
        os.close(descriptor)
        signature = process_signature(process.pid)
        if signature is None:
            process.terminate()
            raise SupervisorError("无法读取新进程启动签名")
        record = ProcessRecord(
            tunnel_id=tunnel.id,
            autossh_pid=process.pid,
            pgid=process.pid,
            started_at=now_iso(),
            process_signature=signature,
            args_hash=args_hash(args),
            autossh_path=autossh_path,
            marker=marker_for(tunnel.id),
            log_offset=log_offset,
        )
        all_tunnels = [tunnel, *(extra_tunnels or [])]
        for member in all_tunnels:
            save_record(self.settings.records_dir, record, tunnel_id=member.id)
            self._records[member.id] = record
        self._handles[tunnel.id] = process
        self._start_tail(tunnel.id)
        watch = asyncio.create_task(self._watch_process(tunnel.id, process, record))
        self._watch_tasks[tunnel.id] = watch
        watch.add_done_callback(lambda _: self._watch_tasks.pop(tunnel.id, None))
        return record

    async def _watch_process(
        self,
        tunnel_id: str,
        process: asyncio.subprocess.Process,
        record: ProcessRecord,
    ) -> None:
        return_code = await process.wait()
        async with self._lock(tunnel_id):
            if self._records.get(tunnel_id) != record:
                return
            if tunnel_id in self._stopping:
                return
            self._handle_process_exit(tunnel_id, record, return_code)

    def _handle_process_exit(self, tunnel_id: str, record: ProcessRecord, code: int) -> None:
        affected_ids = self._tunnels_for_record(record) or [tunnel_id]
        log_path = self.settings.logs_dir / f"{record.tunnel_id}.log"
        had_conflict = conflict_in_log(log_path, record.log_offset)
        had_auth_error = auth_error_in_log(log_path, record.log_offset)
        for tid in affected_ids:
            runtime = self._runtime(tid)
            self._clear_record(tid)
            self._process_fields(runtime, None)
            if had_conflict:
                self._enter_port_conflict(
                    self._get_tunnel(tid),
                    "remote port forwarding failed：远端端口已被旧会话占用",
                )
                continue
            if had_auth_error:
                self._active.discard(tid)
                runtime.next_retry_at = None
                self._transition(
                    runtime,
                    "error",
                    error="SSH 认证失败，请检查 Agent、Keychain 或 SSH 配置",
                    activity="autossh 已退出",
                )
                continue
            if tid not in self._active:
                self._transition(runtime, "stopped", activity="隧道已停止")
                continue
            tunnel = self._get_tunnel(tid)
            self._transition(
                runtime,
                "reconnecting",
                error=f"autossh 已退出（退出码 {code}）",
                activity="等待指数退避后重试",
            )
            self._schedule_retry(tunnel, runtime.last_error or "autossh 已退出")

    async def _post_start_check(self, tunnel_id: str, delay: float) -> None:
        await asyncio.sleep(delay)
        async with self._lock(tunnel_id):
            if tunnel_id not in self._active or tunnel_id in self._stopping:
                return
            record = self._records.get(tunnel_id)
            if record is None or not verify_record(record):
                return
            await self._check_managed(tunnel_id, record, early=True)

    async def _check_managed(
        self, tunnel_id: str, record: ProcessRecord, *, early: bool = False,
        snapshot: DiagnosticSnapshot | None = None,
    ) -> None:
        tunnel = self._get_tunnel(tunnel_id)
        runtime = self._runtime(tunnel_id)
        log_path = self.settings.logs_dir / f"{record.tunnel_id}.log"
        if conflict_in_log(log_path, record.log_offset):
            await self._terminate_for_conflict(tunnel, record)
            return
        self._process_fields(runtime, record)
        if snapshot is None:
            snapshot = await self.diagnostics.run(tunnel)
        self._apply_snapshot(runtime, snapshot)
        if conflict_in_log(log_path, record.log_offset):
            await self._terminate_for_conflict(tunnel, record)
            return
        self._process_fields(runtime, record)
        self._last_remote_check[tunnel_id] = utc_now()
        forwarding_check = snapshot.check("ssh_forwarding")
        ssh_check = snapshot.check("ssh_tcp")
        auth_check = snapshot.check("ssh_auth")
        listener_check = snapshot.check("remote_listener")
        if (
            runtime.state == "connected"
            and snapshot.ssh_auth_ok
            and not self._target_unreachable(snapshot)
            and (ssh_check is None or ssh_check.state == "ok")
            and snapshot.remote_listener_known
            and snapshot.remote_listener.found
            and snapshot.end_to_end_known
            and snapshot.end_to_end_ok
        ):
            self._diagnostic_failures[tunnel_id] = 0
        if runtime.state == "connected" and (
            snapshot.ssh_failure_retryable
            or self._target_unreachable(snapshot)
            or (ssh_check is not None and ssh_check.state == "fail")
            or (listener_check is not None and listener_check.state == "fail")
            or not snapshot.remote_listener_known
            or (auth_check is not None and auth_check.state == "fail" and snapshot.ssh_failure_retryable)
            or (snapshot.remote_listener.found and not snapshot.end_to_end_known)
            or (not snapshot.remote_listener.found and auth_check is not None and auth_check.state == "ok")
        ):
            failures = self._diagnostic_failures.get(tunnel_id, 0) + 1
            self._diagnostic_failures[tunnel_id] = failures
            if failures < 2:
                runtime.activity = "远端探测暂时失败，受管进程仍在运行；等待复查"
                self._publish_runtime(tunnel_id)
                return
        if forwarding_check is not None and forwarding_check.state == "fail":
            await self._terminate_record(tunnel_id, record)
            self._active.discard(tunnel_id)
            runtime.next_retry_at = None
            self._transition(
                runtime, "error", error=forwarding_check.detail, activity="请修正 SSH 别名配置后重新启动"
            )
            return
        if not snapshot.remote_listener_known:
            runtime.next_retry_at = utc_now() + timedelta(seconds=self.settings.monitor_interval)
            self._transition(
                runtime, "reconnecting", error=snapshot.error,
                activity="远端监听状态未知，等待 SSH 连接恢复后复查",
            )
            return
        if self._target_unreachable(snapshot):
            ok, stop_message = await self._terminate_record(tunnel_id, record)
            self._transition(
                runtime,
                "target_unreachable",
                error="VPN 或目标服务网络不可达",
                activity=(
                    "已停止 autossh，等待目标网络恢复"
                    if ok
                    else f"停止 autossh 失败：{stop_message}"
                ),
            )
            if ok:
                self._schedule_retry(tunnel, "目标网络不可达")
            return
        if ssh_check is not None and ssh_check.state == "fail":
            ok, stop_message = await self._terminate_record(tunnel_id, record)
            self._transition(
                runtime,
                "ssh_unreachable",
                error="远端 SSH 端口不可达",
                activity=(
                    "已停止 autossh，等待 SSH 网络恢复"
                    if ok
                    else f"停止 autossh 失败：{stop_message}"
                ),
            )
            if ok:
                self._schedule_retry(tunnel, "远端 SSH 不可达")
            return
        if auth_check is not None and auth_check.state == "fail":
            if snapshot.ssh_failure_retryable:
                self._retry_ssh_failure(tunnel, auth_check.detail)
                return
            await self._terminate_record(tunnel_id, record)
            runtime.next_retry_at = None
            self._active.discard(tunnel_id)
            self._transition(
                runtime,
                "error",
                error=f"SSH 认证失败：{auth_check.detail}",
                activity="已停止自动重试，请检查 SSH 配置",
            )
            return
        if snapshot.remote_listener.found:
            if not snapshot.end_to_end_known:
                runtime.next_retry_at = utc_now() + timedelta(
                    seconds=self.settings.monitor_interval
                )
                if runtime.state == "connected":
                    runtime.activity = "端到端探测未知，保持当前受管连接并等待复查"
                    self._publish_runtime(tunnel_id)
                else:
                    self._transition(
                        runtime,
                        "error",
                        error="远端端口已被监听，但无法完成端到端探测",
                        activity="保持当前 autossh，不使用不可靠的清理判断",
                    )
            elif snapshot.end_to_end_ok:
                if runtime.ssh_pid is None:
                    runtime.next_retry_at = utc_now() + timedelta(seconds=self.settings.monitor_interval)
                    self._transition(
                        runtime,
                        "reconnecting",
                        activity="autossh 尚无受管 SSH 子进程，不能确认监听属于当前隧道",
                    )
                    return
                runtime.next_retry_at = None
                runtime.external_tunnel = False
                runtime.conflict = None
                self._transition(runtime, "connected", activity="受管 SSH 转发已建立；服务协议需另行验证")
            elif early or runtime.state in {"starting", "reconnecting"}:
                runtime.next_retry_at = utc_now() + timedelta(seconds=self.settings.monitor_interval)
                self._transition(
                    runtime,
                    "reconnecting",
                    activity="远端监听正在初始化，等待复查",
                )
            else:
                await self._terminate_for_conflict(tunnel, record)
            return
        runtime.next_retry_at = utc_now() + timedelta(seconds=self.settings.monitor_interval)
        self._transition(
            runtime,
            "reconnecting",
            error=None if early else runtime.last_error,
            activity="autossh 正在建立远端监听",
        )

    async def _terminate_for_conflict(self, tunnel: Tunnel, record: ProcessRecord) -> None:
        siblings = [tid for tid in self._tunnels_for_record(record) if tid != tunnel.id]
        runtime = self._runtime(tunnel.id)
        ok, message = await self._terminate_record(tunnel.id, record)
        runtime.conflict = runtime.conflict or {"message": message}
        error = "remote port forwarding failed：远端端口被旧会话占用"
        if not ok and tunnel.id in self._records:
            error += f"；停止 autossh 失败：{message}"
        self._enter_port_conflict(tunnel, error)
        for tid in siblings:
            if tid in self._records:
                continue
            sibling_runtime = self._runtime(tid)
            sibling_runtime.next_retry_at = utc_now()
            self._transition(
                sibling_runtime,
                "reconnecting",
                activity="同组共享会话因其他端口冲突已终止，等待重连",
            )

    async def _terminate_record(
        self, tunnel_id: str, record: ProcessRecord
    ) -> tuple[bool, str]:
        affected_ids = self._tunnels_for_record(record) or [tunnel_id]
        ok, message = await stop_record(record)
        if ok:
            for tid in affected_ids:
                self._clear_record(tid)
        for tid in affected_ids:
            runtime = self._runtime(tid)
            self._process_fields(runtime, self._records.get(tid))
            self._publish_runtime(tid)
        return ok, message

    async def stop_tunnel(self, tunnel_id: str, state_if_no_process: str = "stopped") -> RuntimeView:
        self._get_tunnel(tunnel_id)
        remaining_siblings: list[str] = []
        target_ssh: str | None = None
        async with self._lock(tunnel_id):
            tunnel = self._get_tunnel(tunnel_id)
            target_ssh = tunnel.ssh_target
            self._set_manually_stopped(tunnel_id, True)
            runtime = self._runtime(tunnel_id)
            record = self._records.get(tunnel_id)
            self._stopping.add(tunnel_id)
            if record is not None:
                remaining_siblings = [
                    tid for tid in self._tunnels_for_record(record)
                    if tid != tunnel_id and tid not in self._stopping
                ]
                for tid in remaining_siblings:
                    self._stopping.add(tid)
                self._transition(runtime, "stopping", activity="正在停止 AutoSSH Desk 管理的进程")
                ok, message = await self._terminate_record(tunnel_id, record)
                self._active.discard(tunnel_id)
                runtime.next_retry_at = None
                if ok:
                    runtime.last_error = None
                    self._transition(runtime, "stopped", activity="已手动停止，自动连接已暂停")
                else:
                    self._transition(runtime, "error", error=message, activity="停止失败")
                for tid in remaining_siblings:
                    self._stopping.discard(tid)
            else:
                self._active.discard(tunnel_id)
                runtime.next_retry_at = None
                runtime.external_tunnel = False
                runtime.last_error = None
                self._transition(runtime, state_if_no_process, activity="已手动停止，自动连接已暂停")
            self._stopping.discard(tunnel_id)
            self._stop_tail(tunnel_id)
            result = runtime.model_copy(deep=True)
        if remaining_siblings and target_ssh:
            await self.start_server(target_ssh, include_ids=set(remaining_siblings))
        return result

    async def start_server(
        self, ssh_target: str, *, include_ids: set[str] | None = None
    ) -> list[TunnelStatus]:
        all_group = [
            item for item in self.list_tunnels() if item.ssh_target == ssh_target
        ]
        all_group.sort(key=lambda item: (item.display_order, item.created_at, item.id))
        if not all_group:
            raise SupervisorError("该服务器下没有隧道配置")
        targets = [
            item for item in all_group if include_ids is None or item.id in include_ids
        ]
        if include_ids is None:
            for item in targets:
                self._set_manually_stopped(item.id, False)
                item.manually_stopped = False
                self._retry_attempts[item.id] = 0
                self._auto_cleanup_attempts.pop(item.id, None)

        seen_records: list[ProcessRecord] = []
        for item in targets:
            rec = self._records.get(item.id)
            if rec is not None and rec not in seen_records:
                seen_records.append(rec)
        for rec in seen_records:
            affected = self._tunnels_for_record(rec)
            for tid in affected:
                self._stopping.add(tid)
            await self._terminate_record(rec.tunnel_id, rec)
            for tid in affected:
                self._stopping.discard(tid)

        for item in targets:
            runtime = self._runtime(item.id)
            self._active.add(item.id)
            runtime.external_tunnel = False
            runtime.next_retry_at = None
            self._transition(runtime, "starting", activity="正在执行服务器批量启动检查")

        snapshots = await self.diagnostics.run_batches(targets)
        ready: list[Tunnel] = []
        autossh_path = self.diagnostics.find_autossh() or ""
        for item in targets:
            runtime = self._runtime(item.id)
            snapshot = snapshots[item.id]
            self._apply_snapshot(runtime, snapshot)
            if not autossh_path:
                self._active.discard(item.id)
                self._transition(runtime, "error", error="缺少 autossh", activity="缺少 autossh")
                continue
            forwarding_check = snapshot.check("ssh_forwarding")
            if forwarding_check is not None and forwarding_check.state == "fail":
                self._active.discard(item.id)
                self._transition(runtime, "error", error=forwarding_check.detail, activity="请修正 SSH 别名配置")
                continue
            if self._target_unreachable(snapshot):
                self._transition(runtime, "target_unreachable", error="VPN 或目标服务网络不可达", activity="正在等待目标网络恢复")
                self._schedule_retry(item, "目标网络不可达")
                continue
            ssh_check = snapshot.check("ssh_tcp")
            if ssh_check is not None and ssh_check.state == "fail":
                self._transition(runtime, "ssh_unreachable", error="远端 SSH 端口不可达", activity="正在等待 SSH 网络恢复")
                self._schedule_retry(item, "远端 SSH 不可达")
                continue
            auth_check = snapshot.check("ssh_auth")
            if auth_check is not None and auth_check.state == "fail":
                if snapshot.ssh_failure_retryable:
                    self._retry_ssh_failure(item, auth_check.detail)
                else:
                    self._active.discard(item.id)
                    runtime.next_retry_at = None
                    self._transition(runtime, "error", error=auth_check.detail, activity="SSH 认证失败")
                continue
            if snapshot.remote_listener.found:
                self._unmanaged_listener(item, snapshot)
                await self._auto_clean_conflict(item, snapshot)
                continue
            ready.append(item)

        if ready:
            primary, *extras = ready
            try:
                record = await self._spawn_autossh(primary, autossh_path, extra_tunnels=extras)
            except (OSError, SupervisorError) as exc:
                for item in ready:
                    runtime = self._runtime(item.id)
                    self._transition(runtime, "error", error=str(exc), activity="autossh 启动失败")
                    self._schedule_retry(item, str(exc))
            else:
                now = utc_now()
                for item in ready:
                    runtime = self._runtime(item.id)
                    runtime.external_tunnel = False
                    runtime.conflict = None
                    runtime.next_retry_at = None
                    runtime.started_at = now
                    runtime.stable_since = None
                    self._process_fields(runtime, record)
                    self._transition(
                        runtime,
                        "starting",
                        activity=f"已合并 {len(ready)} 条转发到同一 autossh，正在建立连接",
                    )
                task = asyncio.create_task(
                    self._post_start_group_check([item.id for item in ready], record, 2.5)
                )
                self._post_start_tasks.add(task)
                task.add_done_callback(self._post_start_tasks.discard)

        return [self._status(self._get_tunnel(item.id)) for item in all_group]

    async def _post_start_group_check(
        self, tunnel_ids: list[str], record: ProcessRecord, delay: float
    ) -> None:
        await asyncio.sleep(delay)
        if self._shutdown or not verify_record(record):
            return
        tunnels: list[Tunnel] = []
        for tid in tunnel_ids:
            if tid in self._active and tid not in self._stopping and self._records.get(tid) == record:
                tunnels.append(self._get_tunnel(tid))
        if not tunnels:
            return
        snapshots = await self.diagnostics.run_batches(tunnels)
        for tunnel in tunnels:
            async with self._lock(tunnel.id):
                if (
                    tunnel.id not in self._active
                    or tunnel.id in self._stopping
                    or self._records.get(tunnel.id) != record
                    or not verify_record(record)
                ):
                    continue
                await self._check_managed(
                    tunnel.id, record, early=True, snapshot=snapshots[tunnel.id]
                )

    async def stop_server(self, ssh_target: str) -> list[TunnelStatus]:
        all_group = [
            item for item in self.list_tunnels() if item.ssh_target == ssh_target
        ]
        all_group.sort(key=lambda item: (item.display_order, item.created_at, item.id))
        if not all_group:
            raise SupervisorError("该服务器下没有隧道配置")
        seen_records: list[ProcessRecord] = []
        for item in all_group:
            self._set_manually_stopped(item.id, True)
            self._active.discard(item.id)
            self._stopping.add(item.id)
            rec = self._records.get(item.id)
            if rec is not None and rec not in seen_records:
                seen_records.append(rec)
        for rec in seen_records:
            await self._terminate_record(rec.tunnel_id, rec)
        for item in all_group:
            runtime = self._runtime(item.id)
            runtime.next_retry_at = None
            runtime.external_tunnel = False
            runtime.last_error = None
            self._transition(runtime, "stopped", activity="已手动停止，自动连接已暂停")
            self._stopping.discard(item.id)
            self._stop_tail(item.id)
        return [self._status(self._get_tunnel(item.id)) for item in all_group]

    async def restart_tunnel(self, tunnel_id: str) -> StartResponse:
        await self.stop_tunnel(tunnel_id)
        return await self.start_tunnel(tunnel_id, manual=True)

    async def suspend_for_config_change(self, tunnel_id: str) -> None:
        self._get_tunnel(tunnel_id)
        async with self._lock(tunnel_id):
            if self._may_have_local_process(tunnel_id):
                raise TunnelBusyError("请先确认该隧道已停止，再修改或删除配置")
            self._active.discard(tunnel_id)
            runtime = self._runtime(tunnel_id)
            runtime.next_retry_at = None
            runtime.external_tunnel = False
            self._transition(runtime, "stopped", activity="配置即将修改，监控已暂停")
            self._stop_tail(tunnel_id)

    async def diagnose_tunnel(self, tunnel_id: str) -> RuntimeView:
        async with self._lock(tunnel_id):
            tunnel = self._get_tunnel(tunnel_id)
            runtime = self._runtime(tunnel_id)
            snapshot = await self.diagnostics.run(tunnel)
            self._apply_snapshot(runtime, snapshot)
            forwarding_check = snapshot.check("ssh_forwarding")
            if forwarding_check is not None and forwarding_check.state == "fail":
                self._active.discard(tunnel_id)
                runtime.next_retry_at = None
                self._transition(
                    runtime, "error", error=forwarding_check.detail, activity="请修正 SSH 别名配置后重新启动"
                )
                return runtime.model_copy(deep=True)
            ssh_check = snapshot.check("ssh_tcp")
            auth_check = snapshot.check("ssh_auth")
            if self._target_unreachable(snapshot):
                self._transition(
                    runtime,
                    "target_unreachable",
                    error="目标服务不可达",
                    activity="诊断完成，等待网络恢复",
                )
                return runtime.model_copy(deep=True)
            if ssh_check is not None and ssh_check.state == "fail":
                self._transition(
                    runtime,
                    "ssh_unreachable",
                    error="远端 SSH 不可达",
                    activity="诊断完成，等待网络恢复",
                )
                return runtime.model_copy(deep=True)
            if auth_check is not None and auth_check.state == "fail":
                if snapshot.ssh_failure_retryable:
                    self._retry_ssh_failure(tunnel, auth_check.detail)
                    return runtime.model_copy(deep=True)
                self._transition(
                    runtime,
                    "error",
                    error=f"SSH 认证失败：{auth_check.detail}",
                    activity="诊断完成",
                )
                return runtime.model_copy(deep=True)
            record = self._records.get(tunnel_id)
            if record is not None and verify_record(record):
                self._process_fields(runtime, record)
                if conflict_in_log(
                    self.settings.logs_dir / f"{record.tunnel_id}.log", record.log_offset
                ):
                    await self._terminate_for_conflict(tunnel, record)
                    return runtime.model_copy(deep=True)
                if not snapshot.remote_listener.found:
                    self._transition(
                        runtime, "reconnecting", activity="诊断完成，等待远端监听"
                    )
                elif not snapshot.end_to_end_known:
                    self._transition(
                        runtime,
                        "error",
                        error="远端端口已监听，但无法完成端到端探测",
                        activity="保持当前 autossh，未执行清理",
                    )
                elif runtime.ssh_pid is None:
                    self._transition(runtime, "reconnecting", activity="尚无受管 SSH 子进程，未认定监听健康")
                elif self._snapshot_healthy(snapshot):
                    runtime.next_retry_at = None
                    self._transition(runtime, "connected", activity="诊断通过")
                else:
                    await self._terminate_for_conflict(tunnel, record)
            elif record is not None and record_may_be_running(record):
                self._wait_for_local_process(runtime, "暂时无法核对 autossh 进程")
            elif snapshot.remote_listener.found:
                self._unmanaged_listener(tunnel, snapshot)
            else:
                runtime.external_tunnel = False
                runtime.conflict = None
                if (
                    tunnel_id in self._active
                    and tunnel.auto_reconnect
                    and not tunnel.manually_stopped
                ):
                    runtime.next_retry_at = utc_now()
                    self._transition(runtime, "reconnecting", activity="远端端口空闲，等待自动重连")
                elif runtime.state != "stopped":
                    self._transition(runtime, "stopped", activity="诊断完成")
                else:
                    self._transition(runtime, "stopped", activity="诊断完成，远端端口空闲")
            return runtime.model_copy(deep=True)

    def _conflict_payload(
        self, snapshot: DiagnosticSnapshot, message: str
    ) -> dict[str, Any]:
        return {
            "message": message,
            "end_to_end_ok": snapshot.end_to_end_ok,
            "remote_listener": snapshot.remote_listener.model_dump(mode="json"),
        }

    async def preview_conflict(self, tunnel_id: str) -> ConflictPreview:
        async with self._lock(tunnel_id):
            tunnel = self._get_tunnel(tunnel_id)
            if self._may_have_local_process(tunnel_id):
                raise ConflictError("请先确认本机 autossh 已停止，再检查远端残留")
            return await self.conflicts.preview(tunnel)

    async def clean_conflict(
        self, tunnel_id: str, request: ConflictCleanRequest
    ) -> tuple[RemoteListener, str]:
        async with self._lock(tunnel_id):
            tunnel = self._get_tunnel(tunnel_id)
            if self._may_have_local_process(tunnel_id):
                raise ConflictError("请先确认本机 autossh 已停止，再清理远端会话")
            listener, message = await self.conflicts.clean(
                tunnel, request.fingerprint, request.confirm
            )
            runtime = self._runtime(tunnel_id)
            runtime.external_tunnel = False
            runtime.conflict = None
            runtime.remote_listener = RemoteListener(
                found=False,
                address=tunnel.remote_bind_host,
                port=tunnel.remote_port,
            )
            if tunnel.auto_reconnect and not tunnel.manually_stopped:
                self._active.add(tunnel_id)
                self._retry_attempts[tunnel_id] = 0
                runtime.next_retry_at = utc_now()
                self._transition(runtime, "reconnecting", activity="等待远端端口释放后自动重连")
            else:
                self._active.discard(tunnel_id)
                runtime.next_retry_at = None
                self._publish_runtime(tunnel_id)
            return listener, message

    def get_log(self, tunnel_id: str) -> str:
        self._get_tunnel(tunnel_id)
        return read_log(self.settings.logs_dir / f"{self._log_tunnel_id(tunnel_id)}.log")

    def clear_log(self, tunnel_id: str) -> None:
        self._get_tunnel(tunnel_id)
        log_id = self._log_tunnel_id(tunnel_id)
        clear_log(self.settings.logs_dir / f"{log_id}.log")
        self.broker.publish({"type": "log_cleared", "tunnel_id": tunnel_id})

    def forget_tunnel(self, tunnel_id: str) -> None:
        self._active.discard(tunnel_id)
        self._stopping.discard(tunnel_id)
        self._runtimes.pop(tunnel_id, None)
        self._retry_attempts.pop(tunnel_id, None)
        self._auto_cleanup_attempts.pop(tunnel_id, None)
        self._stop_tail(tunnel_id)

    def _clear_record(self, tunnel_id: str) -> None:
        self._records.pop(tunnel_id, None)
        self._handles.pop(tunnel_id, None)
        delete_record(self.settings.records_dir, tunnel_id)

    def _start_tail(self, tunnel_id: str) -> None:
        existing = self._tail_tasks.get(tunnel_id)
        if existing is not None and not existing.done():
            return
        task = asyncio.create_task(self._tail_log(tunnel_id))
        self._tail_tasks[tunnel_id] = task

    def _stop_tail(self, tunnel_id: str) -> None:
        task = self._tail_tasks.pop(tunnel_id, None)
        if task is not None:
            task.cancel()

    async def _tail_log(self, tunnel_id: str) -> None:
        path = self.settings.logs_dir / f"{tunnel_id}.log"
        try:
            position = path.stat().st_size
        except FileNotFoundError:
            position = 0
        try:
            while not self._shutdown:
                await asyncio.sleep(0.7)
                try:
                    size = path.stat().st_size
                    if size < position:
                        position = 0
                    if size <= position:
                        continue
                    with path.open("rb") as handle:
                        handle.seek(position)
                        data = handle.read(256 * 1024)
                        position = handle.tell()
                except FileNotFoundError:
                    position = 0
                    continue
                text = data.decode("utf-8", "replace")
                lines = [redact_text(line, 4000) for line in text.splitlines() if line]
                if lines:
                    self.broker.publish(
                        {"type": "log", "tunnel_id": tunnel_id, "lines": lines}
                    )
        except asyncio.CancelledError:
            return

    async def _monitor_loop(self) -> None:
        try:
            while not self._shutdown:
                await asyncio.sleep(self.settings.monitor_interval)
                current_wall = time.time()
                wake_gap = current_wall - self._last_wall_time
                self._last_wall_time = current_wall
                wake_detected = wake_gap > max(30, self.settings.monitor_interval * 3)
                current_path = await asyncio.to_thread(self._read_network_path)
                path_changed = current_path != self._network_fingerprint
                self._network_fingerprint = current_path
                if wake_detected:
                    self.broker.publish({"type": "system", "message": "检测到系统唤醒，正在重新诊断"})
                if path_changed:
                    self.broker.publish({"type": "system", "message": "网络路径发生变化，正在重新诊断"})
                await self._monitor_healthy_batch(force=wake_detected or path_changed)
                for tunnel_id in tuple(self._active):
                    try:
                        await self._monitor_tunnel(
                            tunnel_id,
                            force=wake_detected or path_changed,
                        )
                    except (SupervisorError, OSError):
                        continue
                await asyncio.gather(
                    *(self._monitor_orphaned(tunnel.id) for tunnel in self.list_tunnels()),
                    return_exceptions=True,
                )
                await asyncio.gather(
                    *(self._monitor_idle(tunnel.id) for tunnel in self.list_tunnels()),
                    return_exceptions=True,
                )
        except asyncio.CancelledError:
            return

    async def _monitor_healthy_batch(self, *, force: bool) -> None:
        eligible = []
        for tunnel_id in tuple(self._active):
            runtime = self._runtime(tunnel_id)
            record = self._records.get(tunnel_id)
            if record is None or runtime.state != "connected":
                continue
            last_check = self._last_remote_check.get(tunnel_id)
            if (
                not force and last_check is not None
                and (utc_now() - last_check).total_seconds() < self.settings.healthy_check_interval
            ):
                continue
            tunnel = self._get_tunnel(tunnel_id)
            eligible.append((tunnel_id, tunnel))
        if not eligible:
            return
        snapshots = await self.diagnostics.run_batches([tunnel for _, tunnel in eligible])
        for tunnel_id, record in (
            (tunnel_id, self._records[tunnel_id])
            for tunnel_id, _ in eligible
            if tunnel_id in self._records
        ):
            async with self._lock(tunnel_id):
                if tunnel_id not in self._active or self._records.get(tunnel_id) is not record:
                    continue
                if not verify_record(record):
                    continue
                await self._check_managed(tunnel_id, record, snapshot=snapshots[tunnel_id])

    async def _monitor_orphaned(self, tunnel_id: str) -> None:
        runtime = self._runtime(tunnel_id)
        if (
            runtime.state != "connected"
            or tunnel_id in self._records
            or tunnel_id in self._stopping
        ):
            return
        # Without a managed record no process can back a connected state, and no
        # other monitor path revisits it, so the stale green state would persist.
        await self.diagnose_tunnel(tunnel_id)

    async def _monitor_idle(self, tunnel_id: str) -> None:
        tunnel = self._get_tunnel(tunnel_id)
        if not self._idle_can_connect(tunnel):
            return
        if not await self.diagnostics.quick_network_ok(tunnel):
            return
        async with self._lock(tunnel_id):
            tunnel = self._get_tunnel(tunnel_id)
            if not self._shutdown and self._idle_can_connect(tunnel):
                await self._attempt_start(tunnel)

    def _idle_can_connect(self, tunnel: Tunnel) -> bool:
        return (
            tunnel.auto_reconnect
            and not tunnel.manually_stopped
            and tunnel.id not in self._active
            and self._runtime(tunnel.id).state
            in {"stopped", "target_unreachable", "ssh_unreachable"}
        )

    async def _monitor_tunnel(self, tunnel_id: str, *, force: bool) -> None:
        async with self._lock(tunnel_id):
            if tunnel_id not in self._active or tunnel_id in self._stopping:
                return
            runtime = self._runtime(tunnel_id)
            record = self._records.get(tunnel_id)
            if record is not None:
                if not verify_record(record):
                    if record_may_be_running(record):
                        self._wait_for_local_process(runtime, "暂时无法核对 autossh 进程")
                        return
                    self._handle_process_exit(tunnel_id, record, -1)
                    return
                if (
                    runtime.state == "reconnecting"
                    and runtime.next_retry_at is not None
                    and utc_now() < runtime.next_retry_at
                    and not force
                ):
                    return
                last_check = self._last_remote_check.get(tunnel_id)
                if (
                    not force and runtime.state == "connected" and last_check is not None
                    and (utc_now() - last_check).total_seconds() < self.settings.healthy_check_interval
                ):
                    return
                await self._check_managed(tunnel_id, record)
                if runtime.stable_since is not None:
                    stable_seconds = (utc_now() - runtime.stable_since).total_seconds()
                    if stable_seconds >= 60:
                        self._retry_attempts[tunnel_id] = 0
                        self._auto_cleanup_attempts.pop(tunnel_id, None)
                return

            if runtime.external_tunnel:
                tunnel = self._get_tunnel(tunnel_id)
                runtime.external_tunnel = False
                self._enter_port_conflict(tunnel, "此前复用的监听不属于本应用，已停止将其认定为健康隧道")
                return

            if runtime.next_retry_at is None:
                return
            tunnel = self._get_tunnel(tunnel_id)
            if not tunnel.auto_reconnect or tunnel.manually_stopped:
                self._active.discard(tunnel_id)
                runtime.next_retry_at = None
                self._publish_runtime(tunnel_id)
                return
            if force and runtime.state in TRANSIENT_STATES:
                runtime.next_retry_at = utc_now()
            if utc_now() >= runtime.next_retry_at:
                await self._attempt_start(tunnel)
                return
            if runtime.state in NETWORK_WAIT_STATES:
                network_ok = await self.diagnostics.quick_network_ok(tunnel)
                if network_ok:
                    await self._attempt_start(tunnel)

    def _read_network_path(self) -> str:
        try:
            result = subprocess.run(
                ["/sbin/route", "-n", "get", "default"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=3,
                check=False,
            )
            values: dict[str, str] = {}
            for line in result.stdout.splitlines():
                key, _, value = line.partition(":")
                values[key.strip()] = value.strip()
            return f"{values.get('interface', '')}|{values.get('gateway', '')}"
        except (OSError, subprocess.TimeoutExpired):
            return "unknown"

