from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from backend.app.conflict import cleanup_command
from backend.app.models import Tunnel


START_SIGNATURE = "Sat Nov 14 03:00:00 2026"
LISTENER = 'LISTEN 0 128 127.0.0.1:15432 0.0.0.0:* users:(("sshd",pid=456,fd=3))'


@pytest.fixture
def remote_shell(tmp_path: Path):
    tools = tmp_path / "tools"
    tools.mkdir()
    process_tool = tools / "ps"
    process_tool.write_text(
        '#!/bin/sh\n'
        'case "$*" in\n'
        '  "-o ppid= -p "*) printf "%s\\n" "${TEST_ANCESTOR:-1}";;\n'
        '  "-o comm= -p "*) printf "%s\\n" "${TEST_COMM:-sshd}";;\n'
        '  "-o args= -p "*) printf "%s\\n" "${TEST_ARGS:-sshd: tester@notty}";;\n'
        '  "-o user= -p "*) printf "%s\\n" "${TEST_OWNER-tester}";;\n'
        '  "-o lstart= -p "*) printf "%s\\n" "$TEST_START";;\n'
        '  "-e -o ppid=") printf "%s\\n" "${TEST_PARENTS:-1}";;\n'
        '  *) exit 90;;\n'
        'esac\n'
    )
    socket_tool = tools / "ss"
    socket_tool.write_text(
        '#!/bin/sh\n'
        '[ "${TEST_SS_FAILURE:-0}" = 0 ] || exit 1\n'
        'printf "%s\\n" "$TEST_LISTENERS"\n'
    )
    process_tool.chmod(0o700)
    socket_tool.chmod(0o700)
    signals = tmp_path / "signals"

    def run(*, pid=456, automatic=True, expected_start=START_SIGNATURE, **overrides):
        tunnel = Tunnel(remote_bind_host="127.0.0.1", remote_port=15432)
        command = cleanup_command(tunnel, pid, expected_start if automatic else None)
        environment = {
            **os.environ,
            "PATH": f"{tools}:/usr/bin:/bin",
            "TEST_LISTENERS": LISTENER,
            "TEST_START": START_SIGNATURE,
            "SIGNALS": str(signals),
            **overrides,
        }
        result = subprocess.run(
            ["/bin/sh", "-c", 'kill() { printf "%s\\n" "$*" >> "$SIGNALS"; }; ' + command],
            env=environment,
            capture_output=True,
            text=True,
            timeout=5,
        )
        return result, signals.read_text() if signals.exists() else ""

    return run


@pytest.mark.parametrize("automatic", [False, True])
def test_cleanup_command_signals_only_the_verified_listener(remote_shell, automatic):
    result, signals = remote_shell(automatic=automatic)
    assert result.returncode == 0, result.stderr
    assert signals == "-TERM 456\n"


@pytest.mark.parametrize(
    ("overrides", "expected_code"),
    [
        ({"pid": 1}, 41),
        ({"TEST_ANCESTOR": "456"}, 42),
        ({"TEST_COMM": "nginx"}, 43),
        ({"TEST_LISTENERS": ""}, 44),
        ({"TEST_LISTENERS": LISTENER.replace("127.0.0.1", "0.0.0.0")}, 44),
        ({"TEST_LISTENERS": LISTENER.replace("15432", "15433")}, 44),
        ({"TEST_LISTENERS": LISTENER.replace("pid=456", "pid=4567")}, 44),
        ({"TEST_LISTENERS": LISTENER + '\n' + LISTENER.replace("pid=456", "pid=789")}, 44),
        ({"TEST_START": "Sat Nov 14 04:00:00 2026"}, 45),
        ({"TEST_START": ""}, 45),
        ({"TEST_LISTENERS": LISTENER + '\n' + LISTENER.replace("15432", "15433")}, 46),
        ({"TEST_LISTENERS": LISTENER + '\n' + LISTENER.replace("127.0.0.1", "127.0.0.2")}, 46),
        ({"TEST_ARGS": "sshd: tester@pts/0"}, 47),
        ({"TEST_ARGS": "sshd: tester [priv]"}, 47),
        ({"TEST_ARGS": "sshd: another-user"}, 47),
        ({"TEST_OWNER": ""}, 47),
        ({"TEST_ARGS": "/usr/sbin/sshd -D"}, 47),
        ({"TEST_PARENTS": "1\n456\n789"}, 48),
        ({"TEST_SS_FAILURE": "1"}, 1),
        ({"expected_start": "invalid'; kill -TERM 789; '"}, 45),
    ],
)
def test_automatic_cleanup_command_fails_closed(remote_shell, overrides, expected_code):
    result, signals = remote_shell(**overrides)
    assert result.returncode == expected_code, result.stderr
    assert signals == ""


def test_other_process_listeners_do_not_block_cleanup(remote_shell):
    other = LISTENER.replace("15432", "15433").replace("pid=456", "pid=4567")
    result, signals = remote_shell(TEST_LISTENERS=LISTENER + "\n" + other)
    assert result.returncode == 0, result.stderr
    assert signals == "-TERM 456\n"


def test_pure_forwarding_process_without_session_title_is_supported(remote_shell):
    result, signals = remote_shell(TEST_ARGS="sshd: tester")
    assert result.returncode == 0, result.stderr
    assert signals == "-TERM 456\n"


def test_manual_cleanup_also_rejects_new_competing_listener(remote_shell):
    result, signals = remote_shell(
        automatic=False,
        TEST_LISTENERS=LISTENER + "\n" + LISTENER.replace("pid=456", "pid=789"),
    )
    assert result.returncode == 44
    assert signals == ""
